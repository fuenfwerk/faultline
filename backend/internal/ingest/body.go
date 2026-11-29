// Reading request bodies: decompression, size caps, slow clients and line framing.

package ingest

import (
	"bufio"
	"bytes"
	"compress/flate"
	"compress/gzip"
	"compress/zlib"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/andybalholm/brotli"
)

// capReader fails with errTooLarge once more than n bytes were read.
type capReader struct {
	r io.Reader
	n int64
}

func (c *capReader) Read(p []byte) (int, error) {
	if c.n < 0 {
		return 0, errTooLarge
	}
	if int64(len(p)) > c.n+1 {
		p = p[:c.n+1]
	}
	n, err := c.r.Read(p)
	c.n -= int64(n)
	if c.n < 0 {
		return n, errTooLarge
	}
	return n, err
}

// The envelope header must arrive within headerGrace. After it, the body
// must arrive at bodyMinRate after bodyGrace, and within maxBodyTime in
// total (headerGrace + maxBodyTime is less than orphanAge, so the spool GC
// never removes a file that is still being written). Slower clients are
// cut off with 408 and free their slot and budget.
var (
	headerGrace = 10 * time.Second
	bodyGrace   = 30 * time.Second
)

const (
	bodyMinRate = 16 << 10 // bytes per second (2 MB at 256 kbit/s fit)
	maxBodyTime = 45 * time.Minute
)

// deadlineReader moves the connection's read deadline forward as the
// body arrives.
type deadlineReader struct {
	r     io.ReadCloser
	rc    *http.ResponseController
	start time.Time
	grace time.Duration
	n     int64
}

// withBodyDeadline gives the request headerGrace for its first bytes; call
// started once the envelope header (or the key) is known. It returns nil
// when the connection has no deadlines (tests).
func withBodyDeadline(w http.ResponseWriter, r *http.Request) *deadlineReader {
	d := &deadlineReader{r: r.Body, rc: http.NewResponseController(w), start: time.Now(), grace: headerGrace}
	if d.extend() != nil {
		return nil
	}
	r.Body = d
	return d
}

func (d *deadlineReader) started() {
	if d == nil {
		return
	}
	d.start, d.n, d.grace = time.Now(), 0, bodyGrace
	d.extend()
}

func (d *deadlineReader) extend() error {
	if d.grace == headerGrace {
		return d.rc.SetReadDeadline(d.start.Add(headerGrace))
	}
	return d.rc.SetReadDeadline(d.start.Add(min(d.grace+time.Duration(d.n)*time.Second/bodyMinRate, maxBodyTime)))
}

func (d *deadlineReader) Read(p []byte) (int, error) {
	n, err := d.r.Read(p)
	d.n += int64(n)
	if n > 0 {
		d.extend()
	}
	return n, err
}

func (d *deadlineReader) Close() error { return d.r.Close() }

// brotliWindow returns the window size a brotli stream declares in its
// first byte (up to 16 MiB); the decoder allocates a buffer that large.
func brotliWindow(first byte) int64 {
	bits := 16
	switch {
	case first&1 == 0:
	case (first>>1)&7 != 0:
		bits = 17 + int((first>>1)&7)
	case (first>>4)&7 > 1:
		bits = 8 + int((first>>4)&7)
	case (first>>4)&7 == 0:
		bits = 17
	default:
		bits = 24 // large window: rejected by the decoder
	}
	return 1 << bits
}

// bodyReader returns the (decompressed) request body and the memory its
// decoder needs. Both the raw and the decompressed size are capped at
// limit; exceeding it yields errTooLarge.
func bodyReader(r *http.Request, limit int64) (io.Reader, int64, error) {
	rd, err := decodedBody(r, limit)
	if err != nil {
		return nil, 0, err
	}
	cost := int64(requestOverhead)
	if br, ok := rd.(*brotliBody); ok {
		cost += br.window
		rd = br.Reader
	}
	return &capReader{r: rd, n: limit}, cost, nil
}

type brotliBody struct {
	io.Reader
	window int64
}

func decodedBody(r *http.Request, limit int64) (io.Reader, error) {
	raw := bufio.NewReader(&capReader{r: r.Body, n: limit})
	enc := strings.ToLower(strings.TrimSpace(r.Header.Get("Content-Encoding")))
	if enc == "" {
		if b, _ := raw.Peek(2); len(b) == 2 && b[0] == 0x1f && b[1] == 0x8b {
			enc = "gzip"
		}
	}
	var rd io.Reader
	switch enc {
	case "", "identity":
		rd = raw
	case "gzip", "x-gzip":
		gz, err := gzip.NewReader(raw)
		if err != nil {
			return nil, err
		}
		rd = gz
	case "deflate":
		if b, _ := raw.Peek(2); len(b) == 2 && b[0]&0x0f == 8 && (uint16(b[0])<<8|uint16(b[1]))%31 == 0 {
			zr, err := zlib.NewReader(raw)
			if err != nil {
				return nil, err
			}
			rd = zr
		} else {
			rd = flate.NewReader(raw)
		}
	case "br":
		window := int64(1 << 16)
		if b, _ := raw.Peek(1); len(b) == 1 {
			window = brotliWindow(b[0])
		}
		return &brotliBody{Reader: brotli.NewReader(raw), window: window}, nil
	default:
		return nil, errors.New("unsupported content encoding: " + enc)
	}
	return rd, nil
}

// readLine reads up to the next newline (without it). Lines longer than max
// yield errTooLarge without buffering more than max bytes; io.EOF is only
// returned when nothing was read.
func readLine(br *bufio.Reader, max int64) ([]byte, error) {
	var buf []byte
	for {
		chunk, err := br.ReadSlice('\n')
		if int64(len(buf)+len(chunk)) > max+1 {
			return nil, errTooLarge
		}
		buf = append(buf, chunk...)
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if err != nil && !(errors.Is(err, io.EOF) && len(buf) > 0) {
			return nil, err
		}
		break
	}
	buf = bytes.TrimSuffix(buf, []byte("\n"))
	buf = bytes.TrimSuffix(buf, []byte("\r"))
	if int64(len(buf)) > max {
		return nil, errTooLarge
	}
	return buf, nil
}

// readLineCharged is readLine for payloads: every buffer it grows is
// charged with take before it is allocated (geometric growth, so at most
// about twice the line).
func readLineCharged(br *bufio.Reader, max int64, take func(int64) error) ([]byte, error) {
	var buf []byte
	for {
		chunk, err := br.ReadSlice('\n')
		if int64(len(buf)+len(chunk)) > max+1 {
			return nil, errTooLarge
		}
		if need := len(buf) + len(chunk); need > cap(buf) {
			grown := min(max+1, int64(2*need))
			if terr := take(grown); terr != nil {
				return nil, terr
			}
			nb := make([]byte, len(buf), grown)
			copy(nb, buf)
			buf = nb
		}
		buf = append(buf, chunk...)
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if err != nil && !(errors.Is(err, io.EOF) && len(buf) > 0) {
			return nil, err
		}
		break
	}
	buf = bytes.TrimSuffix(buf, []byte("\n"))
	buf = bytes.TrimSuffix(buf, []byte("\r"))
	if int64(len(buf)) > max {
		return nil, errTooLarge
	}
	return buf, nil
}

// readAllCharged reads r (capped at max by the caller's capReader),
// charging every buffer with take before it is allocated.
func readAllCharged(r io.Reader, limit int64, take func(int64) error) ([]byte, error) {
	var buf []byte
	for {
		if len(buf) == cap(buf) {
			grown := min(limit+1, int64(max(2*cap(buf), 4096)))
			if grown <= int64(cap(buf)) {
				return nil, errTooLarge
			}
			if err := take(grown); err != nil {
				return nil, err
			}
			nb := make([]byte, len(buf), grown)
			copy(nb, buf)
			buf = nb
		}
		n, err := r.Read(buf[len(buf):cap(buf)])
		buf = buf[:len(buf)+n]
		if errors.Is(err, io.EOF) {
			return buf, nil
		}
		if err != nil {
			return nil, err
		}
	}
}

// skipLine discards up to the next newline.
func skipLine(br *bufio.Reader) error {
	for {
		_, err := br.ReadSlice('\n')
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if errors.Is(err, io.EOF) {
			return nil
		}
		return err
	}
}

// skipNewline consumes the optional newline after a payload with a length.
func skipNewline(br *bufio.Reader) {
	if b, err := br.Peek(1); err == nil && b[0] == '\r' {
		br.Discard(1)
	}
	if b, err := br.Peek(1); err == nil && b[0] == '\n' {
		br.Discard(1)
	}
}

type countWriter struct {
	w   io.Writer
	n   int64
	max int64
}

func (c *countWriter) Write(p []byte) (int, error) {
	if c.n+int64(len(p)) > c.max {
		return 0, errTooLarge
	}
	n, err := c.w.Write(p)
	c.n += int64(n)
	return n, err
}

// copyN copies exactly n bytes; a short source is an error.
func copyN(dst io.Writer, src io.Reader, n int64) error {
	written, err := io.CopyN(dst, src, n)
	if err == io.EOF && written < n {
		return io.ErrUnexpectedEOF
	}
	return err
}
