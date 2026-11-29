// Reading the items of an envelope (https://develop.sentry.dev/sdk/envelopes/).

package ingest

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"math"
	"strings"
	"time"
)

const (
	maxEnvelopeHeader = 8 << 10
	maxItemHeader     = 4 << 10
	// maxItems bounds the items of one envelope, including dropped types
	// (SDKs send a handful); maxAttachments the spool files it creates.
	maxItems       = 1000
	maxAttachments = 100
	// itemOverhead is charged to the memory budget for every kept item on
	// top of its payload: header map, queue item, row in the group commit.
	itemOverhead = 1 << 10
)

// itemHeaderKeys are the item header fields that are kept (processor.go
// reads filename, content_type and attachment_type).
var itemHeaderKeys = []string{"type", "length", "filename", "content_type", "attachment_type", "item_count"}

// cleanHeader keeps the known fields with scalar values. NUL characters
// are removed: PostgreSQL rejects them in jsonb.
func cleanHeader(ih map[string]any) map[string]any {
	out := make(map[string]any, len(itemHeaderKeys))
	for _, k := range itemHeaderKeys {
		switch v := ih[k].(type) {
		case string:
			out[k] = strings.ReplaceAll(v, "\x00", "")
		case float64, bool:
			out[k] = v
		}
	}
	return out
}

// envelopeIntake collects the items of one request and cleans up whatever
// was not queued.
type envelopeIntake struct {
	h        *Handler
	items    []QueuedItem
	files    []SpoolWriter
	buffered int64  // payload bytes taken from the memory budget
	reserved int64  // decoder memory taken from the memory budget
	client   string // limitKey of the client address
	pid      int64
	seen     int // items read, including dropped ones
}

func (in *envelopeIntake) take(n int64) error {
	if in.buffered+n > requestBuffer {
		return errTooLarge
	}
	if !in.h.budget.take(n, in.client, in.pid) {
		return errBusy
	}
	in.buffered += n
	return nil
}

// reserve charges memory outside the request's payload buffer (decoder).
// What can never fit a client's share is too large, not busy.
func (in *envelopeIntake) reserve(n int64) error {
	if in.h.budget.neverFits(n) {
		return errTooLarge
	}
	if !in.h.budget.take(n, in.client, in.pid) {
		return errBusy
	}
	in.reserved += n
	return nil
}

func (in *envelopeIntake) close(queued bool) {
	in.h.budget.give(in.buffered+in.reserved, in.client, in.pid)
	in.buffered, in.reserved = 0, 0
	if !queued {
		for _, f := range in.files {
			f.Discard()
		}
	}
}

var errItemLength = errors.New("invalid item length")

// itemLength returns the item header's length, or -1 without one. It must
// be a whole JSON number from 0 to the envelope limit (a longer item can
// never be read): strings, fractions, negative and huge numbers are
// rejected instead of being converted into nonsense lengths.
func itemLength(ih map[string]any, envelope int64) (int64, error) {
	v, ok := ih["length"]
	if !ok || v == nil {
		return -1, nil
	}
	f, ok := v.(float64)
	if !ok || f < 0 || f != math.Trunc(f) || f > float64(envelope) {
		return 0, errItemLength
	}
	return int64(f), nil
}

// envelopeHeader holds the fields of the envelope header that are used;
// everything else is skipped without being decoded.
type envelopeHeader struct {
	EventID json.RawMessage `json:"event_id"`
	DSN     json.RawMessage `json:"dsn"`
}

func readEnvelopeHeader(br *bufio.Reader) (*envelopeHeader, error) {
	line, err := readLine(br, maxEnvelopeHeader)
	if errors.Is(err, errTooLarge) {
		return nil, errors.New("envelope header too large")
	}
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	var hdr envelopeHeader
	if err := json.Unmarshal(bytes.TrimSpace(line), &hdr); err != nil {
		return nil, errors.New("invalid envelope header: " + err.Error())
	}
	return &hdr, nil
}

// readItems reads all items of an envelope, buffering small payloads and
// streaming attachments into the spool directory.
func (in *envelopeIntake) readItems(br *bufio.Reader, pid int64, eventID, ip string, now time.Time) error {
	for {
		line, err := readLine(br, maxItemHeader)
		if errors.Is(err, io.EOF) {
			return nil
		}
		if err != nil {
			return err
		}
		if len(bytes.TrimSpace(line)) == 0 {
			continue
		}
		if in.seen++; in.seen > maxItems {
			return errTooLarge
		}
		var ih map[string]any
		if err := json.Unmarshal(line, &ih); err != nil {
			return errors.New("invalid item header: " + err.Error())
		}
		typ := str(ih["type"])
		limit, keep := in.h.limits.itemLimit(typ)
		length, err := itemLength(ih, in.h.limits.Envelope)
		if err != nil {
			return err
		}
		if !keep {
			if length >= 0 {
				if err := copyN(io.Discard, br, length); err != nil {
					return err
				}
				skipNewline(br)
			} else if err := skipLine(br); err != nil {
				return err
			}
			continue
		}
		if length > limit {
			return errTooLarge
		}
		if in.h.sink.Full(in.pid, len(in.items)+1) {
			return errQueueFull
		}
		if err := in.take(itemOverhead + int64(len(line))); err != nil {
			return err
		}
		it := QueuedItem{Kind: typ, ProjectID: pid, EventID: eventID, Header: cleanHeader(ih), ClientIP: ip, Received: now}
		if typ == "attachment" {
			if length == 0 {
				skipNewline(br) // empty attachment: nothing to store
				continue
			}
			if len(in.files) >= maxAttachments {
				return errTooLarge
			}
			err = in.spool(br, &it, length, limit)
			if errors.Is(err, errSpoolFull) {
				counters.attachmentsDropped.Add(1)
				continue
			}
			if err == nil && it.Size == 0 {
				in.files[len(in.files)-1].Discard()
				in.files = in.files[:len(in.files)-1]
				continue
			}
		} else {
			err = in.buffer(br, &it, length, limit)
		}
		if err != nil {
			return err
		}
		in.items = append(in.items, it)
	}
}

func (in *envelopeIntake) buffer(br *bufio.Reader, it *QueuedItem, length, limit int64) error {
	var payload []byte
	if length >= 0 {
		if err := in.take(length); err != nil {
			return err
		}
		payload = make([]byte, length)
		if _, err := io.ReadFull(br, payload); err != nil {
			if errors.Is(err, io.EOF) {
				err = io.ErrUnexpectedEOF
			}
			return err
		}
		skipNewline(br)
	} else {
		line, err := readLineCharged(br, limit, in.take)
		if errors.Is(err, io.EOF) {
			line, err = nil, nil
		}
		if err != nil {
			return err
		}
		payload = line
	}
	cost, err := checkJSON(payload)
	if err != nil {
		return err
	}
	it.Payload, it.Size, it.Cost = payload, int64(len(payload)), cost
	return nil
}

// errSpoolFull: the attachment was read and dropped, the envelope goes on.
var errSpoolFull = errors.New("spool directory full")

// spool streams an attachment into a spool file. When the spool directory
// (or the project's share of it) is full, before or during the upload, the
// attachment is skipped and dropped with errSpoolFull: the event and the
// other items of the envelope are still accepted.
func (in *envelopeIntake) spool(br *bufio.Reader, it *QueuedItem, length, limit int64) error {
	if in.h.sink.SpoolFull(in.pid, max(length, 0)+spoolFileOverhead) {
		return skipPayload(br, length, 0, false)
	}
	f, err := in.h.sink.SpoolFile(in.pid)
	if err != nil {
		slog.Error("ingest: cannot create spool file", "err", err)
		return errStorage
	}
	in.files = append(in.files, f)
	drop := func(read int64, lineDone bool) error {
		f.Discard()
		in.files = in.files[:len(in.files)-1]
		return skipPayload(br, length, read, lineDone)
	}
	var n int64
	if length >= 0 {
		buf := make([]byte, 32<<10)
		lr := io.LimitReader(br, length)
		for {
			m, rerr := lr.Read(buf)
			n += int64(m)
			if m > 0 {
				if _, werr := f.Write(buf[:m]); errors.Is(werr, errQueueFull) {
					return drop(n, false)
				} else if werr != nil {
					return spoolWriteErr(werr)
				}
			}
			if errors.Is(rerr, io.EOF) {
				break
			}
			if rerr != nil {
				return rerr
			}
		}
		if n < length {
			return io.ErrUnexpectedEOF
		}
		skipNewline(br)
	} else {
		// No length: the payload ends at the next newline (or CRLF). A '\r'
		// at the end of a buffered chunk is held back until the next chunk
		// shows whether it is data or the start of the line ending.
		cw := &countWriter{w: f, max: limit}
		heldCR := false
		for {
			chunk, err := br.ReadSlice('\n')
			more := errors.Is(err, bufio.ErrBufferFull)
			data := bytes.TrimSuffix(chunk, []byte("\n"))
			if heldCR && (more || len(data) > 0) {
				data = append([]byte{'\r'}, data...)
			}
			heldCR = false
			if more && bytes.HasSuffix(data, []byte("\r")) {
				data, heldCR = data[:len(data)-1], true
			} else if !more {
				data = bytes.TrimSuffix(data, []byte("\r"))
			}
			if _, werr := cw.Write(data); errors.Is(werr, errQueueFull) {
				return drop(0, err == nil || errors.Is(err, io.EOF))
			} else if werr != nil {
				return spoolWriteErr(werr)
			}
			if more {
				continue
			}
			if err != nil && !errors.Is(err, io.EOF) {
				return err
			}
			break
		}
		n = cw.n
	}
	if err := f.Finish(); err != nil {
		slog.Error("ingest: cannot write spool file", "err", err)
		return errStorage
	}
	it.SpoolFile, it.Size = f.Name(), n
	return nil
}

// spoolWriteErr turns a failed write into a spool file (disk full, I/O
// error) into errStorage: it is logged here, since the error names the
// spool path, which the client must not see. The item limit (errTooLarge
// of countWriter) is the client's fault and passed on.
func spoolWriteErr(err error) error {
	if errors.Is(err, errTooLarge) {
		return err
	}
	slog.Error("ingest: cannot write spool file", "err", err)
	return errStorage
}

// skipPayload discards the rest of an item payload of which read bytes
// were consumed (lineDone: a payload without length ended already).
func skipPayload(br *bufio.Reader, length, read int64, lineDone bool) error {
	if length >= 0 {
		if err := copyN(io.Discard, br, length-read); err != nil {
			return err
		}
		skipNewline(br)
	} else if !lineDone {
		if err := skipLine(br); err != nil {
			return err
		}
	}
	return errSpoolFull
}
