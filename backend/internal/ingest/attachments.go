package ingest

import (
	"bytes"
	"context"
	"io"

	"github.com/jackc/pgx/v5"
)

// attachmentChunk is the size of the rows in attachment_chunks.
const attachmentChunk = 1 << 20

// storeAttachment stores an attachment of size bytes read from r, one chunk
// at a time: memory stays at about two chunks whatever the size.
func storeAttachment(ctx context.Context, db dbtx, j Job, r io.Reader, size int64) error {
	id := NormalizeEventID(j.EventID)
	if id == "" {
		return nil
	}
	filename := str(j.Header["filename"])
	if filename == "" {
		filename = "attachment"
	}
	ct := str(j.Header["content_type"])
	if ct == "" {
		ct = "application/octet-stream"
	}
	at := str(j.Header["attachment_type"])
	if at == "" {
		at = "event.attachment"
	}
	var attID int64
	if err := db.QueryRow(ctx, `INSERT INTO attachments (project_id, event_id, filename, content_type, attachment_type, size)
		VALUES ($1,$2,$3,$4,$5,$6) RETURNING id`, j.ProjectID, UUID(id), truncate(filename, 200), ct, at, size).Scan(&attID); err != nil {
		return err
	}
	buf := make([]byte, min(size, attachmentChunk))
	for seq := 0; ; seq++ {
		n, err := io.ReadFull(r, buf)
		if n > 0 {
			if _, err := db.Exec(ctx, `INSERT INTO attachment_chunks (attachment_id, seq, data) VALUES ($1,$2,$3)`, attID, seq, buf[:n]); err != nil {
				return err
			}
		}
		if err == io.EOF || err == io.ErrUnexpectedEOF || len(buf) == 0 {
			return nil
		}
		if err != nil {
			return err
		}
	}
}

type queryer interface {
	Query(ctx context.Context, sql string, args ...any) (pgx.Rows, error)
	QueryRow(ctx context.Context, sql string, args ...any) pgx.Row
}

// WriteAttachment writes the content of an attachment to w, chunk by chunk
// (attachments stored before chunking come from attachments.data).
func WriteAttachment(ctx context.Context, db queryer, id int64, w io.Writer) (int64, error) {
	var legacy []byte
	if err := db.QueryRow(ctx, `SELECT data FROM attachments WHERE id=$1`, id).Scan(&legacy); err != nil {
		return 0, err
	}
	if legacy != nil {
		n, err := w.Write(legacy)
		return int64(n), err
	}
	rows, err := db.Query(ctx, `SELECT data FROM attachment_chunks WHERE attachment_id=$1 ORDER BY seq`, id)
	if err != nil {
		return 0, err
	}
	defer rows.Close()
	var total int64
	var chunk []byte
	for rows.Next() {
		// Scanned rather than taken raw: the raw value is only the content
		// when the result is in binary format, which a pooler running the
		// simple protocol would change.
		if err := rows.Scan(&chunk); err != nil {
			return total, err
		}
		n, err := w.Write(chunk)
		total += int64(n)
		if err != nil {
			return total, err
		}
	}
	return total, rows.Err()
}

// AttachmentSize returns the number of bytes WriteAttachment writes, from
// the stored data rather than the size recorded at ingest, so a
// Content-Length always matches the body.
func AttachmentSize(ctx context.Context, db queryer, id int64) (int64, error) {
	var n int64
	err := db.QueryRow(ctx, `SELECT COALESCE(octet_length(a.data),
			(SELECT COALESCE(sum(octet_length(c.data)), 0) FROM attachment_chunks c WHERE c.attachment_id = a.id))
		FROM attachments a WHERE a.id = $1`, id).Scan(&n)
	return n, err
}

// ReadAttachment returns the content of an attachment (tests, small files).
func ReadAttachment(ctx context.Context, db queryer, id int64) ([]byte, error) {
	var b bytes.Buffer
	_, err := WriteAttachment(ctx, db, id, &b)
	return b.Bytes(), err
}
