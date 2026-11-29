// Counters of rejected and dropped ingest items, logged with the queue stats.

package ingest

import (
	"context"
	"errors"
	"log/slog"
	"sync/atomic"
	"time"

	"github.com/jackc/pgx/v5"
)

// counters count what ingest rejected or dropped since the last stats log.
var counters struct {
	tooLarge atomic.Int64 // requests answered 413
	busy     atomic.Int64 // requests answered 429 (memory budget, queue or spool full)
	dropped  atomic.Int64 // queued items given up after maxAttempts or with a missing spool file
	// attachments not accepted because the spool directory (or the
	// project's share) was full; their envelopes were accepted
	attachmentsDropped atomic.Int64
	// spans beyond the per-item limits (maxSpansPerItem, maxSegmentsPerItem)
	spansDropped atomic.Int64
}

// logStats logs the queue length, its oldest item, the spool size and the
// counters, unless all of them are zero (an idle instance stays quiet).
func (q *Queue) logStats(ctx context.Context) {
	tooLarge, busy, dropped := counters.tooLarge.Swap(0), counters.busy.Swap(0), counters.dropped.Swap(0)
	attDropped, spansDropped := counters.attachmentsDropped.Swap(0), counters.spansDropped.Swap(0)
	rows, spool := q.rows.Load(), q.diskBytes.Load()
	if rows == 0 && spool == 0 && tooLarge == 0 && busy == 0 && dropped == 0 && attDropped == 0 && spansDropped == 0 {
		return
	}
	var oldest *time.Time
	// ids follow the arrival order: the primary key finds the oldest.
	if err := q.pool.QueryRow(ctx, `SELECT received_at FROM ingest_queue ORDER BY id LIMIT 1`).Scan(&oldest); err != nil &&
		!errors.Is(err, pgx.ErrNoRows) && ctx.Err() == nil {
		slog.Error("ingest queue: stats", "err", err)
	}
	attrs := []any{"queued", rows, "spool_bytes", spool, "rejected_too_large", tooLarge, "rejected_busy", busy, "dropped", dropped,
		"attachments_dropped_spool_full", attDropped, "spans_dropped_over_limit", spansDropped}
	if oldest != nil {
		attrs = append(attrs, "oldest_age", time.Since(*oldest).Round(time.Second).String())
	}
	level := slog.LevelInfo
	if dropped > 0 || busy > 0 || attDropped > 0 || spansDropped > 0 || (q.maxRows > 0 && rows > q.maxRows/2) || (q.maxBytes > 0 && spool > q.maxBytes/2) {
		level = slog.LevelWarn
	}
	slog.Log(ctx, level, "ingest queue stats (last 5 minutes)", attrs...)
}
