package ingest

import (
	"context"
	"encoding/json"
	"strings"
)

// Span streaming (envelope item type "span", content type
// application/vnd.sentry.items.span.v2+json) replaces transaction events in
// newer SDKs. Segment spans become transactions; child spans are attached to
// their segment, buffering them in pending_spans until the segment arrives.

func attrs(span map[string]any) map[string]any {
	out := map[string]any{}
	for k, v := range obj(span["attributes"]) {
		if m := obj(v); m != nil {
			if val, ok := m["value"]; ok {
				out[k] = val
				continue
			}
		}
		out[k] = v
	}
	return out
}

// toV1Span converts a v2 span into the classic transaction span shape.
func toV1Span(span map[string]any) map[string]any {
	a := attrs(span)
	end := span["end_timestamp"]
	if end == nil {
		end = span["timestamp"]
	}
	desc := span["name"]
	if desc == nil {
		desc = span["description"]
	}
	op := a["sentry.op"]
	if op == nil {
		op = span["op"]
	}
	data := map[string]any{}
	for k, v := range a {
		if !strings.HasPrefix(k, "sentry.") {
			data[k] = v
		}
	}
	return map[string]any{
		"span_id": span["span_id"], "parent_span_id": span["parent_span_id"], "trace_id": span["trace_id"],
		"op": op, "description": desc, "start_timestamp": span["start_timestamp"], "timestamp": end,
		"status": span["status"], "data": data,
	}
}

func platformFromSDK(name string) string {
	parts := strings.Split(name, ".")
	if len(parts) >= 2 {
		if parts[1] == "javascript" && len(parts) >= 3 && parts[2] == "node" {
			return "node"
		}
		return parts[1]
	}
	return "other"
}

// segmentToTransaction builds a transaction event from a segment span.
func segmentToTransaction(seg map[string]any, children []any) map[string]any {
	a := attrs(seg)
	name := str(a["sentry.segment.name"])
	if name == "" {
		name = str(seg["name"])
	}
	sdk := str(a["sentry.sdk.name"])
	ev := map[string]any{
		"type":            "transaction",
		"transaction":     name,
		"start_timestamp": seg["start_timestamp"],
		"timestamp":       seg["end_timestamp"],
		"platform":        platformFromSDK(sdk),
		"release":         a["sentry.release"],
		"environment":     a["sentry.environment"],
		"sdk":             map[string]any{"name": sdk, "version": a["sentry.sdk.version"]},
		"spans":           children,
		"contexts": map[string]any{
			"trace": map[string]any{
				"trace_id": seg["trace_id"], "span_id": seg["span_id"], "parent_span_id": seg["parent_span_id"],
				"op": a["sentry.op"], "status": seg["status"],
			},
		},
	}
	user := map[string]any{}
	for _, k := range []string{"id", "email", "username", "ip_address"} {
		if v, ok := a["user."+k]; ok {
			user[k] = v
		}
	}
	if len(user) > 0 {
		ev["user"] = user
	}
	ctx := obj(ev["contexts"])
	if os := str(a["os.name"]); os != "" {
		ctx["os"] = map[string]any{"name": os, "version": strings.TrimSpace(str(a["os.version"]))}
	}
	if b := str(a["browser.name"]); b != "" {
		ctx["browser"] = map[string]any{"name": b, "version": a["browser.version"]}
	}
	if u := str(a["url.full"]); u != "" {
		ev["request"] = map[string]any{"url": u, "method": a["http.request.method"]}
	}
	return ev
}

// Bounds on what one span item may make a worker do. Every segment span
// becomes a transaction (one INSERT and a lookup of buffered children);
// children are appended or buffered with one statement per item. SDKs send
// a few segments and at most some hundred spans per envelope; what is
// beyond the limits is dropped and counted (counters.spansDropped).
const (
	maxSpansPerItem    = 1000
	maxSegmentsPerItem = 32
)

func (p *Processor) storeSpans(ctx context.Context, u *unit, j Job) error {
	payload, err := decodeJSON(j.Payload)
	if err != nil {
		return err
	}
	items := arr(payload["items"])
	if items == nil {
		items = []any{payload} // single standalone span
	}
	var segments []map[string]any
	isSegment := map[string]bool{}
	children := map[string][]any{}
	kept, dropped := 0, 0
	for _, it := range items {
		span := obj(it)
		if span == nil {
			continue
		}
		if kept >= maxSpansPerItem {
			dropped++
			continue
		}
		a := attrs(span)
		segID := str(a["sentry.segment.id"])
		isSeg, _ := span["is_segment"].(bool)
		if isSeg || (segID == "" && span["parent_span_id"] == nil) {
			if len(segments) >= maxSegmentsPerItem {
				dropped++
				continue
			}
			segments = append(segments, span)
			isSegment[str(span["span_id"])] = true
			kept++
			continue
		}
		if segID == "" {
			segID = str(span["parent_span_id"])
		}
		if segID == "" {
			dropped++ // belongs to no segment
			continue
		}
		children[segID] = append(children[segID], toV1Span(span))
		kept++
	}
	// Children whose segment is neither here nor stored yet are buffered.
	// Each distinct segment id is a row the statement below looks up; ids
	// beyond the segment limit are dropped with their children.
	orphans := map[string][]any{}
	for segID, kids := range children {
		if isSegment[segID] {
			continue
		}
		if len(orphans) >= maxSegmentsPerItem {
			dropped += len(kids)
			continue
		}
		orphans[segID] = kids
	}
	if dropped > 0 {
		counters.spansDropped.Add(int64(dropped))
	}

	if len(segments) > 0 {
		// Pull buffered children that arrived earlier, for all segments at once.
		ids := make([]string, len(segments))
		for i, seg := range segments {
			ids[i] = str(seg["span_id"])
		}
		rows, err := u.db.Query(ctx, `DELETE FROM pending_spans WHERE project_id=$1 AND segment_id = ANY($2) RETURNING segment_id, span`,
			j.ProjectID, ids)
		if err != nil {
			return err
		}
		for rows.Next() {
			var segID string
			var raw []byte
			if rows.Scan(&segID, &raw) == nil {
				if s, err := decodeJSON(raw); err == nil {
					children[segID] = append(children[segID], s)
				}
			}
		}
		rows.Close()
		if err := rows.Err(); err != nil {
			return err
		}
	}
	for _, seg := range segments {
		segID := str(seg["span_id"])
		kids := children[segID]
		delete(children, segID) // a duplicate segment gets no children twice
		if kids == nil {
			kids = []any{}
		}
		ev := segmentToTransaction(seg, kids)
		n := Normalize(ev, j.ClientIP, j.Received)
		n.Type = "transaction"
		if err := p.storeTransactionWithSpan(ctx, u, j, n, segID); err != nil {
			return err
		}
	}

	if len(orphans) == 0 {
		return nil
	}
	// Children of segments not in this envelope: append them to a stored
	// transaction, or buffer them, in one statement ({segment id: [spans]}).
	b, err := json.Marshal(orphans)
	if err != nil {
		return err
	}
	_, err = u.db.Exec(ctx, `WITH input AS (SELECT seg, spans FROM jsonb_each($2::jsonb) AS x(seg, spans)),
		appended AS (
			UPDATE transactions t SET data = jsonb_set(t.data, '{spans}', COALESCE(t.data->'spans', '[]'::jsonb) || i.spans)
			FROM input i WHERE t.project_id = $1 AND t.span_id <> '' AND t.span_id = i.seg
			RETURNING t.span_id)
		INSERT INTO pending_spans (project_id, segment_id, span)
		SELECT $1, i.seg, s.span FROM input i, jsonb_array_elements(i.spans) AS s(span)
		WHERE NOT EXISTS (SELECT 1 FROM appended a WHERE a.span_id = i.seg)`, j.ProjectID, b)
	return err
}
