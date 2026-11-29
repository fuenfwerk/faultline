// Validating JSON payloads without decoding them.

package ingest

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
)

// JSON payloads are decoded into maps by the workers, which takes about
// 100–130 bytes per value: [{},{},…] costs 40 times its size. Payloads
// are bounded in nesting and values, and their estimated decoding cost
// is queued with them (see Queue.claim).
const (
	maxJSONDepth  = 64
	maxJSONValues = 100_000
	jsonValueCost = 128
)

var errInvalidJSON = errors.New("item payload is not a JSON object")

// checkJSON validates a JSON object payload and returns its estimated
// decoding cost in bytes. It replaces \u0000 escapes in place with
// \ufffd: PostgreSQL rejects NUL in text and jsonb, so such an event would
// fail every attempt.
func checkJSON(b []byte) (int64, error) {
	t := bytes.TrimSpace(b)
	if len(t) == 0 || t[0] != '{' || !json.Valid(t) {
		return 0, errInvalidJSON
	}
	values, depth, inString, escaped := 1, 0, false, false
	for i := 0; i < len(t); i++ {
		c := t[i]
		switch {
		case inString:
			if escaped {
				escaped = false
				if c == 'u' && i+4 < len(t) && string(t[i+1:i+5]) == "0000" {
					copy(t[i+1:i+5], "fffd")
				}
			} else if c == '\\' {
				escaped = true
			} else if c == '"' {
				inString = false
			}
		case c == '"':
			inString = true
		case c == '{' || c == '[':
			if depth++; depth > maxJSONDepth {
				return 0, fmt.Errorf("%w: JSON nested deeper than %d", errTooLarge, maxJSONDepth)
			}
			values++
		case c == '}' || c == ']':
			depth--
		case c == ',':
			values++
		}
		if values > maxJSONValues {
			return 0, fmt.Errorf("%w: more than %d JSON values", errTooLarge, maxJSONValues)
		}
	}
	return 2*int64(len(b)) + int64(values)*jsonValueCost, nil
}

// withEventID sets event_id in a JSON object (checked by checkJSON) that
// has none or an empty one, without decoding it. A later duplicate key
// wins in Go's decoder, so the id is appended at the end.
func withEventID(obj []byte, id string) []byte {
	end := bytes.LastIndexByte(obj, '}')
	inner := bytes.TrimSpace(obj[1:end])
	out := make([]byte, 0, len(obj)+50)
	out = append(out, obj[:end]...)
	if len(inner) > 0 {
		out = append(out, ',')
	}
	out = append(out, `"event_id":"`...)
	out = append(out, id...)
	return append(out, `"}`...)
}

// rawString returns a JSON string value, or "" for anything else.
func rawString(raw json.RawMessage) string {
	var v string
	if len(raw) > 0 && raw[0] == '"' && len(raw) < 1024 {
		json.Unmarshal(raw, &v)
	}
	return v
}
