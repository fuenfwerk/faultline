package server

import (
	"net/http"
	"strings"

	"github.com/jackc/pgx/v5"
)

// Autocomplete support for the search bar and the environment filter.

func (s *Server) uiEnvironments(w http.ResponseWriter, r *http.Request) {
	pids, err := s.projectFilter(r)
	if err != nil {
		s.serverError(w, err)
		return
	}
	rows, err := s.pool.Query(r.Context(), `SELECT name FROM environments WHERE project_id = ANY($1)
		GROUP BY name ORDER BY max(last_seen) DESC LIMIT 100`, pids)
	if err != nil {
		s.serverError(w, err)
		return
	}
	envs, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil {
		s.serverError(w, err)
		return
	}
	if envs == nil {
		envs = []string{}
	}
	writeJSON(w, 200, envs)
}

type tagKey struct {
	Key   string `json:"key"`
	Count int64  `json:"count"`
}

// uiTagKeys lists tag keys seen in recent events of the visible projects.
func (s *Server) uiTagKeys(w http.ResponseWriter, r *http.Request) {
	pids, err := s.projectFilter(r)
	if err != nil {
		s.serverError(w, err)
		return
	}
	rows, err := s.pool.Query(r.Context(), `SELECT k, count(*) FROM
		(SELECT tags FROM events WHERE project_id = ANY($1) ORDER BY received_at DESC LIMIT 5000) e,
		jsonb_object_keys(e.tags) k GROUP BY k ORDER BY 2 DESC, 1 LIMIT 200`, pids)
	if err != nil {
		s.serverError(w, err)
		return
	}
	defer rows.Close()
	out := []tagKey{}
	for rows.Next() {
		var t tagKey
		rows.Scan(&t.Key, &t.Count)
		out = append(out, t)
	}
	writeJSON(w, 200, out)
}

type tagValueCount struct {
	Value string `json:"value"`
	Count int64  `json:"count"`
}

// uiTagValues suggests values for a key, including built-in search keys.
func (s *Server) uiTagValues(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	key := r.PathValue("key")
	q := r.URL.Query().Get("query")
	pids, err := s.projectFilter(r)
	if err != nil {
		s.serverError(w, err)
		return
	}
	static := func(vals ...string) {
		out := []tagValueCount{}
		for _, v := range vals {
			if strings.Contains(strings.ToLower(v), strings.ToLower(q)) {
				out = append(out, tagValueCount{Value: v})
			}
		}
		writeJSON(w, 200, out)
	}
	var rows pgx.Rows
	pattern := "%" + likePattern(q) + "%"
	switch strings.ToLower(key) {
	case "is":
		static("unresolved", "resolved", "ignored")
		return
	case "level":
		static("fatal", "error", "warning", "info", "debug")
		return
	case "firstseen", "lastseen", "age":
		static("-1h", "-24h", "-7d", "-30d", "+7d", "+30d")
		return
	case "times_seen":
		static(">10", ">100", ">1000")
		return
	case "has":
		rows, err = s.pool.Query(ctx, `SELECT k, count(*) FROM
			(SELECT tags FROM events WHERE project_id = ANY($1) ORDER BY received_at DESC LIMIT 5000) e,
			jsonb_object_keys(e.tags) k WHERE k ILIKE $2 GROUP BY k ORDER BY 2 DESC LIMIT 30`, pids, pattern)
	case "project":
		rows, err = s.pool.Query(ctx, `SELECT slug, 0 FROM projects WHERE id = ANY($1) AND slug ILIKE $2 ORDER BY slug LIMIT 30`, pids, pattern)
	case "environment", "env":
		rows, err = s.pool.Query(ctx, `SELECT name, 0 FROM environments WHERE project_id = ANY($1) AND name ILIKE $2
			GROUP BY name ORDER BY max(last_seen) DESC LIMIT 30`, pids, pattern)
	case "error.type", "type":
		rows, err = s.pool.Query(ctx, `SELECT metadata->>'type', count(*) FROM issues WHERE project_id = ANY($1)
			AND metadata->>'type' ILIKE $2 GROUP BY 1 ORDER BY 2 DESC LIMIT 30`, pids, pattern)
	case "user":
		rows, err = s.pool.Query(ctx, `SELECT user_key, count(*) FROM
			(SELECT user_key FROM events WHERE project_id = ANY($1) AND user_key <> '' ORDER BY received_at DESC LIMIT 10000) e
			WHERE user_key ILIKE $2 GROUP BY 1 ORDER BY 2 DESC LIMIT 30`, pids, pattern)
	default:
		rows, err = s.pool.Query(ctx, `SELECT v, count(*) FROM
			(SELECT tags->>$2 AS v FROM events WHERE project_id = ANY($1) AND tags ? $2 ORDER BY received_at DESC LIMIT 10000) e
			WHERE v ILIKE $3 GROUP BY v ORDER BY 2 DESC LIMIT 30`, pids, key, pattern)
	}
	if err != nil {
		s.serverError(w, err)
		return
	}
	defer rows.Close()
	out := []tagValueCount{}
	for rows.Next() {
		var v tagValueCount
		if err := rows.Scan(&v.Value, &v.Count); err != nil {
			s.serverError(w, err)
			return
		}
		out = append(out, v)
	}
	writeJSON(w, 200, out)
}
