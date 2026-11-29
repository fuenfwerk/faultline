package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"sync"
	"time"

	"faultline/internal/ingest"
)

// Live updates: an in-process pub/sub hub pushes "something changed" hints to
// browsers over Server-Sent Events; the UI then refetches what it shows. Faultline
// runs as a single process, so no external broker is needed.

// liveEvent is one hint sent to the browser.
type liveEvent struct {
	Type      string  `json:"type"` // event (new event stored) | issue (issue changed or deleted)
	ProjectID int64   `json:"projectId"`
	IssueIDs  []int64 `json:"issueIds"`
	State     string  `json:"state,omitempty"` // type=event: new | regression | reappeared | ongoing

	// Set for events that change an issue's state (not "ongoing"), so the UI can show a toast.
	Issue *liveIssue `json:"issue,omitempty"`
}

type liveIssue struct {
	ShortID string `json:"shortId"`
	Title   string `json:"title"`
	Level   string `json:"level"`
	Project string `json:"project"`
}

type liveHub struct {
	mu     sync.Mutex
	subs   map[int64]map[chan liveEvent]struct{} // org id -> subscribers
	orgs   map[int64]int64                       // project id -> org id
	closed bool
}

func newLiveHub() *liveHub {
	return &liveHub{subs: map[int64]map[chan liveEvent]struct{}{}, orgs: map[int64]int64{}}
}

// subscribe registers a listener for an organization. The channel is closed
// when the hub shuts down; cancel must be called when the listener goes away.
func (h *liveHub) subscribe(orgID int64) (<-chan liveEvent, func()) {
	ch := make(chan liveEvent, 32)
	h.mu.Lock()
	defer h.mu.Unlock()
	if h.closed {
		close(ch)
		return ch, func() {}
	}
	if h.subs[orgID] == nil {
		h.subs[orgID] = map[chan liveEvent]struct{}{}
	}
	h.subs[orgID][ch] = struct{}{}
	return ch, func() {
		h.mu.Lock()
		defer h.mu.Unlock()
		if _, ok := h.subs[orgID][ch]; ok {
			delete(h.subs[orgID], ch)
			close(ch)
		}
	}
}

// publish never blocks: slow listeners miss hints, which only delays a refetch.
func (h *liveHub) publish(orgID int64, ev liveEvent) {
	h.mu.Lock()
	defer h.mu.Unlock()
	for ch := range h.subs[orgID] {
		select {
		case ch <- ev:
		default:
		}
	}
}

// close ends all streams so the HTTP server can shut down.
func (h *liveHub) close() {
	h.mu.Lock()
	defer h.mu.Unlock()
	h.closed = true
	for _, subs := range h.subs {
		for ch := range subs {
			close(ch)
		}
	}
	h.subs = map[int64]map[chan liveEvent]struct{}{}
}

// CloseLive ends all live streams (register with http.Server.RegisterOnShutdown).
func (s *Server) CloseLive() { s.live.close() }

// projectOrg returns the organization of a project (cached; projects never move).
func (s *Server) projectOrg(ctx context.Context, projectID int64) (int64, bool) {
	s.live.mu.Lock()
	orgID, ok := s.live.orgs[projectID]
	s.live.mu.Unlock()
	if ok {
		return orgID, true
	}
	if s.pool.QueryRow(ctx, `SELECT org_id FROM projects WHERE id=$1`, projectID).Scan(&orgID) != nil {
		return 0, false
	}
	s.live.mu.Lock()
	s.live.orgs[projectID] = orgID
	s.live.mu.Unlock()
	return orgID, true
}

func (s *Server) publishEvent(ctx context.Context, ev ingest.EventInfo) {
	orgID, ok := s.projectOrg(ctx, ev.ProjectID)
	if !ok {
		return
	}
	le := liveEvent{Type: "event", ProjectID: ev.ProjectID, IssueIDs: []int64{ev.IssueID}, State: string(ev.State)}
	if ev.State != ingest.StateOngoing {
		if is, err := s.issueByID(ctx, ev.IssueID); err == nil {
			le.Issue = &liveIssue{ShortID: is.ShortID, Title: is.Title, Level: ev.Level, Project: is.ProjectName}
		}
	}
	s.live.publish(orgID, le)
}

// publishIssues announces changes to existing issues (grouped by project).
func (s *Server) publishIssues(ctx context.Context, ids []int64) {
	if len(ids) == 0 {
		return
	}
	rows, err := s.pool.Query(ctx, `SELECT p.org_id, i.project_id, array_agg(i.id) FROM issues i JOIN projects p ON p.id = i.project_id
		WHERE i.id = ANY($1) GROUP BY 1, 2`, ids)
	if err != nil {
		return
	}
	defer rows.Close()
	for rows.Next() {
		var orgID, projectID int64
		var issueIDs []int64
		if rows.Scan(&orgID, &projectID, &issueIDs) == nil {
			s.live.publish(orgID, liveEvent{Type: "issue", ProjectID: projectID, IssueIDs: issueIDs})
		}
	}
}

// publishDeleted announces issues that no longer exist.
func (s *Server) publishDeleted(ctx context.Context, projectID int64, ids []int64) {
	if orgID, ok := s.projectOrg(ctx, projectID); ok && len(ids) > 0 {
		s.live.publish(orgID, liveEvent{Type: "issue", ProjectID: projectID, IssueIDs: ids})
	}
}

var livePing = 25 * time.Second // var for tests

// uiLive streams live events of the organization (limited to visible projects).
func (s *Server) uiLive(w http.ResponseWriter, r *http.Request) {
	u, o := currentUser(r), ctxOrg(r)
	visible := map[int64]bool{}
	refresh := func() error {
		pids, err := s.visibleProjectIDs(r.Context(), u, o)
		if err != nil {
			return err
		}
		clear(visible)
		for _, id := range pids {
			visible[id] = true
		}
		return nil
	}
	if err := refresh(); err != nil {
		s.serverError(w, err)
		return
	}
	events, cancel := s.live.subscribe(o.ID)
	defer cancel()

	rc := http.NewResponseController(w)
	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-store")
	w.Header().Set("X-Accel-Buffering", "no") // nginx: do not buffer the stream
	w.WriteHeader(http.StatusOK)
	fmt.Fprint(w, "retry: 5000\n\n")
	if rc.Flush() != nil {
		return
	}
	ping := time.NewTicker(livePing)
	defer ping.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-ping.C:
			// The session may have ended (logout, password change, deactivation)
			// or the user may have left the organization since connecting.
			cur, _ := s.resolveUser(r)
			if cur == nil || cur.ID != u.ID {
				return
			}
			no, err := s.orgForUser(r.Context(), cur, o.Slug)
			if err != nil || no.ID != o.ID {
				return
			}
			u, o = cur, no
			// Also picks up permission changes made while the stream is open.
			if refresh() != nil {
				return
			}
			fmt.Fprint(w, ": ping\n\n")
		case ev, ok := <-events:
			if !ok {
				return
			}
			if !visible[ev.ProjectID] {
				continue
			}
			b, _ := json.Marshal(ev)
			fmt.Fprintf(w, "data: %s\n\n", b)
		}
		if rc.Flush() != nil {
			return
		}
	}
}
