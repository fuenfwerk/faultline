// Limits on what ingest requests may make the server read, buffer and hold.

package ingest

import "sync"

// Limits bound what one request may make the server read, buffer and spool.
// The per-item limits follow Sentry's (an event is at most 1 MiB after
// decompression). Attachments are streamed to disk and never buffered.
type Limits struct {
	Envelope   int64 // decompressed (and raw) request body
	Event      int64 // event, transaction, feedback and span items, /store/ payloads
	UserReport int64
	Attachment int64
	// Memory is the budget for item payloads and decompressors of all ingest
	// requests together; requests beyond it get 429.
	Memory int64
	// Concurrency bounds the ingest requests being read at once, in total,
	// per client address and per project; requests beyond it get 429. The
	// project share keeps a few clients with one public DSN and slow
	// uploads from holding every slot and starving the other projects.
	Concurrency, ConcurrencyPerIP, ConcurrencyPerProject int
}

func DefaultLimits() Limits {
	return Limits{Envelope: 200 << 20, Event: 1 << 20, UserReport: 64 << 10, Attachment: 100 << 20, Memory: 64 << 20,
		Concurrency: 128}
}

func (l Limits) withDefaults() Limits {
	d := DefaultLimits()
	for _, p := range []struct{ v, def *int64 }{{&l.Envelope, &d.Envelope}, {&l.Event, &d.Event}, {&l.UserReport, &d.UserReport},
		{&l.Attachment, &d.Attachment}, {&l.Memory, &d.Memory}} {
		if *p.v <= 0 {
			*p.v = *p.def
		}
	}
	if l.Concurrency <= 0 {
		l.Concurrency = d.Concurrency
	}
	if l.ConcurrencyPerIP <= 0 {
		l.ConcurrencyPerIP = max(1, l.Concurrency/4)
	}
	if l.ConcurrencyPerProject <= 0 {
		l.ConcurrencyPerProject = max(1, l.Concurrency/4)
	}
	return l
}

// itemLimit returns the size limit of an item type that is stored, or false
// for types that are accepted and dropped.
func (l Limits) itemLimit(typ string) (int64, bool) {
	switch typ {
	case "event", "transaction", "feedback", "span":
		return l.Event, true
	case "user_report":
		return l.UserReport, true
	case "attachment":
		return l.Attachment, true
	}
	// sessions, client reports, profiles, replays, check-ins etc.
	return 0, false
}

// requestBuffer caps the buffered (non-attachment) items of one request.
const requestBuffer = 16 << 20

// budget is shared by all ingest requests; one client address or one
// project may hold at most a quarter of it.
type budget struct {
	mu        sync.Mutex
	used, max int64
	byClient  map[string]int64
	byProject map[int64]int64
}

func newBudget(max int64) *budget {
	return &budget{max: max, byClient: map[string]int64{}, byProject: map[int64]int64{}}
}

func (b *budget) take(n int64, client string, project int64) bool {
	b.mu.Lock()
	defer b.mu.Unlock()
	share := b.max / 4
	if b.used+n > b.max || b.byClient[client]+n > share || b.byProject[project]+n > share {
		return false
	}
	b.used += n
	b.byClient[client] += n
	b.byProject[project] += n
	return true
}

// neverFits reports whether decoder memory of n bytes can never be taken
// by one request (more than a client's share): too large, not busy.
func (b *budget) neverFits(n int64) bool { return n > requestOverhead && n > b.max/4 }

func (b *budget) give(n int64, client string, project int64) {
	b.mu.Lock()
	defer b.mu.Unlock()
	b.used -= n
	if b.byClient[client] -= n; b.byClient[client] <= 0 {
		delete(b.byClient, client)
	}
	if b.byProject[project] -= n; b.byProject[project] <= 0 {
		delete(b.byProject, project)
	}
}

// limiter bounds concurrent requests in total, per client address and
// (once authenticated) per project, so neither one client nor one project
// can hold all slots (or the memory budget) on its own.
type limiter struct {
	mu                sync.Mutex
	total, max        int
	perIP, perProject int // perProject 0: no project limit
	ips               map[string]int
	projects          map[int64]int
}

func newLimiter(total, perIP, perProject int) *limiter {
	return &limiter{max: total, perIP: perIP, perProject: perProject, ips: map[string]int{}, projects: map[int64]int{}}
}

// acquire takes a slot for a client address and project (0: none yet).
func (l *limiter) acquire(ip string, project int64) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.total >= l.max || l.ips[ip] >= l.perIP {
		return false
	}
	if project != 0 && l.perProject > 0 && l.projects[project] >= l.perProject {
		return false
	}
	l.total++
	l.ips[ip]++
	if project != 0 {
		l.projects[project]++
	}
	return true
}

// release gives back a slot taken with the same address and project.
func (l *limiter) release(ip string, project int64) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.total--
	if l.ips[ip]--; l.ips[ip] <= 0 {
		delete(l.ips, ip)
	}
	if project != 0 {
		if l.projects[project]--; l.projects[project] <= 0 {
			delete(l.projects, project)
		}
	}
}

// requestOverhead is charged to the memory budget for every request:
// buffered readers and the gzip/deflate state.
const requestOverhead = 192 << 10
