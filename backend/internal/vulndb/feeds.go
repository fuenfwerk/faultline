package vulndb

import (
	"bufio"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"faultline/internal/vuln"
)

// ---------- scheduler ----------

// Run syncs all feeds after startup, every Interval and on Trigger.
func (s *Service) Run(ctx context.Context) {
	if s.opts.Offline {
		return
	}
	timer := time.NewTimer(10 * time.Second)
	defer timer.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-timer.C:
		case <-s.wake:
		}
		if err := s.SyncAll(ctx); err != nil && ctx.Err() == nil {
			slog.Warn("vulnerability feed sync failed", "err", err)
		}
		timer.Reset(s.opts.Interval)
	}
}

// Trigger requests a sync (e.g. after an SBOM with a new ecosystem).
func (s *Service) Trigger() {
	select {
	case s.wake <- struct{}{}:
	default:
	}
}

// Syncing reports whether a sync is running.
func (s *Service) Syncing() bool { return s.syncing.Load() }

// SyncAll updates every feed; errors of single feeds are recorded and the
// remaining feeds still run.
func (s *Service) SyncAll(ctx context.Context) error {
	s.syncMu.Lock()
	defer s.syncMu.Unlock()
	s.syncing.Store(true)
	defer s.syncing.Store(false)

	ecos, err := s.osvEcosystemsInUse(ctx)
	if err != nil {
		return err
	}
	var firstErr error
	note := func(err error) {
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}
	for _, eco := range ecos {
		start := time.Now()
		err := s.SyncOSV(ctx, eco)
		slog.Info("synced OSV", "ecosystem", eco, "dur", time.Since(start).Round(time.Millisecond), "err", err)
		note(err)
	}
	feedsChanged := false
	if _, synced := s.sourceCursor(ctx, "kev"); synced == nil || time.Since(*synced) > 12*time.Hour {
		err := s.SyncKEV(ctx)
		note(err)
		feedsChanged = feedsChanged || err == nil
	}
	if _, synced := s.sourceCursor(ctx, "epss"); synced == nil || time.Since(*synced) > 20*time.Hour {
		err := s.SyncEPSS(ctx)
		note(err)
		feedsChanged = feedsChanged || err == nil
	}
	n, err := s.SyncNVD(ctx)
	note(err)
	if feedsChanged || n > 0 {
		note(s.RefreshAll(ctx))
	} else {
		note(s.SnapshotMetrics(ctx))
	}
	return firstErr
}

// ---------- NVD ----------

type nvdMetric struct {
	Type     string `json:"type"`
	CVSSData struct {
		BaseScore    float64 `json:"baseScore"`
		BaseSeverity string  `json:"baseSeverity"`
		VectorString string  `json:"vectorString"`
	} `json:"cvssData"`
	BaseSeverity string `json:"baseSeverity"` // v2 keeps it outside cvssData
}

type nvdResponse struct {
	Vulnerabilities []struct {
		CVE struct {
			ID           string `json:"id"`
			Published    string `json:"published"`
			LastModified string `json:"lastModified"`
			Descriptions []struct {
				Lang  string `json:"lang"`
				Value string `json:"value"`
			} `json:"descriptions"`
			Metrics struct {
				V40 []nvdMetric `json:"cvssMetricV40"`
				V31 []nvdMetric `json:"cvssMetricV31"`
				V30 []nvdMetric `json:"cvssMetricV30"`
				V2  []nvdMetric `json:"cvssMetricV2"`
			} `json:"metrics"`
			Weaknesses []struct {
				Description []struct {
					Value string `json:"value"`
				} `json:"description"`
			} `json:"weaknesses"`
		} `json:"cve"`
	} `json:"vulnerabilities"`
}

// pickMetric prefers the primary (NVD's own) score.
func pickMetric(ms []nvdMetric) *nvdMetric {
	for i := range ms {
		if ms[i].Type == "Primary" {
			return &ms[i]
		}
	}
	if len(ms) > 0 {
		return &ms[0]
	}
	return nil
}

func nvdTime(s string) *time.Time {
	for _, layout := range []string{"2006-01-02T15:04:05.000", time.RFC3339Nano, "2006-01-02T15:04:05"} {
		if t, err := time.Parse(layout, s); err == nil {
			return &t
		}
	}
	return nil
}

// SyncNVD fetches CVSS data and descriptions of CVEs that occur in
// projects and are missing or older than a week. NVD allows 5 requests per
// 30 seconds without an API key and 50 with one. It returns the number of
// CVEs updated.
func (s *Service) SyncNVD(ctx context.Context) (int, error) {
	limit, pause := 100, 6500*time.Millisecond
	if s.opts.NVDAPIKey != "" {
		limit, pause = 2000, 700*time.Millisecond
	}
	if strings.HasPrefix(s.opts.NVDURL, "http://127.0.0.1") {
		pause = 0 // tests
	}
	rows, err := s.pool.Query(ctx, `SELECT DISTINCT v.cve FROM vulnerabilities v
		WHERE v.cve IS NOT NULL AND EXISTS (SELECT 1 FROM project_vulns pv WHERE pv.vuln_id = v.id)
		AND NOT EXISTS (SELECT 1 FROM vuln_cves c WHERE c.id = v.cve AND c.fetched_at > now() - interval '7 days')
		ORDER BY 1 LIMIT $1`, limit)
	if err != nil {
		return 0, err
	}
	cves, err := pgx.CollectRows(rows, pgx.RowTo[string])
	if err != nil || len(cves) == 0 {
		return 0, err
	}
	header := map[string]string{}
	if s.opts.NVDAPIKey != "" {
		header["apiKey"] = s.opts.NVDAPIKey
	}
	updated := 0
	var syncErr error
	for i, cve := range cves {
		if i > 0 && pause > 0 {
			select {
			case <-ctx.Done():
				return updated, ctx.Err()
			case <-time.After(pause):
			}
		}
		if err := s.fetchNVD(ctx, cve, header); err != nil {
			syncErr = err
			break // rate limited or unavailable: continue next round
		}
		updated++
	}
	var total int
	s.pool.QueryRow(ctx, `SELECT count(*) FROM vuln_cves WHERE found`).Scan(&total)
	s.recordSource(ctx, "nvd", nil, total, syncErr)
	return updated, syncErr
}

func (s *Service) fetchNVD(ctx context.Context, cve string, header map[string]string) error {
	// NVD sometimes stalls; a hanging request must not block the whole sync.
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	resp, err := s.get(ctx, s.opts.NVDURL+"?cveId="+url.QueryEscape(cve), header)
	if resp != nil && resp.StatusCode == http.StatusNotFound {
		_, err = s.pool.Exec(ctx, `INSERT INTO vuln_cves (id, found) VALUES ($1, false)
			ON CONFLICT (id) DO UPDATE SET found = false, fetched_at = now()`, cve)
		return err
	}
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	var r nvdResponse
	if err := json.NewDecoder(io.LimitReader(resp.Body, 32<<20)).Decode(&r); err != nil {
		return fmt.Errorf("NVD %s: %w", cve, err)
	}
	if len(r.Vulnerabilities) == 0 {
		_, err = s.pool.Exec(ctx, `INSERT INTO vuln_cves (id, found) VALUES ($1, false)
			ON CONFLICT (id) DO UPDATE SET found = false, fetched_at = now()`, cve)
		return err
	}
	c := r.Vulnerabilities[0].CVE
	var desc string
	for _, d := range c.Descriptions {
		if d.Lang == "en" {
			desc = d.Value
			break
		}
	}
	var score *float64
	var vector string
	severity := 0
	for _, ms := range [][]nvdMetric{c.Metrics.V31, c.Metrics.V30, c.Metrics.V40, c.Metrics.V2} {
		if m := pickMetric(ms); m != nil {
			sc := m.CVSSData.BaseScore
			score, vector = &sc, m.CVSSData.VectorString
			severity = vuln.SeverityRank(vuln.SeverityFromScore(sc))
			break
		}
	}
	cwes := []string{}
	for _, w := range c.Weaknesses {
		for _, d := range w.Description {
			if strings.HasPrefix(d.Value, "CWE-") {
				cwes = append(cwes, d.Value)
			}
		}
	}
	_, err = s.pool.Exec(ctx, `INSERT INTO vuln_cves (id, found, description, severity, cvss_score, cvss_vector, cwes, published, modified, fetched_at)
		VALUES ($1, true, $2, $3, $4, $5, $6, $7, $8, now())
		ON CONFLICT (id) DO UPDATE SET found = true, description = EXCLUDED.description, severity = EXCLUDED.severity,
			cvss_score = EXCLUDED.cvss_score, cvss_vector = EXCLUDED.cvss_vector, cwes = EXCLUDED.cwes,
			published = EXCLUDED.published, modified = EXCLUDED.modified, fetched_at = now()`,
		cve, desc, severity, score, vector, cwes, nvdTime(c.Published), nvdTime(c.LastModified))
	return err
}

// ---------- EPSS ----------

// SyncEPSS replaces the EPSS scores with the current daily file.
func (s *Service) SyncEPSS(ctx context.Context) error {
	err := s.syncEPSS(ctx)
	if err != nil {
		s.recordSource(ctx, "epss", nil, 0, err)
	}
	return err
}

func (s *Service) syncEPSS(ctx context.Context) error {
	resp, err := s.get(ctx, s.opts.EPSSURL, nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	zr, err := gzip.NewReader(io.LimitReader(resp.Body, 256<<20))
	if err != nil {
		return fmt.Errorf("EPSS: %w", err)
	}
	var data [][]any
	var scoreDate *time.Time
	sc := bufio.NewScanner(zr)
	for sc.Scan() {
		line := sc.Text()
		if strings.HasPrefix(line, "#") {
			// #model_version:v2025.03.14,score_date:2026-10-28T12:55:00Z
			if _, d, ok := strings.Cut(line, "score_date:"); ok {
				if t, err := time.Parse(time.RFC3339, strings.TrimSpace(d)); err == nil {
					scoreDate = &t
				}
			}
			continue
		}
		f := strings.Split(line, ",")
		if len(f) < 3 || !strings.HasPrefix(f[0], "CVE-") {
			continue
		}
		score, err1 := strconv.ParseFloat(f[1], 32)
		pct, err2 := strconv.ParseFloat(f[2], 32)
		if err1 != nil || err2 != nil {
			continue
		}
		data = append(data, []any{f[0], float32(score), float32(pct)})
	}
	if err := sc.Err(); err != nil {
		return fmt.Errorf("EPSS: %w", err)
	}
	if len(data) == 0 {
		return fmt.Errorf("EPSS: no scores in file")
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `DELETE FROM vuln_epss`); err != nil {
		return err
	}
	if _, err := tx.CopyFrom(ctx, pgx.Identifier{"vuln_epss"}, []string{"cve", "score", "percentile"}, pgx.CopyFromRows(data)); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	s.recordSource(ctx, "epss", scoreDate, len(data), nil)
	return nil
}

// ---------- CISA KEV ----------

// SyncKEV replaces the catalog of known exploited vulnerabilities.
func (s *Service) SyncKEV(ctx context.Context) error {
	err := s.syncKEV(ctx)
	if err != nil {
		s.recordSource(ctx, "kev", nil, 0, err)
	}
	return err
}

func (s *Service) syncKEV(ctx context.Context) error {
	resp, err := s.get(ctx, s.opts.KEVURL, nil)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	var doc struct {
		DateReleased    string `json:"dateReleased"`
		Vulnerabilities []struct {
			CVE        string `json:"cveID"`
			Name       string `json:"vulnerabilityName"`
			DateAdded  string `json:"dateAdded"`
			DueDate    string `json:"dueDate"`
			Ransomware string `json:"knownRansomwareCampaignUse"`
			Action     string `json:"requiredAction"`
		} `json:"vulnerabilities"`
	}
	if err := json.NewDecoder(io.LimitReader(resp.Body, 64<<20)).Decode(&doc); err != nil {
		return fmt.Errorf("KEV: %w", err)
	}
	if len(doc.Vulnerabilities) == 0 {
		return fmt.Errorf("KEV: empty catalog")
	}
	date := func(s string) *time.Time {
		if t, err := time.Parse("2006-01-02", s); err == nil {
			return &t
		}
		return nil
	}
	var data [][]any
	seen := map[string]bool{}
	for _, v := range doc.Vulnerabilities {
		if seen[v.CVE] || !strings.HasPrefix(v.CVE, "CVE-") {
			continue
		}
		seen[v.CVE] = true
		data = append(data, []any{v.CVE, v.Name, date(v.DateAdded), date(v.DueDate), strings.EqualFold(v.Ransomware, "Known"), v.Action})
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return err
	}
	defer tx.Rollback(ctx)
	if _, err := tx.Exec(ctx, `DELETE FROM vuln_kev`); err != nil {
		return err
	}
	if _, err := tx.CopyFrom(ctx, pgx.Identifier{"vuln_kev"}, []string{"cve", "name", "date_added", "due_date", "ransomware", "action"},
		pgx.CopyFromRows(data)); err != nil {
		return err
	}
	if err := tx.Commit(ctx); err != nil {
		return err
	}
	var released *time.Time
	if t, err := time.Parse(time.RFC3339, doc.DateReleased); err == nil {
		released = &t
	}
	s.recordSource(ctx, "kev", released, len(data), nil)
	return nil
}

// ---------- status ----------

type SourceStatus struct {
	Name     string     `json:"name"`
	Cursor   *time.Time `json:"cursor"`
	Records  int        `json:"records"`
	SyncedAt *time.Time `json:"syncedAt"`
	Error    string     `json:"error"`
}

// Sources lists the state of all feeds.
func (s *Service) Sources(ctx context.Context) ([]SourceStatus, error) {
	rows, err := s.pool.Query(ctx, `SELECT name, cursor, records, synced_at, error FROM vuln_sources ORDER BY name`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []SourceStatus{}
	for rows.Next() {
		var st SourceStatus
		if err := rows.Scan(&st.Name, &st.Cursor, &st.Records, &st.SyncedAt, &st.Error); err != nil {
			return nil, err
		}
		out = append(out, st)
	}
	return out, rows.Err()
}

// NVDKey reports whether an NVD API key is configured.
func (s *Service) NVDKey() bool { return s.opts.NVDAPIKey != "" }

// Offline reports whether feed downloads are disabled.
func (s *Service) Offline() bool { return s.opts.Offline }
