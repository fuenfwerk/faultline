package vulndb

import (
	"archive/zip"
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/jackc/pgx/v5"

	"faultline/internal/vuln"
)

// OSV publishes one bucket directory per ecosystem with all.zip (full
// dump), modified_id.csv (change log, newest first) and <id>.json.

const (
	maxDump        = 2 << 30
	maxRecord      = 16 << 20
	maxIncremental = 5000 // more changes than this: download the dump again
	batchSize      = 1000
)

var errTooManyChanges = errors.New("too many changes for an incremental update")

// osvEcosystemsInUse lists the dump names needed by the stored SBOMs.
func (s *Service) osvEcosystemsInUse(ctx context.Context) ([]string, error) {
	rows, err := s.pool.Query(ctx, `SELECT DISTINCT split_part(p.ecosystem, ':', 1) AS eco FROM packages p
		WHERE EXISTS (SELECT 1 FROM sbom_components c WHERE c.package_id = p.id) ORDER BY eco`)
	if err != nil {
		return nil, err
	}
	return pgx.CollectRows(rows, pgx.RowTo[string])
}

func (s *Service) osvURL(eco, file string) string {
	return strings.TrimRight(s.opts.OSVURL, "/") + "/" + url.PathEscape(eco) + "/" + file
}

func (s *Service) get(ctx context.Context, u string, header map[string]string) (*http.Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "faultline")
	for k, v := range header {
		req.Header.Set(k, v)
	}
	resp, err := s.http.Do(req)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		resp.Body.Close()
		return resp, fmt.Errorf("GET %s: %s", u, resp.Status)
	}
	return resp, nil
}

// sourceCursor returns the sync cursor of a feed (nil before the first sync).
func (s *Service) sourceCursor(ctx context.Context, name string) (*time.Time, *time.Time) {
	var cursor, synced *time.Time
	s.pool.QueryRow(ctx, `SELECT cursor, synced_at FROM vuln_sources WHERE name=$1`, name).Scan(&cursor, &synced)
	return cursor, synced
}

func (s *Service) recordSource(ctx context.Context, name string, cursor *time.Time, records int, syncErr error) {
	if syncErr != nil {
		s.pool.Exec(ctx, `INSERT INTO vuln_sources (name, error) VALUES ($1, $2)
			ON CONFLICT (name) DO UPDATE SET error = EXCLUDED.error, updated_at = now()`, name, syncErr.Error())
		return
	}
	s.pool.Exec(ctx, `INSERT INTO vuln_sources (name, cursor, records, synced_at) VALUES ($1, $2, $3, now())
		ON CONFLICT (name) DO UPDATE SET cursor = COALESCE(EXCLUDED.cursor, vuln_sources.cursor), records = EXCLUDED.records,
			synced_at = now(), error = '', updated_at = now()`, name, cursor, records)
}

// SyncOSV brings the mirror of one ecosystem up to date and re-analyzes
// the SBOMs whose packages changed.
func (s *Service) SyncOSV(ctx context.Context, eco string) error {
	name := "osv:" + eco
	cursor, _ := s.sourceCursor(ctx, name)
	var changed []int64
	var newCursor *time.Time
	var err error
	full := cursor == nil
	if !full {
		changed, newCursor, err = s.osvIncremental(ctx, eco, *cursor)
		if errors.Is(err, errTooManyChanges) {
			full = true
		}
	}
	if full {
		newCursor, err = s.osvFull(ctx, eco)
	}
	if err != nil {
		s.recordSource(ctx, name, nil, 0, err)
		return err
	}
	var count int
	s.pool.QueryRow(ctx, `SELECT count(*) FROM vuln_advisories WHERE source=$1`, eco).Scan(&count)
	s.recordSource(ctx, name, newCursor, count, nil)

	var rows pgx.Rows
	if full {
		rows, err = s.pool.Query(ctx, `SELECT DISTINCT c.sbom_id FROM sbom_components c JOIN packages p ON p.id = c.package_id
			WHERE split_part(p.ecosystem, ':', 1) = $1`, eco)
	} else {
		rows, err = s.pool.Query(ctx, `SELECT DISTINCT sbom_id FROM sbom_components WHERE package_id = ANY($1)`, changed)
	}
	if err != nil {
		return err
	}
	sboms, err := pgx.CollectRows(rows, pgx.RowTo[int64])
	if err != nil {
		return err
	}
	for _, id := range sboms {
		if _, err := s.Analyze(ctx, id); err != nil {
			return fmt.Errorf("analyze sbom %d: %w", id, err)
		}
	}
	return nil
}

// osvFull imports the complete dump of an ecosystem and removes advisories
// that disappeared from it.
func (s *Service) osvFull(ctx context.Context, eco string) (*time.Time, error) {
	resp, err := s.get(ctx, s.osvURL(eco, "all.zip"), nil)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	f, err := os.CreateTemp("", "faultline-osv-*.zip")
	if err != nil {
		return nil, err
	}
	defer os.Remove(f.Name())
	defer f.Close()
	n, err := io.Copy(f, io.LimitReader(resp.Body, maxDump+1))
	if err != nil {
		return nil, err
	}
	if n > maxDump {
		return nil, fmt.Errorf("OSV dump of %s exceeds %d bytes", eco, maxDump)
	}
	zr, err := zip.NewReader(f, n)
	if err != nil {
		return nil, fmt.Errorf("OSV dump of %s: %w", eco, err)
	}
	slog.Info("importing OSV dump", "ecosystem", eco, "records", len(zr.File))
	var latest time.Time
	var seen []string
	var batch []*vuln.Advisory
	for _, zf := range zr.File {
		if !strings.HasSuffix(zf.Name, ".json") || zf.UncompressedSize64 > maxRecord {
			continue
		}
		rc, err := zf.Open()
		if err != nil {
			return nil, err
		}
		var rec vuln.OSVRecord
		err = json.NewDecoder(rc).Decode(&rec)
		rc.Close()
		if err != nil || rec.ID == "" || vuln.SkipRecord(rec.ID) {
			continue
		}
		if rec.Modified.After(latest) {
			latest = rec.Modified
		}
		seen = append(seen, rec.ID)
		batch = append(batch, vuln.ConvertOSV(&rec, eco))
		if len(batch) == batchSize {
			if _, err := s.upsertAdvisories(ctx, eco, batch); err != nil {
				return nil, err
			}
			batch = batch[:0]
		}
	}
	if _, err := s.upsertAdvisories(ctx, eco, batch); err != nil {
		return nil, err
	}
	if _, err := s.pool.Exec(ctx, `DELETE FROM vuln_advisories WHERE source=$1 AND NOT (id = ANY($2))`, eco, seen); err != nil {
		return nil, err
	}
	if latest.IsZero() {
		latest = time.Now()
	}
	return &latest, nil
}

// osvIncremental fetches the records changed since cursor. It returns the
// packages whose advisories changed.
func (s *Service) osvIncremental(ctx context.Context, eco string, cursor time.Time) ([]int64, *time.Time, error) {
	resp, err := s.get(ctx, s.osvURL(eco, "modified_id.csv"), nil)
	if err != nil {
		return nil, nil, err
	}
	var ids []string
	latest := cursor
	sc := bufio.NewScanner(resp.Body)
	for sc.Scan() {
		ts, id, ok := strings.Cut(sc.Text(), ",")
		if !ok {
			continue
		}
		t, err := time.Parse(time.RFC3339Nano, ts)
		if err != nil {
			continue
		}
		if !t.After(cursor) {
			break // newest first
		}
		if t.After(latest) {
			latest = t
		}
		if id = strings.TrimSpace(id); id != "" && !vuln.SkipRecord(id) {
			ids = append(ids, id)
		}
		if len(ids) > maxIncremental {
			resp.Body.Close()
			return nil, nil, errTooManyChanges
		}
	}
	resp.Body.Close()
	if err := sc.Err(); err != nil {
		return nil, nil, err
	}
	if len(ids) == 0 {
		return nil, &latest, nil
	}

	var (
		mu      sync.Mutex
		advs    []*vuln.Advisory
		gone    []string
		lastErr error
		wg      sync.WaitGroup
	)
	work := make(chan string)
	for range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for id := range work {
				rec, err := s.fetchRecord(ctx, eco, id)
				mu.Lock()
				switch {
				case err == nil && rec == nil:
					gone = append(gone, id)
				case err != nil:
					lastErr = err
				default:
					advs = append(advs, vuln.ConvertOSV(rec, eco))
				}
				mu.Unlock()
			}
		}()
	}
	for _, id := range ids {
		work <- id
	}
	close(work)
	wg.Wait()
	if lastErr != nil {
		return nil, nil, lastErr
	}

	var changed []int64
	for i := 0; i < len(advs); i += batchSize {
		pk, err := s.upsertAdvisories(ctx, eco, advs[i:min(i+batchSize, len(advs))])
		if err != nil {
			return nil, nil, err
		}
		changed = append(changed, pk...)
	}
	if len(gone) > 0 {
		rows, err := s.pool.Query(ctx, `SELECT DISTINCT package_id FROM vuln_affected WHERE advisory_id = ANY($1)`, gone)
		if err != nil {
			return nil, nil, err
		}
		pk, err := pgx.CollectRows(rows, pgx.RowTo[int64])
		if err != nil {
			return nil, nil, err
		}
		changed = append(changed, pk...)
		if _, err := s.pool.Exec(ctx, `DELETE FROM vuln_advisories WHERE id = ANY($1)`, gone); err != nil {
			return nil, nil, err
		}
	}
	return changed, &latest, nil
}

// fetchRecord loads one OSV record; nil without error when it was removed.
func (s *Service) fetchRecord(ctx context.Context, eco, id string) (*vuln.OSVRecord, error) {
	resp, err := s.get(ctx, s.osvURL(eco, id+".json"), nil)
	if resp != nil && resp.StatusCode == http.StatusNotFound {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var rec vuln.OSVRecord
	if err := json.NewDecoder(io.LimitReader(resp.Body, maxRecord)).Decode(&rec); err != nil {
		return nil, fmt.Errorf("OSV record %s: %w", id, err)
	}
	return &rec, nil
}

// upsertAdvisories stores a batch of advisories with their affected
// packages and returns the packages touched (before and after).
func (s *Service) upsertAdvisories(ctx context.Context, eco string, advs []*vuln.Advisory) ([]int64, error) {
	if len(advs) == 0 {
		return nil, nil
	}
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback(ctx)
	ids := make([]string, len(advs))
	var keys [][2]string
	for i, a := range advs {
		ids[i] = a.ID
		for _, ap := range a.Affected {
			keys = append(keys, [2]string{ap.Ecosystem, ap.Package})
		}
	}
	rows, err := tx.Query(ctx, `DELETE FROM vuln_affected WHERE advisory_id = ANY($1) RETURNING package_id`, ids)
	if err != nil {
		return nil, err
	}
	touched, err := pgx.CollectRows(rows, pgx.RowTo[int64])
	if err != nil {
		return nil, err
	}
	pkgIDs, err := ensurePackages(ctx, tx, keys)
	if err != nil {
		return nil, err
	}

	if _, err := tx.Exec(ctx, `CREATE TEMP TABLE tmp_advisories (LIKE vuln_advisories) ON COMMIT DROP`); err != nil {
		return nil, err
	}
	advRows := make([][]any, len(advs))
	var affRows [][]any
	for i, a := range advs {
		refs, _ := json.Marshal(a.References)
		if a.References == nil {
			refs = []byte("[]")
		}
		var score *float32
		if a.CVSSScore != nil {
			f := float32(*a.CVSSScore)
			score = &f
		}
		aliases, cwes := a.Aliases, a.CWEs
		if aliases == nil {
			aliases = []string{}
		}
		if cwes == nil {
			cwes = []string{}
		}
		advRows[i] = []any{a.ID, eco, a.VulnID, aliases, a.Summary, a.Details, int16(vuln.SeverityRank(a.Severity)), score,
			a.CVSSVector, cwes, refs, a.Published, a.Modified, a.Withdrawn, a.Malicious}
		for _, ap := range a.Affected {
			ranges, _ := json.Marshal(ap.Ranges)
			if ap.Ranges == nil {
				ranges = []byte("[]")
			}
			versions := ap.Versions
			if versions == nil {
				versions = []string{}
			}
			pid := pkgIDs[[2]string{ap.Ecosystem, ap.Package}]
			affRows = append(affRows, []any{a.ID, pid, ranges, versions})
			touched = append(touched, pid)
		}
	}
	cols := []string{"id", "source", "vuln_id", "aliases", "summary", "details", "severity", "cvss_score", "cvss_vector", "cwes", "refs",
		"published", "modified", "withdrawn", "malicious"}
	if _, err := tx.CopyFrom(ctx, pgx.Identifier{"tmp_advisories"}, cols, pgx.CopyFromRows(advRows)); err != nil {
		return nil, err
	}
	if _, err := tx.Exec(ctx, `INSERT INTO vuln_advisories SELECT DISTINCT ON (id) * FROM tmp_advisories ORDER BY id
		ON CONFLICT (id) DO UPDATE SET source = EXCLUDED.source, vuln_id = EXCLUDED.vuln_id, aliases = EXCLUDED.aliases,
			summary = EXCLUDED.summary, details = EXCLUDED.details, severity = EXCLUDED.severity, cvss_score = EXCLUDED.cvss_score,
			cvss_vector = EXCLUDED.cvss_vector, cwes = EXCLUDED.cwes, refs = EXCLUDED.refs, published = EXCLUDED.published,
			modified = EXCLUDED.modified, withdrawn = EXCLUDED.withdrawn, malicious = EXCLUDED.malicious`); err != nil {
		return nil, err
	}
	if _, err := tx.CopyFrom(ctx, pgx.Identifier{"vuln_affected"}, []string{"advisory_id", "package_id", "ranges", "versions"},
		pgx.CopyFromRows(affRows)); err != nil {
		return nil, err
	}
	return touched, tx.Commit(ctx)
}
