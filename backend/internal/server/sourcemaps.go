package server

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"faultline/internal/sourcemap"
)

// Source map / artifact upload API as used by sentry-cli 2.x:
//
//	GET/POST /api/0/organizations/{org}/chunk-upload/
//	POST     /api/0/organizations/{org}/artifactbundle/assemble/
//	POST     /api/0/organizations/{org}/releases/{version}/assemble/   (legacy release bundles)
//	GET/POST /api/0/{projects/{org}/{proj}|organizations/{org}}/releases/{version}/files/
const (
	chunkSize        = 8 << 20
	chunksPerRequest = 4
	maxBundleSize    = 100 << 20
	maxRequestSize   = 32 << 20
	// A bundle of maxBundleSize needs far fewer chunks; the cap only bounds
	// the work for a crafted chunk list.
	maxAssembleChunks = 1024
	// Uploads that hold a whole file in memory (assemble, release files,
	// SBOMs) run at most this many at a time, so parallel 100 MB uploads
	// cannot multiply the memory use.
	maxConcurrentUploads = 4
	uploadSlotWait       = 30 * time.Second
)

var uploadSlots = make(chan struct{}, maxConcurrentUploads)

// acquireUploadSlot waits for an upload slot. When none frees up in time it
// answers 503 and returns false; otherwise the caller must call the returned
// release function.
func acquireUploadSlot(w http.ResponseWriter, r *http.Request) (func(), bool) {
	t := time.NewTimer(uploadSlotWait)
	defer t.Stop()
	select {
	case uploadSlots <- struct{}{}:
		return func() { <-uploadSlots }, true
	case <-r.Context().Done():
		w.WriteHeader(499)
	case <-t.C:
		w.Header().Set("Retry-After", "10")
		writeError(w, http.StatusServiceUnavailable, "too many concurrent uploads, try again later")
	}
	return nil, false
}

// isSHA1Hex reports whether s is a lowercase hex SHA-1 as sentry-cli sends.
func isSHA1Hex(s string) bool {
	if len(s) != 40 {
		return false
	}
	for _, c := range s {
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return false
		}
	}
	return true
}

// validateAssemble normalizes and checks the checksum and the chunk list of
// an assemble request; it returns a client error message or "".
func validateAssemble(in *assembleRequest) string {
	// Only real content hashes: stored legacy release files use guessable
	// pseudo checksums ("release-files:<project>:<release>:<dist>").
	in.Checksum = strings.ToLower(in.Checksum)
	if !isSHA1Hex(in.Checksum) {
		return "checksum must be a hex SHA-1"
	}
	if len(in.Chunks) > maxAssembleChunks {
		return "too many chunks"
	}
	seen := make(map[string]bool, len(in.Chunks))
	for i, c := range in.Chunks {
		c = strings.ToLower(c)
		if !isSHA1Hex(c) {
			return "chunk checksums must be hex SHA-1"
		}
		// A repeated chunk would be read (and held) again for every repetition.
		if seen[c] {
			return "duplicate chunk in chunks list"
		}
		seen[c] = true
		in.Chunks[i] = c
	}
	return ""
}

// SetSourcemaps wires the artifact store / symbolicator.
func (s *Server) SetSourcemaps(svc *sourcemap.Service) { s.sourcemaps = svc }

func (s *Server) routesSourcemaps(mux *http.ServeMux) {
	org := func(role string, fn http.HandlerFunc) http.HandlerFunc { return s.inOrg(role, fn) }
	proj := func(role string, fn http.HandlerFunc) http.HandlerFunc { return s.inOrg(role, s.proj(fn)) }

	mux.HandleFunc("GET /api/0/organizations/{org}/chunk-upload/", org("member", s.apiChunkOptions))
	mux.HandleFunc("POST /api/0/organizations/{org}/chunk-upload/", org("member", s.apiChunkUpload))
	mux.HandleFunc("POST /api/0/organizations/{org}/artifactbundle/assemble/", org("member", s.apiAssembleBundle))
	mux.HandleFunc("POST /api/0/organizations/{org}/releases/{version}/assemble/", org("member", s.apiAssembleRelease))

	mux.HandleFunc("GET /api/0/projects/{org}/{proj}/releases/{version}/files/", proj("member", s.apiReleaseFiles))
	mux.HandleFunc("POST /api/0/projects/{org}/{proj}/releases/{version}/files/", proj("member", s.apiUploadReleaseFile))
	mux.HandleFunc("DELETE /api/0/projects/{org}/{proj}/releases/{version}/files/{file}/", proj("member", s.apiDeleteReleaseFile))
	mux.HandleFunc("GET /api/0/organizations/{org}/releases/{version}/files/", org("member", s.apiReleaseFiles))
	mux.HandleFunc("POST /api/0/organizations/{org}/releases/{version}/files/", org("member", s.apiUploadReleaseFile))
	mux.HandleFunc("DELETE /api/0/organizations/{org}/releases/{version}/files/{file}/", org("member", s.apiDeleteReleaseFile))

	mux.HandleFunc("GET /ui-api/orgs/{org}/projects/{slug}/sourcemaps", s.inOrg("member", s.uiSourcemaps))
	mux.HandleFunc("DELETE /ui-api/orgs/{org}/projects/{slug}/sourcemaps/{id}", s.inOrg("admin", s.uiDeleteSourcemapBundle))
}

func (s *Server) apiChunkOptions(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, 200, map[string]any{
		"url":              fmt.Sprintf("%s/api/0/organizations/%s/chunk-upload/", s.cfg.BaseURL, ctxOrg(r).Slug),
		"chunkSize":        chunkSize,
		"chunksPerRequest": chunksPerRequest,
		"maxFileSize":      maxBundleSize,
		"maxRequestSize":   maxRequestSize,
		"concurrency":      4,
		"hashAlgorithm":    "sha1",
		"compression":      []string{"gzip"},
		"accept":           []string{"release_files", "artifact_bundles"},
	})
}

// apiChunkUpload stores multipart chunks; each part's filename is its sha1.
func (s *Server) apiChunkUpload(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestSize+(1<<20))
	mr, err := r.MultipartReader()
	if err != nil {
		writeError(w, http.StatusBadRequest, "expected multipart/form-data")
		return
	}
	orgID := ctxOrg(r).ID
	// Enforce the advertised chunksPerRequest and cap the decompressed total.
	chunks, total := 0, 0
	for {
		part, err := mr.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			writeError(w, http.StatusBadRequest, "invalid multipart body")
			return
		}
		var rd io.Reader = part
		switch part.FormName() {
		case "file_gzip":
			gz, err := gzip.NewReader(part)
			if err != nil {
				writeError(w, http.StatusBadRequest, "invalid gzip chunk")
				return
			}
			rd = gz
		case "file":
		default:
			continue
		}
		if chunks++; chunks > chunksPerRequest {
			writeError(w, http.StatusBadRequest, "too many chunks in request")
			return
		}
		data, err := io.ReadAll(io.LimitReader(rd, chunkSize+1))
		if err != nil || len(data) > chunkSize {
			writeError(w, http.StatusBadRequest, "chunk too large or unreadable")
			return
		}
		if total += len(data); total > maxRequestSize {
			writeError(w, http.StatusBadRequest, "request too large")
			return
		}
		sum := sourcemap.SHA1(data)
		if want := strings.ToLower(part.FileName()); want != "" && want != sum {
			writeError(w, http.StatusBadRequest, "chunk checksum mismatch")
			return
		}
		if _, err := s.pool.Exec(r.Context(), `INSERT INTO upload_chunks (org_id, sha1, data) VALUES ($1,$2,$3) ON CONFLICT DO NOTHING`, orgID, sum, data); err != nil {
			s.serverError(w, err)
			return
		}
	}
	w.WriteHeader(http.StatusOK)
}

type assembleRequest struct {
	Checksum string   `json:"checksum"`
	Chunks   []string `json:"chunks"`
	Projects []string `json:"projects"`
	Version  string   `json:"version"`
	Dist     string   `json:"dist"`
}

func assembleState(w http.ResponseWriter, state string, missing []string, detail string) {
	if missing == nil {
		missing = []string{}
	}
	var d any
	if detail != "" {
		d = detail
	}
	writeJSON(w, 200, map[string]any{"state": state, "missingChunks": missing, "detail": d})
}

// assemble concatenates the chunks of a file and hands it to store. It
// answers with the chunk assembly protocol: not_found (with missing chunks),
// ok or error.
func (s *Server) assemble(w http.ResponseWriter, r *http.Request, in assembleRequest, store func(ctx context.Context, data []byte) error) {
	ctx := r.Context()
	orgID := ctxOrg(r).ID
	rows, err := s.pool.Query(ctx, `SELECT sha1 FROM upload_chunks WHERE org_id=$1 AND sha1 = ANY($2)`, orgID, in.Chunks)
	if err != nil {
		s.serverError(w, err)
		return
	}
	have, _ := pgx.CollectRows(rows, pgx.RowTo[string])
	present := map[string]bool{}
	for _, h := range have {
		present[h] = true
	}
	var missing []string
	for _, c := range in.Chunks {
		if !present[c] {
			missing = append(missing, c)
		}
	}
	if len(missing) > 0 {
		assembleState(w, "not_found", missing, "")
		return
	}
	release, ok := acquireUploadSlot(w, r)
	if !ok {
		return
	}
	defer release()
	var buf bytes.Buffer
	for _, c := range in.Chunks {
		var data []byte
		if err := s.pool.QueryRow(ctx, `SELECT data FROM upload_chunks WHERE org_id=$1 AND sha1=$2`, orgID, c).Scan(&data); err != nil {
			s.serverError(w, err)
			return
		}
		if buf.Len()+len(data) > maxBundleSize {
			assembleState(w, "error", nil, "file exceeds the maximum size")
			return
		}
		buf.Write(data)
	}
	if sum := sourcemap.SHA1(buf.Bytes()); sum != in.Checksum {
		assembleState(w, "error", nil, "checksum mismatch")
		return
	}
	if err := store(ctx, buf.Bytes()); err != nil {
		slog.Warn("assembling artifact bundle failed", "org", orgID, "err", err)
		// Problems with the bundle are the uploader's to fix; anything else
		// (database errors) stays in the log.
		detail := "storing the bundle failed"
		if ie := (*sourcemap.InvalidBundleError)(nil); errors.As(err, &ie) {
			detail = ie.Error()
		}
		assembleState(w, "error", nil, detail)
		return
	}
	s.pool.Exec(ctx, `DELETE FROM upload_chunks WHERE org_id=$1 AND sha1 = ANY($2)`, orgID, in.Chunks)
	assembleState(w, "ok", nil, "")
}

// linkExistingBundle handles an assemble request for a bundle that is already
// stored: it links the bundle to projectIDs and reports true when the caller
// may do so without uploading it. Knowing a checksum proves nothing (legacy
// checksums are guessable, and a checksum may be seen in logs), so the caller
// must already see every project the bundle is linked to; an org-wide bundle
// counts as known to admins only, like org-wide uploads. Otherwise it reports
// false and the request continues as a normal assemble, which only succeeds
// with the chunks of the actual content.
func (s *Server) linkExistingBundle(r *http.Request, checksum string, projectIDs []int64) (bool, error) {
	ctx := r.Context()
	o := ctxOrg(r)
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		return false, err
	}
	defer tx.Rollback(ctx)
	var id int64
	// FOR SHARE keeps the bundle from being deleted while it is linked.
	err = tx.QueryRow(ctx, `SELECT id FROM artifact_bundles WHERE org_id=$1 AND checksum=$2 FOR SHARE`, o.ID, checksum).Scan(&id)
	if errors.Is(err, pgx.ErrNoRows) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	rows, err := tx.Query(ctx, `SELECT project_id FROM artifact_bundle_projects WHERE bundle_id=$1`, id)
	if err != nil {
		return false, err
	}
	linked, err := pgx.CollectRows(rows, pgx.RowTo[int64])
	if err != nil {
		return false, err
	}
	if len(linked) == 0 {
		// Org-wide: it already applies to every project, linking it to some
		// would hide it from all others.
		return roleAtLeast(o.Role, "admin"), nil
	}
	visible, err := s.visibleProjectIDs(ctx, currentUser(r), o)
	if err != nil {
		return false, err
	}
	for _, pid := range linked {
		if !slices.Contains(visible, pid) {
			return false, nil
		}
	}
	for _, pid := range projectIDs {
		if _, err := tx.Exec(ctx, `INSERT INTO artifact_bundle_projects (bundle_id, project_id) VALUES ($1,$2) ON CONFLICT DO NOTHING`, id, pid); err != nil {
			return false, err
		}
	}
	if err := tx.Commit(ctx); err != nil {
		return false, err
	}
	s.sourcemaps.Invalidate()
	return true, nil
}

func (s *Server) apiAssembleBundle(w http.ResponseWriter, r *http.Request) {
	var in assembleRequest
	if err := readJSON(r, &in); err != nil || in.Checksum == "" {
		writeError(w, http.StatusBadRequest, "checksum and chunks are required")
		return
	}
	if msg := validateAssemble(&in); msg != "" {
		writeError(w, http.StatusBadRequest, msg)
		return
	}
	var pids []int64
	for _, slug := range in.Projects {
		p, err := s.orgProject(r, slug)
		if err != nil {
			writeError(w, http.StatusBadRequest, fmt.Sprintf("unknown project %q", slug))
			return
		}
		pids = append(pids, p.ID)
	}
	if len(pids) == 0 && !roleAtLeast(ctxOrg(r).Role, "admin") {
		writeError(w, http.StatusForbidden, "org-wide uploads require an admin; pass --project")
		return
	}
	orgID := ctxOrg(r).ID
	if ok, err := s.linkExistingBundle(r, in.Checksum, pids); err != nil {
		s.serverError(w, err)
		return
	} else if ok {
		assembleState(w, "ok", nil, "")
		return
	}
	s.assemble(w, r, in, func(ctx context.Context, data []byte) error {
		return s.sourcemaps.StoreBundle(ctx, orgID, in.Checksum, pids, in.Version, in.Dist, "bundle", data)
	})
}

// apiAssembleRelease handles legacy release bundles (sentry-cli without
// artifact bundle support): files are tied to the release's projects that the
// user may see. Without any, the bundle would be org-wide (admins only).
func (s *Server) apiAssembleRelease(w http.ResponseWriter, r *http.Request) {
	var in assembleRequest
	if err := readJSON(r, &in); err != nil || in.Checksum == "" {
		writeError(w, http.StatusBadRequest, "checksum and chunks are required")
		return
	}
	if msg := validateAssemble(&in); msg != "" {
		writeError(w, http.StatusBadRequest, msg)
		return
	}
	o := ctxOrg(r)
	version := r.PathValue("version")
	visible, err := s.visibleProjectIDs(r.Context(), currentUser(r), o)
	if err != nil {
		s.serverError(w, err)
		return
	}
	rows, err := s.pool.Query(r.Context(), `SELECT r.project_id FROM releases r JOIN projects p ON p.id = r.project_id
		WHERE p.org_id=$1 AND r.version=$2 AND r.project_id = ANY($3)`, o.ID, version, visible)
	if err != nil {
		s.serverError(w, err)
		return
	}
	pids, _ := pgx.CollectRows(rows, pgx.RowTo[int64])
	if len(pids) == 0 && !roleAtLeast(o.Role, "admin") {
		writeError(w, http.StatusForbidden, "release has no project you have access to")
		return
	}
	if ok, err := s.linkExistingBundle(r, in.Checksum, pids); err != nil {
		s.serverError(w, err)
		return
	} else if ok {
		assembleState(w, "ok", nil, "")
		return
	}
	s.assemble(w, r, in, func(ctx context.Context, data []byte) error {
		return s.sourcemaps.StoreBundle(ctx, o.ID, in.Checksum, pids, version, in.Dist, "release_files", data)
	})
}

// ---------- legacy release files ----------

func (s *Server) releaseFileProject(r *http.Request) int64 {
	if p, ok := r.Context().Value(projCtxKey{}).(*Project); ok {
		return p.ID
	}
	return 0
}

type releaseFile struct {
	ID        int64             `json:"-"`
	Name      string            `json:"name"`
	Dist      string            `json:"-"`
	Headers   map[string]string `json:"headers"`
	Size      int64             `json:"size"`
	SHA1      string            `json:"sha1"`
	CreatedAt time.Time         `json:"dateCreated"`
}

func (f releaseFile) MarshalJSON() ([]byte, error) {
	type alias releaseFile
	var dist any
	if f.Dist != "" {
		dist = f.Dist
	}
	return json.Marshal(struct {
		alias
		ID   string `json:"id"`
		Dist any    `json:"dist"`
	}{alias(f), strconv.FormatInt(f.ID, 10), dist})
}

func (s *Server) apiReleaseFiles(w http.ResponseWriter, r *http.Request) {
	limit, offset := pageParams(r, 100)
	// Org-wide bundles plus those linked to the route's project or, on the org
	// route, to any project the user may see.
	o := ctxOrg(r)
	visible, err := s.visibleProjectIDs(r.Context(), currentUser(r), o)
	if err != nil {
		s.serverError(w, err)
		return
	}
	if pid := s.releaseFileProject(r); pid > 0 {
		visible = []int64{pid}
	}
	args := []any{o.ID, r.PathValue("version"), limit + 1, offset, visible}
	cond := ` AND (NOT EXISTS (SELECT 1 FROM artifact_bundle_projects bp WHERE bp.bundle_id = b.id)
		OR EXISTS (SELECT 1 FROM artifact_bundle_projects bp WHERE bp.bundle_id = b.id AND bp.project_id = ANY($5)))`
	rows, err := s.pool.Query(r.Context(), `SELECT f.id, f.url, b.dist, f.headers, f.size, f.sha1, f.created_at
		FROM artifact_files f JOIN artifact_bundles b ON b.id = f.bundle_id
		WHERE b.org_id=$1 AND b.release=$2`+cond+` ORDER BY f.url LIMIT $3 OFFSET $4`, args...)
	if err != nil {
		s.serverError(w, err)
		return
	}
	defer rows.Close()
	out := []releaseFile{}
	for rows.Next() {
		var f releaseFile
		if err := rows.Scan(&f.ID, &f.Name, &f.Dist, &f.Headers, &f.Size, &f.SHA1, &f.CreatedAt); err != nil {
			s.serverError(w, err)
			return
		}
		out = append(out, f)
	}
	more := len(out) > limit
	if more {
		out = out[:limit]
	}
	s.setLink(w, r, offset, limit, more)
	writeJSON(w, 200, out)
}

func (s *Server) apiUploadReleaseFile(w http.ResponseWriter, r *http.Request) {
	// The org route stores an org-wide file, which is reserved for admins.
	if s.releaseFileProject(r) == 0 && !roleAtLeast(ctxOrg(r).Role, "admin") {
		writeError(w, http.StatusForbidden, "org-wide uploads require an admin; use the project route")
		return
	}
	release, ok := acquireUploadSlot(w, r)
	if !ok {
		return
	}
	defer release()
	r.Body = http.MaxBytesReader(w, r.Body, maxBundleSize+(1<<20))
	if err := r.ParseMultipartForm(32 << 20); err != nil {
		writeError(w, http.StatusBadRequest, "expected multipart/form-data")
		return
	}
	file, fh, err := r.FormFile("file")
	if err != nil {
		writeError(w, http.StatusBadRequest, "missing file")
		return
	}
	defer file.Close()
	data, err := io.ReadAll(file)
	if err != nil {
		writeError(w, http.StatusBadRequest, "could not read file")
		return
	}
	name := r.FormValue("name")
	if name == "" {
		name = fh.Filename
	}
	headers := map[string]string{}
	for _, h := range r.MultipartForm.Value["header"] {
		if k, v, ok := strings.Cut(h, ":"); ok {
			headers[strings.TrimSpace(k)] = strings.TrimSpace(v)
		}
	}
	version, dist := r.PathValue("version"), r.FormValue("dist")
	id, err := s.sourcemaps.StoreReleaseFile(r.Context(), ctxOrg(r).ID, s.releaseFileProject(r), version, dist, name, headers, data)
	if err != nil {
		s.serverError(w, err)
		return
	}
	writeJSON(w, 201, releaseFile{ID: id, Name: name, Dist: dist, Headers: headers, Size: int64(len(data)), SHA1: sourcemap.SHA1(data), CreatedAt: time.Now().UTC()})
}

func (s *Server) apiDeleteReleaseFile(w http.ResponseWriter, r *http.Request) {
	id, ok := pathInt(r, "file")
	if !ok {
		writeError(w, http.StatusNotFound, "The requested resource does not exist")
		return
	}
	// Every project the bundle is linked to must be visible; org-wide bundles
	// (no projects) need an admin. Via a project route the bundle must also
	// belong to that project.
	o := ctxOrg(r)
	visible, err := s.visibleProjectIDs(r.Context(), currentUser(r), o)
	if err != nil {
		s.serverError(w, err)
		return
	}
	tag, err := s.pool.Exec(r.Context(), `DELETE FROM artifact_files f USING artifact_bundles b
		WHERE f.id=$1 AND b.id=f.bundle_id AND b.org_id=$2 AND b.release=$3
		AND NOT EXISTS (SELECT 1 FROM artifact_bundle_projects bp WHERE bp.bundle_id = b.id AND bp.project_id <> ALL($4))
		AND CASE WHEN EXISTS (SELECT 1 FROM artifact_bundle_projects bp WHERE bp.bundle_id = b.id)
			THEN $6 = 0 OR EXISTS (SELECT 1 FROM artifact_bundle_projects bp WHERE bp.bundle_id = b.id AND bp.project_id = $6)
			ELSE $5 END`,
		id, o.ID, r.PathValue("version"), visible, roleAtLeast(o.Role, "admin"), s.releaseFileProject(r))
	if err != nil {
		s.serverError(w, err)
		return
	}
	if tag.RowsAffected() == 0 {
		writeError(w, http.StatusNotFound, "The requested resource does not exist")
		return
	}
	s.sourcemaps.Invalidate()
	w.WriteHeader(http.StatusNoContent)
}

// ---------- UI ----------

func (s *Server) uiSourcemaps(w http.ResponseWriter, r *http.Request) {
	p, err := s.orgProject(r, r.PathValue("slug"))
	if err != nil {
		s.serverError(w, err)
		return
	}
	type file struct {
		ID      int64  `json:"id"`
		URL     string `json:"url"`
		Type    string `json:"type"`
		DebugID string `json:"debugId"`
		Size    int64  `json:"size"`
	}
	type bundle struct {
		ID        int64     `json:"id"`
		BundleID  string    `json:"bundleId"`
		Kind      string    `json:"kind"`
		Release   string    `json:"release"`
		Dist      string    `json:"dist"`
		OrgWide   bool      `json:"orgWide"`
		CreatedAt time.Time `json:"createdAt"`
		Size      int64     `json:"size"`
		Files     []file    `json:"files"`
	}
	rows, err := s.pool.Query(r.Context(), `SELECT b.id, b.bundle_id, b.kind, b.release, b.dist, b.created_at,
		NOT EXISTS (SELECT 1 FROM artifact_bundle_projects bp WHERE bp.bundle_id = b.id),
		COALESCE(sum(f.size), 0),
		COALESCE(json_agg(json_build_object('id', f.id, 'url', f.url, 'type', f.type, 'debugId', f.debug_id, 'size', f.size)
			ORDER BY f.url) FILTER (WHERE f.id IS NOT NULL), '[]')
		FROM artifact_bundles b LEFT JOIN artifact_files f ON f.bundle_id = b.id
		WHERE b.org_id=$1 AND (NOT EXISTS (SELECT 1 FROM artifact_bundle_projects bp WHERE bp.bundle_id = b.id)
			OR EXISTS (SELECT 1 FROM artifact_bundle_projects bp WHERE bp.bundle_id = b.id AND bp.project_id = $2))
		GROUP BY b.id ORDER BY b.created_at DESC LIMIT 200`, p.OrgID, p.ID)
	if err != nil {
		s.serverError(w, err)
		return
	}
	defer rows.Close()
	out := []bundle{}
	for rows.Next() {
		var b bundle
		var files []byte
		if err := rows.Scan(&b.ID, &b.BundleID, &b.Kind, &b.Release, &b.Dist, &b.CreatedAt, &b.OrgWide, &b.Size, &files); err != nil {
			s.serverError(w, err)
			return
		}
		json.Unmarshal(files, &b.Files)
		out = append(out, b)
	}
	writeJSON(w, 200, out)
}

// uiDeleteSourcemapBundle removes a bundle from the project; bundles that are
// not used by any other project are deleted. One transaction, so a concurrent
// delete for another project cannot leave a bundle without links (which
// would make it org-wide).
func (s *Server) uiDeleteSourcemapBundle(w http.ResponseWriter, r *http.Request) {
	p, err := s.orgProject(r, r.PathValue("slug"))
	if err != nil {
		s.serverError(w, err)
		return
	}
	id, _ := pathInt(r, "id")
	ctx := r.Context()
	tx, err := s.pool.Begin(ctx)
	if err != nil {
		s.serverError(w, err)
		return
	}
	defer tx.Rollback(ctx)
	var orgID int64
	if err := tx.QueryRow(ctx, `SELECT org_id FROM artifact_bundles WHERE id=$1 FOR UPDATE`, id).Scan(&orgID); err != nil || orgID != p.OrgID {
		if err != nil && !errors.Is(err, pgx.ErrNoRows) {
			s.serverError(w, err)
			return
		}
		writeError(w, http.StatusNotFound, "not found")
		return
	}
	if _, err := tx.Exec(ctx, `DELETE FROM artifact_bundle_projects WHERE bundle_id=$1 AND project_id=$2`, id, p.ID); err != nil {
		s.serverError(w, err)
		return
	}
	if _, err := tx.Exec(ctx, `DELETE FROM artifact_bundles b WHERE b.id=$1
		AND NOT EXISTS (SELECT 1 FROM artifact_bundle_projects bp WHERE bp.bundle_id = b.id)`, id); err != nil {
		s.serverError(w, err)
		return
	}
	if err := tx.Commit(ctx); err != nil {
		s.serverError(w, err)
		return
	}
	s.sourcemaps.Invalidate()
	w.WriteHeader(http.StatusNoContent)
}
