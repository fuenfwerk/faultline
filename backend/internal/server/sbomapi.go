package server

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/rand"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"net/http"
	"strings"
	"time"

	"github.com/jackc/pgx/v5"

	"faultline/internal/vuln"
	"faultline/internal/vulndb"
)

// SBOM API for CI pipelines (personal API token as Bearer):
//
//	POST /api/0/projects/{org}/{proj}/sbom/?version=1.4.2[&latest=false]   upload (raw body, gzip or multipart "bom")
//	GET  /api/0/projects/{org}/{proj}/sbom/                                versions
//	GET  /api/0/projects/{org}/{proj}/sbom/{version}/                      analysis summary ("latest" works too)
//	GET  /api/0/projects/{org}/{proj}/vex/[?version=…]                     CycloneDX VEX of the analysis
//
// Projects are never created implicitly: unknown projects answer 404.

const defaultMaxSBOM = 50 << 20

func (s *Server) routesSBOMAPI(mux *http.ServeMux) {
	proj := func(fn http.HandlerFunc) http.HandlerFunc { return s.inOrg("member", s.proj(fn)) }
	mux.HandleFunc("POST /api/0/projects/{org}/{proj}/sbom/", proj(s.apiUploadSBOM))
	mux.HandleFunc("PUT /api/0/projects/{org}/{proj}/sbom/", proj(s.apiUploadSBOM))
	mux.HandleFunc("GET /api/0/projects/{org}/{proj}/sbom/", proj(s.apiSBOMs))
	mux.HandleFunc("GET /api/0/projects/{org}/{proj}/sbom/{version}/", proj(s.apiSBOMSummary))
	mux.HandleFunc("GET /api/0/projects/{org}/{proj}/vex/", proj(s.apiVEX))
}

func (s *Server) apiUploadSBOM(w http.ResponseWriter, r *http.Request) {
	s.handleSBOMUpload(w, r, ctxProject(r))
}

func sniffGzip(b []byte) bool { return len(b) > 2 && b[0] == 0x1f && b[1] == 0x8b }

// sniffXML looks at the first byte of a gzipped document.
func sniffXML(gz []byte) bool {
	zr, err := gzip.NewReader(bytes.NewReader(gz))
	if err != nil {
		return false
	}
	head := make([]byte, 64)
	n, _ := io.ReadFull(zr, head)
	return bytes.HasPrefix(bytes.TrimSpace(bytes.TrimPrefix(head[:n], []byte("\xef\xbb\xbf"))), []byte("<"))
}

// sbomFormFieldMax bounds the small multipart fields (version, latest).
const sbomFormFieldMax = 1 << 10

// sbomFormFields are the multipart fields besides the document; others are
// rejected so a request cannot make the server hold arbitrary extra data.
var sbomFormFields = map[string]bool{"version": true, "latest": true}

// readSBOMBody returns the document and form values of an upload: a raw
// (optionally gzipped) body or multipart/form-data with a "bom" or "file" part.
func readSBOMBody(w http.ResponseWriter, r *http.Request, limit int64) ([]byte, map[string]string, error) {
	// The whole request, whatever its form, stays within the document limit
	// plus room for the multipart framing and the small fields.
	r.Body = http.MaxBytesReader(w, r.Body, limit+(1<<20))
	form := map[string]string{}
	var data []byte
	ct, _, _ := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if ct == "multipart/form-data" {
		mr, err := r.MultipartReader()
		if err != nil {
			return nil, nil, err
		}
		haveDoc := false
		for {
			part, err := mr.NextPart()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				return nil, nil, err
			}
			switch name := part.FormName(); {
			case name == "bom" || name == "file" || name == "sbom":
				if haveDoc {
					return nil, nil, errors.New("only one SBOM document per upload")
				}
				haveDoc = true
				if data, err = io.ReadAll(io.LimitReader(part, limit+1)); err != nil {
					return nil, nil, err
				}
			case sbomFormFields[name]:
				if _, dup := form[name]; dup {
					return nil, nil, fmt.Errorf("field %q given twice", name)
				}
				b, err := io.ReadAll(io.LimitReader(part, sbomFormFieldMax+1))
				if err != nil {
					return nil, nil, err
				}
				if len(b) > sbomFormFieldMax {
					return nil, nil, fmt.Errorf("field %q too long", name)
				}
				form[name] = strings.TrimSpace(string(b))
			default:
				return nil, nil, fmt.Errorf("unknown form field %q (expected bom, version, latest)", name)
			}
		}
	} else {
		b, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
		if err != nil {
			return nil, nil, err
		}
		data = b
	}
	if int64(len(data)) > limit {
		return nil, nil, fmt.Errorf("SBOM exceeds %d MB", limit>>20)
	}
	if strings.EqualFold(r.Header.Get("Content-Encoding"), "gzip") || sniffGzip(data) {
		zr, err := gzip.NewReader(bytes.NewReader(data))
		if err != nil {
			return nil, nil, fmt.Errorf("invalid gzip: %w", err)
		}
		if data, err = io.ReadAll(io.LimitReader(zr, limit+1)); err != nil {
			return nil, nil, fmt.Errorf("invalid gzip: %w", err)
		}
		if int64(len(data)) > limit {
			return nil, nil, fmt.Errorf("SBOM exceeds %d MB", limit>>20)
		}
	}
	return data, form, nil
}

// handleSBOMUpload stores, analyzes and summarizes an uploaded SBOM.
func (s *Server) handleSBOMUpload(w http.ResponseWriter, r *http.Request, p *Project) {
	limit := s.cfg.MaxBodyBytes
	if limit <= 0 {
		limit = defaultMaxSBOM
	}
	release, ok := acquireUploadSlot(w, r)
	if !ok {
		return
	}
	defer release()
	data, form, err := readSBOMBody(w, r, limit)
	if err != nil {
		if mbe := (*http.MaxBytesError)(nil); errors.As(err, &mbe) {
			writeError(w, http.StatusRequestEntityTooLarge, fmt.Sprintf("request exceeds %d bytes", mbe.Limit))
			return
		}
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	doc, err := vuln.ParseSBOM(data)
	if err != nil {
		writeError(w, http.StatusBadRequest, err.Error())
		return
	}
	q := r.URL.Query()
	param := func(k string) string {
		if v := q.Get(k); v != "" {
			return v
		}
		return form[k]
	}
	version := strings.TrimSpace(param("version"))
	if version == "" {
		version = strings.TrimSpace(doc.SubjectVersion)
	}
	if version == "" {
		writeError(w, http.StatusBadRequest, "version is required (?version=…), the SBOM names none")
		return
	}
	if len(version) > 200 {
		writeError(w, http.StatusBadRequest, "version too long")
		return
	}
	if version == vulndb.PassiveVersion {
		writeError(w, http.StatusBadRequest, `version "`+version+`" is reserved for the SBOM derived from events`)
		return
	}
	latest := true
	switch strings.ToLower(param("latest")) {
	case "false", "0", "no":
		latest = false
	}
	ctx := r.Context()
	// Replacing a version rewrites history (an empty re-upload would mark
	// every vulnerability fixed), like setting the latest version or deleting
	// one, which are admin actions; members may only add new versions.
	replace := roleAtLeast(ctxOrg(r).Role, "admin")
	id, err := s.vulns.Store(ctx, p.ID, version, latest, replace, doc, data, currentUser(r).ID)
	if errors.Is(err, vulndb.ErrVersionExists) {
		writeError(w, http.StatusConflict, "version "+version+" already exists; replacing it requires an admin")
		return
	}
	if err != nil {
		s.serverError(w, err)
		return
	}
	res, err := s.vulns.Analyze(ctx, id)
	if err != nil {
		s.serverError(w, err)
		return
	}
	pending, err := s.vulns.MissingEcosystems(ctx, id)
	if err != nil {
		s.serverError(w, err)
		return
	}
	if len(pending) > 0 {
		s.vulns.Trigger() // download the advisories, then the SBOM is analyzed again
	}
	v, err := scanSBOMVersion(s.pool.QueryRow(ctx, sbomVersionSelect+` WHERE s.id = $1`, id))
	if err != nil {
		s.serverError(w, err)
		return
	}
	slog.Info("sbom uploaded", "project", p.Slug, "version", version, "components", len(doc.Components), "findings", res.Findings)
	writeJSON(w, http.StatusCreated, map[string]any{
		"sbom": v, "vulnerabilities": res.Vulns, "new": len(res.New), "pendingEcosystems": pending,
		"url": fmt.Sprintf("%s/o/%s/security/vulnerabilities?project=%s", s.cfg.BaseURL, ctxOrg(r).Slug, p.Slug),
	})
}

func (s *Server) apiSBOMs(w http.ResponseWriter, r *http.Request) {
	versions, err := s.sbomVersions(r.Context(), ctxProject(r).ID)
	if err != nil {
		s.serverError(w, err)
		return
	}
	writeJSON(w, 200, versions)
}

// sbomByVersion resolves a version name ("latest" or empty = latest).
func (s *Server) sbomByVersion(ctx context.Context, projectID int64, version string) (*SBOMVersion, error) {
	if version == "" || version == "latest" {
		return scanSBOMVersion(s.pool.QueryRow(ctx, sbomVersionSelect+` WHERE s.project_id = $1 AND s.is_latest`, projectID))
	}
	return scanSBOMVersion(s.pool.QueryRow(ctx, sbomVersionSelect+` WHERE s.project_id = $1 AND s.version = $2`, projectID, version))
}

// sbomVulns lists the project vulnerabilities found in one SBOM.
func (s *Server) sbomVulns(ctx context.Context, sbomID int64, includeSuppressed bool) ([]*VulnItem, error) {
	cond := ""
	if !includeSuppressed {
		cond = " AND pv.state NOT IN " + suppressedStates
	}
	rows, err := s.pool.Query(ctx, `SELECT `+vulnItemColumns+vulnItemFrom+`
		WHERE pv.id IN (SELECT project_vuln_id FROM sbom_findings WHERE sbom_id = $1)`+cond+`
		ORDER BY `+prioritySQL+` DESC, v.severity DESC, v.epss DESC NULLS LAST, pv.id`, sbomID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []*VulnItem{}
	for rows.Next() {
		it, err := scanVulnItem(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, it)
	}
	return out, rows.Err()
}

// apiSBOMSummary answers what a CI job needs to pass or fail a build.
func (s *Server) apiSBOMSummary(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	p := ctxProject(r)
	v, err := s.sbomByVersion(ctx, p.ID, r.PathValue("version"))
	if err != nil {
		s.serverError(w, err)
		return
	}
	items, err := s.sbomVulns(ctx, v.ID, false)
	if err != nil {
		s.serverError(w, err)
		return
	}
	type vulnOut struct {
		ID        string   `json:"id"`
		Severity  string   `json:"severity"`
		CVSSScore *float64 `json:"cvssScore"`
		EPSS      *float64 `json:"epss"`
		KEV       bool     `json:"kev"`
		Package   string   `json:"package"`
		Installed []string `json:"installed"`
		FixedIn   string   `json:"fixedIn"`
		State     string   `json:"state"`
		Summary   string   `json:"summary"`
	}
	vulns := []vulnOut{}
	for _, it := range items {
		o := vulnOut{ID: it.VulnID, Severity: it.Severity, CVSSScore: it.CVSSScore, EPSS: it.EPSS, KEV: it.KEV || it.Malicious,
			Package: it.Package, State: it.State, Summary: it.Summary, Installed: []string{}}
		for _, c := range it.Components {
			o.Installed = append(o.Installed, c.Version)
			if c.FixedIn != "" && o.FixedIn == "" {
				o.FixedIn = c.FixedIn
			}
		}
		vulns = append(vulns, o)
	}
	policy, err := s.vulns.LoadPolicy(ctx, p.OrgID)
	if err != nil {
		s.serverError(w, err)
		return
	}
	type licOut struct {
		Component string   `json:"component"`
		Version   string   `json:"version"`
		License   string   `json:"license"`
		Action    string   `json:"action"`
		Offending []string `json:"offending"`
	}
	lics := []licOut{}
	rows, err := s.pool.Query(ctx, `SELECT name, version, licenses FROM sbom_components WHERE sbom_id=$1 ORDER BY name, version`, v.ID)
	if err != nil {
		s.serverError(w, err)
		return
	}
	for rows.Next() {
		var l licOut
		if rows.Scan(&l.Component, &l.Version, &l.License) != nil {
			continue
		}
		if l.Action, l.Offending = policy.Evaluate(l.License); l.Action != vuln.ActionAllow {
			if l.Offending == nil {
				l.Offending = []string{}
			}
			lics = append(lics, l)
		}
	}
	rows.Close()
	writeJSON(w, 200, map[string]any{"sbom": v, "vulnerabilities": vulns, "licenseViolations": lics})
}

// ---------- VEX ----------

func uuidV4() string {
	b := make([]byte, 16)
	rand.Read(b)
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:])
}

// vex builds a CycloneDX 1.6 VEX document with the analysis of every
// vulnerability found in an SBOM.
func (s *Server) vex(ctx context.Context, p *Project, v *SBOMVersion) (map[string]any, error) {
	items, err := s.sbomVulns(ctx, v.ID, true)
	if err != nil {
		return nil, err
	}
	var vector string
	vulns := []map[string]any{}
	for _, it := range items {
		affects := []map[string]any{}
		for _, c := range it.Components {
			ref := c.PURL
			if ref == "" {
				ref = c.Name + "@" + c.Version
			}
			affects = append(affects, map[string]any{"ref": ref})
		}
		entry := map[string]any{"id": it.VulnID, "affects": affects}
		switch {
		case strings.HasPrefix(it.VulnID, "CVE-"):
			entry["source"] = map[string]string{"name": "NVD", "url": "https://nvd.nist.gov/vuln/detail/" + it.VulnID}
		case strings.HasPrefix(it.VulnID, "GHSA-"):
			entry["source"] = map[string]string{"name": "GitHub", "url": "https://github.com/advisories/" + it.VulnID}
		default:
			entry["source"] = map[string]string{"name": "OSV", "url": "https://osv.dev/vulnerability/" + it.VulnID}
		}
		rating := map[string]any{"severity": it.Severity}
		if it.CVSSScore != nil {
			rating["score"] = *it.CVSSScore
		}
		s.pool.QueryRow(ctx, `SELECT cvss_vector FROM vulnerabilities WHERE id=$1`, it.VulnID).Scan(&vector)
		switch {
		case strings.HasPrefix(vector, "CVSS:3.1"):
			rating["method"], rating["vector"] = "CVSSv31", vector
		case strings.HasPrefix(vector, "CVSS:3.0"):
			rating["method"], rating["vector"] = "CVSSv3", vector
		case strings.HasPrefix(vector, "CVSS:4"):
			rating["method"], rating["vector"] = "CVSSv4", vector
		}
		entry["ratings"] = []any{rating}
		if it.Summary != "" {
			entry["description"] = it.Summary
		}
		if it.State != "new" {
			a := map[string]any{"state": it.State}
			if it.Justification != "" {
				a["justification"] = it.Justification
			}
			if it.Response != "" {
				a["response"] = []string{it.Response}
			}
			if it.Details != "" {
				a["detail"] = it.Details
			}
			entry["analysis"] = a
		}
		vulns = append(vulns, entry)
	}
	return map[string]any{
		"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1, "serialNumber": "urn:uuid:" + uuidV4(),
		"metadata": map[string]any{
			"timestamp": time.Now().UTC().Format(time.RFC3339),
			"tools":     map[string]any{"components": []any{map[string]string{"type": "application", "name": "Faultline"}}},
			"component": map[string]any{"type": "application", "name": p.Name, "version": v.Version},
		},
		"vulnerabilities": vulns,
	}, nil
}

func (s *Server) writeVEX(w http.ResponseWriter, r *http.Request, p *Project) {
	v, err := s.sbomByVersion(r.Context(), p.ID, r.URL.Query().Get("version"))
	if err != nil {
		if errors.Is(err, pgx.ErrNoRows) {
			writeError(w, http.StatusNotFound, "no SBOM for this project/version")
			return
		}
		s.serverError(w, err)
		return
	}
	doc, err := s.vex(r.Context(), p, v)
	if err != nil {
		s.serverError(w, err)
		return
	}
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s-%s.vex.json"`, safeFilename(p.Slug), safeFilename(v.Version)))
	writeJSON(w, 200, doc)
}

func (s *Server) apiVEX(w http.ResponseWriter, r *http.Request) { s.writeVEX(w, r, ctxProject(r)) }

func (s *Server) uiVEX(w http.ResponseWriter, r *http.Request) {
	p, err := s.orgProject(r, r.PathValue("slug"))
	if err != nil {
		s.serverError(w, err)
		return
	}
	s.writeVEX(w, r, p)
}
