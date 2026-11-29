package server

import (
	"bytes"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"maps"
	"mime/multipart"
	"net/http"
	"net/http/httptest"
	neturl "net/url"
	"slices"
	"strings"
	"testing"
	"time"

	"faultline/internal/sourcemap"
)

// secReq sends a raw body with a session cookie and the CSRF header. Header
// pairs override; an empty value removes the header.
func secReq(e *env, method, path, session string, body []byte, header ...string) *httptest.ResponseRecorder {
	e.t.Helper()
	req := httptest.NewRequest(method, path, bytes.NewReader(body))
	req.Header.Set("X-Faultline-CSRF", "1")
	if session != "" {
		req.AddCookie(&http.Cookie{Name: sessionCookie, Value: session})
	}
	for i := 0; i+1 < len(header); i += 2 {
		if header[i+1] == "" {
			req.Header.Del(header[i])
		} else {
			req.Header.Set(header[i], header[i+1])
		}
	}
	rec := httptest.NewRecorder()
	e.s.Handler().ServeHTTP(rec, req)
	return rec
}

func secGzip(b []byte) []byte {
	var buf bytes.Buffer
	zw := gzip.NewWriter(&buf)
	zw.Write(b)
	zw.Close()
	return buf.Bytes()
}

func secGunzip(t *testing.T, b []byte) []byte {
	t.Helper()
	zr, err := gzip.NewReader(bytes.NewReader(b))
	if err != nil {
		t.Fatalf("gunzip: %v", err)
	}
	out, err := io.ReadAll(zr)
	if err != nil {
		t.Fatalf("gunzip: %v", err)
	}
	return out
}

// secOutsider is a user without any organization.
func secOutsider(e *env) *User {
	e.t.Helper()
	u := &User{Email: "outsider@example.com", Name: "Oscar Outsider", IsActive: true}
	e.must(e.s.pool.QueryRow(context.Background(), `INSERT INTO users (email, name) VALUES ($1, $2) RETURNING id`, u.Email, u.Name).Scan(&u.ID))
	return u
}

func secCount(e *env, sql string, args ...any) int {
	e.t.Helper()
	var n int
	e.must(e.s.pool.QueryRow(context.Background(), sql, args...).Scan(&n))
	return n
}

// secVulnIDs returns the project vulnerability ids by vulnerability id, as the owner sees them.
func secVulnIDs(e *env) map[string]int64 {
	e.t.Helper()
	list := decode[struct{ Vulns []VulnItem }](e.t, e.call("GET", "/ui-api/orgs/acme/security/vulns", e.session(e.owner), nil))
	out := map[string]int64{}
	for _, v := range list.Vulns {
		out[v.VulnID] = v.ID
	}
	return out
}

const secSPDX = `{"spdxVersion":"SPDX-2.3","SPDXID":"SPDXRef-DOCUMENT","creationInfo":{"creators":["Tool: syft-1.0"]},
	"packages":[{"SPDXID":"SPDXRef-app","name":"web","versionInfo":"2.0"},
		{"SPDXID":"SPDXRef-lodash","name":"lodash","versionInfo":"4.17.20","licenseConcluded":"MIT",
		 "externalRefs":[{"referenceCategory":"PACKAGE-MANAGER","referenceType":"purl","referenceLocator":"pkg:npm/lodash@4.17.20"}]}],
	"relationships":[{"spdxElementId":"SPDXRef-DOCUMENT","relationshipType":"DESCRIBES","relatedSpdxElement":"SPDXRef-app"},
		{"spdxElementId":"SPDXRef-app","relationshipType":"DEPENDS_ON","relatedSpdxElement":"SPDXRef-lodash"}]}`

const secXML = `<?xml version="1.0" encoding="UTF-8"?>
<bom xmlns="http://cyclonedx.org/schema/bom/1.5" version="1">
  <metadata><component type="application"><name>web</name><version>3.0</version></component></metadata>
  <components><component type="library"><name>minimist</name><version>1.2.5</version><purl>pkg:npm/minimist@1.2.5</purl></component></components>
</bom>`

func TestChunkUploadOptions(t *testing.T) {
	e := newEnv(t)
	outsider := secOutsider(e)
	for _, c := range []struct {
		name, tok, path string
		code            int
	}{
		{"owner", e.token(e.owner, false), "/api/0/organizations/acme/chunk-upload/", 200},
		{"member without project access", e.token(e.member, false), "/api/0/organizations/acme/chunk-upload/", 200},
		{"read-only token", e.token(e.owner, true), "/api/0/organizations/acme/chunk-upload/", 200},
		{"not in org", e.token(outsider, false), "/api/0/organizations/acme/chunk-upload/", 404},
		{"unknown org", e.token(e.owner, false), "/api/0/organizations/nope/chunk-upload/", 404},
		{"no token", "", "/api/0/organizations/acme/chunk-upload/", 401},
		{"invalid token", "flt_bogus", "/api/0/organizations/acme/chunk-upload/", 401},
	} {
		rec := e.call("GET", c.path, "", nil, "Authorization", "Bearer "+c.tok)
		if rec.Code != c.code {
			t.Errorf("%s: %d %s", c.name, rec.Code, rec.Body)
			continue
		}
		if c.code != 200 {
			continue
		}
		opts := decode[struct {
			URL                                      string
			ChunkSize, ChunksPerRequest, Concurrency int
			MaxFileSize, MaxRequestSize              int
			HashAlgorithm                            string
			Compression, Accept                      []string
		}](t, rec)
		if opts.URL != "http://faultline.test/api/0/organizations/acme/chunk-upload/" || opts.ChunkSize != chunkSize ||
			opts.ChunksPerRequest != chunksPerRequest || opts.MaxFileSize != maxBundleSize || opts.MaxRequestSize != maxRequestSize ||
			opts.HashAlgorithm != "sha1" || !slices.Equal(opts.Compression, []string{"gzip"}) ||
			!slices.Equal(opts.Accept, []string{"release_files", "artifact_bundles"}) {
			t.Errorf("%s: options %s", c.name, rec.Body)
		}
	}
}

type secVEX struct {
	BOMFormat, SpecVersion, SerialNumber string
	Version                              int
	Metadata                             struct {
		Component struct{ Type, Name, Version string }
		Tools     struct{ Components []struct{ Name string } }
	}
	Vulnerabilities []struct {
		ID      string
		Source  struct{ Name, URL string }
		Ratings []struct {
			Severity string
			Score    float64
		}
		Affects  []struct{ Ref string }
		Analysis *struct {
			State, Justification, Detail string
			Response                     []string
		}
	}
}

func TestAPIVEX(t *testing.T) {
	e := newEnv(t)
	e.seedAdvisories()
	tok, ro := e.token(e.owner, false), e.token(e.owner, true)
	get := func(tok, path string) *httptest.ResponseRecorder {
		return e.call("GET", path, "", nil, "Authorization", "Bearer "+tok)
	}
	if rec := get(ro, "/api/0/projects/acme/web/vex/"); rec.Code != 404 || !strings.Contains(rec.Body.String(), "no SBOM") {
		t.Fatalf("without SBOM: %d %s", rec.Code, rec.Body)
	}
	if rec := e.upload(tok, "/api/0/projects/acme/web/sbom/?version=1.0", []byte(bom("4.17.20", "1.2.5"))); rec.Code != 201 {
		t.Fatalf("upload: %d %s", rec.Code, rec.Body)
	}
	ids := secVulnIDs(e)
	owner := e.session(e.owner)
	for id, body := range map[int64]map[string]any{
		ids["CVE-2020-28500"]: {"state": "not_affected", "justification": "code_not_reachable", "details": "trim() is never called"},
		ids["CVE-2021-44906"]: {"state": "exploitable", "response": "update", "details": "bump minimist"},
	} {
		if rec := e.call("PUT", fmt.Sprintf("/ui-api/orgs/acme/security/vulns/%d", id), owner, body); rec.Code != 200 {
			t.Fatalf("analysis: %d %s", rec.Code, rec.Body)
		}
	}

	rec := get(ro, "/api/0/projects/acme/web/vex/")
	if rec.Code != 200 || !json.Valid(rec.Body.Bytes()) {
		t.Fatalf("vex: %d %s", rec.Code, rec.Body)
	}
	if cd := rec.Header().Get("Content-Disposition"); cd != `attachment; filename="web-1.0.vex.json"` {
		t.Fatalf("content-disposition %q", cd)
	}
	vex := decode[secVEX](t, rec)
	if vex.BOMFormat != "CycloneDX" || vex.SpecVersion != "1.6" || vex.Version != 1 || !strings.HasPrefix(vex.SerialNumber, "urn:uuid:") ||
		len(vex.SerialNumber) != len("urn:uuid:")+36 || vex.Metadata.Component.Name != "Web" || vex.Metadata.Component.Version != "1.0" ||
		len(vex.Metadata.Tools.Components) != 1 || vex.Metadata.Tools.Components[0].Name != "Faultline" || len(vex.Vulnerabilities) != 2 {
		t.Fatalf("vex %s", rec.Body)
	}
	for _, v := range vex.Vulnerabilities {
		if v.Analysis == nil || len(v.Affects) != 1 || len(v.Ratings) != 1 || v.Source.Name != "NVD" ||
			v.Source.URL != "https://nvd.nist.gov/vuln/detail/"+v.ID {
			t.Fatalf("entry %+v", v)
		}
		a := v.Analysis
		switch v.ID {
		case "CVE-2020-28500":
			if a.State != "not_affected" || a.Justification != "code_not_reachable" || a.Detail != "trim() is never called" ||
				a.Response != nil || v.Affects[0].Ref != "pkg:npm/lodash@4.17.20" || v.Ratings[0].Severity != "medium" {
				t.Fatalf("lodash %+v %+v", v, *a)
			}
		case "CVE-2021-44906":
			if a.State != "exploitable" || a.Justification != "" || !slices.Equal(a.Response, []string{"update"}) ||
				a.Detail != "bump minimist" || v.Ratings[0].Severity != "critical" || v.Ratings[0].Score != 9.8 {
				t.Fatalf("minimist %+v %+v", v, *a)
			}
		default:
			t.Fatalf("unexpected %s", v.ID)
		}
	}

	// A fixed version has nothing; explicit versions and sanitized file names.
	e.upload(tok, "/api/0/projects/acme/web/sbom/?version="+neturl.QueryEscape(`2.0"; x=y`), []byte(bom("4.17.21", "1.2.6")))
	rec = get(ro, "/api/0/projects/acme/web/vex/")
	if vex := decode[secVEX](t, rec); len(vex.Vulnerabilities) != 0 || vex.Metadata.Component.Version != `2.0"; x=y` {
		t.Fatalf("latest vex %s", rec.Body)
	}
	if cd := rec.Header().Get("Content-Disposition"); cd != `attachment; filename="web-2.0___x_y.vex.json"` {
		t.Fatalf("content-disposition %q", cd)
	}
	if vex := decode[secVEX](t, get(ro, "/api/0/projects/acme/web/vex/?version=1.0")); len(vex.Vulnerabilities) != 2 {
		t.Fatalf("vex 1.0: %d vulnerabilities", len(vex.Vulnerabilities))
	}

	for _, c := range []struct {
		name, tok, path string
		code            int
	}{
		{"unknown version", ro, "/api/0/projects/acme/web/vex/?version=9.9", 404},
		{"unknown project", ro, "/api/0/projects/acme/nope/vex/", 404},
		{"unknown org", ro, "/api/0/projects/other/web/vex/", 404},
		{"member without access", e.token(e.member, false), "/api/0/projects/acme/web/vex/", 404},
		{"no token", "", "/api/0/projects/acme/web/vex/", 401},
	} {
		if rec := get(c.tok, c.path); rec.Code != c.code || strings.Contains(rec.Body.String(), "CVE-") {
			t.Errorf("%s: %d %s", c.name, rec.Code, rec.Body)
		}
	}
}

func TestUIUploadSBOM(t *testing.T) {
	e := newUploadEnv(t)
	e.seedAdvisories()
	e.s.cfg.MaxBodyBytes = 4096
	member := e.session(e.member)
	path := "/ui-api/orgs/acme/projects/web/sboms"
	type result struct {
		SBOM struct {
			Version, Format, Tool string
			Latest                bool
			Components, Findings  int
			UploadedBy            *string
		}
		New int
		URL string
	}

	rec := secReq(e.env, "POST", path+"?version=1.0", member, []byte(bom("4.17.20", "1.2.5")), "Content-Type", "application/json")
	if rec.Code != 201 {
		t.Fatalf("json: %d %s", rec.Code, rec.Body)
	}
	if res := decode[result](t, rec); res.SBOM.Version != "1.0" || res.SBOM.Format != "CycloneDX 1.6" || !res.SBOM.Latest ||
		res.SBOM.Components != 3 || res.SBOM.Findings != 2 || res.New != 2 || res.SBOM.UploadedBy == nil || *res.SBOM.UploadedBy != "Max Member" ||
		res.URL != "http://faultline.test/o/acme/security/vulnerabilities?project=web" {
		t.Fatalf("json result %s", rec.Body)
	}

	// Gzipped SPDX names its own version.
	rec = secReq(e.env, "POST", path, member, secGzip([]byte(secSPDX)), "Content-Type", "application/octet-stream")
	if res := decode[result](t, rec); rec.Code != 201 || res.SBOM.Version != "2.0" || res.SBOM.Format != "SPDX 2.3" ||
		res.SBOM.Tool != "syft-1.0" || res.SBOM.Components != 1 || res.SBOM.Findings != 1 || !res.SBOM.Latest {
		t.Fatalf("spdx gzip: %d %s", rec.Code, rec.Body)
	}

	// Multipart with an XML document, the version and latest=false as form fields.
	var mp bytes.Buffer
	mw := multipart.NewWriter(&mp)
	mw.WriteField("version", "3.0-rc")
	mw.WriteField("latest", "false")
	fw, _ := mw.CreateFormFile("file", "bom.xml")
	fw.Write([]byte(secXML))
	mw.Close()
	rec = secReq(e.env, "POST", path, member, mp.Bytes(), "Content-Type", mw.FormDataContentType())
	if res := decode[result](t, rec); rec.Code != 201 || res.SBOM.Version != "3.0-rc" || res.SBOM.Format != "CycloneDX 1.5" ||
		res.SBOM.Latest || res.SBOM.Findings != 1 {
		t.Fatalf("multipart xml: %d %s", rec.Code, rec.Body)
	}

	bomb := secGzip(append(bytes.Repeat([]byte(" "), 8192), bom("4.17.20", "1.2.5")...))
	ro := e.token(e.owner, true)
	outsider := e.session(secOutsider(e.env))
	for _, c := range []struct {
		name, path, session string
		body                []byte
		header              []string
		code                int
		msg                 string
	}{
		{"too large", path + "?version=4", member, bytes.Repeat([]byte(" "), 5000), nil, 400, "exceeds"},
		{"too large decompressed", path + "?version=4", member, bomb, nil, 400, "exceeds"},
		{"broken gzip", path + "?version=4", member, []byte{0x1f, 0x8b, 0x08, 0x00, 'x', 'y'}, nil, 400, "invalid gzip"},
		{"empty", path + "?version=4", member, nil, nil, 400, "empty SBOM"},
		{"not json", path + "?version=4", member, []byte("{nope"), nil, 400, "invalid JSON"},
		{"unknown format", path + "?version=4", member, []byte(`{"hello":"world"}`), nil, 400, "unsupported SBOM format"},
		{"spdx tag-value", path + "?version=4", member, []byte("SPDXVersion: SPDX-2.3\n"), nil, 400, "tag-value"},
		{"broken multipart", path + "?version=4", member, []byte("--x\r\nbroken"), []string{"Content-Type", "multipart/form-data; boundary=x"}, 400, ""},
		{"no version", path, member, []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[]}`), nil, 400, "version is required"},
		{"version too long", path + "?version=" + strings.Repeat("v", 201), member, []byte(bom("1", "1")), nil, 400, "version too long"},
		{"project without access", "/ui-api/orgs/acme/projects/api/sboms?version=4", member, []byte(bom("1", "1")), nil, 404, ""},
		{"unknown project", "/ui-api/orgs/acme/projects/nope/sboms?version=4", member, []byte(bom("1", "1")), nil, 404, ""},
		{"not in org", path + "?version=4", outsider, []byte(bom("1", "1")), nil, 404, ""},
		{"no session", path + "?version=4", "", []byte(bom("1", "1")), nil, 401, ""},
		{"no csrf header", path + "?version=4", member, []byte(bom("1", "1")), []string{"X-Faultline-CSRF", ""}, 403, "csrf"},
		{"read-only token", path + "?version=4", "", []byte(bom("1", "1")), []string{"Authorization", "Bearer " + ro}, 403, "read-only"},
	} {
		rec := secReq(e.env, "POST", c.path, c.session, c.body, c.header...)
		if rec.Code != c.code || !strings.Contains(rec.Body.String(), c.msg) {
			t.Errorf("%s: %d %s", c.name, rec.Code, rec.Body)
		}
	}

	rows, err := e.s.pool.Query(context.Background(), `SELECT p.slug || ' ' || s.version || ' ' || s.format || ' ' || s.is_latest || ' ' || s.uploaded_by
		FROM sboms s JOIN projects p ON p.id = s.project_id ORDER BY s.id`)
	e.must(err)
	got := []string{}
	for rows.Next() {
		var s string
		e.must(rows.Scan(&s))
		got = append(got, s)
	}
	rows.Close()
	m := itoa(e.member.ID)
	if want := []string{"web 1.0 CycloneDX 1.6 false " + m, "web 2.0 SPDX 2.3 true " + m, "web 3.0-rc CycloneDX 1.5 false " + m}; !slices.Equal(got, want) {
		t.Fatalf("stored %q, want %q", got, want)
	}
}

// secSBOMs uploads SBOMs with the owner's token and returns their ids by version.
func secSBOMs(e *env, project string, boms map[string]string) map[string]int64 {
	e.t.Helper()
	tok := e.token(e.owner, false)
	out := map[string]int64{}
	for _, version := range slices.Sorted(maps.Keys(boms)) {
		rec := e.upload(tok, "/api/0/projects/acme/"+project+"/sbom/?version="+version, []byte(boms[version]))
		if rec.Code != 201 {
			e.t.Fatalf("upload %s: %d %s", version, rec.Code, rec.Body)
		}
		out[version] = decode[struct{ SBOM struct{ ID int64 } }](e.t, rec).SBOM.ID
	}
	return out
}

func TestUIDownloadSBOM(t *testing.T) {
	e := newUploadEnv(t)
	web := secSBOMs(e.env, "web", map[string]string{"1.0": bom("4.17.20", "1.2.5"), "2.0": secXML})
	api := secSBOMs(e.env, "api", map[string]string{"1.0": bom("4.17.20", "1.2.5")})
	member := e.session(e.member)
	url := func(project string, id int64) string {
		return fmt.Sprintf("/ui-api/orgs/acme/projects/%s/sboms/%d/download", project, id)
	}

	for version, want := range map[string]struct{ body, file string }{
		"1.0": {bom("4.17.20", "1.2.5"), "web-1.0.sbom.json.gz"},
		"2.0": {secXML, "web-2.0.sbom.xml.gz"},
	} {
		rec := e.env.call("GET", url("web", web[version]), member, nil)
		if rec.Code != 200 || rec.Header().Get("Content-Type") != "application/gzip" ||
			rec.Header().Get("Content-Disposition") != `attachment; filename="`+want.file+`"` {
			t.Fatalf("%s: %d %v", version, rec.Code, rec.Header())
		}
		if got := secGunzip(t, rec.Body.Bytes()); string(got) != want.body {
			t.Fatalf("%s: downloaded %q", version, got)
		}
	}
	ro := e.token(e.owner, true)
	if rec := e.env.call("GET", url("api", api["1.0"]), "", nil, "Authorization", "Bearer "+ro); rec.Code != 200 {
		t.Fatalf("read-only token: %d", rec.Code)
	}

	outsider := e.session(secOutsider(e.env))
	other := e.session(e.user("other@example.com", "Otto Other", "member"))
	for _, c := range []struct {
		name, path, session string
		code                int
	}{
		{"other project's SBOM", url("web", api["1.0"]), member, 404},
		{"project without access", url("api", api["1.0"]), member, 404},
		{"member without project access", url("web", web["1.0"]), other, 404},
		{"unknown id", url("web", web["2.0"]+100), member, 404},
		{"non-numeric id", "/ui-api/orgs/acme/projects/web/sboms/x/download", member, 404},
		{"not in org", url("web", web["1.0"]), outsider, 404},
		{"no session", url("web", web["1.0"]), "", 401},
	} {
		if rec := e.env.call("GET", c.path, c.session, nil); rec.Code != c.code || rec.Header().Get("Content-Type") == "application/gzip" {
			t.Errorf("%s: %d %s", c.name, rec.Code, rec.Body)
		}
	}
}

func TestUISetLatestSBOM(t *testing.T) {
	e := newUploadEnv(t)
	e.seedAdvisories()
	web := secSBOMs(e.env, "web", map[string]string{"1.0": bom("4.17.20", "1.2.5"), "2.0": bom("4.17.21", "1.2.6")})
	api := secSBOMs(e.env, "api", map[string]string{"1.0": bom("4.17.20", "1.2.5")})
	owner := e.session(e.owner)
	url := func(project string, id int64) string {
		return fmt.Sprintf("/ui-api/orgs/acme/projects/%s/sboms/%d/latest", project, id)
	}
	latest := func() string {
		var v string
		e.must(e.s.pool.QueryRow(context.Background(), `SELECT string_agg(version, ',') FROM sboms WHERE project_id=$1 AND is_latest`, e.project).Scan(&v))
		return v
	}
	openVulns := func() int {
		return decode[struct{ Total int }](t, e.env.call("GET", "/ui-api/orgs/acme/security/vulns?project=web", owner, nil)).Total
	}
	if latest() != "2.0" || openVulns() != 0 {
		t.Fatalf("before: latest %s, %d open", latest(), openVulns())
	}

	ro := e.token(e.owner, true)
	outsider := e.session(secOutsider(e.env))
	for _, c := range []struct {
		name, path, session string
		header              []string
		code                int
	}{
		{"member", url("web", web["1.0"]), e.session(e.member), nil, 403},
		{"read-only token", url("web", web["1.0"]), "", []string{"Authorization", "Bearer " + ro}, 403},
		{"no csrf header", url("web", web["1.0"]), owner, []string{"X-Faultline-CSRF", ""}, 403},
		{"no session", url("web", web["1.0"]), "", nil, 401},
		{"not in org", url("web", web["1.0"]), outsider, nil, 404},
		{"other project's SBOM", url("web", api["1.0"]), owner, nil, 404},
		{"unknown id", url("web", api["1.0"]+100), owner, nil, 404},
		{"unknown project", url("nope", web["1.0"]), owner, nil, 404},
	} {
		if rec := secReq(e.env, "PUT", c.path, c.session, nil, c.header...); rec.Code != c.code {
			t.Errorf("%s: %d %s", c.name, rec.Code, rec.Body)
		}
	}
	if latest() != "2.0" {
		t.Fatalf("latest changed by denied requests: %s", latest())
	}

	rec := e.env.call("PUT", url("web", web["1.0"]), owner, nil)
	versions := decode[[]SBOMVersion](t, rec)
	if rec.Code != 200 || len(versions) != 2 || versions[0].Version != "1.0" || !versions[0].Latest || versions[1].Latest {
		t.Fatalf("set latest: %d %s", rec.Code, rec.Body)
	}
	if latest() != "1.0" || openVulns() != 2 {
		t.Fatalf("after: latest %s, %d open", latest(), openVulns())
	}
	if n := secCount(e.env, `SELECT count(*) FROM sboms WHERE project_id=$1 AND is_latest`, e.api); n != 1 {
		t.Fatalf("api project has %d latest SBOMs", n)
	}
}

func TestUIVulnComment(t *testing.T) {
	e := newUploadEnv(t)
	e.seedAdvisories()
	secSBOMs(e.env, "web", map[string]string{"1.0": bom("4.17.20", "1.2.5")})
	id := secVulnIDs(e.env)["CVE-2020-28500"]
	member := e.session(e.member)
	url := fmt.Sprintf("/ui-api/orgs/acme/security/vulns/%d/comments", id)
	comments := func() int {
		return secCount(e.env, `SELECT count(*) FROM project_vuln_activity WHERE project_vuln_id=$1 AND type='comment'`, id)
	}

	rec := e.env.call("POST", url, member, map[string]string{"text": "  only toNumber() is used  "})
	if rec.Code != 201 {
		t.Fatalf("comment: %d %s", rec.Code, rec.Body)
	}
	act := decode[[]activityView](t, rec)
	last := act[len(act)-1]
	var data struct{ Text string }
	json.Unmarshal(last.Data, &data)
	if last.Type != "comment" || last.User == nil || last.User.Email != "member@example.com" || data.Text != "only toNumber() is used" {
		t.Fatalf("activity %s", rec.Body)
	}
	var state string
	e.must(e.s.pool.QueryRow(context.Background(), `SELECT state FROM project_vulns WHERE id=$1`, id).Scan(&state))
	if state != "new" || comments() != 1 {
		t.Fatalf("state %s, %d comments", state, comments())
	}

	other := e.session(e.user("other@example.com", "Otto Other", "member"))
	ro := e.token(e.owner, true)
	for _, c := range []struct {
		name, path, session, body string
		header                    []string
		code                      int
	}{
		{"empty text", url, member, `{"text":""}`, nil, 400},
		{"blank text", url, member, `{"text":"   "}`, nil, 400},
		{"no text", url, member, `{}`, nil, 400},
		{"malformed json", url, member, `{"text":`, nil, 400},
		{"too long", url, member, `{"text":"` + strings.Repeat("a", 10001) + `"}`, nil, 400},
		{"unknown vulnerability", fmt.Sprintf("/ui-api/orgs/acme/security/vulns/%d/comments", id+100), member, `{"text":"x"}`, nil, 404},
		{"member without project access", url, other, `{"text":"x"}`, nil, 404},
		{"read-only token", url, "", `{"text":"x"}`, []string{"Authorization", "Bearer " + ro}, 403},
		{"no csrf header", url, member, `{"text":"x"}`, []string{"X-Faultline-CSRF", ""}, 403},
		{"no session", url, "", `{"text":"x"}`, nil, 401},
	} {
		if rec := secReq(e.env, "POST", c.path, c.session, []byte(c.body), c.header...); rec.Code != c.code {
			t.Errorf("%s: %d %s", c.name, rec.Code, rec.Body)
		}
	}
	if n := comments(); n != 1 {
		t.Fatalf("%d comments after rejected requests", n)
	}
}

func TestUIVulnSourcesAndSync(t *testing.T) {
	e := newEnv(t)
	e.seedAdvisories()
	var synced time.Time
	e.must(e.s.pool.QueryRow(context.Background(), `SELECT synced_at FROM vuln_sources`).Scan(&synced))

	rec := e.call("GET", "/ui-api/orgs/acme/security/sources", e.session(e.member), nil)
	st := decode[struct {
		Feeds []struct {
			Name     string
			SyncedAt *time.Time
			Error    string
		}
		Syncing, NVDApiKey, Offline bool
	}](t, rec)
	if rec.Code != 200 || len(st.Feeds) != 1 || st.Feeds[0].Name != "osv:npm" || st.Feeds[0].SyncedAt == nil ||
		st.Syncing || st.NVDApiKey || !st.Offline {
		t.Fatalf("sources: %d %s", rec.Code, rec.Body)
	}
	outsider := e.session(secOutsider(e))
	for _, c := range []struct {
		name, session string
		code          int
	}{{"not in org", outsider, 404}, {"no session", "", 401}} {
		if rec := e.call("GET", "/ui-api/orgs/acme/security/sources", c.session, nil); rec.Code != c.code {
			t.Errorf("sources %s: %d", c.name, rec.Code)
		}
	}

	owner := e.session(e.owner)
	ro := e.token(e.owner, true)
	for _, c := range []struct {
		name, session string
		header        []string
		code          int
	}{
		{"owner", owner, nil, 202},
		{"member", e.session(e.member), nil, 403},
		{"read-only token", "", []string{"Authorization", "Bearer " + ro}, 403},
		{"no csrf header", owner, []string{"X-Faultline-CSRF", ""}, 403},
		{"not in org", outsider, nil, 404},
		{"no session", "", nil, 401},
	} {
		rec := secReq(e, "POST", "/ui-api/orgs/acme/security/sources/sync", c.session, nil, c.header...)
		if rec.Code != c.code || c.code == 202 && rec.Body.Len() != 0 {
			t.Errorf("sync %s: %d %s", c.name, rec.Code, rec.Body)
		}
	}
	var after time.Time
	e.must(e.s.pool.QueryRow(context.Background(), `SELECT synced_at FROM vuln_sources`).Scan(&after))
	if !after.Equal(synced) || secCount(e, `SELECT count(*) FROM vuln_sources`) != 1 {
		t.Fatalf("offline sync touched the feeds: %v -> %v", synced, after)
	}
}

// secBundle uploads and assembles an artifact bundle with one file and
// returns its id; no projects means org-wide.
func secBundle(e *uploadEnv, u *User, name string, projects ...string) int64 {
	e.t.Helper()
	b := testBundle(e.t, name)
	sum := sourcemap.SHA1(b)
	if rec := e.uploadChunks(u, b); rec.Code != 200 {
		e.t.Fatalf("chunks %s: %d %s", name, rec.Code, rec.Body)
	}
	req := map[string]any{"checksum": sum, "chunks": []string{sum}}
	if len(projects) > 0 {
		req["projects"] = projects
	}
	if rec := e.callJSON(u, "POST", "/api/0/organizations/acme/artifactbundle/assemble/", req); !strings.Contains(rec.Body.String(), `"ok"`) {
		e.t.Fatalf("assemble %s: %d %s", name, rec.Code, rec.Body)
	}
	var id int64
	e.must(e.s.pool.QueryRow(context.Background(), `SELECT id FROM artifact_bundles WHERE checksum=$1`, sum).Scan(&id))
	return id
}

type secBundles struct{ web, api, shared, org int64 }

func secSourcemapEnv(t *testing.T) (*uploadEnv, secBundles) {
	e := newUploadEnv(t)
	return e, secBundles{
		web:    secBundle(e, e.member, "web.js", "web"),
		api:    secBundle(e, e.owner, "api.js", "api"),
		shared: secBundle(e, e.owner, "shared.js", "web", "api"),
		org:    secBundle(e, e.owner, "org.js"),
	}
}

type secBundleView struct {
	ID      int64
	Kind    string
	OrgWide bool
	Size    int64
	Files   []struct {
		ID        int64
		URL, Type string
		Size      int64
	}
}

func secListBundles(e *uploadEnv, project, session string) (int, map[int64]secBundleView) {
	e.t.Helper()
	rec := e.env.call("GET", "/ui-api/orgs/acme/projects/"+project+"/sourcemaps", session, nil)
	if rec.Code != 200 {
		return rec.Code, nil
	}
	out := map[int64]secBundleView{}
	for _, b := range decode[[]secBundleView](e.t, rec) {
		out[b.ID] = b
	}
	return rec.Code, out
}

func TestUISourcemaps(t *testing.T) {
	e, b := secSourcemapEnv(t)
	member, owner := e.session(e.member), e.session(e.owner)

	code, web := secListBundles(e, "web", member)
	if code != 200 || len(web) != 3 || web[b.api].ID != 0 {
		t.Fatalf("member web: %d %+v", code, web)
	}
	if v := web[b.web]; v.OrgWide || v.Kind != "bundle" || len(v.Files) != 1 || v.Files[0].URL != "~/web.js" ||
		v.Files[0].Type != "minified_source" || v.Files[0].Size != 3 || v.Size != 3 {
		t.Fatalf("web bundle %+v", v)
	}
	if !web[b.org].OrgWide || web[b.shared].OrgWide || web[b.shared].Files[0].URL != "~/shared.js" {
		t.Fatalf("bundles %+v", web)
	}
	if code, api := secListBundles(e, "api", owner); code != 200 || len(api) != 3 || api[b.web].ID != 0 || api[b.api].ID == 0 {
		t.Fatalf("owner api: %d %+v", code, api)
	}

	outsider := e.session(secOutsider(e.env))
	for _, c := range []struct {
		name, project, session string
		code                   int
	}{
		{"project without access", "api", member, 404},
		{"unknown project", "nope", owner, 404},
		{"not in org", "web", outsider, 404},
		{"no session", "web", "", 401},
	} {
		if code, _ := secListBundles(e, c.project, c.session); code != c.code {
			t.Errorf("%s: %d", c.name, code)
		}
	}
}

func TestUIDeleteSourcemapBundle(t *testing.T) {
	e, b := secSourcemapEnv(t)
	ctx := context.Background()
	owner := e.session(e.owner)
	var otherOrg, foreign int64
	e.must(e.s.pool.QueryRow(ctx, `INSERT INTO organizations (slug, name) VALUES ('other', 'Other') RETURNING id`).Scan(&otherOrg))
	e.must(e.s.pool.QueryRow(ctx, `INSERT INTO artifact_bundles (org_id, checksum) VALUES ($1, 'x') RETURNING id`, otherOrg).Scan(&foreign))
	del := func(project string, id int64, session string, header ...string) int {
		return secReq(e.env, "DELETE", fmt.Sprintf("/ui-api/orgs/acme/projects/%s/sourcemaps/%d", project, id), session, nil, header...).Code
	}
	exists := func(id int64) bool {
		return secCount(e.env, `SELECT count(*) FROM artifact_bundles WHERE id=$1`, id) == 1
	}
	links := func(id int64) []int64 {
		rows, err := e.s.pool.Query(ctx, `SELECT project_id FROM artifact_bundle_projects WHERE bundle_id=$1 ORDER BY 1`, id)
		e.must(err)
		defer rows.Close()
		out := []int64{}
		for rows.Next() {
			var p int64
			e.must(rows.Scan(&p))
			out = append(out, p)
		}
		return out
	}
	files := func() int { return secCount(e.env, `SELECT count(*) FROM artifact_files`) }

	ro := e.token(e.owner, true)
	for _, c := range []struct {
		name, project string
		id            int64
		session       string
		header        []string
		code          int
	}{
		{"member", "web", b.web, e.session(e.member), nil, 403},
		{"read-only token", "web", b.web, "", []string{"Authorization", "Bearer " + ro}, 403},
		{"no csrf header", "web", b.web, owner, []string{"X-Faultline-CSRF", ""}, 403},
		{"no session", "web", b.web, "", nil, 401},
		{"not in org", "web", b.web, e.session(secOutsider(e.env)), nil, 404},
		{"unknown project", "nope", b.web, owner, nil, 404},
		{"unknown bundle", "web", b.org + 100, owner, nil, 404},
		{"other organization", "web", foreign, owner, nil, 404},
	} {
		if code := del(c.project, c.id, c.session, c.header...); code != c.code {
			t.Errorf("%s: %d", c.name, code)
		}
	}
	if !exists(b.web) || !exists(foreign) || files() != 4 {
		t.Fatalf("denied deletes removed bundles: web %v, foreign %v, %d files", exists(b.web), exists(foreign), files())
	}

	// Through another project's route a project bundle stays untouched.
	if code := del("web", b.api, owner); code != 204 && code != 404 {
		t.Errorf("api bundle via web: %d", code)
	}
	if !exists(b.api) || !slices.Equal(links(b.api), []int64{e.api}) {
		t.Fatalf("api bundle changed: %v", links(b.api))
	}

	// A shared bundle is only unlinked from the project.
	if code := del("web", b.shared, owner); code != 204 {
		t.Fatalf("shared: %d", code)
	}
	if !exists(b.shared) || !slices.Equal(links(b.shared), []int64{e.api}) || files() != 4 {
		t.Fatalf("shared bundle: exists %v, links %v, %d files", exists(b.shared), links(b.shared), files())
	}

	for _, id := range []int64{b.web, b.org} {
		if code := del("web", id, owner); code != 204 {
			t.Fatalf("delete %d: %d", id, code)
		}
		if exists(id) {
			t.Fatalf("bundle %d still exists", id)
		}
	}
	if files() != 2 {
		t.Fatalf("%d files left, want 2", files())
	}
	if code, web := secListBundles(e, "web", owner); code != 200 || len(web) != 0 {
		t.Fatalf("web after deletes: %d %+v", code, web)
	}
	if _, api := secListBundles(e, "api", owner); len(api) != 2 || api[b.api].ID == 0 || api[b.shared].ID == 0 {
		t.Fatalf("api after deletes: %+v", api)
	}
}
