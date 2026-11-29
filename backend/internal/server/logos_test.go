package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
)

// 1×1 transparent PNG.
var tinyPNG, _ = base64.StdEncoding.DecodeString("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mNkYAAAAAYAAjCB0C8AAAAASUVORK5CYII=")

func (e *env) logoRequest(method string, body []byte) *httptest.ResponseRecorder {
	r := httptest.NewRequest(method, "/", bytes.NewReader(body))
	r.SetPathValue("slug", "web")
	ctx := context.WithValue(r.Context(), userKey, e.owner)
	r = r.WithContext(context.WithValue(ctx, orgCtxKey{}, e.org))
	w := httptest.NewRecorder()
	map[string]http.HandlerFunc{"GET": e.s.uiProjectLogo, "PUT": e.s.uiUploadProjectLogo, "DELETE": e.s.uiDeleteProjectLogo}[method](w, r)
	return w
}

func TestProjectLogo(t *testing.T) {
	e := newEnv(t)
	if w := e.logoRequest("GET", nil); w.Code != 404 {
		t.Fatalf("no logo: status %d", w.Code)
	}
	if w := e.logoRequest("PUT", []byte(`<svg xmlns="http://www.w3.org/2000/svg"><script>alert(1)</script></svg>`)); w.Code != 400 {
		t.Fatalf("svg accepted: %d", w.Code)
	}
	if w := e.logoRequest("PUT", make([]byte, maxLogoBytes+1)); w.Code != 413 {
		t.Fatalf("oversized logo: %d", w.Code)
	}

	w := e.logoRequest("PUT", tinyPNG)
	var p Project
	json.Unmarshal(w.Body.Bytes(), &p)
	if w.Code != 200 || p.LogoVersion == nil {
		t.Fatalf("upload: %d %s", w.Code, w.Body)
	}
	w = e.logoRequest("GET", nil)
	if w.Code != 200 || w.Header().Get("Content-Type") != "image/png" || !bytes.Equal(w.Body.Bytes(), tinyPNG) {
		t.Fatalf("download: %d %q", w.Code, w.Header().Get("Content-Type"))
	}

	e.logoRequest("DELETE", nil)
	if w := e.logoRequest("GET", nil); w.Code != 404 {
		t.Fatalf("after delete: %d", w.Code)
	}
}
