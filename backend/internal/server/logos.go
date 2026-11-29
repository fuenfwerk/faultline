package server

import (
	"io"
	"net/http"
)

const maxLogoBytes = 512 << 10

// Raster formats only: SVG can carry scripts.
var logoTypes = map[string]bool{"image/png": true, "image/jpeg": true, "image/gif": true, "image/webp": true}

func (s *Server) uiProjectLogo(w http.ResponseWriter, r *http.Request) {
	p, err := s.orgProject(r, r.PathValue("slug"))
	if err != nil {
		s.serverError(w, err)
		return
	}
	var ct string
	var data []byte
	if err := s.pool.QueryRow(r.Context(), `SELECT content_type, data FROM project_logos WHERE project_id=$1`, p.ID).Scan(&ct, &data); err != nil {
		s.serverError(w, err)
		return
	}
	w.Header().Set("Content-Type", ct)
	w.Header().Set("X-Content-Type-Options", "nosniff")
	w.Header().Set("Content-Security-Policy", "default-src 'none'; sandbox")
	// URLs carry ?v=<logoVersion>, so a new upload gets a new URL.
	w.Header().Set("Cache-Control", "private, max-age=31536000, immutable")
	w.Write(data)
}

// uiUploadProjectLogo takes the image as the raw request body.
func (s *Server) uiUploadProjectLogo(w http.ResponseWriter, r *http.Request) {
	p, err := s.orgProject(r, r.PathValue("slug"))
	if err != nil {
		s.serverError(w, err)
		return
	}
	data, err := io.ReadAll(http.MaxBytesReader(w, r.Body, maxLogoBytes))
	if err != nil {
		writeError(w, http.StatusRequestEntityTooLarge, "logo must be smaller than 512 KB")
		return
	}
	ct := http.DetectContentType(data)
	if !logoTypes[ct] {
		writeError(w, http.StatusBadRequest, "logo must be a PNG, JPEG, GIF or WebP image")
		return
	}
	if _, err := s.pool.Exec(r.Context(), `INSERT INTO project_logos (project_id, content_type, data) VALUES ($1,$2,$3)
		ON CONFLICT (project_id) DO UPDATE SET content_type=EXCLUDED.content_type, data=EXCLUDED.data, updated_at=now()`, p.ID, ct, data); err != nil {
		s.serverError(w, err)
		return
	}
	if p, err = s.projectByID(r.Context(), p.ID); err != nil {
		s.serverError(w, err)
		return
	}
	writeJSON(w, 200, p)
}

func (s *Server) uiDeleteProjectLogo(w http.ResponseWriter, r *http.Request) {
	p, err := s.orgProject(r, r.PathValue("slug"))
	if err != nil {
		s.serverError(w, err)
		return
	}
	s.pool.Exec(r.Context(), `DELETE FROM project_logos WHERE project_id=$1`, p.ID)
	if p, err = s.projectByID(r.Context(), p.ID); err != nil {
		s.serverError(w, err)
		return
	}
	writeJSON(w, 200, p)
}
