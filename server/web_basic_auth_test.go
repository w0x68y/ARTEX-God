package server

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestWebBasicAuthBoundaries(t *testing.T) {
	s := &Server{webAuth: &webBasicAuthCredentials{Username: "nosecai", Password: "nosecai"}}
	h := s.webBasicAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))

	for _, path := range []string{"/", "/setup/", "/_next/static/app.js"} {
		r := httptest.NewRequest(http.MethodGet, path, nil)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusUnauthorized {
			t.Fatalf("%s without credentials: status=%d, want 401", path, w.Code)
		}
		if got := w.Header().Get("WWW-Authenticate"); got != `Basic realm="ARTEX", charset="UTF-8"` {
			t.Fatalf("%s WWW-Authenticate=%q", path, got)
		}
	}

	for _, path := range []string{"/api/health", "/api/tasks"} {
		r := httptest.NewRequest(http.MethodGet, path, nil)
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != http.StatusOK {
			t.Fatalf("%s without Basic credentials: status=%d, want 200", path, w.Code)
		}
	}

	r := httptest.NewRequest(http.MethodGet, "/", nil)
	r.SetBasicAuth("nosecai", "nosecai")
	w := httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusOK {
		t.Fatalf("valid credentials: status=%d, want 200", w.Code)
	}

	r = httptest.NewRequest(http.MethodGet, "/", nil)
	r.SetBasicAuth("nosecai", "wrong")
	w = httptest.NewRecorder()
	h.ServeHTTP(w, r)
	if w.Code != http.StatusUnauthorized {
		t.Fatalf("wrong password: status=%d, want 401", w.Code)
	}
}

func TestWebBasicAuthDisabled(t *testing.T) {
	s := &Server{}
	h := s.webBasicAuth(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNoContent)
	}))
	w := httptest.NewRecorder()
	h.ServeHTTP(w, httptest.NewRequest(http.MethodGet, "/", nil))
	if w.Code != http.StatusNoContent {
		t.Fatalf("disabled auth: status=%d, want 204", w.Code)
	}
}

func TestLoadWebBasicAuth(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "web_basic_auth.json")
	creds, err := loadWebBasicAuth(path)
	if err != nil || creds != nil {
		t.Fatalf("missing file: creds=%+v err=%v", creds, err)
	}
	if err := os.WriteFile(path, []byte(`{"username":"nosecai","password":"nosecai"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	creds, err = loadWebBasicAuth(path)
	if err != nil || creds == nil || creds.Username != "nosecai" || creds.Password != "nosecai" {
		t.Fatalf("valid file: creds=%+v err=%v", creds, err)
	}
	if err := os.WriteFile(path, []byte(`{"username":"nosecai"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadWebBasicAuth(path); err == nil {
		t.Fatal("incomplete credentials should fail")
	}
	if err := os.WriteFile(path, []byte(`not-json`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := loadWebBasicAuth(path); err == nil {
		t.Fatal("malformed JSON should fail")
	}
}
