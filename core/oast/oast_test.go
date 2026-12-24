package oast

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestTokenUnique(t *testing.T) {
	a, b := Token(), Token()
	if a == b || !strings.HasPrefix(a, "shikari-") || len(a) != len("shikari-")+16 {
		t.Fatalf("tokens must be unique shikari-<16 hex>: %q %q", a, b)
	}
}

func TestMarkerURL(t *testing.T) {
	if got := MarkerURL("https://oast.example.test/collab/", "shikari-abc"); got != "https://oast.example.test/collab/oast/shikari-abc" {
		t.Fatalf("trailing slash must be trimmed: %q", got)
	}
}

func TestCheck(t *testing.T) {
	hits := map[string]bool{"shikari-hit": true}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		tok := strings.TrimPrefix(r.URL.Path, "/oast-check/")
		_ = json.NewEncoder(w).Encode(map[string]bool{"hit": hits[tok]})
	}))
	defer srv.Close()
	hit, err := Check(srv.URL, "shikari-hit")
	if err != nil || !hit {
		t.Fatalf("recorded token must check hit: %v %v", hit, err)
	}
	hit, err = Check(srv.URL, "shikari-miss")
	if err != nil || hit {
		t.Fatalf("unseen token must check miss: %v %v", hit, err)
	}
}

func TestValid(t *testing.T) {
	cases := []struct {
		raw, target string
		ok          bool
	}{
		{"https://oast.example.test/x", "example.test", true},
		{"https://127.0.0.1:12777", "127.0.0.1", true},
		{"https://127.0.0.1:12777", "localhost", true},
		{"http://169.254.169.254/", "example.test", false},
		{"http://metadata.google.internal/", "example.test", false},
		{"https://example.test/collab", "example.test", false},
		{"ftp://oast.example.test/", "example.test", false},
		{"not-a-url", "example.test", false},
		{"", "example.test", false},
	}
	for _, tc := range cases {
		err := Valid(tc.raw, tc.target)
		if tc.ok && err != nil {
			t.Errorf("Valid(%q, %q) must pass: %v", tc.raw, tc.target, err)
		}
		if !tc.ok && err == nil {
			t.Errorf("Valid(%q, %q) must fail", tc.raw, tc.target)
		}
	}
}
