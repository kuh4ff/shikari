package discovery

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"shikari/core"
)

func TestCrawlBases(t *testing.T) {
	cases := []struct {
		name  string
		ports []PortResult
		want  []string
	}{
		{"443 only", []PortResult{{Host: "example.test", Port: 443}}, []string{"https://example.test"}},
		{"80 only", []PortResult{{Host: "example.test", Port: 80}}, []string{"http://example.test"}},
		{"3000 only", []PortResult{{Host: "example.test", Port: 3000}}, []string{"http://example.test:3000"}},
		{"non-web dropped", []PortResult{{Host: "example.test", Port: 22}, {Host: "example.test", Port: 443}}, []string{"https://example.test"}},
		{"empty defaults", nil, []string{"https://example.test"}},
		{"dedupe + sort", []PortResult{{Host: "example.test", Port: 3000}, {Host: "example.test", Port: 443}, {Host: "example.test", Port: 3000}}, []string{"https://example.test", "http://example.test:3000"}},
		{"8080 + 8443", []PortResult{{Host: "example.test", Port: 8080}, {Host: "example.test", Port: 8443}}, []string{"http://example.test:8080", "http://example.test:8443"}},
	}
	for _, tc := range cases {
		got := CrawlBases("example.test", tc.ports)
		if len(got) != len(tc.want) {
			t.Fatalf("%s: want %v, got %v", tc.name, tc.want, got)
		}
		for i := range tc.want {
			if got[i] != tc.want[i] {
				t.Fatalf("%s: want %v, got %v", tc.name, tc.want, got)
			}
		}
	}
}

func TestResolveCrawlBases(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}, RateLimitPerSec: 100}
	c := core.NewClient(scope)
	// An http base that answers stays as-is.
	if got := ResolveCrawlBases(c, []string{srv.URL}); len(got) != 1 || got[0] != srv.URL {
		t.Fatalf("http base: want [%s], got %v", srv.URL, got)
	}
	// An https base on an http-only port flips to http.
	httpsBase := strings.Replace(srv.URL, "http://", "https://", 1)
	if got := ResolveCrawlBases(c, []string{httpsBase}); len(got) != 1 || got[0] != srv.URL {
		t.Fatalf("https-on-http-port: want [%s], got %v", srv.URL, got)
	}
	// A dead base is dropped when a live one exists.
	if got := ResolveCrawlBases(c, []string{"http://127.0.0.1:1", srv.URL}); len(got) != 1 || got[0] != srv.URL {
		t.Fatalf("mixed: want [%s], got %v", srv.URL, got)
	}
	// Resolution narrows, never empties: all-dead input returns unchanged.
	if got := ResolveCrawlBases(c, []string{"http://127.0.0.1:1"}); len(got) != 1 || got[0] != "http://127.0.0.1:1" {
		t.Fatalf("all-dead: want input unchanged, got %v", got)
	}
}
