package core

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// Deepwave: Host override allowed ANY subdomain of the
// target, including an explicitly out-of-scope one.
func TestDeepwaveHostOverrideOutOfScopeDenied(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	scope := &Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1", "*.example.com"},
		OutOfScope: []string{"admin.example.com"}, RateLimitPerSec: 5}
	c := NewClient(scope)
	if _, err := c.GetWithHost(srv.URL+"/", "admin.example.com"); err == nil ||
		!strings.Contains(err.Error(), "Host override") {
		t.Fatalf("OOS subdomain Host override not refused: %v", err)
	}
	if _, err := c.GetWithHost(srv.URL+"/", "api.example.com"); err != nil {
		t.Fatalf("in-scope wildcard Host override refused: %v", err)
	}
}

// Deepwave: redirect hops were unpaced (1 paced request ->
// up to 10 unpaced hops). At 5/sec a 3-hop chain must take
// at least ~2 hop slots after the first request.
func TestDeepwaveRedirectHopsPaced(t *testing.T) {
	var srv *httptest.Server
	srv = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/a":
			http.Redirect(w, r, "/b", http.StatusFound)
		case "/b":
			http.Redirect(w, r, "/c", http.StatusFound)
		default:
			_, _ = w.Write([]byte("done"))
		}
	}))
	defer srv.Close()
	scope := &Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}, RateLimitPerSec: 5}
	c := NewClient(scope)
	start := time.Now()
	res, err := c.Get(srv.URL + "/a")
	if err != nil || res == nil || res.Status != 200 {
		t.Fatalf("redirect chain failed: res=%v err=%v", res, err)
	}
	// First request + 2 hops = 3 gate slots at 200ms; the
	// first slot is immediate, so >= ~350ms proves pacing
	// (unpaced would finish in a few ms).
	if elapsed := time.Since(start); elapsed < 350*time.Millisecond {
		t.Fatalf("redirect hops unpaced: chain took %v", elapsed)
	}
}

func TestDeepwaveStripCandidateLabelCaseInsensitive(t *testing.T) {
	c := StripCandidateLabel(Candidate{Title: "XSS (Candidate)", Proof: "proof (CANDIDATE) here"})
	if IsLabelledCandidate(c) {
		t.Fatalf("label survived strip: %+v", c)
	}
}
