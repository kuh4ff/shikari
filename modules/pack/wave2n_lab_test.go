package pack

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"shikari/core"
	"shikari/core/payloads"
)

// Wave2-N lab proof regressions (15 Dec 2026): the open-redirect
// and CRLF deep runners hash the SENT value into the proof, but
// resolveMagicPayload only matched generated payload text, so
// validate rejected every h15/h14 deep candidate as
// "magic payload unloadable" even when the bug reproduced.
func TestWave2NResolveOpenRedirectSentValueHash(t *testing.T) {
	all, err := payloads.Generate("open-redirect", true)
	if err != nil || len(all) == 0 {
		t.Fatalf("generate open-redirect: %v (%d)", err, len(all))
	}
	found := false
	for _, mp := range all {
		val := openRedirectURLValue(mp.Text)
		if val == mp.Text {
			continue
		}
		found = true
		sum := sha256.Sum256([]byte(val))
		p, err := resolveMagicPayload("open-redirect", hex.EncodeToString(sum[:]))
		if err != nil {
			t.Fatalf("sent-value hash for %q (from %q) failed to resolve: %v", val, mp.Text, err)
		}
		if p.Text != val {
			t.Fatalf("resolved text %q, want sent value %q", p.Text, val)
		}
		break
	}
	if !found {
		t.Fatal("no open-redirect payload with param=url shape; fixture drift")
	}
}

func TestWave2NResolveCRLFDeepSentValueHash(t *testing.T) {
	val := "\r\nX-Shikari7x7-2: shikari7x7-2"
	sum := sha256.Sum256([]byte(val))
	p, err := resolveMagicPayload("crlf", hex.EncodeToString(sum[:]))
	if err != nil {
		t.Fatalf("crlf deep sent-value hash failed to resolve: %v", err)
	}
	if p.Text != val {
		t.Fatalf("resolved text %q, want %q", p.Text, val)
	}
}

// The SSRF deep send must not follow a redirect to the marker:
// when the collaborator shares the in-scope host (loopback lab /
// twin), following the redirect makes SHIKARI itself hit the
// OAST endpoint and an open redirect is misreported as SSRF.
func TestWave2NSSRFDeepSendDoesNotFollowRedirect(t *testing.T) {
	var oastHits int
	mux := http.NewServeMux()
	mux.HandleFunc("/redirect", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, r.URL.Query().Get("next"), http.StatusFound)
	})
	mux.HandleFunc("/oast/", func(w http.ResponseWriter, r *http.Request) {
		oastHits++
		_, _ = w.Write([]byte("oast-ok"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	scope := gateTestScope()
	c := core.NewClient(scope)
	sink := ssrfDeepSink{target: srv.URL + "/redirect", param: "next", kind: "query"}
	res := ssrfDeepSend(c, scope, sink, srv.URL+"/oast/shikari-testtoken", true)
	if res == nil {
		t.Fatal("ssrfDeepSend returned nil")
	}
	if res.Status != http.StatusFound {
		t.Fatalf("status %d, want 302 (redirect must not be followed)", res.Status)
	}
	if oastHits != 0 {
		t.Fatalf("OAST endpoint hit %d time(s) by following the redirect; want 0", oastHits)
	}
	if !strings.Contains(res.Headers.Get("Location"), "/oast/") {
		t.Fatalf("Location %q, want the marker redirect preserved", res.Headers.Get("Location"))
	}
}
