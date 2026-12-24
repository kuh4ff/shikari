package pack

import (
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

func TestBatch14H07InventorySinks(t *testing.T) {
	inv := discovery.Inventory{Target: "x.test", Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/fetch", URL: "https://x.test/fetch?url=a", Subdomain: "x.test", Params: []string{"url"}},
		{Method: "GET", Path: "/fetch", URL: "https://x.test/fetch?url=a", Subdomain: "x.test", Params: []string{"url"}},
		{Method: "POST", Path: "/share", URL: "https://x.test/share", Subdomain: "x.test", JSONFields: []string{"callback"}},
		{Method: "GET", Path: "/go", URL: "https://evil.test/go?next=a", Subdomain: "evil.test", Params: []string{"next"}},
	}}
	scope := &core.Scope{Target: "x.test", InScope: []string{"x.test"}}
	cands, skips := RunInventory(nil, inv, scope)
	n := 0
	for _, cd := range cands {
		if cd.Module == "h07_ssrf" {
			n++
			if strings.Contains(cd.URL, "?") {
				t.Fatalf("H07 candidate URL must strip query: %q", cd.URL)
			}
		}
	}
	if n != 2 {
		t.Fatalf("want 2 deduped in-scope H07 notes (query+post-json), got %d: %+v skips=%v", n, cands, skips)
	}
	// No-surface is named, never silent clean.
	_, skips2 := RunInventory(nil, discovery.Inventory{Target: "x.test"}, scope)
	found := false
	for _, sk := range skips2 {
		if strings.Contains(sk, "h07:") && strings.Contains(sk, "no-surface") {
			found = true
		}
	}
	if !found {
		t.Fatalf("want h07 no-surface skip, got %v", skips2)
	}
}

func TestBatch14H26ManifestKinds(t *testing.T) {
	pwa := `{"name":"App","short_name":"App","start_url":"/","display":"standalone","icons":[{"src":"/i.png"}],"permissions":["notifications"]}`
	if broad, isExt, isPWA := extensionManifestFindings(pwa); isExt || !isPWA || len(broad) != 0 {
		t.Fatalf("PWA manifest misread: broad=%v ext=%v pwa=%v", broad, isExt, isPWA)
	}
	ext := `{"manifest_version":3,"name":"Ext","permissions":["tabs","notifications"],"host_permissions":["<all_urls>"]}`
	broad, isExt, _ := extensionManifestFindings(ext)
	if !isExt || len(broad) != 2 {
		t.Fatalf("extension manifest broad=%v ext=%v, want tabs+host", broad, isExt)
	}
	benign := `{"manifest_version":3,"name":"Ext","permissions":["notifications","storage"]}`
	if broad, isExt, _ := extensionManifestFindings(benign); !isExt || len(broad) != 0 {
		t.Fatalf("benign extension permissions must not fire: %v", broad)
	}
}

func TestBatch14H09CookiesAndJWT(t *testing.T) {
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"none","kid":"k1"}`))
	jwt := hdr + ".eyJzdWIiOiIxIn0.signature"
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Add("Set-Cookie", "session=secure-looking-value; Path=/")
		w.Header().Add("Set-Cookie", "_ga=abc; Path=/")
		w.Header().Add("Set-Cookie", "auth_token="+jwt+"; Path=/; Secure; HttpOnly; SameSite=Lax")
		_, _ = w.Write([]byte("<html>home</html>"))
	})
	mux.HandleFunc("/manifest.json", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"name":"App","start_url":"/","display":"standalone","icons":[{"src":"/i.png"}]}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}, AllowedMethods: []string{"GET", "HEAD"}, RateLimitPerSec: 100}
	c := core.NewClient(scope)
	cands, skips := RunLiveOpts(c, discovery.Inventory{Target: "127.0.0.1"}, srv.URL, true)
	var h09, h26 int
	for _, cd := range cands {
		if cd.Module == "h09_session" {
			h09++
			if strings.Contains(cd.Proof, jwt) || strings.Contains(cd.Title, jwt) {
				t.Fatalf("JWT value leaked into evidence: %+v", cd)
			}
		}
		if cd.Module == "h26_extension" {
			h26++
		}
	}
	// session missing flags (value contains "secure" - not the
	// attribute) + JWT identification note; _ga ignored.
	if h09 != 2 {
		t.Fatalf("want 2 H09 candidates, got %d: %+v skips=%v", h09, cands, skips)
	}
	if h26 != 0 {
		t.Fatalf("PWA manifest must not mint H26, got %+v", cands)
	}
}

func TestBatch14SSRFCollectDedupAndGate(t *testing.T) {
	inv := discovery.Inventory{Endpoints: []discovery.Endpoint{
		{URL: "http://127.0.0.1/fetch?url=x", Params: []string{"url"}},
		{URL: "http://127.0.0.1/fetch?url=x", Params: []string{"url"}},
		{URL: "http://127.0.0.1/app.js", Kind: "static", Params: []string{"url"}},
	}}
	if sinks := CollectSSRFDeepSinks(inv); len(sinks) != 1 {
		t.Fatalf("want 1 deduped sink, got %+v", sinks)
	}
	// Ungated + unapproved: zero probes sent.
	var hits int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		_, _ = w.Write([]byte("Example Domain"))
	}))
	defer srv.Close()
	inv2 := discovery.Inventory{Endpoints: []discovery.Endpoint{
		{URL: srv.URL + "/fetch?url=x", Params: []string{"url"}},
	}}
	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}, AllowedMethods: []string{"GET", "HEAD", "POST"}, RateLimitPerSec: 100}
	cands, stats, skips := RunSSRFDeep(core.NewClient(scope), inv2, scope, false)
	if len(cands) != 0 || stats.Probes != 0 || atomic.LoadInt32(&hits) != 0 {
		t.Fatalf("ungated SSRF must send nothing: cands=%v stats=%+v hits=%d skips=%v", cands, stats, hits, skips)
	}
}
