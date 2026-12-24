package browser

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestLoadBrowseJSURLs is the gap-1 regression test (fix-all
// 2026-12-03): the JS bundles a browse run captured must be
// loadable for the hunt — requests.jsonl .js URLs actually
// fetched plus js-endpoints.jsonl bundle_url values (including
// no-.js-suffix bundles like /cake/, which are
// application/javascript live). Junk is dropped, bad lines are
// skipped and counted, never fatal.
func TestLoadBrowseJSURLs(t *testing.T) {
	dir := t.TempDir()
	requests := strings.Join([]string{
		`{"url":"https://www.hostinger.com/_nuxt/ByMdGbz4.js","method":"GET"}`,
		`{"url":"https://www.hostinger.com/_nuxt/0qjz6mue.js?v=2","method":"GET"}`,
		`{"url":"https://www.hostinger.com/_nuxt/ByMdGbz4.js","method":"GET"}`,
		`{"url":"https://www.hostinger.com/pricing","method":"GET"}`,
		`{"url":"https://cdn.example.test/lib.js","method":"GET"}`,
		`{"url":"https://www.hostinger.com/_nuxt/broken.js","method":"GET"`,
		``,
	}, "\n") + "\n"
	if err := os.WriteFile(filepath.Join(dir, "requests.jsonl"), []byte(requests), 0o600); err != nil {
		t.Fatal(err)
	}
	jsEndpoints := strings.Join([]string{
		`{"url":"https://www.hostinger.com/api/x","source":"js-bundle","confidence":"candidate","bundle_url":"https://www.hostinger.com/_nuxt/ByMdGbz4.js"}`,
		`{"url":"https://www.hostinger.com/api/y","source":"js-bundle","confidence":"candidate","bundle_url":"https://www.hostinger.com/cake/RfByupJaAQZj_de-yhHF5bsb26mTF1GxmMXlOszlicCUMnb_xrT0"}`,
		`{"url":"https://'+e+'/","source":"js-bundle","confidence":"candidate","bundle_url":"https://www.hostinger.com/cake/RfByupJaAQZj_de-yhHF5bsb26mTF1GxmMXlOszlicCUMnb_xrT0"}`,
		`{"url":"https://www.hostinger.com/_nuxt/extra.js","source":"js-bundle","confidence":"candidate","bundle_url":""}`,
		`{"url":"https://www.hostinger.com/wordpre`,
	}, "\n") + "\n"
	if err := os.WriteFile(filepath.Join(dir, "js-endpoints.jsonl"), []byte(jsEndpoints), 0o600); err != nil {
		t.Fatal(err)
	}
	allow := func(host string) bool { return host == "www.hostinger.com" }
	urls, stats, err := LoadBrowseJSURLs(dir, allow)
	if err != nil {
		t.Fatal(err)
	}
	// The r7 junk row (https://'+e+'/) must never be returned,
	// the out-of-scope CDN chunk must be dropped by the scope
	// predicate, and the truncated row must be skipped, not fatal.
	want := map[string]bool{
		"https://www.hostinger.com/_nuxt/ByMdGbz4.js":                                         true,
		"https://www.hostinger.com/_nuxt/0qjz6mue.js":                                         true,
		"https://www.hostinger.com/cake/RfByupJaAQZj_de-yhHF5bsb26mTF1GxmMXlOszlicCUMnb_xrT0": true,
		"https://www.hostinger.com/_nuxt/extra.js":                                            true,
	}
	if len(urls) != len(want) {
		t.Fatalf("got %d URLs %v, want %d %v", len(urls), urls, len(want), want)
	}
	for _, u := range urls {
		if !want[u] {
			t.Fatalf("unexpected URL %q in %v", u, urls)
		}
		if strings.ContainsAny(u, `'"`+"`") || strings.Contains(u, "+") || strings.Contains(u, "${") {
			t.Fatalf("junk URL leaked through: %q", u)
		}
	}
	if stats.BadLines != 2 {
		t.Fatalf("BadLines = %d, want 2 (one truncated row per file)", stats.BadLines)
	}
	if stats.JunkSkipped == 0 {
		t.Fatal("JunkSkipped must count the out-of-scope CDN chunk and the junk row")
	}
	if stats.JSRequestURLs != 4 {
		t.Fatalf("JSRequestURLs = %d, want 4 (three in-scope .js rows + the out-of-scope CDN row, counted before the scope drop)", stats.JSRequestURLs)
	}
	if stats.BundleURLs != 3 {
		t.Fatalf("BundleURLs = %d, want 3 (rows carrying a bundle_url, incl. the duplicate)", stats.BundleURLs)
	}
}

// TestLoadBrowseJSURLsNoFiles: a run dir with no browse output
// enriches nothing — missing files are empty sources, not errors.
func TestLoadBrowseJSURLsNoFiles(t *testing.T) {
	dir := t.TempDir()
	urls, stats, err := LoadBrowseJSURLs(dir, nil)
	if err != nil {
		t.Fatal(err)
	}
	if len(urls) != 0 {
		t.Fatalf("got %d URLs, want 0", len(urls))
	}
	if stats != (BrowseJSLoadStats{}) {
		t.Fatalf("stats = %+v, want zero", stats)
	}
}

// TestValidBrowseJSURL: the junk filter rejects template
// fragments, concatenations, non-http(s) schemes and empty
// paths, and strips query + fragment from real chunk URLs.
func TestValidBrowseJSURL(t *testing.T) {
	allow := func(host string) bool { return host == "www.hostinger.com" }
	good, ok := validBrowseJSURL("https://www.hostinger.com/_nuxt/AbC123.js?v=1#frag", allow)
	if !ok || good != "https://www.hostinger.com/_nuxt/AbC123.js" {
		t.Fatalf("got %q %v, want canonical .js URL", good, ok)
	}
	// A no-suffix bundle URL is valid: /cake/ is JS live.
	if _, ok := validBrowseJSURL("https://www.hostinger.com/cake/RfByupJaAQZj_de-yhHF5bsb26mTF1GxmMXlOszlicCUMnb_xrT0", allow); !ok {
		t.Fatal("no-suffix /cake/ bundle URL must validate")
	}
	for _, raw := range []string{
		"https://'+e+'/",
		"https://www.hostinger.com/${chunk}.js",
		"https://www.hostinger.com/_nuxt/a+b.js",
		"javascript:alert(1)",
		"data:text/javascript,alert(1)",
		"https://www.hostinger.com/",
		"https://evil.test/x.js",
		"",
		"not a url",
	} {
		if got, ok := validBrowseJSURL(raw, allow); ok {
			t.Fatalf("raw %q must be rejected, got %q", raw, got)
		}
	}
}
