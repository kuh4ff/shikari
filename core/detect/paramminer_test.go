package detect

import (
	"net/http"
	"strings"
	"testing"
)

func TestHiddenParamWordlistFixed(t *testing.T) {
	list := HiddenParamWordlist
	if len(list) < 40 {
		t.Fatalf("hidden-param wordlist has %d entries, want >= 40", len(list))
	}
	for _, want := range []string{"debug", "admin", "token", "redirect", "page", "price", "file"} {
		found := false
		for _, w := range list {
			if w == want {
				found = true
			}
		}
		if !found {
			t.Errorf("wordlist missing %q", want)
		}
	}
	// The wordlist is fixed in code: two reads return the same list.
	again := HiddenParamWordlist
	if len(again) != len(list) {
		t.Fatalf("wordlist changed between calls (%d vs %d) — it must be fixed", len(list), len(again))
	}
}

func TestHiddenHeaderList(t *testing.T) {
	list := HiddenHeaderList
	if len(list) < 5 {
		t.Fatalf("hidden-header list has %d entries, want >= 5", len(list))
	}
	for _, want := range []string{"X-Original-URL", "X-Forwarded-For", "X-HTTP-Method-Override"} {
		found := false
		for _, h := range list {
			if h == want {
				found = true
			}
		}
		if !found {
			t.Errorf("header list missing %q", want)
		}
	}
}

// readingFixture is a server that reads the `debug` parameter:
// with debug=1 it returns the admin panel; without it, the
// normal page. Any other hidden param is ignored.
func readingFixture() http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("debug") == "1" {
			w.Write([]byte("admin panel: debug mode enabled"))
			return
		}
		w.Write([]byte("normal page"))
	}
}

func TestHiddenParamDebugLead(t *testing.T) {
	base := res(200, "normal page", nil)
	mutant := res(200, "admin panel: debug mode enabled", nil)
	lead, reason := EvaluateHiddenParam(base, mutant)
	if !lead {
		t.Fatalf("debug on the reading fixture: lead=false, want true (%s)", reason)
	}
}

func TestHiddenParamIgnoringFixtureNone(t *testing.T) {
	// The fixture ignores every hidden param: baseline and
	// mutant are identical, so no lead.
	base := res(200, "normal page", nil)
	mutant := res(200, "normal page", nil)
	lead, reason := EvaluateHiddenParam(base, mutant)
	if lead {
		t.Fatalf("ignoring fixture: lead=true, want false (%s)", reason)
	}
	// A nil leg is never a lead.
	if lead, _ := EvaluateHiddenParam(nil, mutant); lead {
		t.Fatal("nil baseline must not be a lead")
	}
}

func TestCacheBusterPresentAndRandom(t *testing.T) {
	u := "http://127.0.0.1/search?q=x"
	busted := WithCacheBuster(u)
	if !strings.Contains(busted, "cb=") {
		t.Fatalf("WithCacheBuster(%q) = %q, want a cb= parameter", u, busted)
	}
	if WithCacheBuster(u) == busted {
		t.Fatal("two cache-busters must differ (random)")
	}
	// An existing cb= is preserved, not doubled.
	again := WithCacheBuster(busted)
	if strings.Count(again, "cb=") != 1 {
		t.Fatalf("WithCacheBuster on an already-busted URL doubled cb=: %q", again)
	}
}

func TestCachePoisonReflectionWithoutPersistenceNotPoisoning(t *testing.T) {
	payload := "SHIKARI7X7"
	base := res(200, "normal page", nil)
	// Reflected, but no HIT headers and the clean follow-up
	// does not serve it: reflection, not poisoning.
	poisoned := res(200, "page with SHIKARI7X7 reflected", http.Header{"X-Cache": {"MISS"}})
	clean := res(200, "normal page", nil)
	if ok, reason := EvaluateCachePoison(base, poisoned, clean, payload); ok {
		t.Fatalf("reflection without persistence: poisoned=true, want false (%s)", reason)
	}
	// Reflected WITH HIT headers but the clean follow-up does
	// not serve it: still not poisoning.
	poisoned2 := res(200, "page with SHIKARI7X7 reflected", http.Header{"X-Cache": {"HIT"}})
	if ok, reason := EvaluateCachePoison(base, poisoned2, clean, payload); ok {
		t.Fatalf("HIT without persistence: poisoned=true, want false (%s)", reason)
	}
}

func TestCachePoisonConfirmed(t *testing.T) {
	payload := "SHIKARI7X7"
	base := res(200, "normal page", nil)
	poisoned := res(200, "page with SHIKARI7X7 reflected", http.Header{"X-Cache": {"HIT"}})
	clean := res(200, "page with SHIKARI7X7 served from cache", http.Header{"X-Cache": {"HIT"}})
	ok, reason := EvaluateCachePoison(base, poisoned, clean, payload)
	if !ok {
		t.Fatalf("full poison chain: poisoned=false, want true (%s)", reason)
	}
	// Baseline already containing the payload: not poisoning.
	base2 := res(200, "page with SHIKARI7X7 already there", nil)
	if ok, _ := EvaluateCachePoison(base2, poisoned, clean, payload); ok {
		t.Fatal("payload already in the baseline must not count as poisoning")
	}
}

func TestIsCacheHit(t *testing.T) {
	// Headers are built with Set so the keys are canonical —
	// the same form a live Go server produces (a literal map
	// key "CF-Cache-Status" is NOT canonical and Get misses it).
	hdr := func(pairs ...string) http.Header {
		h := http.Header{}
		for i := 0; i+1 < len(pairs); i += 2 {
			h.Set(pairs[i], pairs[i+1])
		}
		return h
	}
	if !IsCacheHit(hdr("X-Cache", "HIT")) {
		t.Fatal("X-Cache: HIT must count")
	}
	if !IsCacheHit(hdr("CF-Cache-Status", "HIT")) {
		t.Fatal("CF-Cache-Status: HIT must count")
	}
	if !IsCacheHit(hdr("Age", "42")) {
		t.Fatal("Age > 0 must count")
	}
	if IsCacheHit(hdr("X-Cache", "MISS")) {
		t.Fatal("X-Cache: MISS must not count")
	}
	if IsCacheHit(hdr("Age", "0")) {
		t.Fatal("Age: 0 must not count")
	}
}
