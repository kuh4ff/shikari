package phasebudget

import (
	"strings"
	"testing"
	"time"
)

// P5 (Lane H1): crawl timeouts must not starve the JS-extract
// lane. 0.143 real run: katana 91s + gospider 270s timeout +
// cariddi 270s timeout ate the single 8m essential window and
// subjs/getJS/urlfinder/sourcemapper/page-fetch/waybackurls/gau
// were deferred not-scheduled. Each essential lane (crawl,
// JS-extract, fingerprint) gets its own window clock.
func TestJSExtractLaneNotStarvedByCrawlLaneH1(t *testing.T) {
	b := New("discover", time.Hour, time.Hour)
	b.EssentialCap = 60 * time.Millisecond
	// Crawl lane starts and eats its whole window (timeouts).
	for _, item := range []string{"katana", "gospider", "hakrawler"} {
		if !b.Allow(item) {
			t.Fatalf("crawl %s must run inside crawl window", item)
		}
	}
	time.Sleep(80 * time.Millisecond) // crawl window blown
	if b.Allow("cariddi") {
		t.Fatal("crawl item past crawl window must defer")
	}
	if r := b.SkipReasonFor("cariddi"); !strings.Contains(r, "budget-exhausted:discover/essential") {
		t.Fatalf("cariddi reason=%q want essential crawl-window reason", r)
	}
	// JS-extract lane has its OWN window: first JS items run
	// even though crawl blew its window.
	for _, item := range []string{"subjs", "getJS", "urlfinder", "page-fetch",
		"sourcemapper", "uro", "gau", "waybackurls", "deep-js", "deep-pages"} {
		if !b.Allow(item) {
			t.Fatalf("JS-extract %s starved by crawl window, reason=%q", item, b.SkipReasonFor(item))
		}
	}
	// JS lane is still bounded by its own window.
	time.Sleep(80 * time.Millisecond)
	// (all JS items already allowed once; a repeat check past
	// the JS window must defer with the JS-window reason)
	if b.Allow("subjs") {
		t.Fatal("JS item past JS window must defer")
	}
	if r := b.SkipReasonFor("subjs"); !strings.Contains(r, "essential-js") {
		t.Fatalf("subjs reason=%q want essential-js window reason", r)
	}
}
