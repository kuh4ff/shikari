package discovery

import (
	"context"
	"fmt"
	"testing"
	"time"

	"shikari/core"
)

// next3: enrichment crawl bounds (0.150 cariddi stall 181s,
// gospider extension to 180s) and cap-bound endpoints.
func TestNext3CrawlBounds(t *testing.T) {
	if cariddiTimeoutSec != 90 || gospiderTimeoutSec != 120 {
		t.Errorf("cariddi=%d gospider=%d want 90/120", cariddiTimeoutSec, gospiderTimeoutSec)
	}
	if maxCrawlAdded != 400 {
		t.Errorf("maxCrawlAdded=%d want 400", maxCrawlAdded)
	}
}

// next3: merge merges route/api before static, so the cap
// truncates assets, never the hunt surface.
func TestNext3MergeRouteFirst(t *testing.T) {
	s := &core.Scope{Target: "example.com", InScope: []string{"*.example.com"}, RateLimitPerSec: 5}
	inv := &Inventory{Target: "example.com"}
	var raw []string
	for i := 0; i < maxCrawlAdded+50; i++ {
		raw = append(raw, fmt.Sprintf("https://example.com/assets/chunk-%d.js", i))
	}
	raw = append(raw, "https://example.com/api/users", "https://example.com/dashboard")
	added := mergeCrawlURLs(s, inv, "gospider", raw)
	if added != maxCrawlAdded {
		t.Fatalf("added=%d want cap %d", added, maxCrawlAdded)
	}
	found := map[string]bool{}
	for _, ep := range inv.Endpoints {
		found[ep.Path] = true
	}
	if !found["/api/users"] || !found["/dashboard"] {
		t.Errorf("route/api rows starved behind static cap: %v", found["/api/users"])
	}
}

// next3: hard cap = soft kills a progressing tool at soft
// (no 1.5x extension for enrichment crawlers).
func TestNext3HardCapNoExtension(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var bytes int64
	start := time.Now()
	stop := watchToolArgvHard(ctx, cancel, "gospider", nil,
		300*time.Millisecond, 300*time.Millisecond,
		func() toolActivity { bytes += 100; return toolActivity{Bytes: bytes, CPUMillis: -1} })
	select {
	case <-ctx.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("hard-capped progressing tool not killed")
	}
	elapsed := time.Since(start)
	if elapsed > 420*time.Millisecond {
		t.Errorf("kill at %s, want ~soft 300ms not 1.5x", elapsed)
	}
	if v := stop(); v.Reason == "" {
		t.Errorf("verdict reason empty, want named kill")
	}
}
