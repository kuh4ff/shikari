package browser

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// TestCrawlRequestCap is the gap-6 regression test (fix-all
// 2026-12-03): r7's requests.jsonl grew ~1 MB per 2 minutes
// with no bound. With MaxRequests=5 and 8 events, exactly 5
// rows are recorded and the result is Capped.
func TestCrawlRequestCap(t *testing.T) {
	m := NewMockDriver()
	w, dir := testWriter(t, "r6cap1")
	c := NewCrawler(m, testScope("example.test"), w, CrawlOptions{
		Bases:       []string{"https://example.test/"},
		Depth:       0,
		MaxRequests: 5,
	})
	for i := 1; i <= 8; i++ {
		m.EmitNetwork(NetworkEvent{
			CDPRequestID: string(rune('0' + i)), Method: "GET",
			URL:          "https://example.test/p" + string(rune('0'+i)),
			ResourceType: "document", IsNavigation: i == 1,
		})
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	res, err := c.Crawl(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if res.Requests != 5 {
		t.Fatalf("requests = %d, want 5 (the cap)", res.Requests)
	}
	if !res.Capped {
		t.Fatalf("want Capped=true, got %+v", res)
	}
	data, err := os.ReadFile(filepath.Join(dir, "requests.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if lines := strings.Split(strings.TrimSpace(string(data)), "\n"); len(lines) != 5 {
		t.Fatalf("requests.jsonl has %d lines, want 5", len(lines))
	}
	sum := w.Snapshot()
	if !sum.Capped {
		t.Fatal("want the writer summary capped too")
	}
}

// TestCrawlPageCap: with MaxPages=2 and 3 bases, only 2 pages
// are navigated and the result is Capped.
func TestCrawlPageCap(t *testing.T) {
	m := NewMockDriver()
	w, _ := testWriter(t, "r6cap2")
	c := NewCrawler(m, testScope("example.test"), w, CrawlOptions{
		Bases: []string{
			"https://example.test/a",
			"https://example.test/b",
			"https://example.test/c",
		},
		Depth:    0,
		Approved: false,
		MaxPages: 2,
	})
	for i, p := range []string{"/a", "/b", "/c"} {
		m.EmitNetwork(NetworkEvent{
			CDPRequestID: string(rune('1' + i)), Method: "GET",
			URL:          "https://example.test" + p,
			ResourceType: "document", IsNavigation: true,
		})
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	res, err := c.Crawl(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if res.Navigated != 2 {
		t.Fatalf("navigated = %d, want 2 (the cap)", res.Navigated)
	}
	if len(m.Navigated()) != 2 {
		t.Fatalf("driver navigated %v, want exactly 2 pages", m.Navigated())
	}
	if !res.Capped {
		t.Fatalf("want Capped=true, got %+v", res)
	}
}

// TestCrawlCapDefaults: zero caps mean the defaults (5000
// requests, 100 pages) — a small crawl is never capped.
func TestCrawlCapDefaults(t *testing.T) {
	m := NewMockDriver()
	w, _ := testWriter(t, "r6cap3")
	c := NewCrawler(m, testScope("example.test"), w, CrawlOptions{
		Bases: []string{"https://example.test/"},
		Depth: 0,
	})
	m.EmitNetwork(NetworkEvent{
		CDPRequestID: "1", Method: "GET", URL: "https://example.test/",
		ResourceType: "document", IsNavigation: true,
	})
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	res, err := c.Crawl(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if res.Capped {
		t.Fatalf("want Capped=false for a small crawl with default caps, got %+v", res)
	}
	if res.Requests != 1 {
		t.Fatalf("requests = %d, want 1", res.Requests)
	}
}
