package discovery

import (
	"strings"
	"testing"

	"shikari/core"
)

// Batch09: gospider JS line parse, pinned argv, honest funnel,
// RateArgs flag truth (live lab 16 Dec 2026).
func TestBatch09Crawl(t *testing.T) {
	urls, err := ParseCrawlLines([]byte("http://h/\n[url] - [code-200] - http://h/app.js\n[robots] http://h/robots.txt\nnoise\n"))
	if err != nil || len(urls) != 3 {
		t.Fatalf("ParseCrawlLines=%v %v", urls, err)
	}
	args := strings.Join(gospiderArgs("https://api.example.com/"), " ")
	for _, want := range []string{"-c 1", "-m 5", "--whitelist-domain api.example.com"} {
		if !strings.Contains(args, want) {
			t.Fatalf("gospiderArgs missing %s: %s", want, args)
		}
	}
	s := &core.Scope{Target: "example.com", InScope: []string{"example.com", "*.example.com"}}
	f := honestCrawlFunnel(s, []string{"https://example.com"},
		[]string{"https://example.com/a", "https://evil.other.com/b"}, 1)
	if f.InScope != 1 || f.Routed != 1 || f.Orphaned != 1 {
		t.Fatalf("funnel=%+v", f)
	}
	for _, tool := range []string{"gospider", "hakrawler"} {
		if got := strings.Join(RateArgs(tool, 5), " "); strings.Contains(got, "--delay") {
			t.Fatalf("%s RateArgs uses nonexistent --delay: %s", tool, got)
		}
	}
	if got := strings.Join(RateArgs("hakrawler", 5), " "); !strings.Contains(got, "-d 1") {
		t.Fatalf("hakrawler RateArgs must pin depth 1: %s", got)
	}
}
