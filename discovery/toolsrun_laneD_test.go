package discovery

import (
	"strings"
	"testing"
)

// Tools-run lane D: http+https default bases for one host crawl
// once (https); explicit ports stay distinct.
func TestCanonicalCrawlBasesLaneD(t *testing.T) {
	got := CanonicalCrawlBases([]string{
		"http://example.com", "https://example.com",
		"http://example.com:8080", "https://example.com:8443",
		"https://example.com", "http://other.example.com",
	})
	want := "https://example.com,http://example.com:8080,https://example.com:8443,http://other.example.com"
	if strings.Join(got, ",") != want {
		t.Fatalf("got %v want %s", got, want)
	}
	// http-only host is kept (no https twin to prefer).
	if got := CanonicalCrawlBases([]string{"http://only.example.com"}); len(got) != 1 {
		t.Fatalf("http-only dropped: %v", got)
	}
}
