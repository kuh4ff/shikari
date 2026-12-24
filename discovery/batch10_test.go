package discovery

import (
	"strings"
	"testing"
)

// Batch10 P119/P121: page-fetch stdout shape + RateArgs truth.
func TestBatch10PageFetchStdout(t *testing.T) {
	out := []byte("GET http://h/ 200 text/html\nGET http://h/app.js 200 application/javascript\nGET http://evil/x.js 200 application/javascript\nnoise\n")
	urls := parsePageFetchStdout(out)
	if len(urls) != 2 {
		t.Fatalf("urls=%v", urls)
	}
}
func TestBatch10RateArgs(t *testing.T) {
	if got := strings.Join(RateArgs("subjs", 5), " "); got != "-c 2 -t 10" {
		t.Fatalf("subjs %s", got)
	}
	if got := strings.Join(RateArgs("page-fetch", 5), " "); !strings.Contains(got, "-c 1") || !strings.Contains(got, "-d 200") {
		t.Fatalf("page-fetch %s", got)
	}
	if got := strings.Join(RateArgs("bxss", 5), " "); !strings.Contains(got, "-X GET") {
		t.Fatalf("bxss must pin GET: %s", got)
	}
	if got := strings.Join(RateArgs("jaeles", 5), " "); strings.Contains(got, "--no-db") {
		t.Fatalf("jaeles --no-db panics upstream: %s", got)
	}
	if got := strings.Join(RateArgs("afrog", 5), " "); !strings.Contains(got, "-brute-max-requests 0") || !strings.Contains(got, "-doh") {
		t.Fatalf("afrog %s", got)
	}
	if got := strings.Join(RateArgs("nuclei", 5), " "); !strings.Contains(got, "-or") || !strings.Contains(got, "-ept") {
		t.Fatalf("nuclei %s", got)
	}
}
