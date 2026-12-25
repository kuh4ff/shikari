package multiflow

// Master-wave IDOR/AUTH lane: session header rides to every
// scan flow whose builder supports it (optional), and flows
// still build unauthenticated when no session is captured.

import (
	"strings"
	"testing"
)

func TestAuthHeaderOptionalScanFlows(t *testing.T) {
	hdr := "Cookie: session=synthetic"
	cases := []struct {
		flow  string
		attrs map[string]string
		flag  string
	}{
		{"nuclei.tech-shard", map[string]string{"url": "https://lab.example", "template": "/tmp/t", "tags": "wordpress"}, "-H"},
		{"nuclei.exposure-shard", map[string]string{"url": "https://lab.example", "template": "/tmp/t"}, "-H"},
		{"dalfox.reflected-ranked", map[string]string{"url": "https://lab.example/?q=1", "param": "q"}, "-H"},
		{"dalfox.f3-stored-flow", map[string]string{"url": "https://lab.example/c", "data": "body=x"}, "-H"},
		{"ffuf.content-precision", map[string]string{"base_url": "https://lab.example", "wordlist": "/tmp/w"}, "-H"},
		{"arjun.fb1-ranked-get-flow", map[string]string{"url": "https://lab.example", "output_file": "/tmp/o", "wordlist": "/tmp/w", "params": "id,q"}, "--headers"},
		{"arjun.json-body-params", map[string]string{"url": "https://lab.example", "output_file": "/tmp/o"}, "--headers"},
	}
	for _, tc := range cases {
		// Without header: builds, no header flag.
		argv, err := BuildScanArgv(tc.flow, "lab.example", tc.attrs, 5)
		if err != nil {
			t.Fatalf("%s without header must build: %v", tc.flow, err)
		}
		if strings.Contains(strings.Join(argv, " "), hdr) {
			t.Fatalf("%s leaked header without session: %v", tc.flow, argv)
		}
		// With header: flag + value present exactly once.
		attrs := map[string]string{"header": hdr}
		for k, v := range tc.attrs {
			attrs[k] = v
		}
		argv, err = BuildScanArgv(tc.flow, "lab.example", attrs, 5)
		if err != nil {
			t.Fatalf("%s with header must build: %v", tc.flow, err)
		}
		joined := strings.Join(argv, " ")
		if !strings.Contains(joined, tc.flag+" "+hdr) {
			t.Fatalf("%s argv missing %s header: %v", tc.flow, tc.flag, argv)
		}
		if strings.Count(joined, hdr) != 1 {
			t.Fatalf("%s header must appear once: %v", tc.flow, argv)
		}
	}
	// Malformed header is refused, never passed through.
	if _, err := BuildScanArgv("nuclei.tech-shard", "lab.example",
		map[string]string{"url": "https://lab.example", "template": "/tmp/t", "tags": "wordpress",
			"header": "bad header\r\nInjected: x"}, 5); err == nil {
		t.Fatal("malformed header must be refused")
	}
}
