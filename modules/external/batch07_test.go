package external

import (
	"strings"
	"testing"
)

// Batch07: asnmap/cdncheck argv pins.
func TestBatch07Argv(t *testing.T) {
	d := strings.Join(asnmapArgv("asnmap", "example.com"), " ")
	if !strings.Contains(d, "-d example.com") || !strings.Contains(d, "-duc") || !strings.Contains(d, "-t 2") {
		t.Fatalf("asnmap domain argv %q", d)
	}
	ip := strings.Join(asnmapArgv("asnmap", "192.0.2.1"), " ")
	if !strings.Contains(ip, "-i 192.0.2.1") {
		t.Fatalf("asnmap IP argv %q want -i", ip)
	}
	c := strings.Join(CDNCheckArgv("cdncheck", "hosts.txt"), " ")
	for _, w := range []string{"-i hosts.txt", "-jsonl", "-t 2", "-duc", "-retry 1"} {
		if !strings.Contains(c, w) {
			t.Fatalf("cdncheck argv %q missing %q", c, w)
		}
	}
}
