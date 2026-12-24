package encodingx

import (
	"strings"
	"testing"
)

func TestRemainingBMarkerLocalAndPreserve(t *testing.T) {
	// Unrelated %2F elsewhere in body must not suppress.
	if !detectDoubleEncoded("echo SHIKARI-MARKER/test link=/a%2Fb", "clean") {
		t.Fatal("marker-local guard failed")
	}
	if detectDoubleEncoded("echo SHIKARI-MARKER%2ftest", "clean") {
		t.Fatal("still-encoded marker must not fire")
	}
	u := rawProbeURL("https://x.example/s?a=1&q=old&b=2", "q", doubleEncoded)
	if !strings.Contains(u, "a=1") || !strings.Contains(u, "b=2") || strings.Contains(u, "q=old") {
		t.Fatalf("other params not preserved: %s", u)
	}
}
