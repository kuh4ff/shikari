package traversalenc

import "testing"

// Batch12: probe replaces the param, never duplicates it.
func TestBatch12ProbeURLReplaces(t *testing.T) {
	got := probeURL("https://x.test/f?q=orig&keep=1", "q", "%2e%2e%2frobots.txt")
	want := "https://x.test/f?keep=1&q=%2e%2e%2frobots.txt"
	if got != want {
		t.Fatalf("got %q want %q", got, want)
	}
}
