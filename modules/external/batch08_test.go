package external

import (
	"strings"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

func TestBatch08ArgvPins(t *testing.T) {
	if got := strings.Join(TLSXArgs("tlsx", "h.txt"), " "); strings.Contains(got, "-rl") || strings.Contains(got, "-san") {
		t.Fatalf("TLSXArgs must not carry -rl/-san: %s", got)
	}
	if got := strings.Join(WAFMe0wArgs("wafme0w", "https://example.com/", "o.json"), " "); !strings.Contains(got, "--baseline") {
		t.Fatalf("WAFMe0wArgs must be baseline: %s", got)
	}
	if got := strings.Join(ShortScanArgs("shortscan", "https://example.com/"), " "); !strings.Contains(got, "--concurrency 2") || !strings.Contains(got, "--isvuln") {
		t.Fatalf("ShortScanArgs: %s", got)
	}
	if got := strings.Join(WPProbeArgs("wpprobe", "r.txt", "o.json"), " "); !strings.Contains(got, "--rate-limit 5") || !strings.Contains(got, "-f r.txt") {
		t.Fatalf("WPProbeArgs: %s", got)
	}
	if got := strings.Join(FaviReconArgs("favirecon", "https://example.com"), " "); !strings.Contains(got, "-rl 5") {
		t.Fatalf("FaviReconArgs: %s", got)
	}
	if got := strings.Join(CDNStripArgs("cdnstrip", "o.txt"), " "); !strings.Contains(got, "-c 2") {
		t.Fatalf("CDNStripArgs: %s", got)
	}
}

func TestBatch08ShortScanIISGate(t *testing.T) {
	s := &core.Scope{Target: "example.com", InScope: []string{"example.com"}}
	st := RunShortScan(discovery.Inventory{}, s, []string{"https://example.com"}, t.TempDir(), nil)
	if st.Ran || !strings.Contains(st.Note, "IIS") {
		t.Fatalf("shortscan without IIS signal must skip: %+v", st)
	}
}

func TestBatch08FaviHashCapture(t *testing.T) {
	if h := faviReconHash("[ERR] [1362974262] [http://x/favicon.ico] hash not found"); h != "1362974262" {
		t.Fatalf("hash = %q", h)
	}
}
