package core

import (
	"os"
	"runtime"
	"testing"
)

// Hunt-next4: nikto -h <host> scan hai, help probe nahi.
func TestHuntNext4ProbeArgvNiktoHost(t *testing.T) {
	scan := []string{"nikto", "-h", "http://127.0.0.1:12787", "-Format", "json", "-o", "n.json"}
	if isProbeArgv(scan) {
		t.Fatal("nikto -h <host> scan ko probe kaha")
	}
	for _, argv := range [][]string{
		{"nikto", "-h"}, {"dalfox", "version"}, {"amass", "-version"},
		{"whatweb", "--help"},
	} {
		if !isProbeArgv(argv) {
			t.Fatalf("%v probe hona chahiye", argv)
		}
	}
	if isProbeArgv([]string{"gitleaks", "dir", "/tmp/version"}) {
		t.Fatal("path me version shabd probe nahi")
	}
}

// Hunt-next4: missing label asal GOOS, hamesha windows nahi.
func TestHuntNext4MissingLabelGOOS(t *testing.T) {
	want := "tool-missing-" + runtime.GOOS
	if got := ClassifySkipReason("binary not found - nuclei not installed"); got != want {
		t.Fatalf("ClassifySkipReason = %q, want %q", got, want)
	}
}

// Hunt-next4: relative output file capture-dir se ginna.
func TestHuntNext4ArgvOutputFileBytesRelative(t *testing.T) {
	dir := t.TempDir()
	if err := StartCapture(dir); err != nil {
		t.Fatal(err)
	}
	defer StopCapture()
	if err := os.WriteFile(dir+"/multiflow-whatweb.out", make([]byte, 404), 0o600); err != nil {
		t.Fatal(err)
	}
	argv := []string{"whatweb", "-a", "1", "--log-json=multiflow-whatweb.out", "http://127.0.0.1:12789"}
	if got := argvOutputFileBytes(argv); got != 404 {
		t.Fatalf("argvOutputFileBytes=%d, want 404", got)
	}
}
