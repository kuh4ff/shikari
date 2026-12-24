package discovery

import (
	"testing"
	"time"
)

// Lane D silent-argv exemption integrated with Lane B: an
// unknown silent-until-done tool is judged at its soft
// timeout, never stall-killed at soft/2+window; profile
// tools keep the Lane B profile; streaming unknown tools
// keep soft/2.
func TestSilentArgvExemptionLaneD(t *testing.T) {
	soft := 300 * time.Second
	if got := normalDurationForArgv("sometool", []string{"-silent", "-json"}, soft); got != soft {
		t.Fatalf("unknown silent tool normal=%s want soft %s", got, soft)
	}
	if got := normalDurationForArgv("sometool", []string{"-q"}, soft); got != soft {
		t.Fatalf("unknown -q tool normal=%s want soft", got)
	}
	if got := normalDurationForArgv("sometool", []string{"-v"}, soft); got != soft/2 {
		t.Fatalf("unknown streaming tool normal=%s want soft/2", got)
	}
	if got := normalDurationForArgv("naabu", []string{"-silent"}, 120*time.Second); got != 100*time.Second {
		t.Fatalf("naabu profile normal=%s want Lane B 100s", got)
	}
	if !silentByDesign("nmap", nil) || !silentByDesign("x", []string{"--quiet"}) || silentByDesign("x", []string{"-v"}) {
		t.Fatal("silentByDesign classification wrong")
	}
}
