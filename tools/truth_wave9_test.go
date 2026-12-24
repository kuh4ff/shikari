package tools

import (
	"runtime"
	"testing"
)

func TestWave9Phase4ManifestTruthAudit(t *testing.T) {
	foreignPath := "/home/hatch/workspace/shikari/bin/subfinder"
	localPath := "/usr/local/bin/httpx"
	if runtime.GOOS != "windows" {
		foreignPath = `D:\tools\shikari\bin\subfinder.exe`
		localPath = "/usr/local/bin/httpx"
	} else {
		localPath = `D:\tools\shikari\bin\httpx.exe`
	}
	m := &Manifest{Version: 1, Tools: []ManifestEntry{
		{Name: "subfinder", Path: foreignPath},
		{Name: "httpx", Path: localPath},
		{Name: "not-a-catalog-tool", Path: localPath},
	}}
	truth := AuditManifestTruth(m)
	if truth.Total != 3 || len(truth.ForeignPaths) != 1 || truth.ForeignPaths[0] != "subfinder" {
		t.Fatalf("truth %+v want 1 foreign subfinder", truth)
	}
	if len(truth.UnknownTools) != 1 {
		t.Fatalf("unknown %v want 1", truth.UnknownTools)
	}
	if !truth.CwdIndependent {
		t.Fatal("resolution order must be cwd-independent")
	}
	// nmap is in the catalog census (audit: native-present but uncounted)
	if _, ok, err := ContractByName("nmap"); err != nil || !ok {
		t.Fatalf("nmap contract ok=%v err=%v", ok, err)
	}
	// adb justification is offline/mobile, not infrastructure
	adb, ok, _ := ContractByName("adb")
	if ok && adb.FeedsHunt {
		t.Fatal("adb must be manual-only")
	}
}
