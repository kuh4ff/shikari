package external

// M7 test (follow-up, 2026-12-04): msfTargetHosts' inventory
// fallback is a WARNING, not a skip. Before the fix the fallback
// returned its detail in warns; both msf runners seed their skips
// list from warns, so a completed msfconsole run that found
// nothing (Ran:true, 0 candidates, 3 KB of output) recorded
// strategy outcome "skipped" instead of "empty" (mapOutcome:
// 0 candidates + non-empty skips). The fix returns the detail in
// the note and leaves warns empty.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

func TestMSFTargetHostsFallbackWarnsEmpty(t *testing.T) {
	runDir := t.TempDir() // no discovery/ports.json -> fallback path
	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}}
	inv := discovery.Inventory{Target: "127.0.0.1"}
	inv.Endpoints = append(inv.Endpoints, discovery.Endpoint{Subdomain: "127.0.0.1", Method: "GET", Path: "/x", URL: "http://127.0.0.1/x"})
	hosts, note, warns := msfTargetHosts(scope, inv, runDir, map[int]bool{80: true, 443: true})
	if len(hosts) != 1 {
		t.Fatalf("want 1 fallback host (inventory web port 80), got %+v (note %q, warns %v)", hosts, note, warns)
	}
	if hosts[0].Host != "127.0.0.1" || hosts[0].Port != 80 {
		t.Fatalf("want fallback host 127.0.0.1:80, got %+v", hosts[0])
	}
	if !strings.Contains(note, "fallback") {
		t.Fatalf("fallback must still be labelled in the note, got %q", note)
	}
	if len(warns) != 0 {
		t.Fatalf("fallback must return no warns (a warning is not a skip reason), got %v", warns)
	}
}

func TestMSFTargetHostsPortsJSONWarnsEmpty(t *testing.T) {
	// Control: the ports.json path never warned either — the
	// contract is warns == skip reasons only, on both paths.
	// (This test writes a real ports.json; the fallback test
	// above is the one that exercises the no-ports.json path.)
	runDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(runDir, "discovery"), 0o755); err != nil {
		t.Fatalf("mkdir discovery: %v", err)
	}
	doc := `{"target":"127.0.0.1","ports":[{"host":"127.0.0.1","port":8080}],"scanned":true}`
	if err := os.WriteFile(filepath.Join(runDir, "discovery", "ports.json"), []byte(doc), 0o644); err != nil {
		t.Fatalf("write ports.json: %v", err)
	}
	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}}
	inv := discovery.Inventory{Target: "127.0.0.1"}
	inv.Endpoints = append(inv.Endpoints, discovery.Endpoint{Subdomain: "127.0.0.1", Method: "GET", Path: "/x", URL: "http://127.0.0.1/x"})
	hosts, note, warns := msfTargetHosts(scope, inv, runDir, map[int]bool{8080: true})
	if len(hosts) != 1 || hosts[0].Host != "127.0.0.1" || hosts[0].Port != 8080 {
		t.Fatalf("want ports.json host 127.0.0.1:8080, got %+v (note %q)", hosts, note)
	}
	if strings.Contains(note, "fallback") {
		t.Fatalf("ports.json path must not be labelled fallback, got %q", note)
	}
	if len(warns) != 0 {
		t.Fatalf("want no warns, got %v (note %q, hosts %+v)", warns, note, hosts)
	}
}
