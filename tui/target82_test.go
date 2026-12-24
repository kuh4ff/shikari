package tui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestSetScopeTarget (P0, plan/82): rewriting target: leaves
// every other line untouched.
func TestSetScopeTarget(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "config/scope.yaml", "target: kuashal.tech\nin_scope:\n  - kuashal.tech\n  - www.kuashal.tech\nrate_limit: 5\n")
	path := filepath.Join(dir, "config", "scope.yaml")
	if err := SetScopeTarget(path, "hpanel.hostinger.com"); err != nil {
		t.Fatalf("SetScopeTarget: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "target: hpanel.hostinger.com\n") {
		t.Fatalf("target line must be rewritten:\n%s", data)
	}
	for _, want := range []string{"  - kuashal.tech\n", "  - www.kuashal.tech\n", "rate_limit: 5\n"} {
		if !strings.Contains(string(data), want) {
			t.Fatalf("other lines must be untouched, missing %q:\n%s", want, data)
		}
	}
	if strings.Contains(string(data), "target: kuashal.tech") {
		t.Fatalf("old target must be gone:\n%s", data)
	}
	// No target: line is an error, never a silent append.
	dir2 := t.TempDir()
	writeFile(t, dir2, "config/scope.yaml", "in_scope:\n  - example.test\n")
	if err := SetScopeTarget(filepath.Join(dir2, "config", "scope.yaml"), "example.test"); err == nil {
		t.Fatal("SetScopeTarget without a target: line must fail")
	}
}

// TestAddTargetToScopeSetsTarget (P0 regression, plan/82): the
// live bug — scope target kuashal.tech, user types
// https://hpanel.hostinger.com and confirms. The resulting
// scope.yaml must have target: hpanel.hostinger.com AND the host
// in in_scope.
func TestAddTargetToScopeSetsTarget(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "config/scope.yaml", "target: kuashal.tech\nin_scope:\n  - kuashal.tech\n  - www.kuashal.tech\n")
	added, already, err := AddTargetToScope(dir, "https://hpanel.hostinger.com")
	if err != nil || !added || already {
		t.Fatalf("AddTargetToScope must add hpanel.hostinger.com: added=%v already=%v err=%v", added, already, err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "config", "scope.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "target: hpanel.hostinger.com\n") {
		t.Fatalf("scope.yaml target must be hpanel.hostinger.com:\n%s", data)
	}
	if !strings.Contains(string(data), "  - hpanel.hostinger.com\n") {
		t.Fatalf("scope.yaml in_scope must list hpanel.hostinger.com:\n%s", data)
	}
}

// TestAddTargetToScopeExistingHostSetsTarget: picking an
// in-scope host that is not yet the target still makes it the
// target (one confirmed action = the session's target changes).
func TestAddTargetToScopeExistingHostSetsTarget(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "config/scope.yaml", "target: kuashal.tech\nin_scope:\n  - kuashal.tech\n  - hpanel.hostinger.com\n")
	added, already, err := AddTargetToScope(dir, "hpanel.hostinger.com")
	if err != nil || added || !already {
		t.Fatalf("already-in-scope host must report already: added=%v already=%v err=%v", added, already, err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "config", "scope.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "target: hpanel.hostinger.com\n") {
		t.Fatalf("scope.yaml target must switch to the picked host:\n%s", data)
	}
}

// TestLoadSummaryPrefersScopeTarget (P0, plan/82): the live
// screen title comes from scope.yaml's target — the host the
// user confirmed — even when a stale inventory names another host.
func TestLoadSummaryPrefersScopeTarget(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, dir, "inventory.json", `{"target":"kuashal.tech","endpoints":[{"subdomain":"kuashal.tech","method":"GET","path":"/","url":"https://kuashal.tech/","auth_required":false,"source":"test","first_seen":"","protocol":"rest"}]}`)
	writeFile(t, dir, "config/scope.yaml", "target: hpanel.hostinger.com\nin_scope:\n  - hpanel.hostinger.com\n")
	s := LoadSummary(dir)
	if s.Target != "hpanel.hostinger.com" {
		t.Fatalf("summary target must be the scope target, got %q", s.Target)
	}
	m := NewLiveModel(dir, nil)
	if !strings.Contains(m.View().Content, "SHIKARI — target: hpanel.hostinger.com") {
		t.Fatalf("live title must show the scope target:\n%s", m.View().Content)
	}
}
