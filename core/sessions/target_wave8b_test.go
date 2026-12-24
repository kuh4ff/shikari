package sessions

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func synth(role, target, val string) Session {
	return Session{Role: role, Target: target, Cookies: []Cookie{{Name: "session", Value: val, Path: "/"}}}
}

// Wave8-B bug 1: test-a for target2 must not overwrite target1.
func TestWave8BPerTargetIsolation(t *testing.T) {
	p := filepath.Join(t.TempDir(), "config", "sessions.json")
	st := NewStore(p)
	for _, s := range []Session{
		synth("test-a", "lab-one.example", "synthetic-one-a"),
		synth("test-b", "lab-one.example", "synthetic-one-b"),
		synth("test-a", "lab-two.example", "synthetic-two-a"),
		synth("test-b", "lab-two.example", "synthetic-two-b"),
	} {
		if err := st.Add(s); err != nil {
			t.Fatal(err)
		}
	}
	// Restart: fresh store object, same file.
	all, err := NewStore(p).Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 4 {
		t.Fatalf("stored %d sessions, want 4 (2 targets x test-a/test-b)", len(all))
	}
	for target, want := range map[string]int{"lab-one.example": 2, "lab-two.example": 2} {
		got := ForTarget(all, target)
		if len(got) != want || got[0].Role != "test-a" || got[1].Role != "test-b" {
			t.Fatalf("ForTarget(%s) = %+v", target, got)
		}
		if DistinctPairCount(all, target) != 2 {
			t.Fatalf("DistinctPairCount(%s) != 2", target)
		}
	}
	a1, _ := FindForTarget(all, "lab-one.example", "test-a")
	a2, _ := FindForTarget(all, "lab-two.example", "test-a")
	if SameAccount(a1, a2) {
		t.Fatal("target switch overwrote test-a")
	}
	// Re-adding same (target, role) replaces only that entry.
	if err := st.Add(synth("test-a", "lab-one.example", "synthetic-one-a2")); err != nil {
		t.Fatal(err)
	}
	all, _ = st.Load()
	if len(all) != 4 {
		t.Fatalf("after replace stored %d, want 4", len(all))
	}
	// RemoveTarget removes only that target's role.
	found, err := st.RemoveTarget("lab-two.example", "test-a")
	if err != nil || !found {
		t.Fatalf("RemoveTarget = %v %v", found, err)
	}
	all, _ = st.Load()
	if len(all) != 3 {
		t.Fatalf("after RemoveTarget stored %d, want 3", len(all))
	}
	if _, ok := FindForTarget(all, "lab-one.example", "test-a"); !ok {
		t.Fatal("lab-one test-a lost by lab-two remove")
	}
}

// Legacy unbound entries stay readable but are never a fallback; a
// file naming test-a for two targets parses (old parser rejected).
func TestWave8BLegacyAndDuplicateRoleFile(t *testing.T) {
	data := []byte(`{"version":1,"sessions":[
		{"role":"test-a","target":"lab-one.example","cookies":[{"name":"session","value":"synthetic-1"}]},
		{"role":"test-a","target":"lab-two.example","cookies":[{"name":"session","value":"synthetic-2"}]},
		{"role":"test-b","cookies":[{"name":"session","value":"synthetic-legacy-b"}]}
	]}`)
	list, err := ParseSessionsFile(data)
	if err != nil {
		t.Fatal(err)
	}
	if len(list) != 3 {
		t.Fatalf("parsed %d, want 3", len(list))
	}
	got := ForTarget(list, "lab-two.example")
	// Bugs lane C: legacy unbound test-b is NOT a fallback.
	if len(got) != 1 || got[0].Target != "lab-two.example" || got[0].Role != "test-a" {
		t.Fatalf("ForTarget lab-two = %+v (want exact test-a only, no legacy fallback)", got)
	}
	if _, err := ParseSessionsFile([]byte(`{"version":1,"sessions":[
		{"role":"test-a","target":"lab-one.example","cookies":[{"name":"s","value":"x"}]},
		{"role":"test-a","target":"lab-one.example","cookies":[{"name":"s","value":"y"}]}]}`)); err == nil {
		t.Fatal("duplicate (target, role) must still be rejected")
	}
}

// Wave8-B bug 2: next role is test-b after test-a even when
// other roles exist; identical cookies are a distinctness FAIL.
func TestWave8BCapturePlanAndDistinct(t *testing.T) {
	list := []Session{synth("test-a", "lab.example", "synthetic-a"), synth("test-c", "lab.example", "synthetic-c")}
	if next := NextMissingRole(list, "lab.example", nil); next != "test-b" {
		t.Fatalf("next = %q, want test-b (count>=2 shortcut hid it)", next)
	}
	same := synth("test-b", "lab.example", "synthetic-a")
	if conflict := DistinctConflict(list, same); conflict != "test-a" {
		t.Fatalf("DistinctConflict = %q, want test-a", conflict)
	}
	if DistinctPairCount(append(list, same), "lab.example") != 2 {
		t.Fatal("identical login under two roles must count once")
	}
	lines := strings.Join(CapturePlanLines(list, "lab.example"), "\n")
	for _, want := range []string{"test-b: MISSING (required)", "next to capture: test-b", "BLOCKED"} {
		if !strings.Contains(lines, want) {
			t.Fatalf("plan missing %q:\n%s", want, lines)
		}
	}
	if strings.Contains(lines, "synthetic-a") {
		t.Fatal("plan leaked a cookie value")
	}
}

// Crash-safety: no temp leftovers, lock released, file parses
// after every add; concurrent adds from two store objects keep
// all entries (lock serialises load-modify-save).
func TestWave8BAtomicAndLockedAdd(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "config", "sessions.json")
	done := make(chan error, 8)
	for i := 0; i < 8; i++ {
		go func(i int) {
			done <- NewStore(p).Add(synth("test-a", "lab"+string(rune('a'+i))+".example", "synthetic-v"))
		}(i)
	}
	for i := 0; i < 8; i++ {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	all, err := NewStore(p).Load()
	if err != nil || len(all) != 8 {
		t.Fatalf("concurrent adds kept %d sessions, err %v; want 8", len(all), err)
	}
	entries, _ := os.ReadDir(filepath.Dir(p))
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), ".shikari-secret-") || strings.HasSuffix(e.Name(), ".lock") {
			t.Fatalf("leftover temp/lock file %s", e.Name())
		}
	}
}
