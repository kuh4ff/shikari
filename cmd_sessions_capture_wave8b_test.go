package main

import (
	"bytes"
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"shikari/core/sessions"
)

func synthSess(role, target, val string) sessions.Session {
	return sessions.Session{Role: role, Target: target, Cookies: []sessions.Cookie{{Name: "session", Value: val, Path: "/"}}}
}

func storeAt(dir string) *sessions.Store { return sessions.NewStore(sessions.DefaultPath(dir)) }

// Lab proof: two targets x test-a/test-b persist across target
// switch + restart; seeding resumes the right pair per target.
func TestWave8BTwoTargetsPersistAndResume(t *testing.T) {
	base := t.TempDir()
	vault := storeAt(base)
	for _, s := range []sessions.Session{
		synthSess("test-a", "lab-one.example", "synthetic-one-a"),
		synthSess("test-b", "lab-one.example", "synthetic-one-b"),
		synthSess("test-a", "lab-two.example", "synthetic-two-a"),
		synthSess("test-b", "lab-two.example", "synthetic-two-b"),
	} {
		if err := vault.Add(s); err != nil {
			t.Fatal(err)
		}
	}
	for i, host := range []string{"lab-one.example", "lab-two.example", "lab-one.example"} {
		sessDir := filepath.Join(base, "sessions", fmt.Sprintf("run-%d-%s", i, host))
		lines := seedSessionsForTarget(base, sessDir, host)
		if len(lines) != 2 {
			t.Fatalf("seed %s lines = %v, want 2 resumed", host, lines)
		}
		list, err := storeAt(sessDir).Load()
		if err != nil {
			t.Fatal(err)
		}
		pair := pickBridgeAccounts(list, host)
		if len(pair) != 2 || sessions.SameAccount(pair["test-a"], pair["test-b"]) {
			t.Fatalf("pair for %s = %v", host, pair)
		}
		want := "synthetic-" + map[string]string{"lab-one.example": "one", "lab-two.example": "two"}[host] + "-a"
		if pair["test-a"].Cookies[0].Value != want {
			t.Fatalf("%s test-a = wrong target's session", host)
		}
	}
	// Vault still holds all 4 after switches (nothing overwritten).
	all, _ := vault.Load()
	if len(all) != 4 {
		t.Fatalf("vault holds %d, want 4", len(all))
	}
}

// Capture loop sequence: test-a then test-b mandatory offer,
// then optional test-c/test-admin; same-account FAIL re-asks
// test-b; skip states consequence.
func TestWave8BGuidedCaptureSequence(t *testing.T) {
	dir := t.TempDir()
	host := "lab.example"
	var asked []string
	ask := func(role string, existing *sessions.Session) (string, error) {
		asked = append(asked, role)
		if role == "test-admin" {
			return "skip", nil
		}
		return "capture", nil
	}
	captures := map[string]int{}
	capture := func(role string) error {
		captures[role]++
		val := "synthetic-" + role
		if role == "test-b" && captures[role] == 1 {
			val = "synthetic-test-a" // same account again -> FAIL + re-ask
		}
		return storeAt(dir).Add(synthSess(role, host, val))
	}
	var out bytes.Buffer
	done, err := runGuidedCapture(dir, host, ask, capture, &out)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(done, ",") != "test-a,test-b,test-c" {
		t.Fatalf("done = %v", done)
	}
	// test-b asked twice (FAIL re-ask), order a,b,b,c,admin.
	if strings.Join(asked, ",") != "test-a,test-b,test-b,test-c,test-admin" {
		t.Fatalf("asked = %v", asked)
	}
	for _, want := range []string{"FAIL - identical cookies to test-a", "test-admin: skipped", "narrower"} {
		if !strings.Contains(out.String(), want) {
			t.Fatalf("output missing %q:\n%s", want, out.String())
		}
	}
	list, _ := storeAt(dir).Load()
	if sessions.DistinctPairCount(list, host) != 3 {
		t.Fatalf("distinct = %d, want 3", sessions.DistinctPairCount(list, host))
	}
}

// Existing sessions offer keep/edit; skipping test-b states the
// BLOCKED consequence and still offers test-c.
func TestWave8BKeepEditAndSkip(t *testing.T) {
	dir := t.TempDir()
	host := "lab.example"
	if err := storeAt(dir).Add(synthSess("test-a", host, "synthetic-a")); err != nil {
		t.Fatal(err)
	}
	actions := map[string]string{"test-a": "keep", "test-b": "skip", "test-c": "capture", "test-admin": "skip"}
	var asked []string
	ask := func(role string, existing *sessions.Session) (string, error) {
		asked = append(asked, fmt.Sprintf("%s(existing=%v)", role, existing != nil))
		return actions[role], nil
	}
	capture := func(role string) error {
		return storeAt(dir).Add(synthSess(role, host, "synthetic-"+role))
	}
	var out bytes.Buffer
	done, err := runGuidedCapture(dir, host, ask, capture, &out)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(done, ",") != "test-a,test-c" {
		t.Fatalf("done = %v", done)
	}
	if !strings.Contains(asked[0], "test-a(existing=true)") {
		t.Fatalf("existing test-a not offered keep/edit: %v", asked)
	}
	if !strings.Contains(out.String(), "test-b: skipped - consequence: IDOR/BOLA stays BLOCKED") {
		t.Fatalf("skip consequence missing:\n%s", out.String())
	}
}
