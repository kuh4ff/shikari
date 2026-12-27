package main

// NEXT27 merge regression: frontend hunt-anyway Yes must
// thread --allow-unreachable into discover argv (backend
// fail-fast lane), and a reachable/No verdict must not.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"shikari/tui"
)

func TestNext27MergeHuntAnywayThreadsAllowUnreachable(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "config"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config", "scope.yaml"),
		[]byte("target: unreachable.invalid\nin_scope:\n  - unreachable.invalid\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	oldProbe, oldConfirm, oldAllow := reachabilityProbe, reachabilityConfirm, sessionAllowUnreachable
	t.Cleanup(func() {
		reachabilityProbe, reachabilityConfirm, sessionAllowUnreachable = oldProbe, oldConfirm, oldAllow
	})
	hasFlag := func() bool {
		return strings.Contains(strings.Join(discoverArgsFor("unreachable.invalid", false, false, false), " "), "--allow-unreachable")
	}

	// Unreachable + explicit Yes: flag threaded.
	reachabilityProbe = func(host, seed string) tui.Reachability {
		return tui.Reachability{Host: host, Reason: "dns", Detail: "DNS lookup failed"}
	}
	reachabilityConfirm = func(r tui.Reachability) (bool, error) { return true, nil }
	proceed, err := reachabilityGate(dir, "unreachable.invalid", true)
	if err != nil || !proceed {
		t.Fatalf("yes proceed=%v err=%v", proceed, err)
	}
	if !sessionAllowUnreachable || !hasFlag() {
		t.Fatal("hunt-anyway Yes did not thread --allow-unreachable into discover argv")
	}

	// Unreachable + No: no flag, no proceed.
	reachabilityConfirm = func(r tui.Reachability) (bool, error) { return false, nil }
	proceed, err = reachabilityGate(dir, "unreachable.invalid", true)
	if err != nil || proceed {
		t.Fatalf("no proceed=%v err=%v", proceed, err)
	}
	if sessionAllowUnreachable || hasFlag() {
		t.Fatal("No verdict leaked --allow-unreachable")
	}

	// Reachable: flag reset even after a previous Yes.
	reachabilityProbe = func(host, seed string) tui.Reachability {
		return tui.Reachability{Host: host, Reachable: true, Status: 403}
	}
	proceed, err = reachabilityGate(dir, "example.com", true)
	if err != nil || !proceed {
		t.Fatalf("reachable proceed=%v err=%v", proceed, err)
	}
	if sessionAllowUnreachable || hasFlag() {
		t.Fatal("reachable verdict kept stale --allow-unreachable")
	}

	// Scripted unreachable: proceed-with-warning threads flag.
	reachabilityProbe = func(host, seed string) tui.Reachability {
		return tui.Reachability{Host: host, Reason: "dns", Detail: "DNS lookup failed"}
	}
	proceed, err = reachabilityGate(dir, "unreachable.invalid", false)
	if err != nil || !proceed {
		t.Fatalf("scripted proceed=%v err=%v", proceed, err)
	}
	if !sessionAllowUnreachable || !hasFlag() {
		t.Fatal("scripted proceed did not thread --allow-unreachable")
	}
}

func TestNext27MergeHuntOfflineOnly(t *testing.T) {
	if !huntOfflineOnly([]string{"burp-otp"}) {
		t.Fatal("burp-otp only must be offline-only")
	}
	if huntOfflineOnly([]string{"burp-otp", "a01"}) {
		t.Fatal("any live module must keep fail-fast")
	}
	if huntOfflineOnly(nil) {
		t.Fatal("empty selection is not offline-only")
	}
}
