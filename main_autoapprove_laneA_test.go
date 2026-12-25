package main

// Lane A auto-approve tests (22 Dec 2026): default OFF,
// explicit flag ON covers every gate family, env/scope/config
// can never turn it on, consent store never saves it, audit
// record is written, scope-out stays blocked at the gate.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"shikari/core"
	"shikari/core/noskip"
)

func TestAutoApproveDefaultOffEverywhere(t *testing.T) {
	resetAutoApproveRegistry()
	defer resetAutoApproveRegistry()
	for _, class := range []string{"payloads", "graphql", "race", "msf-exploit", "sqlmap-exploit", "bruteforce", "crack", "zap", "osint"} {
		if approveHas([]string{"--safe"}, class) {
			t.Fatalf("approveHas(%s) must be false without --auto-approve/--approve", class)
		}
	}
	if bareApprove([]string{"--safe"}, "api-write") {
		t.Fatal("bareApprove must be false without --approve/--auto-approve")
	}
	if approveWithConsent([]string{"--safe"}, t.TempDir(), "graphql") {
		t.Fatal("approveWithConsent must be false without flag/consent")
	}
	if got := flowRoutingApprovals([]string{"--safe"}); len(got) != 0 {
		t.Fatalf("flowRoutingApprovals must be empty by default, got %v", got)
	}
	if autoApprovedCount() != 0 {
		t.Fatal("no audit records may be made while auto-approve is off")
	}
}

func TestAutoApproveOnCoversEveryGateFamily(t *testing.T) {
	resetAutoApproveRegistry()
	defer resetAutoApproveRegistry()
	args := []string{"--safe", "--auto-approve"}
	for _, class := range autoApproveGateClasses {
		if !approveHas(args, class) {
			t.Fatalf("approveHas(%s) must be true under --auto-approve", class)
		}
	}
	// A future/unknown class is covered by construction.
	if !approveHas(args, "some-future-gate") {
		t.Fatal("approveHas must cover any gate class under --auto-approve")
	}
	if !approveWithConsent(args, t.TempDir(), "race") {
		t.Fatal("approveWithConsent must be true under --auto-approve")
	}
	if !bareApprove(args, "flow-write") {
		t.Fatal("bareApprove must be true under --auto-approve")
	}
	flow := flowRoutingApprovals(args)
	for _, class := range []string{"payloads", "replay", "bruteforce", "exploit", "portscan", "dns", "offline-crack", "network-enum", "mail-send", "offline", "secret-validation", "verify-secret", "cloud-write", "credential", "extract"} {
		if !flow[class] {
			t.Fatalf("flowRoutingApprovals missing class %s under --auto-approve", class)
		}
	}
	multi := multiflowApprovedGates(args, 0)
	for _, class := range multiflowApproveClasses {
		if !multi["approve:"+class] {
			t.Fatalf("multiflowApprovedGates missing approve:%s under --auto-approve", class)
		}
	}
	if multi["session:own"] {
		t.Fatal("session:own must never be granted by auto-approve (live session only)")
	}
	if list := approveList(args); !strings.Contains(list, "msf-exploit") || !strings.Contains(list, "payloads") {
		t.Fatalf("approveList under auto must name all classes: %s", list)
	}
}

func TestAutoApproveEnvAndSpellingNeverEnable(t *testing.T) {
	t.Setenv("SHIKARI_AUTO_APPROVE", "1")
	t.Setenv("SHIKARI_AUTOAPPROVE", "true")
	if autoApproveOn([]string{"--safe"}) {
		t.Fatal("env var must never turn auto-approve on")
	}
	if core.ParseRunOptions([]string{"--safe"}).AutoApprove {
		t.Fatal("ParseRunOptions must ignore env vars")
	}
	for _, spelling := range []string{"--auto-approve=false", "--auto-approve=true"} {
		if autoApproveOn([]string{spelling}) {
			t.Fatalf("%s must not turn auto-approve on", spelling)
		}
		if err := checkAutoApproveFlags([]string{spelling}); err == nil {
			t.Fatalf("%s must be refused loudly", spelling)
		}
	}
	// NEXT5: --yes is install consent only; accepted by the
	// flag check, never read as auto-approve.
	if err := checkAutoApproveFlags([]string{"--yes"}); err != nil {
		t.Fatalf("--yes (install consent) must be accepted: %v", err)
	}
	if autoApproveOn([]string{"--yes"}) {
		t.Fatal("--yes must never turn auto-approve on")
	}
	if err := checkAutoApproveFlags([]string{"--auto-approve"}); err != nil {
		t.Fatalf("exact --auto-approve must be accepted: %v", err)
	}
}

func TestAutoApproveScopeFileRefused(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "scope.yaml")
	if err := os.WriteFile(path, []byte("target: example.test\nin_scope:\n  - example.test\nauto_approve: true\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := core.LoadScope(path); err == nil || !strings.Contains(err.Error(), "auto-approve") {
		t.Fatalf("scope auto_approve: true must refuse, got %v", err)
	}
	if err := os.WriteFile(path, []byte("target: example.test\nin_scope:\n  - example.test\nauto_approve: false\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := core.LoadScope(path); err != nil {
		t.Fatalf("scope auto_approve: false must load: %v", err)
	}
}

func TestAutoApproveNeverSavedToConsentStore(t *testing.T) {
	dir := t.TempDir()
	store, err := noskip.LoadConsents(filepath.Join(dir, "consents.json"))
	if err != nil {
		t.Fatal(err)
	}
	for _, gate := range []string{"auto-approve", "auto_approve", "all"} {
		if err := store.Grant(gate, "example.test", "hash", 0, time.Now()); err == nil {
			t.Fatalf("consent store must refuse to save %q", gate)
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "consents.json")); !os.IsNotExist(err) {
		t.Fatal("refused grants must not create consents.json")
	}
}

func TestAutoApproveAuditRecordWritten(t *testing.T) {
	resetAutoApproveRegistry()
	defer resetAutoApproveRegistry()
	dir := t.TempDir()
	setAutoApproveTarget("example.test")
	setAutoApproveAuditDir(dir)
	args := []string{"--auto-approve"}
	if !approveHas(args, "graphql") || !approveHas(args, "graphql") {
		t.Fatal("approveHas graphql must be true under auto")
	}
	if !approveHas(args, "msf-exploit") {
		t.Fatal("approveHas msf-exploit must be true under auto")
	}
	data, err := os.ReadFile(filepath.Join(dir, "auto-approve-audit.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 2 {
		t.Fatalf("want 2 distinct audit records (dedup repeat), got %d:\n%s", len(lines), data)
	}
	for _, want := range []string{`"gate":"graphql"`, `"gate":"msf-exploit"`, `"target":"example.test"`, `"source":"auto-approve"`, `"ts":`} {
		if !strings.Contains(string(data), want) {
			t.Fatalf("audit missing %s:\n%s", want, data)
		}
	}
	if autoApprovedCount() != 2 {
		t.Fatalf("autoApprovedCount = %d, want 2", autoApprovedCount())
	}
}
