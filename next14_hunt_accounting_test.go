package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"shikari/core"
	"shikari/tools"
)

// NEXT14 hunt/report accounting pins.
//
// Prime bug (NEXT13 named baki): report-regeneration hisaab
// report-time binary-resolution env par nirbhar tha -- ek
// report-only re-run galat env (PATH/HOME expansion) se
// skipped 31 / blocked 76 dikha gaya, sahi hunt-sequence
// hisaab skipped 46 / blocked 61 tha. Root:
// classifyToolNoEvidence har no-evidence tool row ke liye
// report time par tools.Resolve(t.Binary) chalata tha, jabki
// hunt-time verdict install-consent.json me pehle se persist
// tha (present_names/native/manual/blocked) aur report use
// padhta hi nahi tha. Fix: snapshot verdict jeet-ta hai,
// journal evidence wale row pehle se stable the; snapshot
// bina wali row par report-time fallback reason me named hai.
func TestNext14ResolutionSnapshotWinsOverReportEnv(t *testing.T) {
	// Report env deliberately broken: nothing resolves via PATH.
	t.Setenv("PATH", t.TempDir())
	t.Setenv("SHIKARI_TOOLS_DIR", t.TempDir())
	snap := &resolutionSnapshot{
		Present:         map[string]bool{"assetfinder": true, "sqlmap": true},
		Missing:         map[string]bool{"amass": true},
		PlatformBlocked: map[string]string{"wintool": "linux-only and WSL unavailable at hunt time"},
		Source:          "install-consent.json",
	}
	appr := runApprovals{Resolution: snap}

	// Present at hunt time, binary name that resolves nowhere
	// now: still skipped (not-scheduled), never blocked:missing.
	present := tools.Tool{Name: "assetfinder", Binary: "assetfinder-next14-nonexistent", Category: "subdomains", Platforms: []string{"linux/amd64", "windows/amd64"}}
	st, reason := classifyToolNoEvidence(present, tools.ToolContract{Name: "assetfinder", FeedsHunt: true, FlowClass: "web-pipeline"}, true, appr)
	if st != "skipped" || !strings.Contains(reason, "not-scheduled-this-command") ||
		!strings.Contains(reason, "hunt-time resolution snapshot") {
		t.Fatalf("present-at-hunt tool under broken report env: %s %q, want skipped + snapshot note", st, reason)
	}

	// Missing at hunt time, binary that DOES resolve now (go):
	// still blocked:missing -- report env cannot resurrect it.
	missing := tools.Tool{Name: "amass", Binary: "go", Category: "subdomains", Platforms: []string{"linux/amd64", "windows/amd64"}}
	st, reason = classifyToolNoEvidence(missing, tools.ToolContract{Name: "amass", FeedsHunt: true, FlowClass: "web-pipeline"}, true, appr)
	if st != "blocked" || !strings.Contains(reason, "blocked: missing") ||
		!strings.Contains(reason, "hunt-time resolution snapshot") {
		t.Fatalf("missing-at-hunt tool under rich report env: %s %q, want blocked:missing + snapshot note", st, reason)
	}
	if state, _ := core.CannotRunState(reason); state != "cannot-run:tool-missing" {
		t.Fatalf("missing-at-hunt named state = %q, want cannot-run:tool-missing", state)
	}

	// Platform-blocked at hunt time stays not-applicable with
	// the hunt-time reason even though the catalog entry
	// supports this OS.
	plat := tools.Tool{Name: "wintool", Binary: "go", Platforms: []string{"linux/amd64", "windows/amd64"}}
	st, reason = classifyToolNoEvidence(plat, tools.ToolContract{Name: "wintool", FeedsHunt: true}, true, appr)
	if st != "not-applicable" || !strings.Contains(reason, "WSL unavailable at hunt time") {
		t.Fatalf("platform-blocked-at-hunt: %s %q, want not-applicable + hunt reason", st, reason)
	}

	// Exploit gate sacred: present-at-hunt sqlmap without
	// approval is blocked:approve-gated, never skipped/ran.
	sqlmap := tools.Tool{Name: "sqlmap", Binary: "sqlmap-next14-nonexistent", Platforms: []string{"linux/amd64", "windows/amd64"}}
	st, reason = classifyToolNoEvidence(sqlmap, tools.ToolContract{Name: "sqlmap", FeedsHunt: true, ApproveGate: "exploit"}, true, appr)
	if st != "blocked" || !strings.Contains(reason, "blocked: approve-gated") {
		t.Fatalf("exploit gate with snapshot: %s %q, want blocked:approve-gated (ran 0 bina approve)", st, reason)
	}

	// No snapshot verdict: report-time fallback, named in reason.
	unknown := tools.Tool{Name: "nosnaptool", Binary: "go", Category: "subdomains", Platforms: []string{"linux/amd64", "windows/amd64"}}
	st, reason = classifyToolNoEvidence(unknown, tools.ToolContract{Name: "nosnaptool", FeedsHunt: true, FlowClass: "web-pipeline"}, true, appr)
	if !strings.Contains(reason, "no hunt-time resolution snapshot") {
		t.Fatalf("unknown-verdict row must name report-time fallback: %s %q", st, reason)
	}
}

func TestNext14LoadResolutionSnapshot(t *testing.T) {
	dir := t.TempDir()
	rec := `{"generated":"2026-12-26T02:26:45Z","decision":"yes-flag","downloads_started":1,` +
		`"plan":{"catalog_total":4,"present":1,"present_names":["assetfinder"],` +
		`"native":[{"name":"amass","binary":"amass"},{"name":"ffuf","binary":"ffuf"}],` +
		`"manual":[{"name":"massdns","binary":"massdns"}],` +
		`"blocked":[{"name":"wintool","binary":"wintool","skip_reason":"linux-only and WSL unavailable"}],` +
		`"goos":"linux"},"installed":["ffuf"],"failed":{"amass":"checksum mismatch"}}`
	if err := os.WriteFile(filepath.Join(dir, "install-consent.json"), []byte(rec), 0o600); err != nil {
		t.Fatal(err)
	}
	snap := loadResolutionSnapshot(dir)
	if snap == nil {
		t.Fatal("snapshot nil, want loaded")
	}
	if present, _, known := snap.verdict("assetfinder"); !known || !present {
		t.Fatalf("assetfinder verdict present=%v known=%v, want present", present, known)
	}
	// Installed during hunt overrides the plan missing lane.
	if present, _, known := snap.verdict("ffuf"); !known || !present {
		t.Fatalf("ffuf verdict present=%v known=%v, want present (installed)", present, known)
	}
	if present, _, known := snap.verdict("amass"); !known || present {
		t.Fatalf("amass verdict present=%v known=%v, want missing (failed install)", present, known)
	}
	if _, why, known := snap.verdict("wintool"); !known || !strings.Contains(why, "WSL unavailable") {
		t.Fatalf("wintool verdict why=%q known=%v, want platform-blocked", why, known)
	}
	if _, _, known := snap.verdict("never-in-plan"); known {
		t.Fatal("tool outside plan must have no verdict (named fallback)")
	}

	// Bundle journal/ fallback + plan-unavailable = nil.
	dir2 := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir2, "journal"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir2, "journal", "install-consent.json"),
		[]byte(`{"decision":"plan-unavailable","plan":{"catalog_total":0,"present":0}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if snap := loadResolutionSnapshot(dir2); snap != nil {
		t.Fatalf("plan-unavailable snapshot = %+v, want nil (named fallback)", snap)
	}
	if snap := loadResolutionSnapshot(t.TempDir()); snap != nil {
		t.Fatalf("absent snapshot = %+v, want nil", snap)
	}
}

// NEXT13 lab named-state mismatches, verbatim reason shapes:
// explicit marker/prefix must beat keyword guesses.
func TestNext14CannotRunStateExplicitMarkers(t *testing.T) {
	cases := []struct{ reason, state string }{
		// lbd: approval recorded, missing binary is the blocker.
		{"blocked: missing -- payload approval was recorded in this run (payload-stats.json mode=on); approval is not the blocker, the missing binary is; binary lbd not installed/resolved on this machine (install: shikari tools install lbd); not covered by this run", "cannot-run:tool-missing"},
		// commix/john/zaproxy: missing first, approve gate second.
		{"class=catalog-only (sirf catalog/reference/manual lane ka tool -- web hunt me auto nahi chalta, haath se ya approve lane me chalta hai) -- blocked: missing -- also approve-gated (contract approve_gate=exploit, no approval was recorded in this run); binary commix not installed/resolved on this machine (install: shikari tools install commix); not covered by this run", "cannot-run:tool-missing"},
		// sqlmap: present, gate is the blocker.
		{"blocked: approve-gated -- contract approve_gate=exploit and no approval was recorded in this run; not covered", "cannot-run:approve-gated"},
		// Starved trio: no login surface, not a session problem.
		{"0 new candidate(s) - brute-force-rate-limit: no login endpoint in inventory (no-surface) - skipped", "cannot-run:no-surface"},
		{"0 new candidate(s) - type-juggling: no POST login point with a password field in inventory (no-surface) - skipped", "cannot-run:no-surface"},
		// Skipped hunters with hyphen marker / no-evidence shape.
		{"h10: no versioned endpoint (vN/beta/legacy segment) in inventory (no-surface)", "cannot-run:no-surface"},
		{"h31: no tenant-scoped path or tenant-id param in inventory (no-surface)", "cannot-run:no-surface"},
		{"h20/h29/h47/h49/h50/h52: no evidence in this inventory — no candidate emitted", "cannot-run:no-surface"},
		{"other-command: H24 Continuity Hunter is owned by `shikari discover` (module discover), not hunt -- skipped in hunt, not covered", "cannot-run:other-command"},
		{"no skills/ dir in this directory - skill vetting skipped", "cannot-run:config-missing"},
		{"EV-NOSQL-001: nosqli: query URL has no [PAYLOAD] placeholder", "cannot-run:config-missing"},
		// Negative controls: real session/approve shapes unchanged.
		{"no live test-a session", "cannot-run:session"},
		{"needs --approve graphql", "cannot-run:approve-gated"},
		{"needs --har <trace.har>", "cannot-run:config-missing"},
	}
	for _, tc := range cases {
		state, action := core.CannotRunState(tc.reason)
		if state != tc.state {
			t.Errorf("reason %q: state %s want %s", tc.reason, state, tc.state)
		}
		if strings.TrimSpace(action) == "" {
			t.Errorf("reason %q: empty action", tc.reason)
		}
	}
	// Starved action must not tell the user to capture sessions
	// for a login surface that does not exist.
	_, action := core.CannotRunState("0 new candidate(s) - brute-force-rate-limit: no login endpoint in inventory (no-surface) - skipped")
	if strings.Contains(action, "Capture your own") {
		t.Fatalf("starved no-surface action still session-capture: %q", action)
	}
}

func TestNext14OtherCommandAndDegradedActions(t *testing.T) {
	if got := normalizeHunterRowState("skipped", "other-command: H36 Self-Defense Hunter is owned by `shikari truth` (module truth), not hunt -- skipped in hunt, not covered"); got != "not-covered:other-command" {
		t.Fatalf("skipped other-command = %q, want not-covered:other-command", got)
	}
	if got := normalizeHunterRowState("skipped", "h27: no surface in inventory (no-surface)"); got != "skipped" {
		t.Fatalf("skipped no-surface = %q, want skipped (named state carries no-surface)", got)
	}
	// BC02/BC41 degraded-empty: status honest, action specific.
	state, action := nextActionFor("degraded-empty", "1 new candidate(s) - login not completed (no session cookie/redirect/logout marker after empty POST) - fixation/logout inconclusive without own test-account credentials")
	if state != "degraded-empty" || !strings.Contains(action, "test-account credentials") {
		t.Fatalf("BC02 degraded action: %s %q", state, action)
	}
	state, action = nextActionFor("degraded-empty", "0 new candidate(s) - virtual-hosts: no Host-driven diff on probed endpoints (inconclusive for identically-routed hosts, not proof of clean)")
	if state != "degraded-empty" || !strings.Contains(action, "inconclusive") {
		t.Fatalf("BC41 degraded action: %s %q", state, action)
	}
}
