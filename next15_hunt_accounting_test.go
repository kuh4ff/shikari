package main

import (
	"strings"
	"testing"

	"shikari/core"
	"shikari/tools"
)

// NEXT15 hunt accounting pins. NEXT14 lab registry (ran 121,
// skipped 42, blocked 61+2+1, degraded 2, starved 3) ek-ek
// audit: headline sach tha, par kuch reason jhoothe/vague the --
// signal/not-scheduled disjunction (teen wajah ek row par),
// contract deps gayab (cewl crawl-base vs openssl fallback vs
// gitlab PAT ek jaise dikhte the), gate-first rows
// (metasploit/smuggler) par missing binary chhupa tha isliye
// next_action sirf "approve karo" bolta tha, aur nosqli ka
// "no [PAYLOAD] placeholder" jabki URL me %5BPAYLOAD%5D tha.
// Ran badhaya nahi gaya: exploit/manual gates sacred hain aur
// twin par login/manifest/ws surface sach me nahi hai.

func TestNext15SignalReasonNamesDepsNoDisjunction(t *testing.T) {
	snap := &resolutionSnapshot{
		Present:         map[string]bool{"cewl": true, "assetfinder": true},
		Missing:         map[string]bool{},
		PlatformBlocked: map[string]string{},
		Source:          "install-consent.json",
	}
	appr := runApprovals{Resolution: snap}
	cewl := tools.Tool{Name: "cewl", Binary: "cewl", Category: "wordlist", Platforms: []string{"linux/amd64"}}
	st, reason := classifyToolNoEvidence(cewl, tools.ToolContract{
		Name: "cewl", FeedsHunt: true, FlowClass: "web-pipeline", Trigger: "signal",
		Deps: []string{"in-scope crawl base"},
	}, true, appr)
	if st != "skipped" || !strings.Contains(reason, "contract deps/signal: in-scope crawl base") {
		t.Fatalf("cewl signal reason deps named nahi: %s %q", st, reason)
	}
	if strings.Contains(reason, "did not fire or was not scheduled") {
		t.Fatalf("disjunction ab bhi hai: %q", reason)
	}
	if !strings.Contains(reason, "unknown, guessed nahi") {
		t.Fatalf("journal-unknown sach named nahi: %q", reason)
	}
	if state, action := core.CannotRunState(reason); state != "cannot-run:signal" ||
		!strings.Contains(action, "contract deps/signal") {
		t.Fatalf("signal named/action = %q / %q", state, action)
	}

	asset := tools.Tool{Name: "assetfinder", Binary: "assetfinder", Category: "subdomains", Platforms: []string{"linux/amd64"}}
	st, reason = classifyToolNoEvidence(asset, tools.ToolContract{
		Name: "assetfinder", FeedsHunt: true, FlowClass: "web-pipeline",
		Deps: []string{"public target domain"},
	}, true, appr)
	if st != "skipped" || !strings.Contains(reason, "not-scheduled-this-command") ||
		!strings.Contains(reason, "contract deps/signal: public target domain") {
		t.Fatalf("not-scheduled reason deps named nahi: %s %q", st, reason)
	}
	if strings.Contains(reason, "(not scheduled / no surface / budget") {
		t.Fatalf("not-scheduled disjunction ab bhi hai: %q", reason)
	}
}

func TestNext15AlsoMissingNoteGateFirstRows(t *testing.T) {
	snap := &resolutionSnapshot{
		Present:         map[string]bool{"sqlmap": true},
		Missing:         map[string]bool{"metasploit": true, "smuggler": true, "amass": true, "bandit": true},
		PlatformBlocked: map[string]string{},
		Source:          "install-consent.json",
	}
	// Gate-first: reason me missing ka zikr nahi, snapshot missing hai.
	msfReason := "approve-gated: msf-scanner: --approve msf-scan required (tier-1 version scanners are approve-gated, never default-on)"
	note := alsoMissingNote("blocked", msfReason, "metasploit", snap)
	if note == "" || !strings.Contains(note, "shikari tools install metasploit") {
		t.Fatalf("metasploit also-missing note gayab: %q", note)
	}
	// Pehla blocker named_state me rehta hai (approve-gated),
	// missing note use tool-missing me nahi badalta.
	row := registryRow{ID: "metasploit", Kind: "tool", Name: "metasploit",
		Status: "blocked", Reason: msfReason + note}
	stampRegistryRowClass(&row, tools.FlowCatalogOnly)
	if row.NamedState != "cannot-run:approve-gated" {
		t.Fatalf("metasploit named_state = %q, want cannot-run:approve-gated (action %q)", row.NamedState, row.NextAction)
	}
	// Action me install bhi named, aur reconcile wala doosra
	// stamp use udata/duplicate nahi karta (lab proof: pehle
	// suffix run_journal append se aata tha, re-stamp par ud
	// gaya).
	stampRegistryRowClass(&row, row.Class)
	if strings.Count(row.NextAction, "Saath me binary bhi hunt-time missing tha") != 1 ||
		!strings.Contains(row.NextAction, "shikari tools install metasploit") {
		t.Fatalf("metasploit next_action also-missing suffix = %q", row.NextAction)
	}
	// ClassifyToolSkip: gate-held reason blocked hai, skipped
	// nahi (nosqli lab row skipped 42 -> blocked 62 ka sach).
	if got := core.ClassifyToolSkip("EV-NOSQL-001: nosqli: query URL has only percent-encoded [PAYLOAD] placeholder (%5BPAYLOAD%5D), no literal [PAYLOAD] -- confirmer rebuild held (exploit-class gate decision pending)"); got != core.ToolStatusBlocked {
		t.Fatalf("encoded-placeholder skip classify = %q, want blocked", got)
	}
	smugglerReason := "smuggler: blocked:twin-proof-pending - twin proof file missing - twin desync proof + program-rule check bina real target kabhi nahi"
	// "proof file missing" binary ki baat nahi karta -- note
	// aana chahiye, aur twin-proof named_state bana rahe
	// (galat tool-missing nahi).
	note = alsoMissingNote("blocked", smugglerReason, "smuggler", snap)
	if note == "" || !strings.Contains(note, "shikari tools install smuggler") {
		t.Fatalf("smuggler also-missing note gayab: %q", note)
	}
	if state, _ := core.CannotRunState(smugglerReason + note); state != "cannot-run:twin-proof-pending" {
		t.Fatalf("smuggler named_state = %q, want cannot-run:twin-proof-pending", state)
	}
	// Negative controls: present / NA-manual / reason-me-missing
	// par note kabhi nahi.
	if n := alsoMissingNote("blocked", "blocked: approve-gated -- contract approve_gate=exploit", "sqlmap", snap); n != "" {
		t.Fatalf("present sqlmap par also-missing note: %q", n)
	}
	if n := alsoMissingNote("not-applicable", "not-applicable: manual/never-auto (offline-analysis)", "bandit", snap); n != "" {
		t.Fatalf("NA manual bandit par also-missing note: %q", n)
	}
	if n := alsoMissingNote("blocked", "blocked: missing -- binary amass not installed/resolved", "amass", snap); n != "" {
		t.Fatalf("already-missing amass par duplicate note: %q", n)
	}
	if n := alsoMissingNote("ran", "produced candidate(s) in this run", "metasploit", snap); n != "" {
		t.Fatalf("ran row par also-missing note: %q", n)
	}
	if n := alsoMissingNote("blocked", msfReason, "metasploit", nil); n != "" {
		t.Fatalf("snapshot bina also-missing note (guess): %q", n)
	}
}

func TestNext15EncodedPlaceholderNamedApproveGated(t *testing.T) {
	reason := "EV-NOSQL-001: nosqli: query URL has only percent-encoded [PAYLOAD] placeholder (%5BPAYLOAD%5D), no literal [PAYLOAD] -- confirmer rebuild held (exploit-class gate decision pending)"
	state, action := core.CannotRunState(reason)
	if state != "cannot-run:approve-gated" {
		t.Fatalf("encoded placeholder named_state = %q, want cannot-run:approve-gated", state)
	}
	if strings.Contains(action, "placeholder rakho") {
		t.Fatalf("encoded placeholder par galat config action: %q", action)
	}
	// Negative control: asal absent placeholder ab bhi config.
	state, _ = core.CannotRunState("EV-X: nosqli: query URL has no [PAYLOAD] placeholder")
	if state != "cannot-run:config-missing" {
		t.Fatalf("absent placeholder named_state = %q, want cannot-run:config-missing", state)
	}
	// H58 not-wired shape: catalog-only, no-surface nahi.
	state, action = core.CannotRunState("h58: census/key-custody probe not wired in pack-inventory (census/key-custody ka inventory source hi nahi hai) — not covered")
	if state != "cannot-run:catalog-only" || strings.Contains(action, "target exposes no surface") {
		t.Fatalf("H58 named/action = %q / %q, want catalog-only + no-surface action nahi", state, action)
	}
}
