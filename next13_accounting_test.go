package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"shikari/core"
)

// NEXT13 journal/report accounting audit pins.
//
// Lab sach (NEXT12 bundle registry-accounting.json): hunter
// failed 3 = H03 "needs --har <trace.har>", H06 "needs
// --approve graphql", H08 "needs --approve race + ..." --
// gated modules that never ran, labelled failed. Root: every
// module writes a checkpoint "running" start marker, the
// journal fold mapped EVERY running record to failed, and
// rank failed(5) beat the module's real blocked(3) verdict.
// Journal checkpoint fold: failed 17, done 14, skipped 3 --
// all 17 running records superseded by a terminal record.
func TestNext13CheckpointRunningSuperseded(t *testing.T) {
	dir := t.TempDir()
	ck := strings.Join([]string{
		`{"step":"hunt","item":"h06","status":"running","ts":"2026-12-26T01:25:40Z"}`,
		`{"step":"hunt","item":"h06","status":"skipped","detail":"missing approval or input","ts":"2026-12-26T01:25:40Z"}`,
		`{"step":"hunt","item":"a01","status":"running","ts":"2026-12-26T01:25:41Z"}`,
		`{"step":"hunt","item":"a01","status":"done","detail":"2 new candidate(s)","ts":"2026-12-26T01:25:42Z"}`,
		// Orphan running: killed mid-module, no terminal.
		`{"step":"hunt","item":"pack-live","status":"running","ts":"2026-12-26T01:26:00Z"}`,
		// Resume shape: done, then a second running that died.
		`{"step":"hunt","item":"h02","status":"running","ts":"2026-12-26T01:20:00Z"}`,
		`{"step":"hunt","item":"h02","status":"done","detail":"0 new candidate(s)","ts":"2026-12-26T01:20:05Z"}`,
		`{"step":"hunt","item":"h02","status":"running","ts":"2026-12-26T01:30:00Z"}`,
	}, "\n") + "\n"
	if err := os.WriteFile(filepath.Join(dir, "checkpoints.jsonl"), []byte(ck), 0o600); err != nil {
		t.Fatal(err)
	}
	j := loadRunJournal(dir)
	byItem := map[string][]journalRecord{}
	for _, r := range j.Records {
		if r.Kind == "checkpoint" {
			byItem[r.Name] = append(byItem[r.Name], r)
		}
	}
	if got := byItem["h06"]; len(got) != 1 || got[0].Status != "skipped" {
		t.Fatalf("h06 checkpoint records = %+v, want one skipped (running superseded, never failed)", got)
	}
	if got := byItem["a01"]; len(got) != 1 || got[0].Status != "done" {
		t.Fatalf("a01 checkpoint records = %+v, want one done", got)
	}
	if got := byItem["pack-live"]; len(got) != 1 || got[0].Status != "failed" ||
		!strings.Contains(got[0].Reason, "never finished") {
		t.Fatalf("orphan running = %+v, want one failed with named reason", got)
	}
	// h02: first running superseded by done; second running is
	// an orphan (resume died) and stays failed beside done.
	if got := byItem["h02"]; len(got) != 2 || got[0].Status != "done" || got[1].Status != "failed" {
		t.Fatalf("h02 checkpoint records = %+v, want done + orphan failed", got)
	}
}

// The three gated hunters must land blocked:approve/config,
// not failed, when the journal carries their real blocked
// tool record + skipped checkpoint (NEXT12 lab shape).
func TestNext13GatedHuntersNotFailed(t *testing.T) {
	dir := t.TempDir()
	ck := strings.Join([]string{
		`{"step":"hunt","item":"burp-otp","status":"running","ts":"2026-12-26T01:25:40Z"}`,
		`{"step":"hunt","item":"burp-otp","status":"skipped","detail":"missing approval or input","ts":"2026-12-26T01:25:40Z"}`,
		`{"step":"hunt","item":"h06","status":"running","ts":"2026-12-26T01:25:40Z"}`,
		`{"step":"hunt","item":"h06","status":"skipped","detail":"missing approval or input","ts":"2026-12-26T01:25:40Z"}`,
		`{"step":"hunt","item":"h08","status":"running","ts":"2026-12-26T01:25:40Z"}`,
		`{"step":"hunt","item":"h08","status":"skipped","detail":"missing approval or input","ts":"2026-12-26T01:25:40Z"}`,
	}, "\n") + "\n"
	tr := strings.Join([]string{
		`{"id":"tool-000428","ts":"2026-12-26T01:25:40Z","tool":"burp-otp","module":"burp-otp","status":"blocked","reason":"needs --har <trace.har>","argv":["burp-otp"],"exit_code":-1}`,
		`{"id":"tool-000429","ts":"2026-12-26T01:25:40Z","tool":"h06","module":"h06","status":"blocked","reason":"needs --approve graphql","argv":["h06"],"exit_code":-1}`,
		`{"id":"tool-000430","ts":"2026-12-26T01:25:40Z","tool":"h08","module":"h08","status":"blocked","reason":"needs --approve race + config/race-targets.json","argv":["h08"],"exit_code":-1}`,
	}, "\n") + "\n"
	for name, content := range map[string]string{"checkpoints.jsonl": ck, "toolruns.jsonl": tr} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	rows := buildRegistryAccounting(&bundleModel{}, loadRunJournal(dir))
	want := map[string]string{"H03": "blocked:config", "H06": "blocked:approve", "H08": "blocked:approve"}
	seen := map[string]bool{}
	for _, r := range rows {
		if w, ok := want[r.ID]; ok {
			seen[r.ID] = true
			if r.Status != w {
				t.Errorf("%s status = %q (reason %q), want %q -- gated, never failed", r.ID, r.Status, r.Reason, w)
			}
		}
	}
	for id := range want {
		if !seen[id] {
			t.Errorf("%s row missing from registry accounting", id)
		}
	}
	if got := normalizeHunterRowState("blocked", "needs --approve graphql"); got != "blocked:approve" {
		t.Errorf("normalize blocked/approve = %q", got)
	}
	if got := normalizeHunterRowState("blocked", "binary not found"); got != "blocked" {
		t.Errorf("normalize blocked/other = %q, want pass-through blocked", got)
	}
	if state, _ := core.CannotRunState("needs --har <trace.har>"); state != "cannot-run:config-missing" {
		t.Errorf("CannotRunState(needs --har) = %q, want cannot-run:config-missing", state)
	}
}

// Fingerprint-absent CMS/IIS gates: one sach in every layer.
// Before: wpscan/wpprobe status=not-applicable under a
// blocked:<slug> reason prefix + cannot-run:blocked, while
// joomscan (same shape, no "no wordpress" substring)
// journalled blocked outright.
func TestNext13FingerprintGateOneSach(t *testing.T) {
	notes := map[string]string{
		"wpscan":    "wpscan: not fingerprinted as WordPress (no WordPress plugin in discovery/whatweb.json, no wp- paths in the inventory) — wpscan never runs blind",
		"wpprobe":   "wpprobe: not fingerprinted as WordPress (no WordPress plugin in discovery/whatweb.json, no wp- paths in the inventory) — wpprobe never runs blind",
		"joomscan":  "joomscan: not fingerprinted as Joomla (no Joomla plugin in discovery/whatweb.json, no Joomla paths in the inventory) — joomscan never runs blind",
		"shortscan": "no IIS fingerprint (no Microsoft-IIS in whatweb.json, no .aspx/.asp paths) — shortscan 8.3 probing is IIS-only and sends ~258 method probes, never runs blind",
	}
	for tool, note := range notes {
		if got := core.ClassifyToolSkip(note); got != core.ToolStatusNotApplicable {
			t.Errorf("%s ClassifyToolSkip = %q, want not-applicable", tool, got)
		}
		reason := core.OutcomeReason("skipped", note)
		if !strings.HasPrefix(reason, "not-applicable:tech-irrelevant: ") {
			t.Errorf("%s OutcomeReason = %q, want not-applicable:tech-irrelevant prefix", tool, reason)
		}
		// The prefixed reason re-classifies to the same status
		// (journal outcome fold reads the prefixed form).
		if got := core.ClassifyToolSkip(reason); got != core.ToolStatusNotApplicable {
			t.Errorf("%s ClassifyToolSkip(prefixed) = %q, want not-applicable", tool, got)
		}
		if state, _ := core.CannotRunState(reason); state != "cannot-run:no-surface" {
			t.Errorf("%s CannotRunState = %q, want cannot-run:no-surface", tool, state)
		}
	}
	// Negative controls: real blockers stay blocked.
	if got := core.ClassifyToolSkip("nuclei not installed - run `shikari tools install nuclei`"); got != core.ToolStatusBlocked {
		t.Errorf("missing binary ClassifyToolSkip = %q, want blocked", got)
	}
	if got := core.ClassifySkipReason("sqlmap: approve-gated, needs --approve sqlmap-exploit"); got != "approve-gated" {
		t.Errorf("approve ClassifySkipReason = %q, want approve-gated", got)
	}
}
