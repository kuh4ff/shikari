package tools

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func allowExample(host string) bool { return host == "example.com" }

func TestManualPanelCensusLaneA(t *testing.T) {
	// Combine2 census (post delete-catalog, live gin kar):
	// 37 manual flows / 25 tools (NEXT116 massdns; pre-delete 110/84 the;
	// 72 flows deleted tools ke saath gaye).
	entries := ManualPanelEntries(SeedFlowRegistry())
	if len(entries) != 37 {
		t.Fatalf("manual flows = %d, want 37 (NEXT116 massdns)", len(entries))
	}
	toolsSeen := map[string]bool{}
	byReason := map[string]int{}
	for _, e := range entries {
		toolsSeen[e.Tool] = true
		byReason[e.ReasonHead]++
		if e.Class == "" || e.NextAction == "" || len(ManualSteps(e)) == 0 {
			t.Fatalf("entry %+v missing class/next-action/steps", e.Flow.ID)
		}
	}
	if len(toolsSeen) != 25 {
		t.Fatalf("manual tools = %d, want 25", len(toolsSeen))
	}
	// Exact reason census, distinct flows (sum = 37).
	want := map[string]int{
		"offline-artifact": 11, "gui-interactive": 6,
		"evidence-capture": 5, "exploitation-framework": 4,
		"raw-socket-admin": 4, "superseded": 4,
		"internal-network-only": 1, "missing-binary": 1,
		"person-osint-privacy": 1,
	}
	if len(byReason) != len(want) {
		t.Errorf("reason kinds = %d (%v), want %d", len(byReason), byReason, len(want))
	}
	runnable := 0
	for _, e := range entries {
		if e.Runnable {
			runnable++
		}
	}
	if runnable != 17 {
		t.Errorf("runnable = %d, want 17 (offline 11 + diagnostic 6)", runnable)
	}
	for k, v := range want {
		if byReason[k] != v {
			t.Errorf("reason %s = %d, want %d", k, byReason[k], v)
		}
	}
	// Filter: reason + search.
	if got := FilterManualPanel(entries, "", "offline-artifact"); len(got) != 11 {
		t.Errorf("reason filter = %d, want 11", len(got))
	}
	// Deleted-tool reason/tool panel me nahi bacha.
	if got := FilterManualPanel(entries, "", "credential-dumping"); len(got) != 0 {
		t.Errorf("deleted reason filter = %d, want 0", len(got))
	}
	if got := FilterManualPanel(entries, "metasploit", ""); len(got) != 2 {
		t.Errorf("search metasploit = %d, want 2", len(got))
	}
	if got := FilterManualPanel(entries, "no-such-tool-zzz", ""); len(got) != 0 {
		t.Errorf("search miss = %d, want 0", len(got))
	}
}

func entryByReason(t *testing.T, reason string) ManualPanelEntry {
	t.Helper()
	for _, e := range ManualPanelEntries(SeedFlowRegistry()) {
		if e.ReasonHead == reason {
			return e
		}
	}
	t.Fatalf("no entry for %s", reason)
	return ManualPanelEntry{}
}

func TestManualCommandScopeGuardLaneA(t *testing.T) {
	diag := entryByReason(t, "evidence-capture")
	// In-scope: command generated, target embedded.
	cmd, err := ManualCommand(diag, ManualInputs{Target: "example.com"}, allowExample, false)
	if err != nil || !strings.Contains(cmd, "example.com") {
		t.Fatalf("in-scope cmd = %q err=%v", cmd, err)
	}
	// OOS: never generated.
	cmd, err = ManualCommand(diag, ManualInputs{Target: "evil.example.net"}, allowExample, false)
	if err == nil || cmd != "" {
		t.Fatalf("OOS cmd = %q err=%v, want blocked empty", cmd, err)
	}
	// No scope predicate: fail closed.
	if cmd, err := ManualCommand(diag, ManualInputs{Target: "example.com"}, nil, false); err == nil || cmd != "" {
		t.Fatalf("nil scope cmd = %q err=%v, want fail-closed", cmd, err)
	}
	// Shell metachars / destructive tokens in inputs: rejected.
	for _, bad := range []string{"a; rm -rf /", "$(id)", "x`id`", "a|nc evil 1", "--output=/etc/passwd"} {
		if _, err := ManualCommand(diag, ManualInputs{Target: "example.com", Artifact: bad}, allowExample, false); err == nil {
			t.Errorf("artifact %q accepted, want rejected", bad)
		}
	}
}

func TestManualSensitiveConfirmLaneA(t *testing.T) {
	// Post-delete sensitive census = 1 flow (person-osint);
	// credential-dumping flows deleted tools ke saath gaye.
	for _, reason := range []string{"person-osint-privacy"} {
		e := entryByReason(t, reason)
		if !e.Sensitive || !e.OwnAccountOnly {
			t.Errorf("%s sensitive=%v own=%v, want both true", reason, e.Sensitive, e.OwnAccountOnly)
		}
		if e.Runnable {
			t.Errorf("%s runnable=true, terminal-manual must never run from panel", reason)
		}
		if cmd, err := ManualCommand(e, ManualInputs{Target: "example.com"}, allowExample, false); err == nil || cmd != "" {
			t.Errorf("%s unconfirmed cmd=%q err=%v, want confirm gate", reason, cmd, err)
		}
		cmd, err := ManualCommand(e, ManualInputs{Target: "example.com"}, allowExample, true)
		if err != nil || cmd == "" {
			t.Errorf("%s confirmed cmd=%q err=%v", reason, cmd, err)
		}
		if strings.Contains(cmd, "example.com") {
			t.Errorf("%s template embeds target host: %q (own-account/artifact only)", reason, cmd)
		}
	}
	// Superseded / gui / missing-binary never runnable either.
	for _, reason := range []string{"superseded", "gui-interactive", "missing-binary", "exploitation-framework", "raw-socket-admin", "internal-network-only"} {
		if e := entryByReason(t, reason); e.Runnable {
			t.Errorf("%s runnable=true, want false", reason)
		}
	}
}

func TestManualJournalImportSkipLaneA(t *testing.T) {
	dir := t.TempDir()
	e := entryByReason(t, "offline-artifact")
	// Import: records parsed via manual-import, secret hash-only, journal row done.
	res, err := ImportManualEvidence(dir, e, "host example.com seen\npassword=hunter2secret\n", "operator")
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != FlowParseManualImported || len(res.Records) == 0 {
		t.Fatalf("import status=%s records=%d", res.Status, len(res.Records))
	}
	raw, err := os.ReadFile(filepath.Join(dir, ManualTasksFile))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "hunter2secret") {
		t.Fatal("journal leaked secret value")
	}
	states := LoadManualTaskStates(dir)
	if states[e.Flow.ID].Status != ManualStatusDone {
		t.Fatalf("state = %+v, want done", states[e.Flow.ID])
	}
	if states[e.Flow.ID].Actor != "operator" || states[e.Flow.ID].Action != "import" {
		t.Fatalf("audit fields missing: %+v", states[e.Flow.ID])
	}
	// Empty import: degraded, never done.
	e2 := entryByReason(t, "gui-interactive")
	res, err = ImportManualEvidence(dir, e2, "  \n", "operator")
	if err != nil || res.Status == FlowParseManualImported {
		t.Fatalf("empty import status=%s err=%v", res.Status, err)
	}
	if LoadManualTaskStates(dir)[e2.Flow.ID].Status == ManualStatusDone {
		t.Fatal("empty import marked done")
	}
	// Skip needs a reason.
	if err := SkipManualTask(dir, e2, "  ", "operator"); err == nil {
		t.Fatal("skip without reason accepted")
	}
	if err := SkipManualTask(dir, e2, "no GUI on this host", "operator"); err != nil {
		t.Fatal(err)
	}
	st := LoadManualTaskStates(dir)[e2.Flow.ID]
	if st.Status != ManualStatusSkipped || !strings.Contains(st.Detail, "no GUI") {
		t.Fatalf("skip state = %+v", st)
	}
	// Report lines count distinct flows by latest status.
	lines := strings.Join(ManualReportLines(dir), "\n")
	if !strings.Contains(lines, "done 1") || !strings.Contains(lines, "skipped 1") {
		t.Fatalf("report lines:\n%s", lines)
	}
}
