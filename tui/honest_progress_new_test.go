package tui

// Honest-progress new-API tests (3 Dec 2026). These call the new
// functions (workProgressLines, nextStepLine, exitMeaning,
// flowLines, planLines, KeysVerboseLine). They do NOT compile on
// the old code — that is their prove-fail: the API is the fix.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"shikari/core/events"
	"shikari/core/keys"
)

// The work line is counts with defined totals, never a percent:
// the fixture has a 3-brain registry (H01 done, BC01 done, H17
// running), 2 endpoints, and the events carry 2 payloads + 1
// request.
func TestWorkProgressLineIsCountBased(t *testing.T) {
	writeLive86Registry(t, false)
	dir := fixtureDir(t)
	writeLive86Events(t, dir)
	m := NewLiveModel(dir, nil)
	lines := m.workProgressLines()
	joined := strings.Join(lines, "\n")
	if !strings.Contains(joined, "hunters 2/3 done") {
		t.Fatalf("work line must show hunters done/total, got:\n%s", joined)
	}
	if !strings.Contains(joined, "2 endpoints") {
		t.Fatalf("work line must show the endpoint count, got:\n%s", joined)
	}
	if !strings.Contains(joined, "1 reqs") || !strings.Contains(joined, "3 payloads") {
		t.Fatalf("work line must show requests + payloads seen, got:\n%s", joined)
	}
	if strings.Contains(joined, "%") {
		t.Fatalf("work line must not render a percent:\n%s", joined)
	}
}

// The next-step line names the next phase and what it does. The
// fixture's only done checkpoint is hunt/a01; validate has
// counts but no checkpoint record (P1-1), so next is validate,
// never report-by-inference.
func TestNextStepLineNamesNextPhase(t *testing.T) {
	writeLive86Registry(t, false)
	m := NewLiveModel(fixtureDir(t), nil)
	got := m.nextStepLine()
	if !strings.Contains(got, "next: validate") {
		t.Fatalf("next-step line must name validate, got %q", got)
	}
	if !strings.Contains(got, "re-prove every candidate") {
		t.Fatalf("next-step line must say what validate does, got %q", got)
	}
	if !strings.Contains(got, ":flow") {
		t.Fatalf("next-step line must point at the full plan, got %q", got)
	}
}

// s3enum exit=1 with the usage note: the tool printed usage and
// stopped at once, so it never scanned — and what to do.
func TestExitMeaningS3EnumUsage(t *testing.T) {
	got := exitMeaning(toolRow{
		name: "s3enum", exit: 1, ms: 25,
		note: "s3enum.exe failed (exit 1): s3enum -wordlist wordlist.txt -suffixlist suffixlist.txt [-workers 50] [-nameserver 1.1.1.1] <name>...",
	})
	for _, want := range []string{"usage", "never scanned", "suffixlist", "open the tool"} {
		if !strings.Contains(got, want) {
			t.Fatalf("s3enum meaning must contain %q, got %q", want, got)
		}
	}
}

// A failure with no note must say so and point at the raw log,
// not print a bare "failed (no reason recorded)" with nowhere
// to go.
func TestExitMeaningNoNote(t *testing.T) {
	got := exitMeaning(toolRow{name: "gospider", exit: 1, ms: 180112})
	for _, want := range []string{"no reason recorded", "open the tool", "discovery/raw/gospider.out"} {
		if !strings.Contains(got, want) {
			t.Fatalf("no-note meaning must contain %q, got %q", want, got)
		}
	}
}

// A failure WITH a note shows the note's first line plus where
// to see the rest.
func TestExitMeaningWithNote(t *testing.T) {
	got := exitMeaning(toolRow{name: "gospider", exit: 1, ms: 180112, note: "ran but exited with error: exit status 1"})
	if !strings.Contains(got, "ran but exited with error") || !strings.Contains(got, "open the tool") {
		t.Fatalf("noted meaning must show the note + where to look, got %q", got)
	}
}

// Exit 0 is "ran OK", no drama.
func TestExitMeaningOK(t *testing.T) {
	if got := exitMeaning(toolRow{name: "katana", exit: 0, ms: 11129}); got != "ran OK" {
		t.Fatalf("exit 0 meaning must be %q, got %q", "ran OK", got)
	}
}

// FLOW: all 7 phases, each with what it does, the running phase
// marked YOU ARE HERE and the next phase marked NEXT. The
// fixture's latest checkpoint is hunt done, validate done, so
// the next phase is report and nothing is running.
func TestFlowLinesShowCurrentAndNext(t *testing.T) {
	writeLive86Registry(t, false)
	m := NewLiveModel(fixtureDir(t), nil)
	lines := m.flowLines()
	joined := strings.Join(lines, "\n")
	for _, want := range []string{"FLOW", "discover", "live hosts", "endpoints", "fingerprint", "hunt", "validate", "report"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("flow lines must contain %q:\n%s", want, joined)
		}
	}
	if !strings.Contains(joined, "run each hunter's payloads") {
		t.Fatalf("flow lines must say what hunt does:\n%s", joined)
	}
	if !strings.Contains(joined, "◀ NEXT") || !strings.Contains(joined, "report") {
		t.Fatalf("flow lines must mark the next phase:\n%s", joined)
	}
}

// PLAN: strategy.json in selection order, each tool with its
// registry "why", variants, seed, budget and outcome. The
// fixture writes katana first, gospider second; the plan must
// keep that order (not alphabetical) and show the why.
func TestPlanLinesShowStrategyOrder(t *testing.T) {
	writeLive86Registry(t, true)
	dir := fixtureDir(t)
	strategy := `[
  {"tool": "katana", "variants": ["S75", "js-off"], "seed": "56ea139f", "budget_used": 2, "budget": 3, "outcome": "empty"},
  {"tool": "gospider", "variants": ["S75"], "seed": "eb256161", "budget_used": 1, "budget": 3}
]`
	if err := os.WriteFile(filepath.Join(dir, "strategy.json"), []byte(strategy), 0o644); err != nil {
		t.Fatal(err)
	}
	m := NewLiveModel(dir, nil)
	lines := m.planLines()
	joined := strings.Join(lines, "\n")
	if !strings.Contains(joined, "PLAN") {
		t.Fatalf("plan lines must have a PLAN header:\n%s", joined)
	}
	kat := strings.Index(joined, "katana")
	gos := strings.Index(joined, "gospider")
	if kat < 0 || gos < 0 || kat > gos {
		t.Fatalf("plan must list katana before gospider (selection order):\n%s", joined)
	}
	for _, want := range []string{"S75+js-off", "seed 56ea139f", "budget 2/3", "empty", "pending"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("plan lines must contain %q:\n%s", want, joined)
		}
	}
}

// PLAN with no strategy.json says so instead of inventing an order.
func TestPlanLinesEmptyStrategy(t *testing.T) {
	writeLive86Registry(t, false)
	m := NewLiveModel(fixtureDir(t), nil)
	if got := strings.Join(m.planLines(), "\n"); !strings.Contains(got, "no strategy selections recorded yet") {
		t.Fatalf("empty plan must say so, got:\n%s", got)
	}
}

// The keys verbose line shows the store path + stored count next
// to the compact summary, so a CLI/TUI disagreement is visible.
func TestKeysVerboseLineShowsStorePath(t *testing.T) {
	st := keys.NewStore(filepath.Join(t.TempDir(), "keys.yaml"))
	_ = st.Load()
	now := time.Date(2026, 11, 28, 0, 0, 0, 0, time.UTC)
	rows := BuildKeyRows(st, nil, now)
	got := KeysVerboseLine(rows, `D:\tools\shikari\config\keys.yaml`)
	if !strings.Contains(got, "keys 0/14 ok") || !strings.Contains(got, "14 missing") {
		t.Fatalf("verbose keys line must keep the compact summary, got %q", got)
	}
	if !strings.Contains(got, `store: D:\tools\shikari\config\keys.yaml`) || !strings.Contains(got, "0 stored here") {
		t.Fatalf("verbose keys line must show the store path + stored count, got %q", got)
	}
}

// displayStorePath: CWD-relative under cwd, home-relative under
// home, untouched elsewhere — the sidebar path must not embed the
// machine checkout path (golden frame differed per machine).
func TestDisplayStorePath(t *testing.T) {
	cwd := filepath.Join(string(filepath.Separator), "work", "shikari", "tui")
	home := filepath.Join(string(filepath.Separator), "home", "hunter")
	cases := []struct{ p, want string }{
		{filepath.Join("config", "keys.yaml"), "./config/keys.yaml"},
		{filepath.Join(cwd, "config", "keys.yaml"), "./config/keys.yaml"},
		{filepath.Join(home, ".shikari", "config", "keys.yaml"), "~/.shikari/config/keys.yaml"},
		{filepath.Join(string(filepath.Separator), "etc", "shikari", "keys.yaml"), "/etc/shikari/keys.yaml"},
	}
	for _, tc := range cases {
		if got := displayStorePath(tc.p, cwd, home); got != tc.want {
			t.Fatalf("displayStorePath(%q) = %q, want %q", tc.p, got, tc.want)
		}
	}
}

// The WAF detail dialog gains a plain-language lead line when
// 4xx exist but no bypass attempt has run.
func TestWAFDetailLead(t *testing.T) {
	dir := fixtureDir(t)
	e, err := events.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	events.SetCurrent(e)
	events.SetStep("hunt")
	events.Emit(events.Request("GET", "https://example.test/api/x", 404, 10))
	_ = e.Close()
	events.SetCurrent(nil)
	m := NewLiveModel(dir, nil)
	lead := m.wafDetailLead()
	if !strings.Contains(lead, "not proof of a WAF") {
		t.Fatalf("WAF detail lead must qualify the 4xx count, got %q", lead)
	}
}

// :flow opens the FLOW + PLAN center view, and esc goes home.
func TestFlowCommandOpensFlowView(t *testing.T) {
	writeLive86Registry(t, false)
	m := NewLiveModel(fixtureDir(t), nil)
	m.navFlow()
	if m.viewMode != modeFlow {
		t.Fatalf("navFlow must set modeFlow, got %q", m.viewMode)
	}
	if got := m.View().Content; !strings.Contains(got, "FLOW + PLAN") || !strings.Contains(got, "FLOW — what happens") {
		t.Fatalf("flow view must render FLOW + PLAN:\n%s", got)
	}
	m.goBack()
	if m.viewMode != modeFindings {
		t.Fatalf("esc from flow must go home, got %q", m.viewMode)
	}
}

// FLOW (fixup 3, 3 Dec 2026): a tool still running under a phase
// whose checkpoint already fired "done" — the live session's
// sourcemapper case — must still mark YOU ARE HERE on that
// phase (shown running in the flow view), with hunt NEXT.
func TestFlowLinesMarksRunningToolPhase(t *testing.T) {
	writeLive86Registry(t, false)
	m := NewLiveModel(fixtureDir(t), nil)
	// The fixture has inventory counts but NO endpoints
	// checkpoint: status unknown, never done (P1-1).
	if got := m.phaseStatus(2); got != "unknown" {
		t.Fatalf("fixture endpoints must be unknown (no checkpoint), got %q", got)
	}
	start := events.ToolStart([]string{"sourcemapper", "-u", "http://example.test"})
	start.Step = "endpoints"
	m.applyEvent(start)
	if got := m.currentPhaseIdx(); got != 2 {
		t.Fatalf("current phase must be endpoints (2) while sourcemapper runs, got %d", got)
	}
	joined := strings.Join(m.flowLines(), "\n")
	for _, want := range []string{
		"● endpoints (running) — collect every endpoint + params into the inventory ◀ YOU ARE HERE",
		"? fingerprint (unknown) — identify the stack (server, framework, headers) ◀ NEXT",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("flow lines must contain %q:\n%s", want, joined)
		}
	}
	// And the tool finishing clears the marker again.
	m.applyEvent(events.ToolDone([]string{"sourcemapper", "-u", "http://example.test"}, 1, 25, "ran but exited with error: exit status 1"))
	if got := m.currentPhaseIdx(); got != -1 {
		t.Fatalf("current phase must be -1 once no tool runs, got %d", got)
	}
	if !strings.Contains(strings.Join(m.flowLines(), "\n"), "◀ LAST ACTIVE (no tool running)") {
		t.Fatalf("flow lines must mark LAST ACTIVE once no tool runs:\n%s", strings.Join(m.flowLines(), "\n"))
	}
	if strings.Contains(strings.Join(m.flowLines(), "\n"), "YOU ARE HERE") {
		t.Fatalf("flow lines must not mark YOU ARE HERE once no tool runs:\n%s", strings.Join(m.flowLines(), "\n"))
	}
}

// FLOW (fixup 5, 3 Dec 2026): with no tool running, the FLOW view
// still marks the phase of the latest activity as LAST ACTIVE —
// the live copy proved the gap (last tool_done 17:38:13, requests
// still flowing with step "discover", no marker at all).
func TestFlowLinesMarksLastActivePhase(t *testing.T) {
	writeLive86Registry(t, false)
	m := NewLiveModel(fixtureDir(t), nil)
	if got := m.currentPhaseIdx(); got != -1 {
		t.Fatalf("fixture must have no tool running, current phase %d", got)
	}
	req := events.Request("GET", "http://example.test/_nuxt/x.js", 200, 500)
	req.Step = "discover"
	m.applyEvent(req)
	joined := strings.Join(m.flowLines(), "\n")
	if !strings.Contains(joined, "discover (unknown) — crawl + enumerate subdomains and URLs into inventory.json ◀ LAST ACTIVE (no tool running)") {
		t.Fatalf("flow lines must mark the latest-activity phase LAST ACTIVE:\n%s", joined)
	}
	if strings.Contains(joined, "YOU ARE HERE") {
		t.Fatalf("flow lines must not claim YOU ARE HERE when no tool runs:\n%s", joined)
	}
	// A running tool wins over last activity: YOU ARE HERE
	// returns and LAST ACTIVE disappears.
	start := events.ToolStart([]string{"katana", "-u", "http://example.test"})
	start.Step = "discover"
	m.applyEvent(start)
	joined = strings.Join(m.flowLines(), "\n")
	if !strings.Contains(joined, "◀ YOU ARE HERE") {
		t.Fatalf("flow lines must mark YOU ARE HERE once a tool runs:\n%s", joined)
	}
	if strings.Contains(joined, "LAST ACTIVE") {
		t.Fatalf("flow lines must not show LAST ACTIVE once a tool runs:\n%s", joined)
	}
}
