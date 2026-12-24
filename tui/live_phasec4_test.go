// Brain v2 Phase C (C4, DESIGN.md §7/§8): headless,
// deterministic golden tests for the four TUI strategy
// surfaces — the dashboard counter (quiet-when-zero), the
// tool-row strategy column, the tool-inspector strategy:
// line, and the unfreeze rebuild from strategy.json. No wall
// clock: every event carries a fixed timestamp, and the model
// clock (pollMsg ticks) is never sent.
package tui

import (
	"strings"
	"testing"
	"time"

	"shikari/core/events"
)

// strategyTime is the fixed event timestamp for every C4
// fixture event (determinism — updatedAt reads the event
// time, never time.Now()).
var strategyTime = time.Date(2026, 11, 30, 12, 0, 0, 0, time.FixedZone("IST", 5*60*60+30*60))

// strategyModel builds a live model on a fixture dir, with no
// events yet (the strategy surfaces start empty).
func strategyModel(t *testing.T) LiveModel {
	t.Helper()
	return NewLiveModelVerbose(fixtureDir(t), nil, false)
}

func applyStrategySelected(m *LiveModel, tool string, variants []string, seed string, budgetUsed, budget int, historySource string) {
	ev := events.StrategySelected(tool, variants, seed, budgetUsed, budget, historySource)
	ev.Ts = strategyTime
	m.applyEvent(ev)
}

func applyStrategyOutcome(m *LiveModel, tool, key, outcome string) {
	ev := events.StrategyOutcome(tool, key, outcome)
	ev.Ts = strategyTime
	m.applyEvent(ev)
}

// TestStrategyDashboardCounter: the dashboard strip shows no
// strategy counter before any selection (quiet-when-zero,
// like waf-bypass), then "strategy 2 selected · 1 confirmed
// · 1 empty" after two selections with one confirmed and one
// empty outcome. A second, validate-time outcome event for a
// selection that already recorded a tool-time outcome does
// NOT increment the counters again.
func TestStrategyDashboardCounter(t *testing.T) {
	m := strategyModel(t)
	if strings.Contains(m.dashboardLine(120), "strategy ") {
		t.Fatalf("dashboard must be quiet before any selection:\n%s", m.dashboardLine(120))
	}
	applyStrategySelected(&m, "nuclei", []string{"S96", "S97"}, "a3f9c21e", 1, 3, "exact")
	applyStrategyOutcome(&m, "nuclei", "a3f9c21e9d8c7b6a5", "confirmed")
	applyStrategySelected(&m, "dalfox", []string{"S15"}, "b2e71a90", 1, 3, "none")
	applyStrategyOutcome(&m, "dalfox", "b2e71a9098765432", "empty")
	// Width 200: dashboardLine truncates the strip to the
	// width (the counter is last in the strip, like
	// waf-bypass), so a 120-col render cuts it mid-segment.
	line := m.dashboardLine(200)
	if !strings.Contains(line, "strategy 2 selected · 1 confirmed · 1 empty") {
		t.Fatalf("dashboard must count 2 selected / 1 confirmed / 1 empty:\n%s", line)
	}
	// Validate-time outcome for the nuclei selection (the
	// same selection, second event): counters must not move.
	applyStrategyOutcome(&m, "nuclei", "a3f9c21e9d8c7b6a5", "rejected")
	line = m.dashboardLine(200)
	if !strings.Contains(line, "strategy 2 selected · 1 confirmed · 1 empty") {
		t.Fatalf("a validate-time outcome must not recount:\n%s", line)
	}
	if m.evStrategy["nuclei"].outcome != "rejected" {
		t.Fatalf("latest outcome must win in the map: %q", m.evStrategy["nuclei"].outcome)
	}
}

// TestStrategyToolRows: a tool row shows "strategy: baseline"
// with no live strategy, and "strategy: S96+S97 (seed
// a3f9c21e, 1/3)" once its selection arrives. The existing
// "exit=0" substring is preserved (the column appends).
func TestStrategyToolRows(t *testing.T) {
	m := strategyModel(t)
	exit := 0
	ev := events.ToolStart([]string{"nuclei", "-t", "example.test"})
	ev.Ts = strategyTime
	m.applyEvent(ev)
	ev = events.ToolDone([]string{"nuclei", "-t", "example.test"}, exit, 900, "")
	ev.Ts = strategyTime
	m.applyEvent(ev)
	rows := strings.Join(m.ToolRows(), "\n")
	if !strings.Contains(rows, "nuclei: exit=0") {
		t.Fatalf("tool row must keep the exit substring:\n%s", rows)
	}
	if !strings.Contains(rows, "strategy: baseline") {
		t.Fatalf("tool row must show baseline with no live strategy:\n%s", rows)
	}
	applyStrategySelected(&m, "nuclei", []string{"S96", "S97"}, "a3f9c21e", 1, 3, "exact")
	rows = strings.Join(m.ToolRows(), "\n")
	if !strings.Contains(rows, "strategy: S96+S97 (seed a3f9c21e, 1/3)") {
		t.Fatalf("tool row must show the live strategy column:\n%s", rows)
	}
	if strings.Contains(rows, "strategy: baseline") {
		t.Fatalf("baseline must be gone once a strategy is live:\n%s", rows)
	}
}

// TestStrategyInspector: the tool inspector's strategy: line
// sits immediately after the command: line and shows variants
// + seed + budget + history source + outcome; with no live
// strategy it shows the baseline line in the same position.
func TestStrategyInspector(t *testing.T) {
	m := strategyModel(t)
	ev := events.ToolStart([]string{"nuclei", "-t", "example.test"})
	ev.Ts = strategyTime
	m.applyEvent(ev)
	m.inspectorTool = "nuclei"
	m.toolSel = 0
	// centerW 120: the live strategy line is 82 chars, and
	// fitLines wraps past centerW-2 — a narrower panel
	// would split the line under test.
	g := layoutGeom{centerW: 120}
	_, _, lines := m.toolCenter(g, 20)
	// Markdown inspector: "command:" heading + fenced argv,
	// then the strategy bullet field after the command block.
	cmdIdx := -1
	stratIdx := -1
	for i, ln := range lines {
		plain := stripANSI(ln)
		if strings.Contains(plain, "command:") {
			cmdIdx = i
		}
		if strings.Contains(plain, "strategy:") {
			stratIdx = i
		}
	}
	if cmdIdx < 0 || stratIdx <= cmdIdx {
		t.Fatalf("strategy field must follow the command block (cmd %d, strategy %d):\n%s", cmdIdx, stratIdx, strings.Join(lines, "\n"))
	}
	if !strings.Contains(stripANSI(lines[stratIdx]), "strategy: baseline (no strategy selected for this tool)") {
		t.Fatalf("inspector must show baseline with no live strategy:\n%s", strings.Join(lines, "\n"))
	}
	applyStrategySelected(&m, "nuclei", []string{"S96", "S97"}, "a3f9c21e", 1, 3, "exact")
	applyStrategyOutcome(&m, "nuclei", "a3f9c21e9d8c7b6a5", "confirmed")
	_, _, lines = m.toolCenter(g, 20)
	stratIdx = -1
	for i, ln := range lines {
		if strings.Contains(stripANSI(ln), "strategy:") {
			stratIdx = i
		}
	}
	if stratIdx < 0 {
		t.Fatalf("inspector must show a strategy: line:\n%s", strings.Join(lines, "\n"))
	}
	want := "strategy: S96+S97 · seed a3f9c21e · budget 1/3 · history exact · outcome confirmed"
	if !strings.Contains(stripANSI(lines[stratIdx]), want) {
		t.Fatalf("inspector strategy line:\n got %q\nwant %q", lines[stratIdx], want)
	}
}

// TestStrategyRebuildFromAudit: unfreezing rebuilds the live
// map from strategy.json — a tool whose selection event was
// dropped (e.g. by an events.jsonl reset) reappears with its
// variants, and a validate outcome fills a pending entry. A
// live selection is never overwritten by the audit trail.
func TestStrategyRebuildFromAudit(t *testing.T) {
	dir := fixtureDir(t)
	writeFile(t, dir, "strategy.json", `[
{"tool":"nuclei","phase":"hunt","target_type":"saas-app","index":0,"variants":["S96","S97"],"seed":"a3f9c21e","history_used":true,"history_source":"exact","outcome":"confirmed","recorded_utc":"2026-11-30T06:00:00Z","strategy_key":"a3f9c21e9d8c7b6a5","budget_used":1,"budget":3},
{"tool":"dalfox","phase":"hunt","target_type":"saas-app","index":0,"variants":["S15"],"seed":"b2e71a90","history_used":false,"outcome":"empty","recorded_utc":"2026-11-30T06:01:00Z","strategy_key":"b2e71a9098765432","budget_used":1,"budget":3}
]`)
	m := NewLiveModelVerbose(dir, nil, false)
	m.rebuildStrategyFromAudit()
	st, ok := m.evStrategy["nuclei"]
	if !ok || len(st.variants) != 2 || st.variants[0] != "S96" || st.seed != "a3f9c21e" || st.budgetUsed != 1 || st.budget != 3 || st.historySource != "exact" || st.outcome != "confirmed" {
		t.Fatalf("audit rebuild must restore the nuclei state: %+v", st)
	}
	if m.strategyColumn("nuclei") != "S96+S97 (seed a3f9c21e, 1/3)" {
		t.Fatalf("rebuilt column: %q", m.strategyColumn("nuclei"))
	}
	if m.strategyColumn("dalfox") != "S15 (seed b2e71a90, 1/3)" {
		t.Fatalf("rebuilt column: %q", m.strategyColumn("dalfox"))
	}
	// A live selection wins over the audit trail: select a
	// different nuclei strategy, rebuild, the live one stays.
	applyStrategySelected(&m, "nuclei", []string{"S96", "S98"}, "c3d4e5f6", 2, 3, "same-type")
	m.rebuildStrategyFromAudit()
	if m.strategyColumn("nuclei") != "S96+S98 (seed c3d4e5f6, 2/3)" {
		t.Fatalf("rebuild must not overwrite a live selection: %q", m.strategyColumn("nuclei"))
	}
	// A pending live entry gains its validate outcome from
	// the audit trail (validate_outcome wins over outcome).
	writeFile(t, dir, "strategy.json", `[
{"tool":"nuclei","phase":"hunt","target_type":"saas-app","index":0,"variants":["S96","S98"],"seed":"c3d4e5f6","history_used":true,"history_source":"same-type","outcome":"confirmed","validate_outcome":"rejected","recorded_utc":"2026-11-30T06:02:00Z","strategy_key":"c3d4e5f6a1b2c3d4","budget_used":2,"budget":3}
]`)
	m.rebuildStrategyFromAudit()
	if m.evStrategy["nuclei"].outcome != "rejected" {
		t.Fatalf("rebuild must fill the validate outcome: %q", m.evStrategy["nuclei"].outcome)
	}
	// Counters are event-driven, not recomputed from the
	// audit trail (the trail can span hunts).
	if m.evStrategySel != 1 || m.evStrategyConf != 0 || m.evStrategyEmpty != 0 {
		t.Fatalf("rebuild must not touch the counters: sel %d conf %d empty %d", m.evStrategySel, m.evStrategyConf, m.evStrategyEmpty)
	}
}

// TestParseStrategyDetail: the selected Detail round-trips
// through the parser; a malformed segment never fails the
// parse, it just yields what parsed.
func TestParseStrategyDetail(t *testing.T) {
	variants, seed, used, budget := parseStrategyDetail("S96+S97+sev-critical · seed a3f9c21e · budget 1/3")
	if len(variants) != 3 || variants[0] != "S96" || variants[2] != "sev-critical" {
		t.Fatalf("variants: %v", variants)
	}
	if seed != "a3f9c21e" || used != 1 || budget != 3 {
		t.Fatalf("seed %q budget %d/%d", seed, used, budget)
	}
	variants, seed, used, budget = parseStrategyDetail("S15 · seed 0123456789abcdef · budget 2/3")
	if len(variants) != 1 || variants[0] != "S15" || seed != "0123456789abcdef" || used != 2 || budget != 3 {
		t.Fatalf("single-variant parse: %v %q %d/%d", variants, seed, used, budget)
	}
	variants, seed, used, budget = parseStrategyDetail("garbage without separators")
	if len(variants) != 1 || variants[0] != "garbage without separators" || seed != "" || used != 0 || budget != 0 {
		t.Fatalf("malformed parse must degrade, not fail: %v %q %d/%d", variants, seed, used, budget)
	}
	variants, seed, used, budget = parseStrategyDetail("")
	if len(variants) != 0 || seed != "" || used != 0 || budget != 0 {
		t.Fatalf("empty detail: %v %q %d/%d", variants, seed, used, budget)
	}
}
