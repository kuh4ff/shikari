package main

// cmd_plan_test.go — R7 CLI tests (mirrors the R8 cmd test
// pattern: flag parsing is covered here, the engine is
// covered by core/planner tests, and plan consumption is
// covered by a cmdHunt event-stream test below).
//
// `shikari plan` sends nothing: the dry-run test uses a
// closed loopback port as the recorded target, so any send
// attempt would fail fast — the run must succeed anyway.

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"shikari/core/planner"
)

func writePlanFixtureRunDir(t *testing.T, dir string) string {
	t.Helper()
	scope := "target: 127.0.0.1\nin_scope:\n  - 127.0.0.1\nrate_limit: 100\n"
	if err := os.MkdirAll(filepath.Join(dir, "config"), 0o755); err != nil {
		t.Fatalf("mkdir config: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config", "scope.yaml"), []byte(scope), 0o644); err != nil {
		t.Fatalf("write scope.yaml: %v", err)
	}
	runDir := filepath.Join(dir, "runs", "abc")
	if err := os.MkdirAll(runDir, 0o755); err != nil {
		t.Fatalf("mkdir run dir: %v", err)
	}
	reqs := "{\"id\":\"req-1\",\"method\":\"GET\",\"url\":\"http://127.0.0.1:9/api/user/123\",\"host\":\"127.0.0.1\",\"path\":\"/api/user/123\",\"auth_type\":\"cookie\",\"auth_required\":true,\"param_classes\":{\"id\":\"id-like\",\"q\":\"free-text\"},\"body\":{\"kind\":\"json\",\"json\":{\"id\":\"123\"}}}\n" +
		"{\"id\":\"req-2\",\"method\":\"POST\",\"url\":\"http://127.0.0.1:9/api/order\",\"host\":\"127.0.0.1\",\"path\":\"/api/order\",\"auth_type\":\"cookie\",\"auth_required\":true,\"state_changing\":true,\"param_classes\":{\"item\":\"free-text\"},\"body\":{\"kind\":\"json\",\"json\":{\"item\":\"x\"}}}\n"
	if err := os.WriteFile(filepath.Join(runDir, "requests.jsonl"), []byte(reqs), 0o600); err != nil {
		t.Fatalf("write requests.jsonl: %v", err)
	}
	return runDir
}

func TestParsePlanFlagsDefaults(t *testing.T) {
	f, err := parsePlanFlags([]string{"--run-dir", "runs/abc"})
	if err != nil {
		t.Fatalf("parsePlanFlags: %v", err)
	}
	if f.runDir != "runs/abc" || f.outDir != "" || f.dryRun {
		t.Errorf("defaults wrong: %+v", f)
	}
}

func TestParsePlanFlagsRejectsUnknown(t *testing.T) {
	if _, err := parsePlanFlags([]string{"--run-dir", "runs/abc", "--bogus"}); err == nil {
		t.Fatal("parsePlanFlags must refuse an unknown flag")
	}
}

func TestCmdPlanRequiresRunDir(t *testing.T) {
	if err := cmdPlan([]string{"--dry-run"}); err == nil {
		t.Fatal("cmdPlan without --run-dir must fail")
	}
}

func TestCmdPlanDryRunSendsNothing(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	runDir := writePlanFixtureRunDir(t, dir)
	if err := cmdPlan([]string{"--run-dir", runDir, "--dry-run"}); err != nil {
		t.Fatalf("cmdPlan --dry-run: %v (a dry run must send nothing and succeed)", err)
	}
	// A dry run writes nothing.
	if _, err := os.Stat(filepath.Join(runDir, "plan.json")); !os.IsNotExist(err) {
		t.Fatal("dry run must not write plan.json")
	}
}

func TestCmdPlanWritesPlanRanked(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	runDir := writePlanFixtureRunDir(t, dir)
	if err := cmdPlan([]string{"--run-dir", runDir}); err != nil {
		t.Fatalf("cmdPlan: %v", err)
	}
	plan, err := planner.LoadPlan(filepath.Join(runDir, "plan.json"))
	if err != nil {
		t.Fatalf("LoadPlan on the written plan: %v", err)
	}
	if len(plan.Hypotheses) == 0 {
		t.Fatal("written plan has no hypotheses")
	}
	// Ranked: authz (payoff 1) first.
	if plan.Hypotheses[0].Class != planner.ClassAuthz {
		t.Fatalf("first hypothesis class = %q, want authz", plan.Hypotheses[0].Class)
	}
	for _, f := range []string{"summary.json", "summary.md"} {
		if _, err := os.Stat(filepath.Join(runDir, f)); err != nil {
			t.Fatalf("%s missing: %v", f, err)
		}
	}
}

func TestPlanHelpDocumentsEveryFlag(t *testing.T) {
	help, ok := commandHelp["plan"]
	if !ok {
		t.Fatal("commandHelp has no \"plan\" entry — `shikari plan --help` would fail")
	}
	for _, flag := range []string{
		"--run-dir", "--out", "--flows", "--store", "--target-type", "--dry-run",
	} {
		if !strings.Contains(help, flag) {
			t.Errorf("plan help does not document %s", flag)
		}
	}
	for _, want := range []string{"hypothesis", "--plan", "DESIGN.md"} {
		if !strings.Contains(help, want) {
			t.Errorf("plan help does not mention %q", want)
		}
	}
}

// huntEventOrder reads events.jsonl in dir and returns the
// Item values of hunter_start events, in order.
func huntEventOrder(t *testing.T, dir string) []string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, "events.jsonl"))
	if err != nil {
		t.Fatalf("read events.jsonl: %v", err)
	}
	var order []string
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var ev struct {
			Type string `json:"type"`
			Item string `json:"item"`
		}
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("parse event line %q: %v", line, err)
		}
		if ev.Type == "hunter_start" {
			order = append(order, ev.Item)
		}
	}
	return order
}

// hypothesisPlannedOrder returns the Item values of
// hypothesis_planned events, in order.
func hypothesisPlannedOrder(t *testing.T, dir string) []string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, "events.jsonl"))
	if err != nil {
		t.Fatalf("read events.jsonl: %v", err)
	}
	var order []string
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var ev struct {
			Type string `json:"type"`
			Item string `json:"item"`
		}
		if err := json.Unmarshal([]byte(line), &ev); err != nil {
			t.Fatalf("parse event line %q: %v", line, err)
		}
		if ev.Type == "hypothesis_planned" {
			order = append(order, ev.Item)
		}
	}
	return order
}

// writeHuntPlan writes a two-hypothesis plan (r8 first, then
// r2) into dir and returns its path.
func writeHuntPlan(t *testing.T, dir string) string {
	t.Helper()
	p := planner.NewPlan("127.0.0.1", "e-commerce", []planner.Hypothesis{
		{ID: "hyp-r8", Endpoint: "GET /api/user", Class: planner.ClassAPISurface, Claim: "api trusts identity", Falsification: "field authz enforced", PayoffRank: planner.PayoffAPISurface, Engine: planner.EngineR8, Status: planner.StatusOpen},
		{ID: "hyp-r2", Endpoint: "GET /api/user/123", Class: planner.ClassAuthz, Param: "id", Claim: "B can read A's object", Falsification: "B gets 403", PayoffRank: planner.PayoffAuthz, Engine: planner.EngineR2, Status: planner.StatusOpen},
	}, "test plan")
	path := filepath.Join(dir, "plan.json")
	if err := planner.WritePlan(path, p); err != nil {
		t.Fatalf("WritePlan: %v", err)
	}
	return path
}

func TestHuntPlanRunsEnginesInPlanOrder(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	dir := t.TempDir()
	chdir(t, dir)
	seedHuntDir(t, srv)
	planPath := writeHuntPlan(t, dir)
	if err := cmdHunt([]string{"--modules", "a01,h06", "--safe", "--plan", planPath}); err != nil {
		t.Fatalf("cmdHunt --plan: %v", err)
	}
	// The plan's hypotheses are announced in plan order.
	planned := hypothesisPlannedOrder(t, dir)
	if len(planned) != 2 || planned[0] != "hyp-r8" || planned[1] != "hyp-r2" {
		t.Fatalf("hypothesis_planned order = %v, want [hyp-r8 hyp-r2]", planned)
	}
	// The governed modules run in plan order: h06 (r8)
	// before a01 (r2).
	order := huntEventOrder(t, dir)
	h06, a01 := -1, -1
	for i, m := range order {
		if m == "h06" && h06 < 0 {
			h06 = i
		}
		if m == "a01" && a01 < 0 {
			a01 = i
		}
	}
	if h06 < 0 || a01 < 0 {
		t.Fatalf("hunter_start order = %v, want h06 and a01 both present", order)
	}
	if h06 > a01 {
		t.Fatalf("plan order violated: h06 at %d runs after a01 at %d (plan ranks r8 first)", h06, a01)
	}
}

func TestHuntWithoutPlanRunsFixedOrder(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	dir := t.TempDir()
	chdir(t, dir)
	seedHuntDir(t, srv)
	if err := cmdHunt([]string{"--modules", "a01,h06", "--safe"}); err != nil {
		t.Fatalf("cmdHunt: %v", err)
	}
	// No plan: the fixed --modules order runs, and no
	// hypothesis_planned event is emitted.
	if planned := hypothesisPlannedOrder(t, dir); len(planned) != 0 {
		t.Fatalf("hypothesis_planned events without --plan: %v", planned)
	}
	order := huntEventOrder(t, dir)
	h06, a01 := -1, -1
	for i, m := range order {
		if m == "h06" && h06 < 0 {
			h06 = i
		}
		if m == "a01" && a01 < 0 {
			a01 = i
		}
	}
	if h06 < 0 || a01 < 0 {
		t.Fatalf("hunter_start order = %v, want h06 and a01 both present", order)
	}
	if a01 > h06 {
		t.Fatalf("fixed order violated: a01 at %d runs after h06 at %d", a01, h06)
	}
}

func TestHuntPlanMissingFileRefuses(t *testing.T) {
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	dir := t.TempDir()
	chdir(t, dir)
	seedHuntDir(t, srv)
	err := cmdHunt([]string{"--modules", "a01,h06", "--safe", "--plan", filepath.Join(dir, "missing.json")})
	if err == nil {
		t.Fatal("hunt with a missing --plan file must fail")
	}
	if !strings.Contains(err.Error(), "--plan") {
		t.Fatalf("refusal must name --plan: %v", err)
	}
	if hits != 0 {
		t.Fatalf("refused hunt must send zero requests, got %d hit(s)", hits)
	}
}
