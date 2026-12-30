package main

// NEXT122 journal final-bundle fix wave (28 Dec 2026).
// Audit: your_files/shikari-journal274-audit-2026-12-28.md --
// 274/274 hisaab judta tha par gate FAIL: (1) hunt-time
// resolution snapshot subset ka tha, 55-67 row report-time PATH
// inference se banti thi; (2) same work-dir re-hunt journal
// cumulative tha, per-hunt hisaab alag sabit nahi; (3) BC02/BC17
// candidate-attributed ran par runs=0; (4) payload approve-gated
// 9 hunter starved:no-surface padhte the; (5) final bundle
// assertion sum/reason/ran-runs check nahi karta tha.
// Har test pehle FAIL (probe), fix ke baad PASS.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Step 1: hunt-start resolution snapshot poora catalog (152),
// --install-tools subset se alag. Subset plan ke baad bhi
// resolution-snapshot.json har catalog tool ka hunt-time verdict
// rakhe, taaki report dusre PATH/HOME se regenerate ho to bhi
// registry row na hile.
func TestNext122ResolutionSnapshotFullCatalog(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("SHIKARI_TOOLS_BUNDLED_DIR", filepath.Join(home, "tools"))
	t.Setenv("SHIKARI_TOOLS_DIR", "")
	runDir := t.TempDir()
	// Subset consent, no download: plan sirf httpx ka banta hai.
	if err := huntInstallConsent([]string{"--no-install", "--install-tools", "httpx"}, runDir); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(runDir, "resolution-snapshot.json"))
	if err != nil {
		t.Fatalf("resolution-snapshot.json missing after hunt-start consent: %v", err)
	}
	var snap struct {
		CatalogTotal int      `json:"catalog_total"`
		PresentNames []string `json:"present_names"`
		Missing      []struct {
			Name string `json:"name"`
		} `json:"missing"`
		PlatformBlocked []struct {
			Name string `json:"name"`
		} `json:"platform_blocked"`
	}
	if err := json.Unmarshal(data, &snap); err != nil {
		t.Fatal(err)
	}
	if snap.CatalogTotal != 152 {
		t.Fatalf("snapshot catalog_total=%d, want 152 (full catalog, subset nahi)", snap.CatalogTotal)
	}
	seen := map[string]bool{}
	for _, n := range snap.PresentNames {
		seen[strings.ToLower(n)] = true
	}
	for _, r := range snap.Missing {
		seen[strings.ToLower(r.Name)] = true
	}
	for _, r := range snap.PlatformBlocked {
		seen[strings.ToLower(r.Name)] = true
	}
	if len(seen) != 152 {
		t.Fatalf("snapshot distinct verdicts=%d, want 152", len(seen))
	}
	loaded := loadResolutionSnapshot(runDir)
	if loaded == nil {
		t.Fatal("loadResolutionSnapshot nil with full snapshot on disk")
	}
	covered := len(loaded.Present) + len(loaded.Missing) + len(loaded.PlatformBlocked)
	if covered != 152 {
		t.Fatalf("loaded snapshot covers %d tools, want 152", covered)
	}
}

// Step 2: per-hunt journal epoch. hunt-epochs.jsonl ka latest
// fresh-hunt boundary offsets deta hai; loadRunJournal sirf
// current epoch ke toolruns fold kare -- hunt-1 me ran tool
// hunt-2 me bina chale ran na dikhe. Scheduling verdicts bhi
// epoch window se aayein.
func TestNext122JournalEpochPerHunt(t *testing.T) {
	runDir := t.TempDir()
	toolruns := strings.Join([]string{
		`{"id":"tr-1","tool":"prevonlytool","module":"tools_prevonlytool","status":"done","exit_code":0,"ts":"2026-12-28T10:00:00Z"}`,
		`{"id":"tr-2","tool":"currtool","module":"tools_currtool","status":"done","exit_code":0,"ts":"2026-12-28T11:00:00Z"}`,
	}, "\n") + "\n"
	if err := os.WriteFile(filepath.Join(runDir, "toolruns.jsonl"), []byte(toolruns), 0o600); err != nil {
		t.Fatal(err)
	}
	multiflow := strings.Join([]string{
		`{"checkpoint":"pre-external","flow_id":"prevtool.f1-x","tool":"prevtool","state":"not-triggered","reason":"signal-absent:prev","executed":false}`,
		`{"checkpoint":"pre-external","flow_id":"currtool.f1-x","tool":"currtool","state":"not-triggered","reason":"signal-absent:curr","executed":false}`,
	}, "\n") + "\n"
	if err := os.WriteFile(filepath.Join(runDir, "multiflow-accounting.jsonl"), []byte(multiflow), 0o600); err != nil {
		t.Fatal(err)
	}
	epoch := `{"epoch_id":"hunt-20261228-110000","command":"hunt","resume":false,"started_at":"2026-12-28T11:00:00Z","offsets":{"toolruns.jsonl":1,"coverage.jsonl":0,"multiflow-accounting.jsonl":1,"flow-decisions.jsonl":0},"prev_candidates":0}` + "\n"
	if err := os.WriteFile(filepath.Join(runDir, "hunt-epochs.jsonl"), []byte(epoch), 0o600); err != nil {
		t.Fatal(err)
	}
	j := loadRunJournal(runDir)
	for _, r := range j.Records {
		if strings.Contains(r.Name, "prevonlytool") {
			t.Fatalf("previous-hunt toolrun folded into current epoch journal: %+v", r)
		}
	}
	foundCurr := false
	for _, r := range j.Records {
		if strings.Contains(r.Name, "currtool") {
			foundCurr = true
		}
	}
	if !foundCurr {
		t.Fatal("current-epoch toolrun missing from journal")
	}
	if len(j.ToolRuns) != 1 {
		t.Fatalf("epoch ToolRuns=%d, want 1 (sirf current hunt)", len(j.ToolRuns))
	}
	verdicts := loadSchedulingVerdicts(runDir)
	if verdicts["prevtool"] != nil {
		t.Fatalf("previous-hunt scheduling verdict leaked: %+v", verdicts["prevtool"])
	}
	if verdicts["currtool"] == nil {
		t.Fatal("current-epoch scheduling verdict missing")
	}
}

// Step 3: candidate-attributed ran par runs=0 na ho. BC02
// (bc_api-key-leaks) candidate se ran banta hai; runs kam se kam
// candidate-producing invocation gin-e, wajah me attribution
// named ho.
func TestNext122CandidateRanRunsNonZero(t *testing.T) {
	m := &bundleModel{Candidates: []bundleFinding{
		{ID: "EV-BC01-1", Module: "bc_api-key-leaks", Title: "key leak candidate"},
		{ID: "EV-BC02-1", Module: "bc_account-takeover", Title: "takeover candidate"},
	}}
	rows := buildRegistryAccounting(m, &journalData{})
	var bc02 *registryRow
	for i := range rows {
		if rows[i].ID == "BC01" || rows[i].ID == "BC02" {
			if rows[i].Status != "ran" || rows[i].Runs < 1 {
				t.Fatalf("%s status=%s runs=%d, want ran runs>=1", rows[i].ID, rows[i].Status, rows[i].Runs)
			}
			bc02 = &rows[i]
		}
		if rows[i].Status == "ran" && rows[i].Runs == 0 {
			t.Fatalf("row %s status=ran runs=0 (candidate-attribution inference bina runs)", rows[i].ID)
		}
	}
	if bc02 == nil {
		t.Fatal("BC02 row missing")
	}
	if bc02.Status != "ran" || bc02.Runs < 1 {
		t.Fatalf("BC02 status=%s runs=%d, want ran runs>=1", bc02.Status, bc02.Runs)
	}
	if !strings.Contains(strings.ToLower(bc02.Reason), "candidate") {
		t.Fatalf("BC02 reason me candidate attribution named nahi: %q", bc02.Reason)
	}
}

// Step 4: payload approve-gated hunter blocked:approve padhe,
// starved:no-surface nahi. Degraded:partial alternate-only aur
// asal ran (gated-probe zikr) bina badle rahein.
func TestNext122StarvedTaxonomyApprove(t *testing.T) {
	got := normalizeHunterRowState("ran",
		"0 new candidate(s) - BC15: payload-gated, needs --payloads --approve payloads (no probe sent)")
	if got != "blocked:approve" {
		t.Fatalf("payload-gated hunter state=%s, want blocked:approve", got)
	}
	got = normalizeHunterRowState("done",
		"0 new candidate(s) - sql-injection-blind: payload-gated, needs --payloads --approve payloads (no probe sent)")
	if got != "blocked:approve" {
		t.Fatalf("PSW payload-gated state=%s, want blocked:approve", got)
	}
	if got := normalizeHunterRowState("ran",
		"0 new candidate(s) - degraded:partial alternate-only (detect-only; next: --approve graphql)"); got != "degraded:partial" {
		t.Fatalf("alternate-only state=%s, want degraded:partial (gate zikr alternate kaam na mitaye)", got)
	}
	if got := normalizeHunterRowState("ran",
		"0 new candidate(s) - mass-assignment: no JSON write routes in inventory (identify-only; core/api arm does the gated probe)"); got != "ran" {
		t.Fatalf("asal ran state=%s, want ran", got)
	}
	if got := normalizeHunterRowState("ran",
		"0 new candidate(s) - BC03: no login surface (no probe sent)"); got != "starved:no-surface" {
		t.Fatalf("asal no-surface state=%s, want starved:no-surface", got)
	}
}

// Step 3/5 assertion: bundle registry assertion sum, khali
// wajah, duplicate id aur ran+runs=0 pakde. assertBundleCounts
// ke andar ka registry hissa alag helper se test hota hai taaki
// poora bundle fixture na lage.
func TestNext122RegistryAssertion(t *testing.T) {
	good := []registryRow{
		{ID: "httpx", Kind: "tool", Status: "ran", Reason: "ran", NamedState: "ran", NextAction: "none", Runs: 1},
		{ID: "BC15", Kind: "hunter", Status: "blocked:approve", Reason: "payload-gated", NamedState: "cannot-run:approve-gated", NextAction: "approve", Runs: 1},
	}
	if err := assertRegistryAccounting(good, nil); err != nil {
		t.Fatalf("good rows assertion fail: %v", err)
	}
	bad := []registryRow{
		{ID: "BC02", Kind: "hunter", Status: "ran", Reason: "produced candidate(s)", NamedState: "ran", NextAction: "none", Runs: 0},
	}
	if err := assertRegistryAccounting(bad, nil); err == nil {
		t.Fatal("ran+runs=0 assertion pass ho gaya, want fail")
	}
	bad[0].Runs = 1
	bad[0].Reason = ""
	if err := assertRegistryAccounting(bad, nil); err == nil {
		t.Fatal("khali reason assertion pass ho gaya, want fail")
	}
	bad[0].Reason = "ran"
	bad = append(bad, bad[0])
	if err := assertRegistryAccounting(bad, nil); err == nil {
		t.Fatal("duplicate id assertion pass ho gaya, want fail")
	}
}
