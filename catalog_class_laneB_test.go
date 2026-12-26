package main

// Lane B catalog/offline hisaab tests (22 Dec 2026): census
// khud gin kar, har non-web row class + named wajah + ek user
// action, galat keyword-action zero, multiflow miss hisaab.

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"shikari/core/multiflow"
	"shikari/tools"
)

func laneBRows(t *testing.T) []registryRow {
	t.Helper()
	m := &bundleModel{Target: "example.test"}
	rows := buildRegistryAccounting(m, &journalData{ArtifactFiles: map[string][]byte{}})
	if len(rows) != 273 {
		t.Fatalf("registry rows = %d, want 273 (152 tools + 121 hunters)", len(rows))
	}
	return rows
}

// Census combine: 111 + 14 + 14 + 13 + 0 = 152 (next9 cewl flip), dedup by tool id.
func TestLaneBCatalogCensus(t *testing.T) {
	rows := laneBRows(t)
	byClass := map[string]int{}
	seen := map[string]bool{}
	hunters := 0
	for _, r := range rows {
		if seen[r.Kind+"\x00"+strings.ToLower(r.ID)] {
			t.Fatalf("duplicate registry row %s/%s", r.Kind, r.ID)
		}
		seen[r.Kind+"\x00"+strings.ToLower(r.ID)] = true
		if r.Kind == "hunter" {
			hunters++
			if r.Class != "hunter" {
				t.Errorf("hunter %s class = %q, want hunter", r.ID, r.Class)
			}
			continue
		}
		byClass[r.Class]++
	}
	want := map[string]int{
		tools.FlowWebPipeline: 111, tools.FlowCatalogOnly: 14,
		tools.FlowOfflineAnalysis: 14, tools.FlowNetwork: 13,
		tools.FlowWireless: 0,
	}
	total := 0
	for class, n := range want {
		if byClass[class] != n {
			t.Errorf("class %s = %d, want %d", class, byClass[class], n)
		}
		total += byClass[class]
	}
	if total != 152 || hunters != 121 || total+hunters != 273 {
		t.Errorf("census total=%d hunters=%d, want 152+121=273", total, hunters)
	}
	for _, class := range toolClassOrder {
		if toolClassMeaningHinglish(class) == "" {
			t.Errorf("class %s ki Hinglish definition khali hai", class)
		}
	}
}

// Har non-web row: class, reason me class+matlab, named state,
// ek user action. Manual rows ka state class ka hoga, keyword
// guess ka nahi (awscli/beef-xss/bandit regression).
func TestLaneBNonWebRowsNamedReasonAction(t *testing.T) {
	rows := laneBRows(t)
	nonWeb, manual, feeds := 0, 0, 0
	byID := map[string]registryRow{}
	for _, r := range rows {
		byID[strings.ToLower(r.ID)] = r
		if r.Kind != "tool" || !isNonWebClass(r.Class) {
			continue
		}
		nonWeb++
		if !strings.HasPrefix(r.Reason, "class="+r.Class+" (") {
			t.Errorf("%s reason class se shuru nahi: %.80q", r.ID, r.Reason)
		}
		if !strings.Contains(r.Reason, toolClassMeaningHinglish(r.Class)) {
			t.Errorf("%s reason me class ka matlab nahi", r.ID)
		}
		if strings.TrimSpace(r.NamedState) == "" || strings.TrimSpace(r.NextAction) == "" {
			t.Errorf("%s named_state/next_action khali: %q / %q", r.ID, r.NamedState, r.NextAction)
		}
		if strings.Contains(r.Reason, "bina-wajah") || strings.Contains(r.NamedState, "unspecified") {
			t.Errorf("%s bina-wajah row: state=%s reason=%.80q", r.ID, r.NamedState, r.Reason)
		}
		if r.Status == "not-applicable" {
			manual++
			if r.NamedState != "cannot-run:"+r.Class {
				t.Errorf("%s manual state = %s, want cannot-run:%s", r.ID, r.NamedState, r.Class)
			}
			if r.NextAction != classManualAction(r.Class) {
				t.Errorf("%s manual action class ka nahi: %q", r.ID, r.NextAction)
			}
		} else {
			feeds++
		}
	}
	// Manual/feeds split OS-dependent hai: linux-only non-web
	// tool Windows par not-applicable (manual bucket, WSL route
	// reason me), Linux par blocked/skipped (feeds bucket).
	// Dono pin gin kar: windows 39/2, linux 29/12 (next9:
	// cewl web-pipeline, non-web 42->41).
	wantManual, wantFeeds := 29, 12
	if runtime.GOOS == "windows" {
		wantManual, wantFeeds = 39, 2
	}
	if nonWeb != 41 || manual != wantManual || feeds != wantFeeds {
		t.Errorf("non-web=%d manual=%d feeds=%d, want 41/%d/%d on %s (post delete-catalog)", nonWeb, manual, feeds, wantManual, wantFeeds, runtime.GOOS)
	}
	// Keyword-trap regressions: pehle ye galat action dete the.
	// awscli/beef-xss/aircrack-ng delete-catalog me gaye;
	// bandit keep-tool hai, usi par keyword-trap regression.
	for id, bad := range map[string]string{
		"bandit": "no surface for this check",
	} {
		r := byID[id]
		if strings.Contains(r.NextAction, bad) {
			t.Errorf("%s galat keyword action ab bhi hai: %q", id, r.NextAction)
		}
	}
	// aircrack-ng delete-catalog me gaya (akela wireless tha):
	// registry me row hi nahi honi chahiye.
	if _, ok := byID["aircrack-ng"]; ok {
		t.Errorf("aircrack-ng row ab bhi hai, delete-catalog ke baad nahi honi chahiye")
	}
}

// report.md: har row, class census + definitions, wireless
// named, bina-wajah zero.
func TestLaneBReportMDClassHisaab(t *testing.T) {
	m := &bundleModel{Target: "example.test", Registry: laneBRows(t)}
	md := professionalReportMD(m)
	if n := strings.Count(md, "- registry-row "); n != 273 {
		t.Errorf("report.md registry rows = %d, want 273", n)
	}
	for _, want := range []string{
		"Tool classes -- catalog ka hisaab",
		"web-pipeline: 111", "catalog-only: 14",
		"offline-analysis: 14", "network: 13", "wireless: 0",
		"class: catalog-only", "class: offline-analysis", "class: network",
		"ek bhi tool miss nahi",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("report.md me %q nahi hai", want)
		}
	}
	if strings.Contains(md, "bina-wajah") {
		t.Error("report.md me bina-wajah row hai")
	}
}

// Multiflow sambandh: seeded har tool, job-driven sirf web;
// non-web miss list registry hisaab se cover hoti hai, aur
// multiflow-jobs ledger bundle me aata hai (not-recorded named).
func TestLaneBMultiflowMissHisaab(t *testing.T) {
	flow, err := tools.LoadFlow()
	if err != nil {
		t.Fatal(err)
	}
	classBy := map[string]string{}
	for _, e := range flow.Tools {
		classBy[strings.ToLower(e.Name)] = e.Class
	}
	reg := tools.SeedFlowRegistry()
	seededTools := map[string]bool{}
	seededFlows := map[string]int{}
	totalFlows := 0
	for _, set := range reg.Sets {
		seededTools[strings.ToLower(set.Tool)] = true
		seededFlows[classBy[strings.ToLower(set.Tool)]] += len(set.Flows)
		totalFlows += len(set.Flows)
		for _, f := range set.Flows {
			if f.Gate == "manual" && strings.TrimSpace(f.ManualReason) == "" {
				t.Errorf("manual flow %s bina manual_reason", f.ID)
			}
		}
	}
	if len(seededTools) != 152 || totalFlows != 443 {
		t.Errorf("seeded tools=%d flows=%d, want 152/443", len(seededTools), totalFlows)
	}
	wantFlows := map[string]int{
		tools.FlowWebPipeline: 341, tools.FlowCatalogOnly: 36,
		tools.FlowOfflineAnalysis: 37, tools.FlowNetwork: 29,
		tools.FlowWireless: 0,
	}
	for class, n := range wantFlows {
		if seededFlows[class] != n {
			t.Errorf("seeded flows %s = %d, want %d", class, seededFlows[class], n)
		}
	}
	// Job-driven variants: gin kar, class ke hisaab se.
	vars := multiflow.AllVariants()
	distinct, dupes := multiflow.DistinctFlowIDs(vars)
	if distinct != 58 || len(dupes) != 0 {
		t.Errorf("job-driven distinct=%d dupes=%v, want 58/[]", distinct, dupes)
	}
	for _, v := range vars {
		if classBy[strings.ToLower(v.Tool)] != tools.FlowWebPipeline {
			t.Errorf("job-driven variant %s non-web tool %s ka hai -- census update karo", v.FlowID, v.Tool)
		}
	}
	// Bundle ledger: absent source = named not-recorded.
	m := &bundleModel{Target: "example.test", Registry: laneBRows(t)}
	files, _, _ := bundleLedgerFiles(m, t.TempDir())
	ledger := string(files["journal/multiflow-jobs.jsonl"])
	if !strings.Contains(ledger, "not-recorded") {
		t.Errorf("multiflow ledger not-recorded named nahi: %q", ledger)
	}
	// Present source copy hota hai.
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "multiflow-jobs.jsonl"),
		[]byte("{\"flow_id\":\"nmap.f1\",\"state\":\"blocked\"}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	files, _, _ = bundleLedgerFiles(m, dir)
	if !strings.Contains(string(files["journal/multiflow-jobs.jsonl"]), "nmap.f1") {
		t.Error("multiflow-jobs.jsonl bundle me copy nahi hua")
	}
	// Coverage holes me class + named state + action.
	holes := string(files["coverage-holes.json"])
	if !strings.Contains(holes, "\"class\"") || !strings.Contains(holes, "\"named_state\"") {
		t.Error("coverage-holes me class/named_state nahi hai")
	}
}
