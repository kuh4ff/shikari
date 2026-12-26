package main

// NEXT19 hunt lane: registry candidate attribution truth.
// Baseline NEXT18 lab bundle proof: findings 17 rows, registry
// confirmed sum 10 -- a01_access (2) + inj_* (5) candidates
// attributed to no row; psw_<slug> rows kept pre-truth counts
// (candidates semantics alag); ran H01/H16 rows runs=0;
// unmapped module (a05_config, no hunter row) silently
// dropped. Ran mint 0: status counts unchanged, sirf
// attribution/runs/unmapped-naming sach hua.

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestNext19CandidateRowKeyAliases(t *testing.T) {
	cases := map[string]string{
		"a01_access":                 "H01",
		"inj_sqli":                   "PSW01",
		"inj_ssti":                   "PSW10",
		"inj_ldap":                   "BC28",
		"inj_nosql":                  "BC31",
		"inj_ssi":                    "BC37",
		"inj_xpath":                  "BC42",
		"inj_hpp":                    "BC20",
		"post_inj_sqli":              "PSW01",
		"ws_inj_nosql":               "BC31",
		"post_h16_payload":           "H16",
		"ws_h16_payload":             "H16",
		"h16_payload":                "H16",
		"h42_specdrift":              "H42",
		"psw_information-disclosure": "PSW04",
		"psw_sql-injection-blind":    "PSW01",
		"bc_nosql-injection":         "BC31",
		"tools_nikto":                "nikto",
		"a05_config":                 "a05_config", // no row: unmapped, named
		"inj_unknownclass":           "inj_unknownclass",
	}
	for mod, want := range cases {
		if got := candidateRowKey(mod); got != want {
			t.Errorf("candidateRowKey(%q) = %q, want %q", mod, got, want)
		}
	}
	if got := canonicalModuleIdentity("psw_information-disclosure"); got != "PSW04" {
		t.Errorf("canonicalModuleIdentity(psw_) = %q, want PSW04", got)
	}
}

func TestNext19AttributionSumAndUnmappedNamed(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "auth-surface.json"), `{"live_sessions":0}`)
	m := &bundleModel{
		RunDir: dir,
		Findings: []bundleFinding{
			{ID: "EV-A01-R001", Module: "a01_access"},
			{ID: "EV-A01-R002", Module: "a01_access"},
			{ID: "EV-SQLI-001", Module: "inj_sqli"},
			{ID: "EV-NOSQL-001", Module: "inj_nosql"},
			{ID: "EV-PSW04-001", Module: "psw_information-disclosure"},
			{ID: "EV-A05-001", Module: "a05_config"},
		},
		NeedsReview: []bundleFinding{{ID: "EV-HPP-001", Module: "inj_hpp"}},
		Rejected:    []bundleFinding{{ID: "EV-PSW03-001", Module: "psw_business-logic-client-price"}},
		Registry: []registryRow{
			{ID: "H01", Kind: "hunter", Module: "a01", Status: "ran", Reason: "2 new candidate(s)", Runs: 1},
			{ID: "PSW01", Kind: "hunter", Module: "sql-injection-blind", Status: "ran", Reason: "1 new candidate(s)", Runs: 1},
			{ID: "BC31", Kind: "hunter", Module: "nosql-injection", Status: "ran", Reason: "1 new candidate(s)", Runs: 1},
			{ID: "PSW04", Kind: "hunter", Module: "information-disclosure", Status: "ran", Reason: "1 new candidate(s)", Runs: 1},
			{ID: "BC20", Kind: "hunter", Module: "http-parameter-pollution", Status: "ran", Reason: "1 new candidate(s)", Runs: 1},
			{ID: "PSW03", Kind: "hunter", Module: "business-logic-client-price", Status: "ran", Reason: "1 new candidate(s)", Runs: 1},
		},
	}
	registryTruthPass(m)
	byID := map[string]registryRow{}
	sum, conf := 0, 0
	for _, r := range m.Registry {
		byID[r.ID] = r
		sum += r.Candidates
		conf += r.Confirmed
	}
	// Universe 8 distinct = mapped rows 7 + unmapped a05_config 1.
	if sum != 7 || conf != 5 {
		t.Fatalf("registry sum cand=%d conf=%d, want 7/5 (rows %+v)", sum, conf, m.Registry)
	}
	if byID["H01"].Candidates != 2 || byID["H01"].Confirmed != 2 {
		t.Fatalf("H01 attribution %+v, want cand2/conf2", byID["H01"])
	}
	// H01 produced candidates: live_sessions=0 par bhi
	// blocked:session flip nahi (guest arm sach me chala).
	if byID["H01"].Status != "ran" {
		t.Fatalf("H01 status %s, want ran (candidates produced)", byID["H01"].Status)
	}
	// PSW rejected row: candidates = total produced (truth
	// semantics har row par ek jaisi), rejected alag.
	if byID["PSW03"].Candidates != 1 || byID["PSW03"].Rejected != 1 {
		t.Fatalf("PSW03 %+v, want cand1/rej1", byID["PSW03"])
	}
	if m.UnmappedCandidateModules["a05_config"] != 1 || len(m.UnmappedCandidateModules) != 1 {
		t.Fatalf("unmapped = %v, want a05_config:1 only", m.UnmappedCandidateModules)
	}
	if note := unmappedCandidateNote(m); !strings.Contains(note, "a05_config 1") ||
		!strings.Contains(note, "attributed to no row") {
		t.Fatalf("unmapped note missing truth: %q", note)
	}
	if got := bundleCounts(m)["registry_unmapped_candidates"]; got != 1 {
		t.Fatalf("counts registry_unmapped_candidates = %d, want 1", got)
	}
}

func TestNext19HunterRunsNotZeroWhenCheckpointRan(t *testing.T) {
	// Scorecard-key evidence (module=H01/H16, runs=0) vs
	// checkpoint record (name=a01/h16_clientside, runs=1):
	// equal rank par runs wala jeete, ran row runs=0 jhooth
	// band. Sum bhi nahi (wahi record alias keys par hai).
	m := &bundleModel{
		Scorecard: []hunterScore{
			{Module: "H01", Status: "done", Reason: "2 new candidate(s)"},
			{Module: "H16", Status: "done", Reason: "0 new candidate(s)"},
		},
	}
	j := &journalData{Records: []journalRecord{
		{Kind: "checkpoint", Name: "a01", Module: "a01", Status: "done", Reason: "2 new candidate(s)"},
		{Kind: "checkpoint", Name: "h16_clientside", Module: "h16_clientside", Status: "done", Reason: "0 new candidate(s)"},
	}}
	rows := buildRegistryAccounting(m, j)
	byID := map[string]registryRow{}
	for _, r := range rows {
		byID[r.ID] = r
	}
	for _, id := range []string{"H01", "H16"} {
		if byID[id].Status != "ran" || byID[id].Runs != 1 {
			t.Fatalf("%s = status %s runs %d, want ran/1", id, byID[id].Status, byID[id].Runs)
		}
	}
}
