package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"shikari/core"
	"shikari/core/oast"
)

func oastTwinHome(t *testing.T) (home, runDir string, scope *core.Scope) {
	t.Helper()
	home = t.TempDir()
	runDir = filepath.Join(home, "runs", "run1")
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		t.Fatal(err)
	}
	scope = &core.Scope{Target: "lab.example", InScope: []string{"lab.example"}}
	return home, runDir, scope
}

func oastTwinRecord() oast.Record {
	return oast.Record{Token: "s1-aaaa1111bbbb2222", Class: "ssrf", Hunter: "H07", Method: "GET",
		Endpoint: "https://lab.example/fetch", Param: "url",
		ChainID: "chain.ssrf-cloud", StepID: "confirm-ssrf", RunDir: "run1"}
}

func oastTwinLog(t *testing.T, home, token string) string {
	t.Helper()
	logPath := filepath.Join(home, "config", "oast-client.log")
	_ = os.MkdirAll(filepath.Dir(logPath), 0o755)
	line := `{"protocol":"http","unique-id":"u1","full-id":"abc","raw-request":"GET /oast/` + token + ` HTTP/1.1\r\nHost: abc.oast.fun\r\nUser-Agent: Mozilla/5.0\r\n\r\n","remote-address":"203.0.113.9","timestamp":"2026-12-29T10:00:00Z"}` + "\n"
	if err := os.WriteFile(logPath, []byte(line), 0o600); err != nil {
		t.Fatal(err)
	}
	return logPath
}

func TestOASTLateHitMintsCandidateAndReopensHop(t *testing.T) {
	home, runDir, scope := oastTwinHome(t)
	if err := oast.AppendRecord(home, oastTwinRecord()); err != nil {
		t.Fatal(err)
	}
	logPath := oastTwinLog(t, home, "s1-aaaa1111bbbb2222")
	counts := pollOASTLateHits(home, []string{logPath}, scope)
	if counts.Resolved != 1 || counts.Minted != 1 || counts.Reopened != 1 || counts.Unmatched != 0 {
		t.Fatalf("counts %+v want resolved/minted/reopened 1/1/1 unmatched 0", counts)
	}
	cands := loadRunCandidates143(runDir)
	if len(cands) != 1 || cands[0].Module != "oast-late" || !core.IsLabelledCandidate(cands[0]) {
		t.Fatalf("candidate mint galat: %+v", cands)
	}
	if len(cands[0].Signals) != 1 || cands[0].Signals[0] != "oast-callback" {
		t.Fatalf("ek signal hi chahiye: %v", cands[0].Signals)
	}
	// chains.json: hop evidenced, confirmed nahi, next hop queued.
	data, err := os.ReadFile(filepath.Join(runDir, "chains.json"))
	if err != nil {
		t.Fatal(err)
	}
	var rep chainLoopReport
	if err := json.Unmarshal(data, &rep); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, hr := range rep.Hosts {
		for _, res := range hr.Results {
			if res.ChainID == "chain.ssrf-cloud" {
				found = true
				if res.HopStates["confirm-ssrf"] != "evidenced" {
					t.Fatalf("hop state %q want evidenced (confirmed kabhi nahi)", res.HopStates["confirm-ssrf"])
				}
				if res.ImpactClaimed {
					t.Fatal("ek OAST signal par impact claim ho gaya")
				}
			}
		}
	}
	if !found {
		t.Fatal("chains.json me chain.ssrf-cloud nahi")
	}
	if len(counts.NextHops) == 0 || !strings.Contains(strings.Join(counts.NextHops, " "), "metadata-shape") {
		t.Fatalf("next hop queued named nahi: %v", counts.NextHops)
	}
	if rep.OASTLateMinted != 1 || rep.OASTChainReopened != 1 {
		t.Fatalf("chains.json OAST gin-ti galat: %+v", rep)
	}
}

func TestOASTLateHitCleanTwinMintsNothing(t *testing.T) {
	home, runDir, scope := oastTwinHome(t)
	if err := oast.AppendRecord(home, oastTwinRecord()); err != nil {
		t.Fatal(err)
	}
	logPath := filepath.Join(home, "config", "oast-client.log")
	_ = os.MkdirAll(filepath.Dir(logPath), 0o755)
	_ = os.WriteFile(logPath, []byte("{}\n"), 0o600)
	counts := pollOASTLateHits(home, []string{logPath}, scope)
	if counts.Resolved != 0 || counts.Minted != 0 || counts.Reopened != 0 {
		t.Fatalf("clean twin counts %+v want sab 0 named", counts)
	}
	if len(loadRunCandidates143(runDir)) != 0 {
		t.Fatal("clean twin me candidate ban gaya")
	}
}

func TestOASTLateHitSelfTestNeverCandidate(t *testing.T) {
	home, runDir, scope := oastTwinHome(t)
	rec := oastTwinRecord()
	rec.Token, rec.Class = "shikari-setup-deadbeef", "self-test"
	counts := consumeOASTLateHits(home, []oast.Record{rec}, scope)
	if counts.SelfTest != 1 || counts.Minted != 0 || len(loadRunCandidates143(runDir)) != 0 {
		t.Fatalf("self-test candidate bana: %+v", counts)
	}
}

func TestOASTReopenUnknownChainCountedNotSprayed(t *testing.T) {
	home, _, scope := oastTwinHome(t)
	rec := oastTwinRecord()
	rec.ChainID, rec.StepID = "chain.invented", "nope"
	counts := consumeOASTLateHits(home, []oast.Record{rec}, scope)
	if counts.Minted != 1 || counts.Reopened != 0 || counts.Unmatched != 1 {
		t.Fatalf("ajnabi chain counts %+v want minted 1 reopened 0 unmatched 1", counts)
	}
}

func TestOASTLateHitUnattributedOldRecord(t *testing.T) {
	home, runDir, scope := oastTwinHome(t)
	rec := oastTwinRecord()
	rec.RunDir, rec.ChainID, rec.StepID = "", "", ""
	counts := consumeOASTLateHits(home, []oast.Record{rec}, scope)
	if counts.Unattributed != 1 || counts.Minted != 0 {
		t.Fatalf("purana record counts %+v want unattributed 1 minted 0", counts)
	}
	if len(loadRunCandidates143(runDir)) != 0 {
		t.Fatal("unattributed candidate current run me ghus gaya")
	}
	// Out-of-scope host: mint 0 named.
	rec2 := oastTwinRecord()
	rec2.Token, rec2.Endpoint = "s1-cccc3333dddd4444", "https://other.example/fetch"
	counts2 := consumeOASTLateHits(home, []oast.Record{rec2}, scope)
	if counts2.OutOfScope != 1 || counts2.Minted != 0 {
		t.Fatalf("out-of-scope counts %+v want 1/0", counts2)
	}
}

func TestOASTLateHitRescanIdempotent(t *testing.T) {
	home, runDir, scope := oastTwinHome(t)
	if err := oast.AppendRecord(home, oastTwinRecord()); err != nil {
		t.Fatal(err)
	}
	logPath := oastTwinLog(t, home, "s1-aaaa1111bbbb2222")
	first := pollOASTLateHits(home, []string{logPath}, scope)
	second := pollOASTLateHits(home, []string{logPath}, scope)
	if first.Minted != 1 || second.Resolved != 0 || second.Minted != 0 {
		t.Fatalf("rescan idempotent nahi: first %+v second %+v", first, second)
	}
	if len(loadRunCandidates143(runDir)) != 1 {
		t.Fatalf("candidate dohra bana: %d", len(loadRunCandidates143(runDir)))
	}
	// Dusra consumer wahi record dobara de to bhi mint 0.
	again := consumeOASTLateHits(home, []oast.Record{oastTwinRecord()}, scope)
	if again.Minted != 0 || len(loadRunCandidates143(runDir)) != 1 {
		t.Fatalf("dedup token toota: %+v", again)
	}
}
