package main

// NEXT130 C1/C2 lab proof: cell ledger -> chain hop
// evidence/refutation + chain -> hypothesis journal.
// Lab hosts only, loop sends no requests.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"shikari/core"
)

func next130Cell(endpoint, param, class, method, verdict, signal, reason string) core.CellRecord {
	return core.CellRecord{
		Endpoint: endpoint, Param: param, ParamKind: "query",
		Class: class, Method: method, Runner: class + "-deep",
		Verdict: verdict, Probes: 3, ControlOK: verdict != core.CellNotTested,
		Signal: signal, Reason: reason,
	}
}

func cellHopStates(rep chainLoopReport, host string) map[string]string {
	out := map[string]string{}
	for _, hr := range rep.Hosts {
		if hr.Host != host {
			continue
		}
		for _, rec := range hr.CellHops {
			out[rec.ChainID+"/"+rec.StepID+"/"+rec.State] = rec.Reason
			if len(rec.ProofRefs) == 0 {
				out["NO-PROOF-REF"] = rec.ChainID + "/" + rec.StepID
			}
		}
	}
	return out
}

// C1 core: candidate SSRF cell evidences confirm-ssrf (proof ref
// cell id+hash), proven-clean redirect cell refutes
// confirm-redirect, next hops queue only behind the evidenced
// hop, impact 0, chain hypotheses planned + deduped on re-run.
func TestNext130CandidateCellEvidencesCleanCellRefutes(t *testing.T) {
	dir := t.TempDir()
	writeChainLabAssets(t, dir, "a.example.com")
	cells := []core.CellRecord{
		next130Cell("https://a.example.com/fetch", "url", "ssrf", "marker-fetch",
			core.CellCandidate, "marker fetched server-side", ""),
		next130Cell("https://a.example.com/go", "next", "open-redirect", "redirect-chain",
			core.CellProvenClean, "methods redirect-chain completed; no signal fired", ""),
	}
	if _, err := core.AppendCellRecords(dir, cells); err != nil {
		t.Fatal(err)
	}
	in := chainLoopInput{RunDir: dir, Target: "a.example.com", Phase: "hunt",
		Inventory: chainLabInventory("a.example.com")}
	rep, err := runChainLoop(in)
	if err != nil {
		t.Fatal(err)
	}
	if got := hopState(rep, "a.example.com", "chain.ssrf-cloud", "confirm-ssrf"); got != "evidenced" {
		t.Fatalf("confirm-ssrf %q want evidenced from candidate cell", got)
	}
	if got := hopState(rep, "a.example.com", "chain.redirect-oauth", "confirm-redirect"); got != "refuted" {
		t.Fatalf("confirm-redirect %q want refuted from proven-clean cell", got)
	}
	if rep.DistinctCells != 2 || rep.CellCandidateMapped != 1 || rep.CellClean != 1 ||
		rep.DistinctHopsCellEvid != 2 || rep.DistinctHopsRefuted != 1 {
		t.Fatalf("cell counts cells=%d cand=%d clean=%d cellEvid=%d refuted=%d",
			rep.DistinctCells, rep.CellCandidateMapped, rep.CellClean,
			rep.DistinctHopsCellEvid, rep.DistinctHopsRefuted)
	}
	if rep.ImpactClaimed != 0 {
		t.Fatalf("impact %d want 0 (cell evidences, never confirms)", rep.ImpactClaimed)
	}
	states := cellHopStates(rep, "a.example.com")
	if _, bad := states["NO-PROOF-REF"]; bad {
		t.Fatalf("cell hop record without proof ref: %v", states)
	}
	if _, ok := states["chain.ssrf-cloud/confirm-ssrf/evidenced"]; !ok {
		t.Fatalf("missing evidenced cell record: %v", states)
	}
	if _, ok := states["chain.redirect-oauth/confirm-redirect/refuted"]; !ok {
		t.Fatalf("missing refuted cell record: %v", states)
	}
	// Next hops: metadata-shape + internal-fingerprint queued
	// behind evidenced SSRF; oauth-code NOT queued behind
	// refuted redirect.
	for _, hr := range rep.Hosts {
		for _, nh := range hr.NextHops {
			if nh.ChainID == "chain.redirect-oauth" {
				t.Fatalf("next hop queued behind refuted hop: %+v", nh)
			}
		}
	}
	if rep.DistinctNextHopsQueued != 2 {
		t.Fatalf("next hops %d want 2", rep.DistinctNextHopsQueued)
	}
	// C2: chain-source hypotheses journaled, deduped on re-run.
	if rep.ChainHypothesesPlanned != 2 {
		t.Fatalf("chain hypotheses planned %d want 2", rep.ChainHypothesesPlanned)
	}
	data, err := os.ReadFile(filepath.Join(dir, "hypotheses.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	chainRows := 0
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		var ev hypothesisEvent
		if json.Unmarshal([]byte(line), &ev) != nil {
			t.Fatalf("bad journal row %q", line)
		}
		if ev.Source == "chain" && ev.Event == "planned" {
			chainRows++
			if !strings.Contains(ev.Hypothesis.Claim, "chain.ssrf-") ||
				ev.Hypothesis.Falsification == "" || ev.Hypothesis.PayoffRank == 0 {
				t.Fatalf("chain hypothesis claim/falsification/rank adhura: %+v", ev.Hypothesis)
			}
		}
	}
	if chainRows != 2 {
		t.Fatalf("chain journal rows %d want 2", chainRows)
	}
	rep2, err := runChainLoop(in)
	if err != nil {
		t.Fatal(err)
	}
	if rep2.ChainHypothesesPlanned != 0 || rep2.ChainHypothesesDeduped != 2 {
		t.Fatalf("re-run planned=%d deduped=%d want 0/2",
			rep2.ChainHypothesesPlanned, rep2.ChainHypothesesDeduped)
	}
	t.Log(chainLoopSummaryLine(rep))
}

// Partial truth never refutes: clean beside gap = blocked-gap;
// shape-off candidate evidences nothing; unmapped class counted.
func TestNext130PartialCleanGapAndShapeOffDoNotRefuteOrEvidence(t *testing.T) {
	dir := t.TempDir()
	cells := []core.CellRecord{
		next130Cell("https://a.example.com/go", "next", "open-redirect", "redirect-chain",
			core.CellProvenClean, "no signal fired", ""),
		next130Cell("https://a.example.com/jump", "next", "open-redirect", "none-attempted",
			core.CellNotTested, "", "budget-cap reached this point"),
		// SSRF candidate whose method does not prove server fetch.
		next130Cell("https://a.example.com/fetch", "url", "ssrf", "echo-reflection",
			core.CellCandidate, "url echoed in page", ""),
		next130Cell("https://a.example.com/page", "q", "ssi", "echo-directive",
			core.CellCandidate, "ssi echo evaluated", ""),
	}
	rep, err := runChainLoop(chainLoopInput{
		RunDir: dir, Target: "a.example.com", Phase: "hunt",
		Cells: cells, Inventory: chainLabInventory("a.example.com"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := hopState(rep, "a.example.com", "chain.redirect-oauth", "confirm-redirect"); got == "refuted" {
		t.Fatalf("partial clean+gap refuted hop, want blocked-gap record only")
	}
	if got := hopState(rep, "a.example.com", "chain.ssrf-cloud", "confirm-ssrf"); got == "evidenced" {
		t.Fatalf("shape-off ssrf candidate evidenced hop")
	}
	if rep.CellCandidateShapeOff != 1 || rep.CellUnmapped != 1 ||
		rep.CellUnmappedByClass["ssi"] != 1 || rep.CellGap != 1 {
		t.Fatalf("counts shapeOff=%d unmapped=%d byClass=%v gap=%d",
			rep.CellCandidateShapeOff, rep.CellUnmapped, rep.CellUnmappedByClass, rep.CellGap)
	}
	states := cellHopStates(rep, "a.example.com")
	if _, ok := states["chain.redirect-oauth/confirm-redirect/blocked-gap"]; !ok {
		t.Fatalf("missing blocked-gap record: %v", states)
	}
	if rep.ImpactClaimed != 0 || rep.DistinctHopsRefuted != 0 {
		t.Fatalf("impact=%d refuted=%d want 0/0", rep.ImpactClaimed, rep.DistinctHopsRefuted)
	}
}

// Candidate on one endpoint + clean on another: evidenced AND
// refuted-for-endpoint, dono record, chain refute nahi hoti.
func TestNext130CandidateAndCleanEndpointsCoexist(t *testing.T) {
	dir := t.TempDir()
	writeChainLabAssets(t, dir, "a.example.com")
	cells := []core.CellRecord{
		next130Cell("https://a.example.com/fetch", "url", "ssrf", "marker-fetch",
			core.CellCandidate, "marker fetched", ""),
		next130Cell("https://a.example.com/proxy", "url", "ssrf", "marker-fetch",
			core.CellProvenClean, "no signal fired", ""),
	}
	rep, err := runChainLoop(chainLoopInput{
		RunDir: dir, Target: "a.example.com", Phase: "hunt",
		Cells: cells, Inventory: chainLabInventory("a.example.com"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := hopState(rep, "a.example.com", "chain.ssrf-cloud", "confirm-ssrf"); got != "evidenced" {
		t.Fatalf("confirm-ssrf %q want evidenced", got)
	}
	states := cellHopStates(rep, "a.example.com")
	if _, ok := states["chain.ssrf-cloud/confirm-ssrf/refuted-for-endpoint"]; !ok {
		t.Fatalf("missing refuted-for-endpoint record: %v", states)
	}
	if rep.DistinctHopsRefuted != 0 {
		t.Fatalf("refuted hops %d want 0 (endpoint-bound only)", rep.DistinctHopsRefuted)
	}
}

// Validate-rejected candidate refutes its hop; needs-review
// (excluded only) does not. Cell evidence + one confirmed hop
// still claims no impact (har hop confirmed shart).
func TestNext130ValidateRejectedRefutesNeedsReviewDoesNot(t *testing.T) {
	dir := t.TempDir()
	writeChainLabAssets(t, dir, "a.example.com")
	cands := []core.Candidate{
		{ID: "EV-R", Module: "h07_ssrf", Title: "SSRF candidate", URL: "https://a.example.com/fetch?url=x"},
		{ID: "EV-N", Module: "psw09_redirect", Title: "Open redirect candidate", URL: "https://a.example.com/go?next=x"},
	}
	rep, err := runChainLoop(chainLoopInput{
		RunDir: dir, Target: "a.example.com", Phase: "validate",
		Candidates: cands, ExcludedIDs: []string{"EV-R", "EV-N"},
		RefutedIDs: []string{"EV-R"}, Cells: []core.CellRecord{},
		Inventory: chainLabInventory("a.example.com"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := hopState(rep, "a.example.com", "chain.ssrf-cloud", "confirm-ssrf"); got != "refuted" {
		t.Fatalf("rejected ssrf hop %q want refuted", got)
	}
	if got := hopState(rep, "a.example.com", "chain.redirect-oauth", "confirm-redirect"); got == "refuted" {
		t.Fatalf("needs-review redirect hop refuted, want undecided")
	}
	if rep.DistinctHopsRefuted != 2 { // ssrf-cloud + ssrf-internal confirm-ssrf
		t.Fatalf("refuted hops %d want 2 distinct", rep.DistinctHopsRefuted)
	}
	for _, hr := range rep.Hosts {
		for _, nh := range hr.NextHops {
			if strings.HasPrefix(nh.ChainID, "chain.ssrf-") {
				t.Fatalf("next hop queued behind refuted ssrf hop: %+v", nh)
			}
		}
	}
}

// Cross-host: host B candidate cell host A ka hop evidence nahi
// karta, position host-bound rehti hai.
func TestNext130CrossHostCellDoesNotEvidence(t *testing.T) {
	dir := t.TempDir()
	cells := []core.CellRecord{
		next130Cell("https://b.example.com/fetch", "url", "ssrf", "marker-fetch",
			core.CellCandidate, "marker fetched", ""),
	}
	rep, err := runChainLoop(chainLoopInput{
		RunDir: dir, Target: "a.example.com", Phase: "hunt",
		Cells: cells, Inventory: chainLabInventory("a.example.com"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if got := hopState(rep, "a.example.com", "chain.ssrf-cloud", "confirm-ssrf"); got == "evidenced" {
		t.Fatalf("host B cell evidenced host A hop")
	}
	if got := hopState(rep, "b.example.com", "chain.ssrf-cloud", "confirm-ssrf"); got != "evidenced" {
		t.Fatalf("host B confirm-ssrf %q want evidenced", got)
	}
	if rep.ImpactClaimed != 0 {
		t.Fatalf("impact %d want 0", rep.ImpactClaimed)
	}
}
