package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// NEXT17 hunt accounting pins. NEXT16B lab: altflow alternate-ran
// 43/43 (degraded:partial, primary not tested) lekin registry
// degraded:partial 0 tha -- events.jsonl ke 43 altflow_done
// record journal loader silently drop karta tha (switch me case
// hi nahi tha). Nateeja 25 alternate-ran hunter skipped15 /
// other-command4 / starved3 / blocked:approve2 / blocked:config1
// dikhte the, alternate kaam invisible; H58 census chala par
// registry "probe not wired -- not covered" bolta tha. Ab
// consumed alternate degraded:partial fold hota hai: primary
// ran jeetega, gate reason/next-action me named rahega, ran
// count fake se nahi badhega, exploit gate sacred waisa hi.

func next17AltEvent(id, verdict, detail string) string {
	return `{"detail":"` + detail + `","item":"` + id +
		`","step":"hunt","ts":"2026-12-26T05:00:00Z","type":"altflow_done","verdict":"` + verdict + `"}` + "\n"
}

func next17HunterEvent(id, verdict, detail string) string {
	return `{"detail":"` + detail + `","item":"` + id +
		`","step":"hunt","ts":"2026-12-26T04:59:00Z","type":"hunter_done","verdict":"` + verdict + `"}` + "\n"
}

func TestNext17AltflowDoneFoldsIntoRegistry(t *testing.T) {
	dir := t.TempDir()
	events := "" +
		// H58: primary skipped (probe not wired), census alternate ran.
		next17HunterEvent("H58", "skipped", "h58: census/key-custody probe not wired in pack-inventory — not covered") +
		next17AltEvent("H58", "done", "0 new candidate(s) - degraded:partial alternate-only (census alternate from scope account names and inventory host set; names and counts only, no secret material read): consumed endpoints=34 matched=0 distinct; http_probes=0 attributed; candidates=0, primary flow not tested, next: user names test-a/test-b/test-admin accounts in scope for census") +
		// H24: primary other-command, continuity alternate ran.
		next17HunterEvent("H24", "skipped", "other-command: H24 Continuity Hunter is owned by shikari discover (module discover), not hunt -- skipped in hunt, not covered") +
		next17AltEvent("H24", "done", "0 new candidate(s) - degraded:partial alternate-only (continuity alternate: inventory generation/stage census recorded): consumed endpoints=34 matched=0 distinct; candidates=0, primary flow not tested, next: user runs shikari discover to final stage for continuity proof") +
		// BC03: primary done-but-starved, auth-route alternate ran.
		next17HunterEvent("BC03", "done", "0 new candidate(s) - brute-force-rate-limit: no login endpoint in inventory (no-surface) - skipped") +
		next17AltEvent("BC03", "done", "0 new candidate(s) - degraded:partial alternate-only (auth-route mining over inventory): consumed endpoints=34 matched=0 distinct; http_probes=1 attributed; candidates=0, primary flow not tested, next: user supplies own test-a session") +
		// H06: primary gate blocked (checkpoint shape), detect-only
		// alternate ran; gate words in the next action must not
		// erase the alternate evidence.
		next17AltEvent("H06", "done", "0 new candidate(s) - degraded:partial alternate-only (GraphQL detect-only mining): consumed endpoints=34 matched=1 distinct; candidates=0, primary flow not tested, next: user grants --approve graphql, approval required for introspection") +
		// BC06: genuine primary ran beats the alternate.
		next17HunterEvent("BC06", "done", "1 new candidate(s)") +
		next17AltEvent("BC06", "done", "0 new candidate(s) - degraded:partial alternate-only (export-route mining): consumed endpoints=34 matched=1 distinct; candidates=0, primary flow not tested, next: user supplies own test-a session") +
		// H11: alternate consumed nothing -- no record minted,
		// primary skipped verdict stands.
		next17HunterEvent("H11", "skipped", "h11: no websocket/SSE endpoint in inventory (no-surface)") +
		next17AltEvent("H11", "skipped", "no-surface: alternate flow had nothing to consume (empty inventory, offline, no local arm); candidates=0, primary flow not tested, next: user supplies own test-a session")
	if err := os.WriteFile(filepath.Join(dir, "events.jsonl"), []byte(events), 0o644); err != nil {
		t.Fatal(err)
	}
	j := loadRunJournal(dir)
	altRecs := 0
	for _, r := range j.Records {
		if strings.HasPrefix(r.ID, "ev-altflow-") {
			altRecs++
			if r.Status != "degraded:partial" || r.Kind != "hunter" {
				t.Fatalf("altflow record wrong: %+v", r)
			}
		}
	}
	if altRecs != 5 {
		t.Fatalf("altflow records folded = %d, want 5 (consumed only, H11 not-ran excluded)", altRecs)
	}
	// Scorecard path included: a done-but-starved primary
	// scorecard row used to re-enter the registry fold at ran
	// rank and re-starve BC03 over its alternate (lab proof).
	m0 := &bundleModel{}
	m0.Scorecard = buildScorecard(m0, j)
	for _, s := range m0.Scorecard {
		if s.Module == "BC03" && s.Status != "degraded:partial" {
			t.Fatalf("BC03 scorecard status=%q want degraded:partial (reason=%q)", s.Status, s.Reason)
		}
	}
	rows := buildRegistryAccounting(m0, j)
	byID := map[string]registryRow{}
	for _, r := range rows {
		if r.Kind == "hunter" {
			byID[r.ID] = r
		}
	}
	for _, id := range []string{"H58", "H24", "BC03", "H06"} {
		r := byID[id]
		if r.Status != "degraded:partial" {
			t.Fatalf("%s status=%q want degraded:partial (reason=%q)", id, r.Status, r.Reason)
		}
		if r.NamedState != "degraded:partial" {
			t.Fatalf("%s named_state=%q want degraded:partial (action=%q)", id, r.NamedState, r.NextAction)
		}
		if !strings.Contains(r.NextAction, "primary flow tested nahi") ||
			!strings.Contains(r.Reason, "primary flow not tested") {
			t.Fatalf("%s action/reason must name primary-not-tested: action=%q reason=%q", id, r.NextAction, r.Reason)
		}
	}
	if got := byID["BC06"].Status; got != "ran" {
		t.Fatalf("BC06 status=%q want ran (genuine primary beats alternate)", got)
	}
	if got := byID["H11"].Status; got == "degraded:partial" || got == "ran" {
		t.Fatalf("H11 status=%q: alternate consumed nothing, must not read partial/ran", got)
	}
	// Partial-cause breakup sums to the partial total.
	pb, total := partialBreakdown(rows)
	sum := 0
	for _, n := range pb {
		sum += n
	}
	if total != 4 || sum != total {
		t.Fatalf("partialBreakdown total=%d sum=%d causes=%v, want 4/4", total, sum, pb)
	}
	// Scorecard reconcile: degraded:partial never reads ran-clean.
	m := &bundleModel{Registry: rows}
	reconcileScorecardFromRegistry(m)
	for _, s := range m.Scorecard {
		if s.Module == "H58" {
			if s.Status != "degraded:partial" || strings.Contains(s.Evaluation, "Ran clean") {
				t.Fatalf("H58 scorecard wrong: %+v", s)
			}
		}
	}
}

func TestNext17NormalizeAlternateBeatsGateWords(t *testing.T) {
	// The closing next-action names the gate; the row state is
	// still the alternate evidence, for every journal status
	// shape the detail can arrive under.
	detail := "degraded:partial alternate-only (detect-only): primary flow not tested, next: approval required, config missing, other-command shikari truth"
	for _, st := range []string{"done", "ran", "blocked", "skipped", "degraded:partial"} {
		if got := normalizeHunterRowState(st, detail); got != "degraded:partial" {
			t.Fatalf("normalize(%q, alt detail)=%q want degraded:partial", st, got)
		}
	}
	// Primary gate reasons without the alternate phrase keep
	// their gate state -- gates are not unlocked by this fold.
	if got := normalizeHunterRowState("blocked", "needs --approve graphql"); got != "blocked:approve" {
		t.Fatalf("primary approve gate=%q want blocked:approve", got)
	}
	if got := normalizeHunterRowState("skipped", "other-command: owned by shikari truth, not hunt"); got != "not-covered:other-command" {
		t.Fatalf("primary other-command=%q want not-covered:other-command", got)
	}
}
