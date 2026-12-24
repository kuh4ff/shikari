package tools

import (
	"strings"
	"testing"
)

// Alternate coverage: 121 distinct hunters each with exactly one
// primary and at least one alternate, 138 alternates seeded.
// Seeded is not wired, fixture-proven is not live: live 0/121.
func TestHunterAlternatesCover121(t *testing.T) {
	if err := ValidateHunterAlternates(); err != nil {
		t.Fatal(err)
	}
	primary, alternateHunters, alternates := HunterAlternateCoverage()
	if primary != 121 || alternateHunters != 121 || alternates != 138 {
		t.Fatalf("coverage primary=%d alternateHunters=%d alternates=%d, want 121/121/138", primary, alternateHunters, alternates)
	}
	families := map[string]int{}
	multi := 0
	for hunter := range HunterArchetypeSeeds {
		switch {
		case strings.HasPrefix(hunter, "PSW"):
			families["PSW"]++
		case strings.HasPrefix(hunter, "BC"):
			families["BC"]++
		default:
			families["H"]++
		}
		if HunterPrimaryArchetype(hunter) == "" {
			t.Fatalf("%s has no primary archetype", hunter)
		}
		if n := len(HunterAlternatesFor(hunter)); n == 0 {
			t.Fatalf("%s has no alternate", hunter)
		} else if n > 1 {
			multi++
		}
	}
	if families["H"] != 60 || families["BC"] != 46 || families["PSW"] != 15 {
		t.Fatalf("families %v, want H60 BC46 PSW15", families)
	}
	if multi != 15 {
		t.Fatalf("multi-alternate hunters %d, want 15", multi)
	}
}

// Gate classes stay separate in the seed: every class present,
// counts exact, victim-manual and manual rows always named and
// identify-only ceiling where required.
func TestHunterAlternateGateClassesSeparate(t *testing.T) {
	counts := map[string]int{}
	for _, a := range HunterAlternateSeeds {
		counts[a.GateClass]++
		if a.Control == "" {
			t.Fatalf("%s missing benign control", a.AlternateID)
		}
		if a.GateClass == HunterGateVictimManual && (!a.IdentifyOnly || a.ManualReason == "") {
			t.Fatalf("%s victim-manual must be identify-only with named reason", a.AlternateID)
		}
	}
	want := map[string]int{"detect": 79, "payload": 33, "manual": 20, "victim-manual": 2, "verify-secret": 2, "exploit": 2}
	for class, n := range want {
		if counts[class] != n {
			t.Fatalf("gate %s count %d, want %d (all %v)", class, counts[class], n, counts)
		}
	}
}

// Deterministic selection: same inputs, same decision, journal
// decision_reason names primary, trigger and gate.
func TestSelectHunterAlternateDeterministic(t *testing.T) {
	// H01 primary F-XAB blocked on missing sessions falls back
	// to the anonymous own-object alternate, detect gate.
	d1 := SelectHunterAlternate("H01", "blocked:no-session", nil)
	d2 := SelectHunterAlternate("H01", "blocked:no-session", nil)
	if d1 != d2 {
		t.Fatalf("non-deterministic: %+v vs %+v", d1, d2)
	}
	if !d1.Selected || d1.AlternateID != "H01.alt1" || d1.PrimaryArchetype != "F-XAB" {
		t.Fatalf("H01 decision %+v", d1)
	}
	for _, want := range []string{"selected-alternate", "primary=F-XAB", "trigger=blocked:no-session", "gate=detect", "control="} {
		if !strings.Contains(d1.DecisionReason, want) {
			t.Fatalf("decision_reason %q missing %q", d1.DecisionReason, want)
		}
	}
	// Confirmed primary never triggers an alternate.
	if d := SelectHunterAlternate("H01", "confirmed", nil); d.Selected || !strings.Contains(d.DecisionReason, "primary-confirmed") {
		t.Fatalf("confirmed decision %+v", d)
	}
	// Unknown hunter and unknown outcome are named skips.
	if d := SelectHunterAlternate("H99", "inconclusive", nil); d.Selected || !strings.Contains(d.DecisionReason, "unknown-hunter") {
		t.Fatalf("unknown hunter %+v", d)
	}
	if d := SelectHunterAlternate("H01", "exploded", nil); d.Selected || !strings.Contains(d.DecisionReason, "unknown-primary-outcome") {
		t.Fatalf("unknown outcome %+v", d)
	}
	// Trigger with no matching alternate is a named skip.
	if d := SelectHunterAlternate("H03", "surface-absent", nil); d.Selected || !strings.Contains(d.DecisionReason, "no-alternate-for-trigger") {
		t.Fatalf("no-alternate decision %+v", d)
	}
}

// Approvals never substitute across gate classes: payload
// approval does not unlock exploit or verify-secret alternates,
// and manual/victim-manual alternates never auto-select.
func TestSelectHunterAlternateGateSeparation(t *testing.T) {
	// PSW01 signal1-only alternate is exploit-gated.
	if d := SelectHunterAlternate("PSW01", "signal1-only", map[string]bool{"payloads": true}); d.Selected || !strings.Contains(d.DecisionReason, "approve-required:exploit") {
		t.Fatalf("payload approval unlocked exploit: %+v", d)
	}
	if d := SelectHunterAlternate("PSW01", "signal1-only", map[string]bool{"exploit": true}); !d.Selected || d.AlternateID != "PSW01.alt3" {
		t.Fatalf("exploit approval did not select: %+v", d)
	}
	// BC01 inconclusive alternate is verify-secret gated.
	if d := SelectHunterAlternate("BC01", "inconclusive", map[string]bool{"payloads": true, "exploit": true}); d.Selected || !strings.Contains(d.DecisionReason, "approve-required:verify-secret") {
		t.Fatalf("other approvals unlocked verify-secret: %+v", d)
	}
	if d := SelectHunterAlternate("BC01", "inconclusive", map[string]bool{"verify-secret": true}); !d.Selected || d.AlternateID != "BC01.alt1" {
		t.Fatalf("verify-secret approval did not select: %+v", d)
	}
	// H12 manual review card never auto-selects, reason named.
	if d := SelectHunterAlternate("H12", "inconclusive", map[string]bool{"payloads": true, "exploit": true, "verify-secret": true}); d.Selected || !strings.Contains(d.DecisionReason, "manual:advisory:report-truth-audit") {
		t.Fatalf("manual alternate auto-selected: %+v", d)
	}
	// BC10 victim-manual alternate never auto-selects even with
	// every approval; own-profile task card only.
	if d := SelectHunterAlternate("BC10", "inconclusive", map[string]bool{"payloads": true, "exploit": true, "verify-secret": true}); d.Selected || !strings.Contains(d.DecisionReason, "victim-manual:own-profile-only") {
		t.Fatalf("victim-manual alternate auto-selected: %+v", d)
	}
	// Payload alternate needs its own approval (H05 API variant).
	if d := SelectHunterAlternate("H05", "surface-absent", nil); d.Selected || !strings.Contains(d.DecisionReason, "approve-required:payload") {
		t.Fatalf("payload alternate selected without approval: %+v", d)
	}
	if d := SelectHunterAlternate("H05", "surface-absent", map[string]bool{"payloads": true}); !d.Selected || d.AlternateID != "H05.alt1" {
		t.Fatalf("payload approval did not select: %+v", d)
	}
}

// Validation rejects drift: dropping an alternate, repeating a
// primary archetype in a detect row, or losing a control or a
// manual reason must all fail loud. Mutations are restored.
func TestValidateHunterAlternatesRejectsDrift(t *testing.T) {
	orig := HunterAlternateSeeds
	defer func() { HunterAlternateSeeds = orig }()

	// Drop every H03 alternate: coverage must fail.
	var dropped []HunterAlternate
	for _, a := range orig {
		if a.HunterID != "H03" {
			dropped = append(dropped, a)
		}
	}
	HunterAlternateSeeds = dropped
	if err := ValidateHunterAlternates(); err == nil {
		t.Fatal("missing-hunter alternate table validated")
	}

	mutate := func(fn func(*HunterAlternate)) {
		cp := make([]HunterAlternate, len(orig))
		copy(cp, orig)
		fn(&cp[0])
		HunterAlternateSeeds = cp
	}
	// H01.alt1 archetype repeated as primary F-XAB, detect gate.
	mutate(func(a *HunterAlternate) { a.Archetype = "F-XAB" })
	if err := ValidateHunterAlternates(); err == nil {
		t.Fatal("primary-repeating alternate validated")
	}
	mutate(func(a *HunterAlternate) { a.Control = "" })
	if err := ValidateHunterAlternates(); err == nil {
		t.Fatal("control-less alternate validated")
	}
	mutate(func(a *HunterAlternate) { a.GateClass = "victim" })
	if err := ValidateHunterAlternates(); err == nil {
		t.Fatal("unknown gate class validated")
	}
	mutate(func(a *HunterAlternate) { a.AlternateID = "H02.alt9" })
	if err := ValidateHunterAlternates(); err == nil {
		t.Fatal("non-single-owner alternate validated")
	}
	HunterAlternateSeeds = orig
	if err := ValidateHunterAlternates(); err != nil {
		t.Fatal(err)
	}
}
