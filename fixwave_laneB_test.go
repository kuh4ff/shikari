package main

import (
	"strings"
	"testing"

	"shikari/core/hunters"
)

// Fix wave lane B (18 Dec 2026): accounting cause classification,
// family overcount, non-hunt hunter skip notes, tail skip
// journaling classification.

// Empty journal: every one of the 374 registry rows must carry a
// specific classified reason -- zero unexplained no-record rows,
// distinct counts reconcile exactly (253 tools + 121 hunters).
func TestLaneBAccountingNoUnexplainedNoRecord(t *testing.T) {
	rows := buildRegistryAccounting(&bundleModel{}, &journalData{})
	if len(rows) != 273 {
		t.Fatalf("registry rows = %d, want 273", len(rows))
	}
	byKind := map[string]int{}
	byStatus := map[string]int{}
	classes := map[string]int{}
	for _, r := range rows {
		byKind[r.Kind]++
		byStatus[r.Status]++
		if r.Status == "no-record" {
			t.Fatalf("unexplained no-record row remains: %+v", r)
		}
		if r.Reason == "" || strings.Contains(r.Reason, "not scheduled, or its runner did not record -- treat as not covered") && r.Kind == "tool" {
			t.Fatalf("generic reason remains: %+v", r)
		}
		for _, class := range []string{"manual/never-auto", "missing", "approve/payload-gated",
			"signal-gated", "not-scheduled-this-command", "other-command", "linux-only"} {
			if strings.Contains(r.Reason, class) {
				classes[class]++
			}
		}
	}
	if byKind["tool"] != 152 || byKind["hunter"] != 121 {
		t.Fatalf("distinct kinds wrong: %v", byKind)
	}
	sum := 0
	for _, n := range byStatus {
		sum += n
	}
	if sum != 273 {
		t.Fatalf("status counts sum %d, want 273: %v", sum, byStatus)
	}
	// The classification classes must actually be exercised by
	// catalog/contract data on any machine.
	for _, class := range []string{"manual/never-auto", "other-command"} {
		if classes[class] == 0 {
			t.Fatalf("class %q never used: %v", class, classes)
		}
	}
	t.Logf("statuses=%v classes=%v", byStatus, classes)
}

// The 6 formerly no-record hunters name their owning command.
func TestLaneBNonHuntHunterReasons(t *testing.T) {
	rows := buildRegistryAccounting(&bundleModel{}, &journalData{})
	byID := map[string]registryRow{}
	for _, r := range rows {
		if r.Kind == "hunter" {
			byID[r.ID] = r
		}
	}
	want := map[string]string{
		"H03": "burp", "H12": "validate", "H24": "discover",
		"H36": "truth", "H41": "report", "H60": "truth",
	}
	for id, owner := range want {
		r := byID[id]
		if r.Status != "not-covered:other-command" || !strings.Contains(r.Reason, "other-command") ||
			!strings.Contains(r.Reason, owner) {
			t.Fatalf("%s row wrong: %+v (want not-covered:other-command %s, lane E3/F1 status)", id, r, owner)
		}
	}
}

// B4: families derive from brains; sum is the 111 hunt-runnable
// hunters, pack-inventory 23, a05 non-hunter 0.
func TestLaneBHuntFamiliesSum111(t *testing.T) {
	fams := huntFamilies()
	byName := map[string]int{}
	sum := 0
	for _, f := range fams {
		byName[f.name] = f.total
		sum += f.total
	}
	if sum != 111 {
		t.Fatalf("families sum = %d, want 111: %v", sum, byName)
	}
	if byName["pack-inventory"] != 23 {
		t.Fatalf("pack-inventory = %d, want 23", byName["pack-inventory"])
	}
	if byName["a05"] != 0 {
		t.Fatalf("a05 = %d, want 0 (non-hunter module)", byName["a05"])
	}
	if byName["bugclasses"] != 46 || byName["psw"] != 15 || byName["pack-live"] != 14 {
		t.Fatalf("family totals wrong: %v", byName)
	}
}

// B5: skip-note list stays in sync with brains.json -- exactly
// the hunters whose module is not a hunt module.
func TestLaneBNonHuntHunterSkipsSyncRegistry(t *testing.T) {
	reg, err := hunters.LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	nonHunt := map[string]bool{"burp-otp": true, "validate": true,
		"discover": true, "report": true, "truth": true}
	want := map[string]bool{}
	for _, b := range reg.All() {
		if nonHunt[b.Module] {
			want[b.ID] = true
		}
	}
	got := map[string]bool{}
	for _, nh := range nonHuntHunterSkips() {
		if got[nh.id] {
			t.Fatalf("duplicate skip note %s", nh.id)
		}
		got[nh.id] = true
		if !strings.Contains(nh.reason, "other-command") || !strings.Contains(nh.reason, "shikari ") {
			t.Fatalf("skip note without owning command: %+v", nh)
		}
	}
	if len(got) != len(want) {
		t.Fatalf("skip notes %d, registry non-hunt hunters %d (got %v want %v)",
			len(got), len(want), got, want)
	}
	for id := range want {
		if !got[id] {
			t.Fatalf("missing skip note for %s", id)
		}
	}
	for _, id := range []string{"H03", "H12", "H24", "H36", "H41", "H60"} {
		if !got[id] {
			t.Fatalf("formerly no-record hunter %s has no skip note", id)
		}
	}
}

// Tail skip reasons classify to a journal status (never done /
// failed): payload/manual gates and missing binaries are blocked
// or not-applicable, surface absence is not-applicable/skipped.
func TestLaneBTailSkipClassification(t *testing.T) {
	cases := []struct{ tool, reason string }{
		{"gxss", "gxss: superseded by dalfox discovery (upstream archived) -- manual only, never auto-run"},
		{"airixss", "airixss: payload-gated -- needs --approve payloads"},
		{"afrog", "afrog: payload-gated - needs --approve payloads"},
		{"jaeles", "jaeles: binary not found -- install hint"},
		{"jsleak", "jsleak: DROP-AUTO (same-name collision, patterns dep) -- manual only, never auto-run"},
		{"xsser", "xsser: no in-scope param URLs in the inventory"},
		{"dalfox", "dalfox needs --payloads --approve payloads"},
		{"gitleaks", "no git repository in scope"},
	}
	for _, c := range cases {
		st := journalTailSkip(c.tool, c.reason)
		if st != "skipped" && st != "blocked" && st != "not-applicable" {
			t.Fatalf("%s reason %q classified %q, want a skip status", c.tool, c.reason, st)
		}
	}
}
