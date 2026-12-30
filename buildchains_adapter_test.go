package main

import (
	"strings"
	"testing"

	"shikari/core"
)

func confirmed143(id, rawURL string) core.Candidate {
	return core.Candidate{ID: id, Module: "twin", Title: "twin finding " + id, URL: rawURL,
		Signals: []string{"reflection", "render"}, Control: "benign control saaf", Rung: "dom-trace",
		Proof: "twin proof"}
}

func TestBuildChainsAdapterTwoConfirmedSameEndpointQuestion(t *testing.T) {
	rep := buildCombinedImpact([]core.Candidate{
		confirmed143("F-1", "https://lab.example/item?id=1"),
		confirmed143("F-2", "https://lab.example/item?id=2"),
	}, false)
	if len(rep.Chains) != 1 || rep.ChainedSteps != 2 {
		t.Fatalf("chains %d steps %d want 1/2, notes %v", len(rep.Chains), rep.ChainedSteps, rep.Notes)
	}
	if !strings.Contains(rep.Chains[0].Links[0], "shares endpoint lab.example/item") {
		t.Fatalf("link wajah galat: %v", rep.Chains[0].Links)
	}
	q := rep.Chains[0].ImpactQuestion
	if !strings.Contains(q, "what is the combined impact?") || strings.Contains(strings.ToLower(q), "severity:") {
		t.Fatalf("impact sawaal nahi / severity ghusa: %s", q)
	}
}

func TestBuildChainsAdapterSingletonCounted(t *testing.T) {
	rep := buildCombinedImpact([]core.Candidate{
		confirmed143("F-1", "https://lab.example/a"),
		confirmed143("F-2", "https://lab.example/b"),
	}, false)
	if len(rep.Chains) != 0 || rep.Singleton != 2 {
		t.Fatalf("chains %d singleton %d want 0/2", len(rep.Chains), rep.Singleton)
	}
	if rep.TotalConfirmed != rep.ChainedSteps+rep.Unchained+rep.Singleton+rep.Excluded {
		t.Fatalf("denominator nahi juda: %+v", rep)
	}
}

func TestBuildChainsAdapterOneSignalExcluded(t *testing.T) {
	one := confirmed143("F-1", "https://lab.example/item")
	one.Signals = []string{"reflection"}
	rep := buildCombinedImpact([]core.Candidate{one, confirmed143("F-2", "https://lab.example/item")}, false)
	if len(rep.Chains) != 0 || rep.Unchained != 1 || rep.Singleton != 1 {
		t.Fatalf("1-signal chain ban gaya ya gin-ti galat: %+v notes %v", rep, rep.Notes)
	}
}

func TestBuildChainsAdapterMissingEvidenceRefsNamedNotInvented(t *testing.T) {
	c := confirmed143("F-1", "https://lab.example/item")
	c.Control, c.Rung = "", ""
	rep := buildCombinedImpact([]core.Candidate{c, confirmed143("F-2", "https://lab.example/item")}, false)
	if len(rep.Chains) != 0 {
		t.Fatalf("ref ghade gaye, chain bana: %+v", rep.Chains)
	}
	found := false
	for _, n := range rep.Notes {
		if strings.Contains(n, "unchained: evidence-refs-missing F-1") {
			found = true
		}
	}
	if !found {
		t.Fatalf("evidence-refs-missing named nahi: %v", rep.Notes)
	}
	// Ajnabi signal bhi named rukega.
	u := confirmed143("F-3", "https://lab.example/item")
	u.Signals = []string{"evidenced-shape", "bind:host=lab.example"}
	rep2 := buildCombinedImpact([]core.Candidate{u}, false)
	if rep2.Unchained != 1 || !strings.Contains(strings.Join(rep2.Notes, " "), "unknown-signal") {
		t.Fatalf("unknown-signal named nahi: %+v", rep2)
	}
}

func TestBuildChainsAdapterFourLinkedNoteOnly(t *testing.T) {
	var in []core.Candidate
	for _, id := range []string{"F-1", "F-2", "F-3", "F-4"} {
		in = append(in, confirmed143(id, "https://lab.example/item"))
	}
	rep := buildCombinedImpact(in, false)
	if len(rep.Chains) != 0 || rep.Unchained != 4 || rep.Singleton != 0 {
		t.Fatalf("4-linked cap toota: %+v notes %v", rep, rep.Notes)
	}
	if rep.TotalConfirmed != rep.ChainedSteps+rep.Unchained+rep.Singleton+rep.Excluded {
		t.Fatalf("denominator nahi juda: %+v", rep)
	}
}

func TestBuildChainsAdapterLabelledExcluded(t *testing.T) {
	c := confirmed143("F-1", "https://lab.example/item")
	c.Title = "twin (candidate)"
	rep := buildCombinedImpact([]core.Candidate{c, confirmed143("F-2", "https://lab.example/item")}, false)
	if rep.Excluded != 1 || len(rep.Chains) != 0 {
		t.Fatalf("labelled chain step bana: %+v", rep)
	}
}

func TestBuildChainsAdapterCrossHostNoLink(t *testing.T) {
	rep := buildCombinedImpact([]core.Candidate{
		confirmed143("F-1", "https://a.lab.example/item"),
		confirmed143("F-2", "https://b.lab.example/item"),
	}, false)
	if len(rep.Chains) != 0 || rep.Singleton != 2 {
		t.Fatalf("cross-host link bana: %+v", rep)
	}
}
