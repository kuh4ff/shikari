package main

import (
	"os"
	"strings"
	"testing"
)

// next5: gowitness evidence-only screenshots are budget-gated
// in discover (124s non-gated past soft cap in 0.156) and have
// a budget-tail runner so a deferral still executes post-hunt.
func TestNext5GowitnessGateAndTail(t *testing.T) {
	mainSrc, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(mainSrc), `discoverBudget.Allow("gowitness")`) {
		t.Error("main.go must budget-gate gowitness in discover")
	}
	tailSrc, err := os.ReadFile("laneJ1_budget_tail.go")
	if err != nil {
		t.Fatal(err)
	}
	ts := string(tailSrc)
	if !strings.Contains(ts, `case "gowitness":`) || !strings.Contains(ts, "external.RunGowitness(s, *inv, runDir, strat)") {
		t.Error("budget-tail must register a gowitness runner")
	}
	if !strings.Contains(ts, `"gowitness",`) {
		t.Error("gowitness must be in budgetTailPriority")
	}
}
