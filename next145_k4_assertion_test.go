package main

import (
	"strings"
	"testing"
)

// NEXT145 K4 assertion pin aakhri kadam: NEXT139 bundle/
// section assertion re-bind, NEXT143/144 section samet.
// Section gayab ho to assertion fail-closed hai; poora
// report.md pin par khara hai.
func TestNext145K4BundleSectionAssertionRebind(t *testing.T) {
	dir := t.TempDir()
	m := n139Model(dir)
	files := n139Files(m)
	md := string(files["report.md"])
	for _, sec := range []string{
		"## Cell ledger", "## Hypotheses", "## Endpoint profiles",
		"## Adaptive ladder", "## Budget allocator", "## Chains -- live",
		"## Contract-starved hunters", "## Combined impact questions",
		"## Patterns",
	} {
		if !strings.Contains(md, sec) {
			t.Fatalf("report.md me section %q nahi -- K4 pin toota", sec)
		}
	}
	if err := assertLedgerBundle(m, files); err != nil {
		t.Fatalf("K4 re-bind assertion fail: %v", err)
	}
	// Har 143 section ek-ek karke gayab karo, assertion
	// fail-closed hona chahiye (pin dheela nahi).
	for _, sec := range []string{"## Contract-starved hunters", "## Combined impact questions", "## Patterns"} {
		broken := n139Files(m)
		broken["report.md"] = []byte(strings.Replace(md, sec, "## Gayab section", 1))
		if err := assertLedgerBundle(m, broken); err == nil {
			t.Fatalf("section %q gayab par assertion pass -- K4 pin dheela hai", sec)
		} else {
			t.Logf("section %q gayab roka gaya: %v", sec, err)
		}
	}
}
