package h05_flow

import (
	"os"
	"path/filepath"
	"testing"
)

func writeHAR(t *testing.T, urls []string) string {
	t.Helper()
	entries := ""
	for i, u := range urls {
		if i > 0 {
			entries += ","
		}
		entries += `{"request":{"url":"` + u + `"},"response":{"status":200}}`
	}
	har := `{"log":{"entries":[` + entries + `]}}`
	p := filepath.Join(t.TempDir(), "trace.har")
	if err := os.WriteFile(p, []byte(har), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

func escrowDef() []FlowDef {
	return []FlowDef{{
		Name:   "escrow",
		States: []string{"created", "funded", "delivered", "released", "disputed"},
		Transitions: [][2]string{
			{"created", "funded"}, {"funded", "delivered"},
			{"delivered", "released"}, {"delivered", "disputed"},
		},
		Match: map[string]string{
			"/deals/create":  "created",
			"/deals/fund":    "funded",
			"/deals/deliver": "delivered",
			"/deals/release": "released",
			"/deals/dispute": "disputed",
		},
	}}
}

func TestIllegalTransition(t *testing.T) {
	// created -> funded -> released skips "delivered": illegal.
	p := writeHAR(t, []string{
		"https://kuashal.tech/api/deals/create",
		"https://kuashal.tech/api/deals/fund",
		"https://kuashal.tech/api/deals/release",
	})
	got := CheckTrace(p, escrowDef())
	if len(got) != 1 {
		t.Fatalf("want 1 illegal-transition candidate, got %+v", got)
	}
	if got[0].CWE != "CWE-840" {
		t.Fatalf("want CWE-840, got %q", got[0].CWE)
	}
}

func TestLegalSequence(t *testing.T) {
	p := writeHAR(t, []string{
		"https://kuashal.tech/api/deals/create",
		"https://kuashal.tech/api/deals/fund",
		"https://kuashal.tech/api/deals/deliver",
		"https://kuashal.tech/api/deals/release",
	})
	if got := CheckTrace(p, escrowDef()); len(got) != 0 {
		t.Fatalf("want 0 candidates for a legal sequence, got %+v", got)
	}
}
