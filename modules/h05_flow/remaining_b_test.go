package h05_flow

import "testing"

func TestRemainingBGapAndModel(t *testing.T) {
	// Unknown entry between created and released breaks adjacency:
	// no manufactured illegal pair.
	p := writeHAR(t, []string{
		"https://x.example/deals/create",
		"https://x.example/unrelated/page",
		"https://x.example/deals/release",
	})
	if got := CheckTrace(p, escrowDef()); len(got) != 0 {
		t.Fatalf("gap must break adjacency, got %+v", got)
	}
	bad := escrowDef()
	bad[0].Transitions = append(bad[0].Transitions, [2]string{"created", "nope"})
	if ValidateDef(bad[0]) == "" {
		t.Fatal("undeclared transition state must invalidate model")
	}
	p2 := writeHAR(t, []string{"https://x.example/deals/create", "https://x.example/deals/release"})
	if got := CheckTrace(p2, bad); len(got) != 0 {
		t.Fatalf("invalid model must mint nothing, got %+v", got)
	}
	// Longest match wins.
	def := FlowDef{Name: "x", States: []string{"a", "b"}, Match: map[string]string{"/deals": "a", "/deals/create": "b"}}
	if matchState(def, "https://x.example/deals/create") != "b" {
		t.Fatal("longest pattern must win")
	}
}
