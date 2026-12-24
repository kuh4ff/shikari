package ai

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"shikari/discovery"
)

// RAG-expansion wiring tests: retrieval must reach ALL THREE AI
// roles, not just the plan drafts — the Planner's model prompt,
// the Validator's re-grounding, and the Reporter's citations.

// Planner: buildModelPrompt cites the retrieved entries behind
// each deterministic proposal.
func TestPlannerPromptCitesRetrieved(t *testing.T) {
	kb := loadRealKB(t)
	rd := &RunData{
		Inventory: invWith("/api/deals/123"),
		Knowledge: kb,
	}
	rd.Inventory.Endpoints[0].Params = []string{"dealId"}
	proposals := Plan(rd)
	if len(proposals) != 1 {
		t.Fatalf("want 1 proposal, got %v", proposals)
	}
	retrieveFor(rd, proposals)
	prompt := buildModelPrompt(rd, proposals)
	if !strings.Contains(prompt, "Retrieved knowledge (signed RAG") {
		t.Fatalf("want retrieved-knowledge section in planner prompt, got:\n%s", prompt)
	}
	if !strings.Contains(prompt, "K01:") {
		t.Fatalf("want K01 cited in planner prompt for a BOLA proposal, got:\n%s", prompt)
	}
}

// Planner: a run with no KB still builds a prompt — retrieval is
// advisory, never a hard dependency.
func TestPlannerPromptWithoutKB(t *testing.T) {
	rd := &RunData{Inventory: invWith("/api/deals/123")}
	rd.Inventory.Endpoints[0].Params = []string{"dealId"}
	proposals := Plan(rd)
	prompt := buildModelPrompt(rd, proposals)
	if strings.Contains(prompt, "Retrieved knowledge") {
		t.Fatalf("want no retrieved section without a KB, got:\n%s", prompt)
	}
}

// Validator: a kept draft's proof gains its own retrieval
// citation, re-derived by the Validator (not copied from the
// Planner's rd.Retrieved).
func TestValidatorRetrievalCitesKB(t *testing.T) {
	kb := loadRealKB(t)
	inv := invWith("/api/deals/123")
	inv.Endpoints[0].Params = []string{"dealId"}
	rd := &RunData{Inventory: inv, Knowledge: kb}
	proposals := Plan(rd)
	drafts, err := Draft(rd, proposals, NewBudget())
	if err != nil || len(drafts) != 1 {
		t.Fatalf("want 1 draft, got %v, err %v", drafts, err)
	}
	kept, err := ValidateDrafts(rd, drafts, NewBudget())
	if err != nil || len(kept) != 1 {
		t.Fatalf("want 1 kept draft, got %v, err %v", kept, err)
	}
	if !strings.Contains(kept[0].Proof, "Validator retrieval: K01") {
		t.Fatalf("want validator citation K01 in proof, got %q", kept[0].Proof)
	}
}

// Validator: a draft with no KB entry (a05 header re-check) is
// still kept — retrieval never drops drafts.
func TestValidatorKeepsDraftWithoutKBEntry(t *testing.T) {
	kb := loadRealKB(t)
	inv := invWith("/x")
	rd := &RunData{Inventory: inv, Knowledge: kb}
	proposals := Plan(rd) // a05 (security-headers re-check)
	if len(proposals) != 1 || !strings.HasPrefix(proposals[0], "a05") {
		t.Fatalf("want 1 a05 proposal, got %v", proposals)
	}
	drafts, err := Draft(rd, proposals, NewBudget())
	if err != nil || len(drafts) != 1 {
		t.Fatalf("want 1 draft, got %v, err %v", drafts, err)
	}
	kept, err := ValidateDrafts(rd, drafts, NewBudget())
	if err != nil || len(kept) != 1 {
		t.Fatalf("want a05 draft kept despite no KB entry, got %v, err %v", kept, err)
	}
	if strings.Contains(kept[0].Proof, "Validator retrieval:") {
		t.Fatalf("want no validator citation for a no-entry draft, got %q", kept[0].Proof)
	}
}

// Reporter: "Knowledge used" lists only the entries actually
// retrieved for this run's proposals — not the whole 18-entry KB.
func TestReporterListsOnlyCitedEntries(t *testing.T) {
	kb := loadRealKB(t)
	inv := invWith("/api/deals/123")
	inv.Endpoints[0].Params = []string{"dealId"}
	rd := &RunData{Inventory: inv, Knowledge: kb}
	proposals := Plan(rd)
	retrieveFor(rd, proposals)
	drafts, _ := Draft(rd, proposals, NewBudget())
	kept, _ := ValidateDrafts(rd, drafts, NewBudget())
	doc := Render(rd, proposals, kept, "")
	cited := citedEntries(rd, proposals)
	wantCount := fmt.Sprintf("KB holds 18 signed entries; %d cited below.", len(cited))
	if !strings.Contains(doc, wantCount) {
		t.Fatalf("want cited-count line %q in reporter output, got:\n%s", wantCount, doc)
	}
	if !strings.Contains(doc, "- K01:") {
		t.Fatalf("want K01 listed as cited, got:\n%s", doc)
	}
	if strings.Contains(doc, "- K15:") || strings.Contains(doc, "- K18:") {
		t.Fatalf("want uncited entries NOT listed, got:\n%s", doc)
	}
}

// Reporter: with no retrieval at all, the section says so
// instead of silently listing the whole KB.
func TestReporterNoRetrievalSaysSo(t *testing.T) {
	kb := loadRealKB(t)
	rd := &RunData{Inventory: invWith("/x"), Knowledge: kb}
	doc := Render(rd, []string{"a05 (security-headers re-check) on https://kuashal.tech/x"}, nil, "")
	if !strings.Contains(doc, "No knowledge entries were retrieved for these proposals.") {
		t.Fatalf("want explicit no-retrieval note, got:\n%s", doc)
	}
}

// Model-added proposals get retrieval too: a stub suggestion for
// an inventory URL must carry a "Retrieved:" citation in the
// draft document, exactly like a deterministic proposal.
func TestDAGModelSuggestionGetsRetrieval(t *testing.T) {
	dir := t.TempDir()
	writeRunData(t, dir)
	stub := &stubProvider{reply: "SUGGESTIONS:\nh02 on https://kuashal.tech/x\nSUMMARY:\nAdvisory summary: check the JS bundle."}
	if _, err := RunWithProvider(dir, stub); err != nil {
		t.Fatal(err)
	}
	doc, err := os.ReadFile(filepath.Join(dir, "ai-draft.md"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(doc)
	// The model suggestion's line in "Validated drafts" must cite
	// retrieval (K02 is the Bundle Miner entry). Search for the
	// draft line, not the bare proposal in "Planner proposals".
	idx := strings.Index(text, "AI draft: h02 (Bundle Miner")
	if idx < 0 {
		t.Fatalf("want model suggestion in draft, got:\n%s", text)
	}
	line := text[idx:]
	if nl := strings.Index(line, "\n"); nl >= 0 {
		line = line[:nl]
	}
	if !strings.Contains(line, "Retrieved:") {
		t.Fatalf("want retrieval citation on model-suggestion draft line, got %q", line)
	}
	if !strings.Contains(line, "K02") {
		t.Fatalf("want K02 cited for a Bundle Miner suggestion, got %q", line)
	}
}

// End-to-end with the expanded KB, no-key path: proposals, drafts
// and citations are all present in ai-draft.md, and the KB count
// is the expanded 18.
func TestDAGExpandedKBNoKey(t *testing.T) {
	dir := t.TempDir()
	inv := discovery.Inventory{Target: "kuashal.tech", Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/api/deals/123", URL: "https://kuashal.tech/api/deals/123", Params: []string{"dealId"}},
		{Method: "GET", Path: "/graphql", URL: "https://kuashal.tech/graphql", Protocol: "graphql"},
		{Method: "GET", Path: "/app.js", URL: "https://kuashal.tech/app.js"},
		{Method: "GET", Path: "/ws", URL: "https://kuashal.tech/ws", Protocol: "websocket"},
	}}
	data, _ := json.Marshal(inv)
	if err := os.WriteFile(filepath.Join(dir, "inventory.json"), data, 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "candidates.json"), []byte("[]"), 0o644); err != nil {
		t.Fatal(err)
	}
	msg, err := Run(dir)
	if err != nil {
		t.Fatal(err)
	}
	doc, err := os.ReadFile(filepath.Join(dir, "ai-draft.md"))
	if err != nil {
		t.Fatal(err)
	}
	text := string(doc)
	if !strings.Contains(msg, "4 proposals") {
		t.Fatalf("want 4 proposals, got msg %q", msg)
	}
	if !strings.Contains(msg, "4 drafts kept") {
		t.Fatalf("want 4 drafts kept, got msg %q", msg)
	}
	if !strings.Contains(text, "KB holds 18 signed entries") {
		t.Fatalf("want expanded KB noted in draft, got:\n%s", text)
	}
	for _, want := range []string{"K01:", "K04:", "K02:", "K17:"} {
		if !strings.Contains(text, want) {
			t.Fatalf("want %s cited in draft, got:\n%s", want, text)
		}
	}
	// Validator citations are present on at least the BOLA draft.
	if !strings.Contains(text, "Validator retrieval:") {
		t.Fatalf("want validator retrieval citations in draft, got:\n%s", text)
	}
}
