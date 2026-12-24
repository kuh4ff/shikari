package ai

import (
	"os"
	"testing"

	"shikari/core"
)

// The retrieval tests use the REAL knowledge base
// (../../ai/knowledge.json): they prove the shipped KB answers
// topic questions with the right entry first. If the KB text
// changes, these tests should be updated with it — silently
// passing on a stale copy would prove nothing.

func loadRealKB(t *testing.T) []Entry {
	t.Helper()
	kb, err := Load("../../ai/knowledge.json")
	if err != nil {
		t.Fatalf("load real knowledge base: %v", err)
	}
	if len(kb) < 18 {
		t.Fatalf("want >=18 knowledge entries, got %d", len(kb))
	}
	return kb
}

func TestRetrieveBOLAFirst(t *testing.T) {
	kb := loadRealKB(t)
	ix := BuildIndex(knowledgeDocs(kb))
	got := ix.Retrieve("how do I test cross-account replay of another user's object id", 3)
	if len(got) == 0 {
		t.Fatal("want at least one hit for a BOLA question")
	}
	if got[0].Doc.ID != "K01" {
		t.Fatalf("want K01 (BOLA) first, got %s (score %.3f)", got[0].Doc.ID, got[0].Score)
	}
}

func TestRetrieveBundleMinerFirst(t *testing.T) {
	kb := loadRealKB(t)
	ix := BuildIndex(knowledgeDocs(kb))
	got := ix.Retrieve("javascript bundle hidden endpoint returns 200 as guest", 3)
	if len(got) == 0 {
		t.Fatal("want at least one hit for a bundle-miner question")
	}
	if got[0].Doc.ID != "K02" {
		t.Fatalf("want K02 (Bundle Miner) first, got %s (score %.3f)", got[0].Doc.ID, got[0].Score)
	}
}

func TestRetrieveGraphQLFirst(t *testing.T) {
	kb := loadRealKB(t)
	ix := BuildIndex(knowledgeDocs(kb))
	got := ix.Retrieve("graphql introspection schema query", 3)
	if len(got) == 0 {
		t.Fatal("want at least one hit for a GraphQL question")
	}
	if got[0].Doc.ID != "K04" {
		t.Fatalf("want K04 (GraphQL) first, got %s (score %.3f)", got[0].Doc.ID, got[0].Score)
	}
}

func TestRetrieveRaceFirst(t *testing.T) {
	kb := loadRealKB(t)
	ix := BuildIndex(knowledgeDocs(kb))
	got := ix.Retrieve("race window last byte sync differing statuses", 3)
	if len(got) == 0 {
		t.Fatal("want at least one hit for a race question")
	}
	if got[0].Doc.ID != "K05" {
		t.Fatalf("want K05 (Race Lab) first, got %s (score %.3f)", got[0].Doc.ID, got[0].Score)
	}
}

func TestRetrieveUnrelatedReturnsNothing(t *testing.T) {
	kb := loadRealKB(t)
	ix := BuildIndex(knowledgeDocs(kb))
	if got := ix.Retrieve("zebra photosynthesis quantum baking", 3); len(got) != 0 {
		t.Fatalf("want no hits for an unrelated query, got %+v", got)
	}
	if got := ix.Retrieve("", 3); len(got) != 0 {
		t.Fatalf("want no hits for an empty query, got %+v", got)
	}
	if got := ix.Retrieve("the and of", 3); len(got) != 0 {
		t.Fatalf("want no hits for a stopwords-only query, got %+v", got)
	}
}

func TestRetrieveDeterministic(t *testing.T) {
	kb := loadRealKB(t)
	ix := BuildIndex(knowledgeDocs(kb))
	a := ix.Retrieve("cross-account replay object id sessions", 3)
	b := ix.Retrieve("cross-account replay object id sessions", 3)
	if len(a) != len(b) {
		t.Fatalf("length differs: %d vs %d", len(a), len(b))
	}
	for i := range a {
		if a[i].Doc.ID != b[i].Doc.ID || a[i].Score != b[i].Score {
			t.Fatalf("non-deterministic retrieval at %d: %+v vs %+v", i, a[i], b[i])
		}
	}
}

func TestRetrieveScoresBounded(t *testing.T) {
	kb := loadRealKB(t)
	ix := BuildIndex(knowledgeDocs(kb))
	for _, hit := range ix.Retrieve("BOLA replay session object", 5) {
		if hit.Score <= 0 || hit.Score > 1.000001 {
			t.Fatalf("score out of (0,1]: %s %.4f", hit.Doc.ID, hit.Score)
		}
	}
}

func TestBuildCorpusIncludesEvidence(t *testing.T) {
	kb := loadRealKB(t)
	rd := &RunData{
		Knowledge: kb,
		Candidates: []core.Candidate{{
			ID: "EV-H13-001", Module: "h13_payload",
			Title: "Cache behaviour changes with an unkeyed header",
			URL:   "http://127.0.0.1:12777/api/public",
		}},
	}
	docs := BuildCorpus(rd)
	ix := BuildIndex(docs)
	got := ix.Retrieve("cache behaviour unkeyed header", 3)
	if len(got) == 0 || got[0].Doc.ID != "EV-H13-001" {
		t.Fatalf("want past-evidence doc EV-H13-001 first, got %+v", got)
	}
	// A finding with the same ID as a candidate is kept once.
	rd.Findings = []core.Candidate{{
		ID: "EV-H13-001", Module: "h13_payload",
		Title: "Cache behaviour changes with an unkeyed header",
		URL:   "http://127.0.0.1:12777/api/public",
	}}
	docs = BuildCorpus(rd)
	count := 0
	for _, d := range docs {
		if d.ID == "EV-H13-001" {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("want EV-H13-001 exactly once in the corpus, got %d", count)
	}
}

func TestRetrieveEmptyCorpus(t *testing.T) {
	ix := BuildIndex(nil)
	if got := ix.Retrieve("bola replay", 3); len(got) != 0 {
		t.Fatalf("want no hits on an empty corpus, got %+v", got)
	}
	if got := BuildIndex(nil).Retrieve("bola", 0); len(got) != 0 {
		t.Fatalf("want no hits for topN 0, got %+v", got)
	}
}

// The embedded-KB fallback (plan/34): LoadRunData from a directory
// with no ai/knowledge.json must still find the knowledge base —
// the final4 run proved the old cwd-relative fallback left the KB
// silently empty, so retrieval saw only past evidence.
func TestLoadRunDataFindsEmbeddedKB(t *testing.T) {
	dir := t.TempDir()
	rd, err := LoadRunData(dir)
	if err != nil {
		t.Fatalf("LoadRunData: %v", err)
	}
	if len(rd.Knowledge) < 18 {
		t.Fatalf("want >=18 knowledge entries from the embedded fallback, got %d", len(rd.Knowledge))
	}
	ids := map[string]bool{}
	for _, e := range rd.Knowledge {
		ids[e.ID] = true
	}
	for _, want := range []string{"K01", "K02", "K03", "K04", "K05", "K06", "K07", "K08", "K09", "K10", "K11", "K12", "K13", "K14", "K15", "K16", "K17", "K18"} {
		if !ids[want] {
			t.Fatalf("embedded KB missing %s (got %v)", want, ids)
		}
	}
	// And retrieval over that corpus must rank the BOLA entry first
	// for a BOLA question — the exact case the final4 run missed.
	ix := BuildIndex(BuildCorpus(rd))
	got := ix.Retrieve("cross-account replay of another user's object id", 2)
	if len(got) == 0 || got[0].Doc.ID != "K01" {
		t.Fatalf("want K01 first from the embedded corpus, got %+v", got)
	}
}

func TestLoadEmbeddedHashesVerify(t *testing.T) {
	kb, err := LoadEmbedded()
	if err != nil {
		t.Fatalf("LoadEmbedded: %v", err)
	}
	if len(kb) < 18 {
		t.Fatalf("want >=18 embedded entries, got %d", len(kb))
	}
	for _, e := range kb {
		if e.Hash != HashText(e.Text) {
			t.Fatalf("embedded entry %s fails hash verification", e.ID)
		}
	}
}

// The embedded copy must stay byte-identical to ai/knowledge.json.
// If the KB is updated in one place and not the other, this test
// fails loudly instead of letting the binary serve stale entries.
func TestEmbeddedKBMatchesRepoCopy(t *testing.T) {
	embedded, err := os.ReadFile("knowledge.json")
	if err != nil {
		t.Fatalf("read embedded copy: %v", err)
	}
	repo, err := os.ReadFile("../../ai/knowledge.json")
	if err != nil {
		t.Fatalf("read repo copy: %v", err)
	}
	if string(embedded) != string(repo) {
		t.Fatal("core/ai/knowledge.json drifted from ai/knowledge.json — copy the repo file over it")
	}
}

func knowledgeDocs(kb []Entry) []Doc {
	return KnowledgeDocs(kb)
}
