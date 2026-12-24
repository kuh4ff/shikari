package pack

import "testing"

// next20261222 JS corpus: counts sum, extraction, dedup.
func TestNextJSCorpus(t *testing.T) {
	chunks := []JSChunk{
		{URL: "https://x.test/a.js", SHA256: "h1", Body: `fetch("/api/users/1?tab=info"); const q = gql` + "`query GetUser { user { id } }`" + `; //# sourceMappingURL=a.js.map`},
		{URL: "https://x.test/b.js", SHA256: "h1", Body: `fetch("/api/users/1")`},
		{URL: "https://x.test/c.js", SHA256: "h2", Body: `operationName: "ListOrders"`},
	}
	c := BuildJSCorpus(chunks, 5, 1, 1)
	if c.Scanned+c.Deduped+c.Failed+c.Deferred != c.Total {
		t.Fatalf("counts do not sum: %+v", c)
	}
	if c.Scanned != 2 || c.Deduped != 1 {
		t.Fatalf("scanned/deduped %+v", c)
	}
	if len(c.Routes) == 0 || len(c.GraphQL) != 2 || len(c.SourceMap) != 1 {
		t.Fatalf("extraction %+v", c)
	}
	dir := t.TempDir()
	if err := WriteJSCorpus(dir, c); err != nil {
		t.Fatal(err)
	}
}

// next20261222 context + OAST gate.
func TestNextContextAndOASTGate(t *testing.T) {
	if got := ClassifyReflection(`<div>SHIKARI_BASELINE_7x9</div>`, "SHIKARI_BASELINE_7x9"); got != CtxHTMLBody {
		t.Fatalf("html context=%s", got)
	}
	if got := ClassifyReflection(`<a href="SHIKARI_BASELINE_7x9">x</a>`, "SHIKARI_BASELINE_7x9"); got != CtxAttrQuoted {
		t.Fatalf("attr context=%s", got)
	}
	if got := ClassifyReflection(`<script>var x="SHIKARI_BASELINE_7x9"</script>`, "SHIKARI_BASELINE_7x9"); got != CtxScript {
		t.Fatalf("script context=%s", got)
	}
	if ok, _ := ContextGate("xss", "q", "query", "/search", CtxNone); ok {
		t.Fatal("xss on no-reflection must gate")
	}
	if ok, reason := ContextGate("nosql", "redirect_uri", "query", "/cb", CtxHTMLBody); ok || reason == "" {
		t.Fatalf("nosql on redirect param must gate named: %v %q", ok, reason)
	}
	g := EvaluateOASTGate("", false)
	if g.Alive || len(g.Blocked) != 4 {
		t.Fatalf("oast down gate %+v", g)
	}
	if g := EvaluateOASTGate("https://cb.example.test", true); !g.Alive {
		t.Fatalf("oast up gate %+v", g)
	}
}
