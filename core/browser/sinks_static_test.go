package browser

import (
	"strings"
	"testing"
)

// The r7 JSON-LD blob, verbatim in shape: a static schema.org
// structured-data block whose "@id" is the page's canonical URL.
// The substring taint check fires on it (the blob contains
// document.URL), but no user input flows through it.
const r7JSONLDBlob = `{"@context":"https://schema.org","@graph":[{"@id":"https://www.hostinger.com#website","@type":"WebSite","name":"Hostinger"}]}`

// TestRecordStaticJSONLDFlagged is the gap-4 regression test
// (fix-all 2026-12-03): r7 recorded 16 document.URL → innerHTML
// pairs on exactly this blob, 0 verified. The pair is kept as a
// lead, but flagged static so it is never promoted to a finding.
func TestRecordStaticJSONLDFlagged(t *testing.T) {
	tr := NewSinkTracker()
	ok := tr.Record(SinkEvent{
		Source:  "document.URL",
		Sink:    "innerHTML",
		PageURL: "https://www.hostinger.com/",
		Value:   r7JSONLDBlob,
	})
	if !ok {
		t.Fatal("expected the pair to be recorded (as a lead)")
	}
	pairs := tr.Pairs()
	if len(pairs) != 1 {
		t.Fatalf("pairs = %d, want 1", len(pairs))
	}
	if !pairs[0].StaticContent {
		t.Fatalf("want StaticContent=true for the JSON-LD blob, got %+v", pairs[0])
	}
	if !strings.Contains(pairs[0].StaticReason, "JSON-LD") {
		t.Fatalf("want a JSON-LD static reason, got %q", pairs[0].StaticReason)
	}
	if !strings.Contains(FormatSinkPair(pairs[0]), "lead only") {
		t.Fatalf("summary rendering must mark the static pair as lead-only, got %q", FormatSinkPair(pairs[0]))
	}
}

// TestRecordLiveTaintNotStatic guards the other side: a genuine
// tainted value (the URL plus attacker-controlled input, no
// structured data) must NOT be flagged static.
func TestRecordLiveTaintNotStatic(t *testing.T) {
	tr := NewSinkTracker()
	tr.Record(SinkEvent{
		Source:  "location.search",
		Sink:    "innerHTML",
		PageURL: "https://example.test/search",
		Value:   `<div>results for ?q=<img src=x onerror=alert(1)></div>`,
	})
	pairs := tr.Pairs()
	if len(pairs) != 1 || pairs[0].StaticContent {
		t.Fatalf("want a live (non-static) pair, got %+v", pairs)
	}
	if strings.Contains(FormatSinkPair(pairs[0]), "lead only") {
		t.Fatalf("a live pair must not be marked lead-only: %q", FormatSinkPair(pairs[0]))
	}
}

// TestIsStaticSinkValue covers the classifier directly.
func TestIsStaticSinkValue(t *testing.T) {
	cases := []struct {
		v    string
		want bool
	}{
		{r7JSONLDBlob, true},
		{`<script type="application/ld+json">{"@context":"https://schema.org"}</script>`, true},
		{`<div>hello</div>`, false},
		{`{"results":[]}`, false},
		{`{"@context":"https://other.example/x"}`, false},
	}
	for _, tc := range cases {
		if got, _ := isStaticSinkValue(tc.v); got != tc.want {
			t.Errorf("isStaticSinkValue(%q) = %v, want %v", tc.v, got, tc.want)
		}
	}
}

// TestSanitizeSinkPairFlagsStatic: a pair built by a caller that
// bypassed the tracker (the writer's second gate) is classified
// from its stored preview too.
func TestSanitizeSinkPairFlagsStatic(t *testing.T) {
	p := sanitizeSinkPair(SourceSinkPair{
		Source: "document.URL", Sink: "innerHTML",
		PageURL: "https://www.hostinger.com/#top",
		Value:   r7JSONLDBlob,
	})
	if !p.StaticContent || !strings.Contains(p.StaticReason, "JSON-LD") {
		t.Fatalf("want the sanitized pair flagged static, got %+v", p)
	}
	if p.PageURL != "https://www.hostinger.com/" {
		t.Fatalf("fragment must still be dropped, got %q", p.PageURL)
	}
}
