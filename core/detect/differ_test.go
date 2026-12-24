package detect

import (
	"net/http"
	"strings"
	"testing"

	"shikari/core"
)

func res(status int, body string, headers http.Header) *core.Result {
	return &core.Result{Status: status, Body: body, Headers: headers}
}

func TestCompareWordCountsMatchComputeDiff(t *testing.T) {
	a := res(200, "hello world this is a test page", nil)
	b := res(200, "hello world this is a DIFFERENT page", nil)
	got := Compare(a, b)
	want := core.ComputeDiff(a, b)
	if len(got.WordDiff.AddedLines) != len(want.AddedLines) {
		t.Fatalf("added words %d, ComputeDiff added lines %d", len(got.WordDiff.AddedLines), len(want.AddedLines))
	}
	if len(got.WordDiff.RemovedLines) != len(want.RemovedLines) {
		t.Fatalf("removed words %d, ComputeDiff removed lines %d", len(got.WordDiff.RemovedLines), len(want.RemovedLines))
	}
	if got.Verdict != "differs" {
		t.Fatalf("verdict %q, want differs", got.Verdict)
	}
	// Same body: no word diff, no byte diff, verdict same.
	same := Compare(a, res(200, a.Body, nil))
	if same.Verdict != "same" || same.ByteDiff != nil {
		t.Fatalf("identical bodies: verdict %q byteDiff %+v, want same/nil", same.Verdict, same.ByteDiff)
	}
}

// Byte-diff runs only when the word diff finds nothing but the
// normalised bodies still differ. A trailing-newline-only
// difference is the canonical case: ComputeDiff's line-set
// sees the same line set, but the bytes differ.
func TestByteDiffOnlyWhenWordsFindNothing(t *testing.T) {
	a := res(200, "hello world", nil)
	b := res(200, "hello world\n", nil)
	got := Compare(a, b)
	if len(got.WordDiff.AddedLines) != 0 || len(got.WordDiff.RemovedLines) != 0 {
		t.Fatalf("word diff should be empty for a newline-only change, got added=%v removed=%v", got.WordDiff.AddedLines, got.WordDiff.RemovedLines)
	}
	if got.ByteDiff == nil {
		t.Fatal("byte diff expected when words find nothing but bytes differ")
	}
	if got.Verdict != "differs" {
		t.Fatalf("verdict %q, want differs", got.Verdict)
	}
	// And when words DO find something, no byte diff is computed.
	c := res(200, "hello world\n", nil)
	d := res(200, "hello mars\n", nil)
	got2 := Compare(c, d)
	if got2.ByteDiff != nil {
		t.Fatalf("byte diff must be nil when the word diff already found a change, got %+v", got2.ByteDiff)
	}
}

func TestNormalisationTimestampCSRFNonceRequestIDOnlyDiffsSame(t *testing.T) {
	cases := []struct{ name, a, b string }{
		{"timestamp", "page rendered at 2026-12-01T19:00:00Z done", "page rendered at 2026-12-01T19:00:01Z done"},
		{"epoch", "ts 1764600000 end", "ts 1764600001 end"},
		{"uuid", "id 550e8400-e29b-41d4-a716-446655440000 end", "id 6ba7b810-9dad-11d1-80b4-00c04fd430c8 end"},
		{"csrf-json", `{"csrf":"abc123","data":"x"}`, `{"csrf":"def456","data":"x"}`},
		{"nonce-form", `<input type="hidden" name="_token" value="aaa"><p>ok</p>`, `<input type="hidden" name="_token" value="bbb"><p>ok</p>`},
		{"request-id", `{"request_id":"r1","data":"x"}`, `{"request_id":"r2","data":"x"}`},
		{"session-id", `{"session_id":"s1","data":"x"}`, `{"session_id":"s2","data":"x"}`},
	}
	for _, tc := range cases {
		got := Compare(res(200, tc.a, nil), res(200, tc.b, nil))
		if got.Verdict != "same" {
			t.Errorf("%s: verdict %q, want same (differing words %v)", tc.name, got.Verdict, got.DifferingWords)
		}
	}
}

func TestNormalisationHeadersDropped(t *testing.T) {
	h1 := http.Header{"Date": {"Tue, 01 Dec 2026 19:00:00 GMT"}, "X-Request-Id": {"a"}, "Content-Type": {"text/html"}}
	h2 := http.Header{"Date": {"Tue, 01 Dec 2026 19:00:01 GMT"}, "X-Request-Id": {"b"}, "Content-Type": {"text/html"}}
	if got := Compare(res(200, "same body", h1), res(200, "same body", h2)); got.Verdict != "same" {
		t.Fatalf("header-only diff: verdict %q, want same", got.Verdict)
	}
	// Set-Cookie values are replaced, not dropped.
	h3 := http.Header{"Set-Cookie": {"session=aaa; Path=/"}, "Content-Type": {"text/html"}}
	h4 := http.Header{"Set-Cookie": {"session=bbb; Path=/"}, "Content-Type": {"text/html"}}
	if got := Compare(res(200, "same body", h3), res(200, "same body", h4)); got.Verdict != "same" {
		t.Fatalf("set-cookie-only diff: verdict %q, want same", got.Verdict)
	}
}

func TestOneDataWordDiffersAndNamesTheWord(t *testing.T) {
	a := res(200, "welcome to the shop front page", nil)
	b := res(200, "welcome to the shop ADMIN page", nil)
	got := Compare(a, b)
	if got.Verdict != "differs" {
		t.Fatalf("verdict %q, want differs", got.Verdict)
	}
	found := false
	for _, w := range got.DifferingWords {
		if w == "admin" { // tokenSet lowercases tokens
			found = true
		}
	}
	if !found {
		t.Fatalf("differing words %v do not name admin", got.DifferingWords)
	}
	// A status change alone is a difference even on identical bodies.
	if got := Compare(res(200, "same body", nil), res(403, "same body", nil)); got.Verdict != "differs" {
		t.Fatalf("status-only change: verdict %q, want differs", got.Verdict)
	}
}

func TestJaccardThresholdBehaviour(t *testing.T) {
	// Identical token sets: 1.0. Disjoint: 0.0.
	if s := JaccardSimilarity("alpha beta gamma", "alpha beta gamma"); s != 1.0 {
		t.Fatalf("identical Jaccard %v, want 1.0", s)
	}
	if s := JaccardSimilarity("alpha beta", "gamma delta"); s != 0.0 {
		t.Fatalf("disjoint Jaccard %v, want 0.0", s)
	}
	// One word changed out of ~20 keeps similarity above the
	// 0.95 threshold only when the body is large: with 20
	// tokens, 19/21 = 0.904 < 0.95, so it differs. The threshold
	// is a gate on the same verdict, not on differs.
	words := make([]string, 0, 21)
	for i := 0; i < 20; i++ {
		words = append(words, "tok")
	}
	// Use distinct tokens so the set is really 20 wide.
	distinct := make([]string, 0, 20)
	for i := 0; i < 20; i++ {
		distinct = append(distinct, "w"+string(rune('a'+i%26))+string(rune('0'+i/26)))
	}
	_ = words
	a := strings.Join(distinct, " ")
	b := strings.Join(append(append([]string{}, distinct[:19]...), "CHANGED"), " ")
	if s := JaccardSimilarity(a, b); s >= SameSimilarityThreshold {
		t.Fatalf("one word in 20 changed: Jaccard %v, want < %v", s, SameSimilarityThreshold)
	}
	if got := Compare(res(200, a, nil), res(200, b, nil)); got.Verdict != "differs" {
		t.Fatalf("one word in 20 changed: verdict %q, want differs", got.Verdict)
	}
}

func TestNormalisationListPrinted(t *testing.T) {
	list := NormalisationList()
	if len(list) < 5 {
		t.Fatalf("normalisation list has %d entries, want >= 5", len(list))
	}
	joined := strings.Join(list, "\n")
	for _, want := range []string{"ISO-8601", "UUID", "csrf", "Set-Cookie"} {
		if !strings.Contains(joined, want) {
			t.Errorf("normalisation list missing %q: %v", want, list)
		}
	}
}
