package intercept

import (
	"net/http"
	"strings"
	"testing"
	"time"

	"shikari/core"
)

func result(status int, body string, headers http.Header) *core.Result {
	return &core.Result{
		Status:     status,
		Body:       body,
		BodyLength: len(body),
		Headers:    headers,
		Duration:   10 * time.Millisecond,
	}
}

func TestDiffIdenticalIsSame(t *testing.T) {
	h := http.Header{"Content-Type": []string{"text/html"}, "X-Foo": []string{"bar"}}
	d := diffReplays("req-x-000001", Mutation{Kind: "query-param", Name: "id", Old: "1", New: "2"},
		result(200, "alpha beta gamma", h), result(200, "alpha beta gamma", h))
	if d.Verdict != "same" {
		t.Errorf("verdict = %q, want same", d.Verdict)
	}
	if d.BodyDiff != "words identical" {
		t.Errorf("BodyDiff = %q, want words identical", d.BodyDiff)
	}
	if d.BaselineID != "req-x-000001" || d.MutantID != "req-x-000001:mutant" {
		t.Errorf("IDs = %q/%q", d.BaselineID, d.MutantID)
	}
}

func TestDiffStatusChangeIsDiffers(t *testing.T) {
	d := diffReplays("req-x-000001", Mutation{Kind: "query-param", Name: "id", Old: "1", New: "2"},
		result(200, "ok", http.Header{}), result(404, "not found", http.Header{}))
	if d.Verdict != "differs" {
		t.Errorf("verdict = %q, want differs", d.Verdict)
	}
	if d.StatusA != 200 || d.StatusB != 404 {
		t.Errorf("statuses = %d/%d, want 200/404", d.StatusA, d.StatusB)
	}
	if d.LengthA != 2 || d.LengthB != 9 {
		t.Errorf("lengths = %d/%d, want 2/9", d.LengthA, d.LengthB)
	}
}

func TestDiffWordSummary(t *testing.T) {
	d := diffReplays("req-x-000001", Mutation{Kind: "query-param", Name: "id", Old: "1", New: "2"},
		result(200, "alpha beta gamma", http.Header{}), result(200, "alpha delta gamma", http.Header{}))
	if d.Verdict != "differs" {
		t.Errorf("verdict = %q, want differs", d.Verdict)
	}
	if d.BodyDiff != "words +1 -1: [+delta -beta]" {
		t.Errorf("BodyDiff = %q, want words +1 -1: [+delta -beta]", d.BodyDiff)
	}
	if got := wordDiffSummary("same same same", "same same same"); got != "words identical" {
		t.Errorf("wordDiffSummary identical = %q", got)
	}
}

func TestDiffHeaderNamesOnly(t *testing.T) {
	a := result(200, "body", http.Header{"X-A": []string{"1"}, "X-Same": []string{"x"}})
	b := result(200, "body", http.Header{"X-A": []string{"2"}, "X-Same": []string{"x"}})
	d := diffReplays("req-x-000001", Mutation{Kind: "header", Name: "X-A", Old: "1", New: "2"}, a, b)
	if d.Verdict != "differs" {
		t.Errorf("verdict = %q, want differs (header value changed)", d.Verdict)
	}
	if len(d.HeaderDiff) != 1 || d.HeaderDiff[0] != "X-A" {
		t.Errorf("HeaderDiff = %v, want [X-A] (names only, never values)", d.HeaderDiff)
	}
}

func TestDiffInconclusiveOnServerErrorOrRedirect(t *testing.T) {
	// Baseline 5xx: the app state moved, the diff is not
	// interpretable as a mutation effect.
	d := diffReplays("req-x-000001", Mutation{Kind: "query-param", Name: "id", Old: "1", New: "2"},
		result(500, "boom", http.Header{}), result(200, "ok", http.Header{}))
	if d.Verdict != "inconclusive" {
		t.Errorf("500 baseline: verdict = %q, want inconclusive", d.Verdict)
	}
	// Baseline 3xx to a non-login page: same rule.
	d = diffReplays("req-x-000001", Mutation{Kind: "query-param", Name: "id", Old: "1", New: "2"},
		result(302, "", http.Header{"Location": []string{"/home"}}),
		result(200, "ok", http.Header{}))
	if d.Verdict != "inconclusive" {
		t.Errorf("302 baseline: verdict = %q, want inconclusive", d.Verdict)
	}
}

func TestWordDiffTruncatesLongTokens(t *testing.T) {
	long := strings.Repeat("x", 100)
	d := diffReplays("req-x-000001", Mutation{Kind: "query-param", Name: "id", Old: "1", New: "2"},
		result(200, "alpha", http.Header{}), result(200, "alpha "+long, http.Header{}))
	if !strings.Contains(d.BodyDiff, "…") {
		t.Errorf("BodyDiff does not truncate a 100-char token: %q", d.BodyDiff)
	}
	if strings.Contains(d.BodyDiff, long) {
		t.Error("BodyDiff contains the full 100-char token")
	}
}
