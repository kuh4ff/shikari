package pack

// NEXT135 ladder wire proof: openredirect/ssrf pool signal se
// kram badle, volume wahi, wajah me signal named.

import (
	"strings"
	"testing"

	"shikari/core"
)

func ladderOrder135(q *LadderQueue, sig LadderSignal) ([]string, []string) {
	var fams, reasons []string
	for {
		cand, reason, ok := q.Next(sig)
		if !ok {
			return fams, reasons
		}
		fams = append(fams, cand.Family)
		reasons = append(reasons, reason)
		q.Feedback(cand, "clean")
	}
}

func TestNext135OpenRedirectLadderSignalOrder(t *testing.T) {
	values := []string{
		"//example.com/shikari7x7",
		"https://example.com/shikari7x7",
		"///example.com/shikari7x7",
		"/\\/example.com/shikari7x7",
		"https:example.com/shikari7x7",
		"//example.com%2fshikari7x7",
	}
	// Slash-stripped signal: app ne // ko / bana diya, to
	// backslash/triple-slash family scheme-relative se upar.
	sig := redirectLadderSignal("//example.com/shikari7x7",
		"/example.com/shikari7x7", 302, "")
	if sig.Filter != "slash-stripped" {
		t.Fatalf("signal filter = %q, want slash-stripped (%s)", sig.Filter, sig.String())
	}
	fams, reasons := ladderOrder135(
		NewLadderQueue("open-redirect", openRedirectLadderCandidates(values), len(values)), sig)
	if len(fams) != len(values) {
		t.Fatalf("volume badla: %d rung, pool %d", len(fams), len(values))
	}
	idx := map[string]int{}
	for i, f := range fams {
		if _, ok := idx[f]; !ok {
			idx[f] = i
		}
	}
	if idx["backslash"] > idx["scheme-relative"] && idx["triple-slash"] > idx["scheme-relative"] {
		t.Fatalf("slash-stripped par backslash/triple upar nahi: %v", fams)
	}
	joined := strings.Join(reasons, " | ")
	if !strings.Contains(joined, "slash-stripped") {
		t.Fatalf("wajah me signal named nahi: %s", joined)
	}
	// Bina signal kram pool-prior se alag hona chahiye filtered se.
	plain, _ := ladderOrder135(
		NewLadderQueue("open-redirect", openRedirectLadderCandidates(values), len(values)),
		LadderSignal{Reflection: "none"})
	if strings.Join(plain, ",") == strings.Join(fams, ",") {
		t.Fatalf("filtered aur unfiltered kram ek hai: %v", fams)
	}
}

func TestNext135SSRFLadderSignalOrder(t *testing.T) {
	markers := ssrfDeepMarkers("", false, "url")
	if len(markers) != 8 {
		t.Fatalf("marker pool %d, want 8", len(markers))
	}
	// URL-validation signal: raw marker 400 invalid-url, to
	// encoding variant raw se upar, volume 8 hi.
	base := &core.Result{Status: 200, Body: "ok", Headers: map[string][]string{}}
	res := &core.Result{Status: 400, Body: "invalid url parameter", Headers: map[string][]string{}}
	sig := ssrfLadderSignal(base, res, markers[0])
	if sig.Filter != "url-validation" {
		t.Fatalf("signal filter = %q, want url-validation (%s)", sig.Filter, sig.String())
	}
	q := NewLadderQueue("ssrf", ssrfLadderCandidates(markers), len(markers))
	var fams, reasons []string
	for {
		cand, reason, ok := q.Next(sig)
		if !ok {
			break
		}
		fams = append(fams, cand.Family)
		reasons = append(reasons, reason)
		q.Feedback(cand, "clean")
	}
	if len(fams) != 8 {
		t.Fatalf("volume badla: %d rung, pool 8", len(fams))
	}
	if fams[0] == "raw" {
		t.Fatalf("url-validation par raw pehle aaya: %v", fams)
	}
	if !strings.Contains(strings.Join(reasons, " | "), "url-validation") {
		t.Fatalf("wajah me signal named nahi: %v", reasons)
	}
	// Echo-only signal alag named: marker echo fetch nahi hai.
	echo := &core.Result{Status: 200, Body: "you sent " + markers[0].value, Headers: map[string][]string{}}
	if s := ssrfLadderSignal(base, echo, markers[0]); s.Filter != "echo-only" {
		t.Fatalf("echo signal = %q, want echo-only", s.Filter)
	}
	// Challenge par ladder rukta hai, bypass chaal 0.
	q2 := NewLadderQueue("ssrf", ssrfLadderCandidates(markers), len(markers))
	if _, _, ok := q2.Next(LadderSignal{WAFSignal: "challenge"}); ok {
		t.Fatal("challenge signal par rung mila, rukna chahiye tha")
	}
}
