package pack

// NEXT133 ladder proof: sqli boolean / xss encoding / crlf
// encoding / hpp shape pool signal-ranked, volume wahi,
// wajah har rung, challenge par rukna, lab jodi asal runner se.

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

func next133Order(q *LadderQueue, sig LadderSignal) ([]LadderCandidate, []string) {
	var cands []LadderCandidate
	var reasons []string
	for {
		cand, reason, ok := q.Next(sig)
		if !ok {
			break
		}
		cands = append(cands, cand)
		reasons = append(reasons, reason)
		q.Feedback(cand, "clean")
	}
	return cands, reasons
}

func next133Texts(cands []LadderCandidate) string {
	var out []string
	for _, c := range cands {
		out = append(out, c.Text)
	}
	return strings.Join(out, "|")
}

func TestNext133SQLIBoolLadderQuoteStripped(t *testing.T) {
	pairs := [][2]string{
		{"1 AND 1=1", "1 AND 1=2"},
		{"' AND '1'='1", "' AND '1'='2"},
		{"1 AND 5*5=25", "1 AND 5*5=24"},
		{"' AND 5*5=25-- ", "' AND 5*5=24-- "},
	}
	un, _ := next133Order(NewLadderQueue("sqli", sqliBoolLadderCandidates(pairs), len(pairs)),
		LadderSignal{Reflection: "verbatim", WAFSignal: "not-blocked"})
	f, fReasons := next133Order(NewLadderQueue("sqli", sqliBoolLadderCandidates(pairs), len(pairs)),
		LadderSignal{Reflection: "stripped", StrippedChars: "'", Filter: "encoding-stripped", WAFSignal: "not-blocked"})
	if len(un) != 4 || len(f) != 4 {
		t.Fatalf("volume badla: unfiltered=%d filtered=%d want 4 dono", len(un), len(f))
	}
	if next133Texts(un) == next133Texts(f) {
		t.Fatalf("quote-stripped par ek hi kram: %v", next133Texts(un))
	}
	// Filtered par pehle do rung quote-free hone chahiye.
	for _, c := range f[:2] {
		if strings.Contains(c.Text, "'") {
			t.Fatalf("filtered pehle do me quoted pair: %v", next133Texts(f))
		}
	}
	if !strings.Contains(strings.Join(fReasons, " "), "stripped") {
		t.Fatalf("wajah me stripped named nahi: %v", fReasons)
	}
}

func TestNext133XSSEncodingLadderAngleStripped(t *testing.T) {
	encs := []string{"case-mix", "entities"}
	un, _ := next133Order(NewLadderQueue("xss", xssEncodingLadderCandidates(encs), len(encs)),
		LadderSignal{Reflection: "verbatim", Context: "html-text", WAFSignal: "not-blocked"})
	f, fReasons := next133Order(NewLadderQueue("xss", xssEncodingLadderCandidates(encs), len(encs)),
		LadderSignal{Reflection: "stripped", StrippedChars: "<>", Context: "html-text", WAFSignal: "not-blocked"})
	if len(un) != 2 || len(f) != 2 {
		t.Fatalf("volume badla: %d/%d want 2 dono", len(un), len(f))
	}
	if un[0].Text != "case-mix" || f[0].Text != "entities" {
		t.Fatalf("kram: unfiltered pehla=%q filtered pehla=%q want case-mix/entities", un[0].Text, f[0].Text)
	}
	if !strings.Contains(strings.Join(fReasons, " "), "entities") {
		t.Fatalf("wajah me entities named nahi: %v", fReasons)
	}
}

func TestNext133CRLFLadderPercentStripped(t *testing.T) {
	encs := crlfDeepEncodings(0)
	un, _ := next133Order(NewLadderQueue("crlf", ladderCandidatesFor("crlf", encs), len(encs)),
		LadderSignal{Reflection: "verbatim", WAFSignal: "not-blocked"})
	f, _ := next133Order(NewLadderQueue("crlf", ladderCandidatesFor("crlf", encs), len(encs)),
		LadderSignal{Reflection: "stripped", StrippedChars: "%", Filter: "encoding-stripped", WAFSignal: "not-blocked"})
	if len(un) != 5 || len(f) != 5 {
		t.Fatalf("volume badla: %d/%d want 5 dono", len(un), len(f))
	}
	if next133Texts(un) == next133Texts(f) {
		t.Fatalf("percent-stripped par ek hi kram")
	}
	// Filtered par plain encoding (raw/bare-lf) url se pehle.
	if f[0].Encoding != "plain" || f[1].Encoding != "plain" {
		t.Fatalf("filtered pehle do plain nahi: %s,%s", f[0].Family, f[1].Family)
	}
	// Aakhri do url-family hi honge (% stripped + negative
	// feedback dono demote karte hain).
	for _, c := range f[3:] {
		if c.Encoding == "plain" {
			t.Fatalf("filtered aakhri do me plain variant: %s", c.Family)
		}
	}
}

func TestNext133HPPLadderNegativeDemoteAndStop(t *testing.T) {
	labels := []string{"a&b", "b&a", "a&a", "array"}
	q := NewLadderQueue("hpp", hppShapeLadderCandidates(labels), len(labels))
	sig := LadderSignal{Reflection: "verbatim", WAFSignal: "not-blocked"}
	first, _, ok := q.Next(sig)
	if !ok {
		t.Fatal("pehla rung nahi")
	}
	q.Feedback(first, "clean")
	second, reason, ok := q.Next(sig)
	if !ok {
		t.Fatal("dusra rung nahi")
	}
	if second.Family == first.Family {
		t.Fatalf("negative feedback ke baad wahi family %q", first.Family)
	}
	if !strings.Contains(reason, "demote") && !strings.Contains(reason, "diversity") {
		t.Fatalf("wajah me demote/diversity named nahi: %q", reason)
	}
	// Challenge par rukna.
	q.Feedback(second, "blocked-challenge")
	if _, _, ok := q.Next(LadderSignal{WAFSignal: "challenge"}); ok {
		t.Fatal("challenge ke baad ladder chala")
	}
	if stopped, why := q.Stopped(); !stopped || !strings.Contains(why, "challenge") {
		t.Fatalf("stop wajah named nahi: %v %q", stopped, why)
	}
}

// Lab jodi asal SQLi runner se: filtered point quote strip
// karke reflect karta hai, unfiltered verbatim. Boolean pair
// kram alag, probes barabar, wajah har row me.
func TestNext133SQLILadderLabPair(t *testing.T) {
	run := func(filtered bool) ([]core.LadderRecord, int) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			v := r.URL.Query().Get("q")
			if filtered {
				v = strings.NewReplacer("'", "", " ", "", "=", "").Replace(v)
			}
			fmt.Fprintf(w, "<html>results for %s</html>", v)
		}))
		defer srv.Close()
		scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}, RateLimitPerSec: 100}
		c := core.NewClient(scope)
		inv := discovery.Inventory{Endpoints: []discovery.Endpoint{{
			URL: srv.URL + "/search?q=x", Params: []string{"q"}, Path: "/search",
		}}}
		var rows []core.LadderRecord
		opts := core.RunOptions{OnLadder: func(rec core.LadderRecord) { rows = append(rows, rec) }}
		_, stats, _ := RunSQLIDeepOpts(c, inv, scope, true, "", opts)
		return rows, stats.Probes
	}
	unRows, unProbes := run(false)
	fRows, fProbes := run(true)
	if len(unRows) == 0 || len(unRows) != len(fRows) {
		t.Fatalf("ladder rung: unfiltered=%d filtered=%d barabar + nonzero chahiye", len(unRows), len(fRows))
	}
	if unProbes != fProbes {
		t.Fatalf("volume badla: probes unfiltered=%d filtered=%d", unProbes, fProbes)
	}
	refs := func(rows []core.LadderRecord) string {
		var out []string
		for _, r := range rows {
			out = append(out, r.VariantRef)
			if strings.TrimSpace(r.Reason) == "" {
				t.Fatalf("khaali wajah row: %+v", r)
			}
			if r.Class != "sqli" {
				t.Fatalf("class=%q want sqli", r.Class)
			}
		}
		return strings.Join(out, "|")
	}
	if refs(unRows) == refs(fRows) {
		t.Fatalf("lab jodi par ek hi kram:\nunfiltered %v\nfiltered %v", unRows, fRows)
	}
}
