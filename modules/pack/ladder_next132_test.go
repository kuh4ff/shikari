package pack

// NEXT132 adaptive ladder proof: filtered vs unfiltered jodi par
// payload kram ALAG, wajah journal me, volume wahi; negative
// feedback demote; rung cap; challenge/rate-limit par rukna;
// determinism.

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

var next132NoSQLTexts = []string{
	`{"$ne":""}`, `{"$gt":""}`, `{"$regex":".*"}`,
	`{"$or":[{"a":"b"}]}`, `{"$in":[]}`, `{"$exists":true}`,
	`$ne`, `$gt`,
}

func ladderOrder(t *testing.T, firstSignal LadderSignal) ([]string, []string) {
	t.Helper()
	q := NewLadderQueue("nosql", ladderCandidatesFor("nosql", next132NoSQLTexts), len(next132NoSQLTexts))
	var order, reasons []string
	sig := firstSignal
	for {
		cand, reason, ok := q.Next(sig)
		if !ok {
			break
		}
		order = append(order, cand.Text)
		reasons = append(reasons, reason)
		q.Feedback(cand, "clean")
		// Pehle probe ke baad signal waisa hi rehta hai (filter
		// behaviour point ka hai, payload ka nahi).
	}
	return order, reasons
}

func TestNext132LadderFilteredVsUnfilteredOrderDiffers(t *testing.T) {
	unfiltered, unReasons := ladderOrder(t, LadderSignal{Reflection: "verbatim", WAFSignal: "not-blocked"})
	filtered, fReasons := ladderOrder(t, LadderSignal{Reflection: "stripped", StrippedChars: "${}", Filter: "stripped-chars", WAFSignal: "not-blocked"})
	if len(unfiltered) != len(next132NoSQLTexts) || len(filtered) != len(next132NoSQLTexts) {
		t.Fatalf("volume badla: unfiltered=%d filtered=%d want %d dono", len(unfiltered), len(filtered), len(next132NoSQLTexts))
	}
	if strings.Join(unfiltered, "|") == strings.Join(filtered, "|") {
		t.Fatalf("filtered/unfiltered ek hi kram: %v", unfiltered)
	}
	// Filtered point par bare-operator ($ne) JSON-operator se pehle
	// aana chahiye kyunki { } strip ho raha hai.
	if filtered[0] != `$ne` && filtered[0] != `$gt` {
		t.Fatalf("filtered pehla=%q want bare-operator", filtered[0])
	}
	joined := strings.Join(fReasons, " ")
	if !strings.Contains(joined, "stripped") {
		t.Fatalf("filtered wajah me stripped signal named nahi: %v", fReasons)
	}
	for _, r := range append(unReasons, fReasons...) {
		if strings.TrimSpace(r) == "" {
			t.Fatalf("khaali wajah row")
		}
	}
}

func TestNext132LadderNegativeFeedbackDemotesFamily(t *testing.T) {
	q := NewLadderQueue("nosql", ladderCandidatesFor("nosql", next132NoSQLTexts), 8)
	sig := LadderSignal{Reflection: "verbatim", WAFSignal: "not-blocked"}
	first, _, ok := q.Next(sig)
	if !ok {
		t.Fatal("pehla rung nahi mila")
	}
	q.Feedback(first, "clean")
	second, reason, ok := q.Next(sig)
	if !ok {
		t.Fatal("dusra rung nahi mila")
	}
	// Ek family saaf nikli to agli chaal dusri family ki honi
	// chahiye (diversity + negative feedback), wajah named.
	if second.Family == first.Family {
		t.Fatalf("negative feedback ke baad wahi family %q dobara: %q -> %q", first.Family, first.Text, second.Text)
	}
	if !strings.Contains(reason, "demote") && !strings.Contains(reason, "diversity") {
		t.Fatalf("wajah me demote/diversity named nahi: %q", reason)
	}
}

func TestNext132LadderCapStopDeterminism(t *testing.T) {
	// Rung cap: cap 3 par 3 hi rung.
	q := NewLadderQueue("nosql", ladderCandidatesFor("nosql", next132NoSQLTexts), 3)
	n := 0
	for {
		cand, _, ok := q.Next(LadderSignal{WAFSignal: "not-blocked"})
		if !ok {
			break
		}
		n++
		q.Feedback(cand, "clean")
	}
	if n != 3 {
		t.Fatalf("rung cap: %d rung, want 3", n)
	}
	// Challenge / rate-limit par rukna, bypass chaal 0.
	for _, sig := range []string{"challenge", "rate-limit", "ip-reputation"} {
		q2 := NewLadderQueue("nosql", ladderCandidatesFor("nosql", next132NoSQLTexts), 8)
		cand, _, ok := q2.Next(LadderSignal{WAFSignal: "not-blocked"})
		if !ok {
			t.Fatal("pehla rung nahi")
		}
		q2.Feedback(cand, "blocked-"+sig)
		if _, _, ok := q2.Next(LadderSignal{WAFSignal: sig}); ok {
			t.Fatalf("%s ke baad ladder chala -- rukna chahiye tha", sig)
		}
		if stopped, why := q2.Stopped(); !stopped || !strings.Contains(why, sig) {
			t.Fatalf("%s stop wajah named nahi: %v %q", sig, stopped, why)
		}
	}
	// Determinism: same signal, same kram do baar.
	a, _ := ladderOrder(t, LadderSignal{Reflection: "stripped", StrippedChars: "${}", WAFSignal: "not-blocked"})
	b, _ := ladderOrder(t, LadderSignal{Reflection: "stripped", StrippedChars: "${}", WAFSignal: "not-blocked"})
	if strings.Join(a, "|") != strings.Join(b, "|") {
		t.Fatalf("determinism fail: %v vs %v", a, b)
	}
}

// Lab jodi: ek filtered point ({ } $ strip + reflect), ek
// unfiltered (verbatim reflect). Dono par asal runner chalao;
// ladder journal kram alag, probes barabar, wajah har row me.
func TestNext132NoSQLLadderLabPair(t *testing.T) {
	mk := func(filtered bool) (*httptest.Server, *[]string) {
		var seen []string
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			v := r.URL.Query().Get("q")
			seen = append(seen, v)
			if filtered {
				v = strings.NewReplacer("{", "", "}", "", "$", "").Replace(v)
			}
			fmt.Fprintf(w, "<html>results for %s</html>", v)
		}))
		return srv, &seen
	}
	run := func(filtered bool) ([]core.LadderRecord, int) {
		srv, seen := mk(filtered)
		defer srv.Close()
		scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}, RateLimitPerSec: 100}
		c := core.NewClient(scope)
		inv := discovery.Inventory{Endpoints: []discovery.Endpoint{{
			URL: srv.URL + "/search?q=x", Params: []string{"q"}, Path: "/search",
		}}}
		var rows []core.LadderRecord
		opts := core.RunOptions{OnLadder: func(rec core.LadderRecord) { rows = append(rows, rec) }}
		_, stats, _ := RunNoSQLDeepOpts(c, inv, scope, true, opts)
		_ = seen
		return rows, stats.Probes
	}
	unRows, unProbes := run(false)
	fRows, fProbes := run(true)
	if len(unRows) == 0 || len(fRows) == 0 {
		t.Fatalf("ladder journal khaali: unfiltered=%d filtered=%d", len(unRows), len(fRows))
	}
	if unProbes != fProbes {
		t.Fatalf("volume badla: unfiltered probes=%d filtered=%d", unProbes, fProbes)
	}
	refs := func(rows []core.LadderRecord) string {
		var out []string
		for _, r := range rows {
			out = append(out, r.VariantRef)
			if strings.TrimSpace(r.Reason) == "" {
				t.Fatalf("ladder row khaali wajah: %+v", r)
			}
		}
		return strings.Join(out, "|")
	}
	if refs(unRows) == refs(fRows) {
		t.Fatalf("lab jodi par ek hi kram:\nunfiltered %v\nfiltered %v", unRows, fRows)
	}
}
