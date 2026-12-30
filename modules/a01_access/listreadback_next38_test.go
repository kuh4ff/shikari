package a01_access

// NEXT38 lab proofs (seeded httptest/unit only; seeded !=
// payable, confirmed real 0, muse.ai NOT PROBED): list-row
// identity honesty (foreign-key trap, ambiguity, nested
// wrapper, id normalisation) + uncertain distinct counting
// per own object. Bina approve write ran 0.

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"

	"shikari/discovery"
)

func TestNext38ExtractOwnListRowIdentity(t *testing.T) {
	cases := []struct {
		name, body, id, wantSub string
		wantOK                  bool
	}{
		{"foreign-key trap before own row",
			`[{"id":202,"parent_id":101,"shared":true},{"id":101,"shared":false}]`,
			"101", `"shared":false`, true},
		{"foreign-key only is not identity",
			`[{"id":202,"owner_id":101,"shared":true}]`, "101", "", false},
		{"renamed identity chat_id",
			`{"items":[{"chat_id":101,"shared":true}]}`, "101", `"shared":true`, true},
		{"exact id outranks renamed stranger",
			`[{"chat_id":101,"shared":true},{"id":101,"shared":false}]`,
			"101", `"shared":false`, true},
		{"ambiguous distinct rows not-ok",
			`[{"id":101,"shared":true},{"id":101,"shared":false}]`, "101", "", false},
		{"identical duplicates dedup",
			`[{"id":101,"shared":true},{"id":101,"shared":true}]`,
			"101", `"shared":true`, true},
		{"two-level wrapper",
			`{"data":{"items":[{"id":101,"shared":true}]}}`, "101", `"shared":true`, true},
		{"single-object wrapper",
			`{"data":{"id":101,"shared":true}}`, "101", `"shared":true`, true},
		{"numeric string leading zeros",
			`[{"id":"0101","shared":true}]`, "101", `"shared":true`, true},
		{"uuid case fold",
			`[{"id":"AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE","shared":true}]`,
			"aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee", `"shared":true`, true},
		{"absent row not-ok",
			`[{"id":202,"shared":true}]`, "101", "", false},
	}
	for _, tc := range cases {
		row, ok := extractOwnListRow(tc.body, tc.id)
		if ok != tc.wantOK || (ok && !strings.Contains(row, tc.wantSub)) {
			t.Errorf("%s: ok=%v row=%s want ok=%v containing %q", tc.name, ok, row, tc.wantOK, tc.wantSub)
		}
	}
}

// Flip visible only in a two-level-wrapped list whose first
// row is a foreign-key trap (parent_id=101, static): own row
// extract + two-signal + guest controls confirm exactly 1
// distinct candidate. Pre-NEXT38 first-match extracted the
// trap row and the flip stayed uncertain.
func TestNext38ListReadbackNestedWrapperForeignTrap(t *testing.T) {
	var mu sync.Mutex
	shared := false
	writeHits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		role := ""
		if strings.Contains(r.Header.Get("Cookie"), "session=aaa") {
			role = "test-a"
		} else if strings.Contains(r.Header.Get("Cookie"), "session=bbb") {
			role = "test-b"
		}
		mu.Lock()
		defer mu.Unlock()
		switch {
		case r.URL.Path == "/api/chats" && r.Method == "GET":
			if role == "" {
				w.WriteHeader(401)
				return
			}
			if role == "test-a" {
				_, _ = fmt.Fprintf(w, `{"data":{"items":[{"id":202,"parent_id":101,"shared":true},{"id":101,"shared":%v}]},"seeded":true}`, shared)
			} else {
				_, _ = w.Write([]byte(`{"data":{"items":[{"id":303,"shared":false}]},"seeded":true}`))
			}
		case r.URL.Path == "/api/chats/101/share" && r.Method == "POST":
			writeHits++
			if role == "" {
				w.WriteHeader(401)
				return
			}
			shared = true
			w.WriteHeader(204)
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	inv := laneInv(srv,
		discovery.Endpoint{Method: "GET", Path: "/api/chats"},
		discovery.Endpoint{Method: "POST", Path: "/api/chats/{id}/share"},
	)
	_, rep := DeepReplayWithOpts(laneClient(), inv, next33Sessions(),
		"rule-engine: next38", DeepReplayOpts{})
	if writeHits != 0 {
		t.Fatalf("bina approve write hits=%d want 0", writeHits)
	}
	_ = rep
	cands, rep := DeepReplayWithOpts(laneClient(), inv, next33Sessions(),
		"rule-engine: next38", DeepReplayOpts{ApproveWrite: true})
	if len(cands) != 1 || rep.Leaked != 1 {
		t.Fatalf("nested-wrapper flip: candidates=%d leaked=%d want 1/1 (%+v)", len(cands), rep.Leaked, cands)
	}
	p := pairFor(t, rep, "POST", "/api/chats/101/share", "test-a", "test-b")
	if !p.Leak || !p.EffectConfirmed || !strings.Contains(p.Note, "list.shared") {
		t.Fatalf("flip pair must effect-confirm via own list row, got %+v", p)
	}
}

// Two uncertain own objects on ONE body-id URL = 2 distinct
// named rows (duplicate pair dedups), object ids named.
func TestNext38UncertainDistinctPerOwnObject(t *testing.T) {
	mk := func(obj string) PairResult {
		return PairResult{A: "test-a", B: "test-b", Verdict: "uncertain",
			Control: controlUncertainEmptyBody, ObjectID: obj,
			Note: "named uncertain-empty-body object " + obj}
	}
	rep := &DeepReport{Endpoints: []EndpointResult{{
		URL: "http://127.0.0.1/api/deal", Method: "POST", Kind: "body-id",
		Pairs: []PairResult{mk("101"), mk("102"), mk("101")},
	}}}
	summarizeUncertain(rep)
	if rep.Uncertain != 2 || len(rep.UncertainRows) != 2 {
		t.Fatalf("uncertain distinct=%d rows=%d want 2/2 (%+v)", rep.Uncertain, len(rep.UncertainRows), rep.UncertainRows)
	}
	if rep.UncertainRows[0].ObjectID != "101" || rep.UncertainRows[1].ObjectID != "102" {
		t.Errorf("object ids not named/sorted: %+v", rep.UncertainRows)
	}
}
