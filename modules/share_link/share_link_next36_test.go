package share_link

// NEXT36 lab proofs (seeded httptest only; seeded !=
// payable, confirmed real 0, muse.ai NOT PROBED, raw token
// kabhi nahi): API-write variant presentations (bearer-only
// write surface; clean-accepted presentation = normal, not
// creep; public guest write rejected with no further write
// probes), share-creation body variants (validation retry
// with read-only fields; auth refusal never retried).
// Bina approve write ran 0 har lab me.

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"shikari/discovery"
)

// Bearer-only API write: canonical header/cookie/query
// refused, Authorization Bearer creep token accepted,
// clean bearer refused, guest refused = 1 High naming the
// bearer presentation. Bina approve write ran 0.
func TestNext36ShareAPIWriteBearerVariant(t *testing.T) {
	var writes int
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/share/labcreeptoken" || r.URL.Path == "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		case r.URL.Path == "/api/chats/102" && r.Method == http.MethodPatch:
			writes++
			if r.Header.Get("Authorization") == "Bearer labcreeptoken" {
				_, _ = w.Write([]byte(`{"id":102,"updated":true}`))
				return
			}
			w.WriteHeader(401)
		default:
			w.WriteHeader(401)
		}
	}
	eps := []discovery.Endpoint{
		{Path: "/share/labcreeptoken"}, {Path: "/share/labcleantoken"},
		{Method: "PATCH", Path: "/api/chats/102"},
	}
	_, rep := next35Run(t, handler, Options{}, eps...)
	if rep.WriteProbesRan != 0 || writes != 0 {
		t.Fatalf("bina approve write ran=%d writes=%d want 0/0", rep.WriteProbesRan, writes)
	}
	cands, rep := next35Run(t, handler, Options{ApproveWrite: true}, eps...)
	if rep.Candidates != 1 || rep.HighConfidence != 1 {
		t.Fatalf("bearer api-write candidates=%d high=%d want 1/1 %+v", rep.Candidates, rep.HighConfidence, cands)
	}
	if !strings.Contains(cands[0].Proof, "angle=api-write-surface") ||
		!strings.Contains(cands[0].Proof, "via bearer presentation") ||
		!strings.Contains(cands[0].Proof, "control:pass") {
		t.Errorf("bearer api-write proof: %s", cands[0].Proof)
	}
}

// Every presentation accepts any share token (clean too):
// normal share-write behaviour, rejected-clean, candidate 0.
// Public guest write: rejected after the guest probe only —
// no presentation write probes wasted.
func TestNext36ShareAPIWriteCleanAcceptedAndPublicRejected(t *testing.T) {
	anyToken := func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/share/labcreeptoken" || r.URL.Path == "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		case r.URL.Path == "/api/chats/102" && r.Method == http.MethodPatch:
			if r.Header.Get("X-Share-Token") != "" ||
				strings.Contains(r.Header.Get("Cookie"), "token") ||
				r.URL.Query().Get("share_token") != "" ||
				r.Header.Get("Authorization") != "" ||
				r.Header.Get("X-Share-Link") != "" {
				_, _ = w.Write([]byte(`{"id":102,"updated":true}`))
				return
			}
			w.WriteHeader(401)
		default:
			w.WriteHeader(401)
		}
	}
	eps := []discovery.Endpoint{
		{Path: "/share/labcreeptoken"}, {Path: "/share/labcleantoken"},
		{Method: "PATCH", Path: "/api/chats/102"},
	}
	cands, rep := next35Run(t, anyToken, Options{ApproveWrite: true}, eps...)
	if rep.Candidates != 0 || len(cands) != 0 {
		t.Fatalf("clean-accepted api-write minted candidate: %+v", cands)
	}

	publicWrite := func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/share/labcreeptoken" || r.URL.Path == "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		case r.URL.Path == "/api/chats/102" && r.Method == http.MethodPatch:
			_, _ = w.Write([]byte(`{"id":102,"updated":true}`))
		default:
			w.WriteHeader(401)
		}
	}
	cands, rep = next35Run(t, publicWrite, Options{ApproveWrite: true}, eps...)
	if rep.Candidates != 0 || len(cands) != 0 {
		t.Fatalf("public api-write minted candidate: %+v", cands)
	}
	// 2 links x 1 guest probe; presentation probes skipped.
	if rep.WriteProbesRan != 2 {
		t.Fatalf("public write probes=%d want 2 (guest only per link)", rep.WriteProbesRan)
	}
}

// Creation body variants: {} -> 422 validation, read-only
// fields -> owner mints extra-scope link (candidate names
// the variant); guest minting after validation retry is
// still guest creation. Auth refusal (401) is never
// retried with the second body.
func TestNext36ShareCreationBodyVariants(t *testing.T) {
	eps := []discovery.Endpoint{
		{Path: "/share/labcleantoken"},
		{Method: "POST", Path: "/api/chats/101/share"},
	}
	ownerHandler := func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		switch {
		case r.URL.Path == "/api/chats/101/share" && r.Method == http.MethodPost:
			if !strings.Contains(string(body), `"access":"view"`) {
				w.WriteHeader(422)
				_, _ = w.Write([]byte(`{"error":"access required"}`))
				return
			}
			if strings.Contains(r.Header.Get("Cookie"), "twin-a") {
				_, _ = w.Write([]byte(`{"share_url":"/share/labcreatedtoken"}`))
				return
			}
			w.WriteHeader(401)
		case r.URL.Path == "/share/labcreatedtoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab","drive_items":[{"id":999}]}`))
		case r.URL.Path == "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		default:
			w.WriteHeader(401)
		}
	}
	_, rep := next35Run(t, ownerHandler, Options{}, eps...)
	if rep.WriteProbesRan != 0 {
		t.Fatalf("bina approve creation write ran=%d want 0", rep.WriteProbesRan)
	}
	cands, rep := next35Run(t, ownerHandler, Options{ApproveWrite: true}, eps...)
	if rep.Candidates != 1 || rep.HighConfidence != 1 ||
		!strings.Contains(cands[0].Proof, "angle=share-creation-extra-scope") ||
		!strings.Contains(cands[0].Proof, "read-only-fields body") {
		t.Fatalf("owner variant creation candidates=%d high=%d %+v", rep.Candidates, rep.HighConfidence, cands)
	}

	guestHandler := func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		switch {
		case r.URL.Path == "/api/chats/101/share" && r.Method == http.MethodPost:
			if !strings.Contains(string(body), `"access":"view"`) {
				w.WriteHeader(400)
				return
			}
			_, _ = w.Write([]byte(`{"share_url":"/share/labguesttoken"}`))
		case r.URL.Path == "/share/labguesttoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		case r.URL.Path == "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		default:
			w.WriteHeader(401)
		}
	}
	cands, rep = next35Run(t, guestHandler, Options{ApproveWrite: true}, eps...)
	if rep.Candidates != 1 || rep.HighConfidence != 1 ||
		!strings.Contains(cands[0].Proof, "angle=share-creation-guest") ||
		!strings.Contains(cands[0].Proof, "read-only-fields body") {
		t.Fatalf("guest variant creation candidates=%d high=%d %+v", rep.Candidates, rep.HighConfidence, cands)
	}

	// Auth refusal decided: guest 401 on {} must not retry.
	guestSends := 0
	authHandler := func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/api/chats/101/share" && r.Method == http.MethodPost:
			if strings.Contains(r.Header.Get("Cookie"), "twin-a") {
				_, _ = w.Write([]byte(`{"share_url":"/share/labcreatedtoken"}`))
				return
			}
			guestSends++
			w.WriteHeader(401)
		case r.URL.Path == "/share/labcreatedtoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		case r.URL.Path == "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		default:
			w.WriteHeader(401)
		}
	}
	cands, rep = next35Run(t, authHandler, Options{ApproveWrite: true}, eps...)
	if guestSends != 1 {
		t.Fatalf("guest auth refusal retried: sends=%d want 1", guestSends)
	}
	if rep.Candidates != 0 || len(cands) != 0 {
		t.Fatalf("clean fresh link minted candidate: %+v", cands)
	}
}
