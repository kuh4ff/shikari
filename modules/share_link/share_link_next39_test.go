package share_link

// NEXT39 lab proofs (seeded httptest only; seeded !=
// payable, confirmed real 0, muse.ai NOT PROBED, raw token
// kabhi nahi): header presentation expansion 13 -> 17
// (bare Share-Token header replay, Authorization: Token
// API-write), share-creation multipart + XML body variants
// (NEXT37/38 named baki). Bina approve write ran 0, auth
// refusal kabhi retry nahi.

import (
	"encoding/base64"
	"io"
	"net/http"
	"strings"
	"testing"

	"shikari/discovery"
)

// Presentation set: 26 distinct names (NEXT40: 17 -> 20
// generic auth names appended; NEXT41: 20 -> 23;
// NEXT42: 23 -> 26), write
// set == read set (parity — rejected-clean means the same 26 on both
// arms), every presentation actually carries the token.
func TestNext39SharePresentationSet17Parity(t *testing.T) {
	if len(tokenPresentations) != 230 {
		t.Fatalf("token presentations=%d want 230 (NEXT47: 38 -> 41 PHPSESSID/x-token/session)", len(tokenPresentations))
	}
	names := map[string]bool{}
	for _, pres := range tokenPresentations {
		if names[pres.name] {
			t.Errorf("duplicate presentation name %q", pres.name)
		}
		names[pres.name] = true
		u, headers := pres.apply("http://127.0.0.1/api/chats", "labtokenvalue")
		// NEXT42 auth:basic carries base64(token+":").
		carried := strings.Contains(u, "labtokenvalue")
		basicForm := "Basic " + base64.StdEncoding.EncodeToString([]byte("labtokenvalue:"))
		basicPwForm := "Basic " + base64.StdEncoding.EncodeToString([]byte(":labtokenvalue"))
		for _, v := range headers {
			if strings.Contains(v, "labtokenvalue") || v == basicForm || v == basicPwForm {
				carried = true
			}
		}
		if !carried {
			t.Errorf("presentation %q does not carry the token", pres.name)
		}
	}
	write := writePresentations()
	if len(write) != len(tokenPresentations) {
		t.Fatalf("write presentations=%d want %d (read/write parity)", len(write), len(tokenPresentations))
	}
	for _, pres := range write {
		if !names[pres.name] {
			t.Errorf("write presentation %q not in read set", pres.name)
		}
	}
	for _, want := range []string{"header:share-token", "auth:token", "cookie:link_token", "cookie:linkToken"} {
		if !names[want] {
			t.Errorf("NEXT39 presentation %q missing", want)
		}
	}
}

// Authorization: Token-only API write surface: 1 High
// naming auth:token; bina approve ran 0.
func TestNext39ShareAPIWriteAuthTokenVariant(t *testing.T) {
	var writes int
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/share/labcreeptoken" || r.URL.Path == "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		case r.URL.Path == "/api/chats/102" && r.Method == http.MethodPatch:
			writes++
			if r.Header.Get("Authorization") == "Token labcreeptoken" {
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
		t.Fatalf("auth:token api-write candidates=%d high=%d want 1/1 %+v", rep.Candidates, rep.HighConfidence, cands)
	}
	if !strings.Contains(cands[0].Proof, "via auth:token presentation") ||
		!strings.Contains(cands[0].Proof, "control:pass") {
		t.Errorf("auth:token proof: %s", cands[0].Proof)
	}
}

// Bare Share-Token header-only replay: collection leaks
// only under that header name, clean token denied in the
// same presentation, guest denied = 1 High naming
// header:share-token. Read arm: write ran 0 even approved
// shape nahi — bina approve hi chalaya.
func TestNext39ShareReplayBareShareTokenHeader(t *testing.T) {
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/share/labcreeptoken", "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		case "/api/chats":
			if r.Header.Get("Share-Token") == "labcreeptoken" {
				_, _ = w.Write([]byte(`{"chats":[{"id":101},{"id":102}]}`))
				return
			}
			w.WriteHeader(401)
		default:
			w.WriteHeader(401)
		}
	}
	cands, rep := next35Run(t, handler, Options{},
		discovery.Endpoint{Path: "/share/labcreeptoken"},
		discovery.Endpoint{Path: "/share/labcleantoken"},
		discovery.Endpoint{Path: "/api/chats"})
	if rep.WriteProbesRan != 0 {
		t.Fatalf("read replay write ran=%d want 0", rep.WriteProbesRan)
	}
	if rep.Candidates != 1 || rep.HighConfidence != 1 {
		t.Fatalf("share-token replay candidates=%d high=%d want 1/1 %+v", rep.Candidates, rep.HighConfidence, cands)
	}
	if !strings.Contains(cands[0].Proof, "angle=token-replay-list") ||
		!strings.Contains(cands[0].Proof, "header:share-token") ||
		!strings.Contains(cands[0].Proof, "control:pass") {
		t.Errorf("share-token replay proof: %s", cands[0].Proof)
	}
}

// Multipart-only creation row: JSON/form bodies -> 415,
// multipart read-only fields + owner session -> extra-scope
// link (candidate names the variant); guest multipart ->
// 401 decided. Bina approve ran 0.
func TestNext39ShareCreationMultipartVariant(t *testing.T) {
	eps := []discovery.Endpoint{
		{Path: "/share/labcleantoken"},
		{Method: "POST", Path: "/api/chats/101/share"},
	}
	handler := func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		switch {
		case r.URL.Path == "/api/chats/101/share" && r.Method == http.MethodPost:
			if !strings.HasPrefix(r.Header.Get("Content-Type"), "multipart/form-data; boundary=") {
				w.WriteHeader(415)
				return
			}
			if !strings.Contains(string(body), `name="access"`) ||
				!strings.Contains(string(body), "view") {
				w.WriteHeader(422)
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
	_, rep := next35Run(t, handler, Options{}, eps...)
	if rep.WriteProbesRan != 0 {
		t.Fatalf("bina approve creation write ran=%d want 0", rep.WriteProbesRan)
	}
	cands, rep := next35Run(t, handler, Options{ApproveWrite: true}, eps...)
	if rep.Candidates != 1 || rep.HighConfidence != 1 ||
		!strings.Contains(cands[0].Proof, "angle=share-creation-extra-scope") ||
		!strings.Contains(cands[0].Proof, "multipart-read-only-fields body") {
		t.Fatalf("multipart creation candidates=%d high=%d %+v", rep.Candidates, rep.HighConfidence, cands)
	}
}

// XML-only creation row: JSON/form/multipart -> 415, XML
// read-only fields + owner session -> extra-scope link
// (candidate names xml variant); guest XML -> 401 decided,
// auth refusal par aage retry nahi. Bina approve ran 0.
func TestNext39ShareCreationXMLVariant(t *testing.T) {
	eps := []discovery.Endpoint{
		{Path: "/share/labcleantoken"},
		{Method: "POST", Path: "/api/chats/101/share"},
	}
	guestSends := 0
	handler := func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		switch {
		case r.URL.Path == "/api/chats/101/share" && r.Method == http.MethodPost:
			owner := strings.Contains(r.Header.Get("Cookie"), "twin-a")
			if !owner {
				guestSends++
			}
			if r.Header.Get("Content-Type") != "application/xml" {
				w.WriteHeader(415)
				return
			}
			if !strings.Contains(string(body), "<access>view</access>") {
				w.WriteHeader(422)
				return
			}
			if owner {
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
	_, rep := next35Run(t, handler, Options{}, eps...)
	if rep.WriteProbesRan != 0 || guestSends != 0 {
		t.Fatalf("bina approve creation write ran=%d guestSends=%d want 0/0", rep.WriteProbesRan, guestSends)
	}
	cands, rep := next35Run(t, handler, Options{ApproveWrite: true}, eps...)
	if rep.Candidates != 1 || rep.HighConfidence != 1 ||
		!strings.Contains(cands[0].Proof, "angle=share-creation-extra-scope") ||
		!strings.Contains(cands[0].Proof, "xml-read-only-fields body") {
		t.Fatalf("xml creation candidates=%d high=%d %+v", rep.Candidates, rep.HighConfidence, cands)
	}
	// Guest: 4 validation refusals (empty, fields, form,
	// multipart) then XML auth refusal decided — 5 sends,
	// uske baad koi variant bacha hi nahi, retry 0.
	if guestSends != 5 {
		t.Errorf("guest creation sends=%d want 5 (4 validation + XML 401 decided)", guestSends)
	}
}
