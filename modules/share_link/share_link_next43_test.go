package share_link

// NEXT43 lab proofs (seeded httptest only; seeded !=
// payable, confirmed real 0, muse.ai NOT PROBED, raw
// token kabhi nahi — Basic base64 roop bhi nahi):
// presentation 26 -> 29 session-naam wale roop
// (auth:basic-password API-write, header:x-session-token
// replay, cookie:session_token replay — clean token same
// presentation me denied + guest denied, generic naam
// akela proof nahi), creation {"payload":{...}} wrapper
// variant 10 -> 11 (NEXT42 named baki). Bina approve
// write ran 0, auth refusal kabhi retry nahi.

import (
	"encoding/base64"
	"net/http"
	"strings"
	"testing"

	"shikari/discovery"
)

func TestNext43SharePresentationSet29SessionForms(t *testing.T) {
	if len(tokenPresentations) != 230 {
		t.Fatalf("token presentations=%d want 230 (NEXT47: 38 -> 41 PHPSESSID/x-token/session)", len(tokenPresentations))
	}
	names := map[string]bool{}
	basicForm := "Basic " + base64.StdEncoding.EncodeToString([]byte("labtokenvalue:"))
	basicPwForm := "Basic " + base64.StdEncoding.EncodeToString([]byte(":labtokenvalue"))
	for _, pres := range tokenPresentations {
		if names[pres.name] {
			t.Errorf("duplicate presentation name %q", pres.name)
		}
		names[pres.name] = true
		u, headers := pres.apply("http://127.0.0.1/api/chats", "labtokenvalue")
		carried := strings.Contains(u, "labtokenvalue")
		for _, v := range headers {
			if strings.Contains(v, "labtokenvalue") || v == basicForm || v == basicPwForm {
				carried = true
			}
		}
		if !carried {
			t.Errorf("presentation %q does not carry the token", pres.name)
		}
	}
	for _, want := range []string{"cookie:session_token", "header:x-session-token", "auth:basic-password"} {
		if !names[want] {
			t.Errorf("NEXT43 presentation %q missing", want)
		}
	}
	if tokenPresentations[26].name != "cookie:session_token" ||
		tokenPresentations[27].name != "header:x-session-token" ||
		tokenPresentations[28].name != "auth:basic-password" {
		t.Errorf("NEXT43 presentations not appended after NEXT42 twenty-six")
	}
	write := writePresentations()
	if len(write) != len(tokenPresentations) {
		t.Fatalf("write presentations=%d want %d (parity)", len(write), len(tokenPresentations))
	}
	for _, pres := range write {
		if !names[pres.name] {
			t.Errorf("write presentation %q not in read set", pres.name)
		}
	}
	if len(creationBodyVariants) != 144 {
		t.Fatalf("creation variants=%d want 144 (NEXT47 jsonrpc+jsonapi)", len(creationBodyVariants))
	}
	seen := map[string]bool{}
	for _, v := range creationBodyVariants {
		if seen[v.name] {
			t.Errorf("duplicate creation variant %q", v.name)
		}
		seen[v.name] = true
		body := strings.ToLower(string(v.body))
		for _, bad := range []string{`"edit"`, `"admin"`, `"write"`, "access=edit", "<access>edit</access>"} {
			if strings.Contains(body, bad) {
				t.Errorf("creation variant %q asks for %s — least-privilege violated", v.name, bad)
			}
		}
	}
	if !seen["payload-json-read-only-fields"] {
		t.Errorf("NEXT43 creation variant payload-json-read-only-fields missing")
	}
	if creationBodyVariants[10].name != "payload-json-read-only-fields" {
		t.Errorf("NEXT43 creation variant not appended after NEXT42 ten")
	}
}

// Authorization: Basic (token-as-password, empty user)
// only API write: 1 High, clean same scheme denied,
// guest denied; bina approve ran 0; proof me raw token
// bhi nahi, reversible base64 roop bhi nahi.
func TestNext43ShareAPIWriteBasicPasswordVariant(t *testing.T) {
	creepBasic := "Basic " + base64.StdEncoding.EncodeToString([]byte(":labcreeptoken"))
	var writes int
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/share/labcreeptoken" || r.URL.Path == "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		case r.URL.Path == "/api/chats/102" && r.Method == http.MethodPatch:
			writes++
			if r.Header.Get("Authorization") == creepBasic {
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
		t.Fatalf("basic-password candidates=%d high=%d want 1/1 %+v", rep.Candidates, rep.HighConfidence, cands)
	}
	if !strings.Contains(cands[0].Proof, "via auth:basic-password presentation") ||
		!strings.Contains(cands[0].Proof, "control:pass") ||
		strings.Contains(cands[0].Proof+cands[0].URL, "labcreeptoken") ||
		strings.Contains(cands[0].Proof+cands[0].URL,
			base64.StdEncoding.EncodeToString([]byte(":labcreeptoken"))) {
		t.Errorf("basic-password proof leaks token form: %s url=%s", cands[0].Proof, cands[0].URL)
	}
}

// X-Session-Token-only replay: 1 High naming
// header:x-session-token, clean denied same
// presentation, guest denied. Read arm, write ran 0.
func TestNext43ShareReplayXSessionTokenHeader(t *testing.T) {
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/share/labcreeptoken", "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		case "/api/chats":
			if r.Header.Get("X-Session-Token") == "labcreeptoken" {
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
		t.Fatalf("x-session-token candidates=%d high=%d want 1/1 %+v", rep.Candidates, rep.HighConfidence, cands)
	}
	if !strings.Contains(cands[0].Proof, "angle=token-replay-list") ||
		!strings.Contains(cands[0].Proof, "header:x-session-token") ||
		!strings.Contains(cands[0].Proof, "control:pass") ||
		strings.Contains(cands[0].Proof+cands[0].URL, "labcreeptoken") {
		t.Errorf("x-session-token proof: %s url=%s", cands[0].Proof, cands[0].URL)
	}
}

// session_token-cookie-only replay: 1 High naming
// cookie:session_token, clean denied same presentation,
// guest denied. Read arm, write ran 0.
func TestNext43ShareReplaySessionTokenCookie(t *testing.T) {
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/share/labcreeptoken", "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		case "/api/chats":
			if strings.Contains(r.Header.Get("Cookie"), "session_token=labcreeptoken") {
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
		t.Fatalf("session_token cookie candidates=%d high=%d want 1/1 %+v", rep.Candidates, rep.HighConfidence, cands)
	}
	if !strings.Contains(cands[0].Proof, "angle=token-replay-list") ||
		!strings.Contains(cands[0].Proof, "cookie:session_token") ||
		!strings.Contains(cands[0].Proof, "control:pass") ||
		strings.Contains(cands[0].Proof+cands[0].URL, "labcreeptoken") {
		t.Errorf("session_token cookie proof: %s url=%s", cands[0].Proof, cands[0].URL)
	}
}

// Payload-wrapper-only creation: guest 10 validation +
// payload 401 = 11 sends decided, retry 0.
func TestNext43ShareCreationPayloadWrapperVariant(t *testing.T) {
	next40CreationLab(t, func(body string) bool {
		return strings.Contains(body, `"payload":{`) &&
			strings.Contains(body, `"access":"view"`)
	}, "payload-json-read-only-fields", 11)
}
