package share_link

// NEXT56 lab proofs (seeded httptest only; seeded !=
// payable, confirmed real 0, muse.ai NOT PROBED, raw
// token kabhi nahi): presentation 65 -> 68 (NEXT55 named
// baki header:x-visitor-token + query:anonymous_id, plus
// Auth.js __Secure- prefixed session cookie — HTTPS par
// framework wahi naam bhejta hai, next-auth wale NEXT55
// roop ka parity, hash guess nahi), creation
// application/ndjson (strict-CT row application/x-ndjson
// ko 415 deta hai) + {"body":{...}} gateway wrapper
// variant 34 -> 36. Bina approve write ran 0, auth
// refusal kabhi retry nahi, literal placeholder probe 0.

import (
	"encoding/base64"
	"net/http"
	"strings"
	"testing"

	"shikari/discovery"
)

func TestNext56SharePresentationSet68(t *testing.T) {
	if len(tokenPresentations) != 230 {
		t.Fatalf("token presentations=%d want 230", len(tokenPresentations))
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
	for _, want := range []string{"cookie:__Secure-authjs.session-token", "header:x-visitor-token", "query:anonymous_id"} {
		if !names[want] {
			t.Errorf("NEXT56 presentation %q missing", want)
		}
	}
	if len(tokenPresentations) >= 71 &&
		(tokenPresentations[65].name != "cookie:__Secure-authjs.session-token" ||
			tokenPresentations[66].name != "header:x-visitor-token" ||
			tokenPresentations[67].name != "query:anonymous_id") {
		t.Errorf("NEXT56 presentations not appended after NEXT55 sixty-five")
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
		t.Fatalf("creation variants=%d want 144", len(creationBodyVariants))
	}
	seen := map[string]bool{}
	for _, v := range creationBodyVariants {
		if seen[v.name] {
			t.Errorf("duplicate creation variant %q", v.name)
		}
		seen[v.name] = true
		body := strings.ToLower(string(v.body))
		for _, bad := range []string{`"edit"`, `"admin"`, `"write"`, "access=edit", "access]=edit", "<access>edit</access>", "access: edit", `access = "edit"`, `access:"edit"`} {
			if strings.Contains(body, bad) {
				t.Errorf("creation variant %q asks for %s — least-privilege violated", v.name, bad)
			}
		}
	}
	for _, want := range []string{"ndjson-plain-read-only-fields", "body-json-read-only-fields"} {
		if !seen[want] {
			t.Errorf("NEXT56 creation variant %q missing", want)
		}
	}
	if len(creationBodyVariants) >= 38 {
		if creationBodyVariants[34].name != "ndjson-plain-read-only-fields" ||
			creationBodyVariants[35].name != "body-json-read-only-fields" {
			t.Errorf("NEXT56 creation variants not appended after NEXT55 thirty-four")
		}
		if creationBodyVariants[34].contentType != "application/ndjson" ||
			!strings.HasSuffix(string(creationBodyVariants[34].body), "\n") ||
			!strings.Contains(string(creationBodyVariants[34].body), `"scope":"read"`) {
			t.Errorf("ndjson-plain variant body/ct=%q %q", creationBodyVariants[34].body, creationBodyVariants[34].contentType)
		}
		if creationBodyVariants[35].contentType != "application/json" ||
			!strings.HasPrefix(string(creationBodyVariants[35].body), `{"body":{"access":"view"`) ||
			!strings.Contains(string(creationBodyVariants[35].body), `"scope":"read"}}`) {
			t.Errorf("body-json variant body/ct=%q %q", creationBodyVariants[35].body, creationBodyVariants[35].contentType)
		}
	}
}

// __Secure-authjs.session-token-cookie-only replay:
// 1 High naming the presentation, clean denied same
// presentation, guest denied. Read arm, write ran 0.
func TestNext56ShareReplaySecureAuthjsCookie(t *testing.T) {
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/share/labcreeptoken", "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		case "/api/chats":
			if strings.Contains(r.Header.Get("Cookie"), "__Secure-authjs.session-token=labcreeptoken") {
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
		t.Fatalf("secure-authjs candidates=%d high=%d want 1/1 %+v", rep.Candidates, rep.HighConfidence, cands)
	}
	if !strings.Contains(cands[0].Proof, "angle=token-replay-list") ||
		!strings.Contains(cands[0].Proof, "cookie:__Secure-authjs.session-token") ||
		!strings.Contains(cands[0].Proof, "control:pass") ||
		strings.Contains(cands[0].Proof+cands[0].URL, "labcreeptoken") {
		t.Errorf("secure-authjs proof: %s url=%s", cands[0].Proof, cands[0].URL)
	}
}

// X-Visitor-Token-only API write (NEXT55 named baki):
// 1 High, clean same header denied, guest denied; bina
// approve ran 0.
func TestNext56ShareAPIWriteXVisitorTokenVariant(t *testing.T) {
	var writes int
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/share/labcreeptoken" || r.URL.Path == "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		case r.URL.Path == "/api/chats/102" && r.Method == http.MethodPatch:
			writes++
			if r.Header.Get("X-Visitor-Token") == "labcreeptoken" {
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
		t.Fatalf("x-visitor-token candidates=%d high=%d want 1/1 %+v", rep.Candidates, rep.HighConfidence, cands)
	}
	if !strings.Contains(cands[0].Proof, "via header:x-visitor-token presentation") ||
		!strings.Contains(cands[0].Proof, "control:pass") ||
		strings.Contains(cands[0].Proof+cands[0].URL, "labcreeptoken") {
		t.Errorf("x-visitor-token proof leaks token: %s url=%s", cands[0].Proof, cands[0].URL)
	}
}

// ?anonymous_id=-only replay (NEXT55 named baki): 1 High
// naming query:anonymous_id, clean denied same
// presentation, guest denied; query roop me bhi
// candidate URL/proof me raw token nahi.
func TestNext56ShareReplayAnonymousIDQuery(t *testing.T) {
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/share/labcreeptoken", "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		case "/api/chats":
			if r.URL.Query().Get("anonymous_id") == "labcreeptoken" {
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
		t.Fatalf("anonymous_id query candidates=%d high=%d want 1/1 %+v", rep.Candidates, rep.HighConfidence, cands)
	}
	if !strings.Contains(cands[0].Proof, "angle=token-replay-list") ||
		!strings.Contains(cands[0].Proof, "query:anonymous_id") ||
		!strings.Contains(cands[0].Proof, "control:pass") ||
		strings.Contains(cands[0].Proof+cands[0].URL, "labcreeptoken") {
		t.Errorf("anonymous_id query proof leaks token: %s url=%s", cands[0].Proof, cands[0].URL)
	}
}

// application/ndjson-only creation (strict-CT row
// application/x-ndjson ko 415 deta hai, body ek jaisa):
// guest 34 validation + ndjson 401 = 35 sends.
func TestNext56ShareCreationNDJSONPlainVariant(t *testing.T) {
	next49CreationLabCT(t, func(body, contentType string) bool {
		return contentType == "application/ndjson" &&
			strings.HasPrefix(body, `{"access":"view"`) &&
			strings.HasSuffix(body, "\n")
	}, "ndjson-plain-read-only-fields", 35)
}

// {"body":{...}}-only creation (gateway envelope row
// flat/wrapper sab ko validation deta hai): guest 35
// validation + body 401 = 36 sends decided, retry 0.
func TestNext56ShareCreationBodyJSONVariant(t *testing.T) {
	next49CreationLabCT(t, func(body, contentType string) bool {
		return contentType == "application/json" &&
			strings.HasPrefix(body, `{"body":{"access":"view"`) &&
			strings.Contains(body, `"scope":"read"}}`)
	}, "body-json-read-only-fields", 36)
}
