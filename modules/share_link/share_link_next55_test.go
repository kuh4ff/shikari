package share_link

// NEXT55 lab proofs (seeded httptest only; seeded !=
// payable, confirmed real 0, muse.ai NOT PROBED, raw
// token kabhi nahi): presentation 62 -> 65 (NEXT54 named
// baki header:x-guest-token + query:visitor_id, plus
// NextAuth __Secure- prefixed session cookie — asal
// framework naam hai, hash guess nahi), creation
// application/x-msgpack + NDJSON variant 32 -> 34, aur
// NEXT54 named baki bare token= creation jawab live flow
// me: form token=, INI token= aur JSON url ?token= roop
// core Redact se hunter se pehle mask ho jaate the.
// Fix redaction kamzor nahi karta: raw body core ke
// andar extract hota hai, Result.Body/capture redacted
// hi rehta hai (core test), sirf guest URL + token
// memory me wapas aata hai. Bina approve write ran 0.

import (
	"encoding/base64"
	"io"
	"net/http"
	"strings"
	"testing"

	"shikari/discovery"
)

func TestNext55SharePresentationSet65(t *testing.T) {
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
	for _, want := range []string{"cookie:__Secure-next-auth.session-token", "header:x-guest-token", "query:visitor_id"} {
		if !names[want] {
			t.Errorf("NEXT55 presentation %q missing", want)
		}
	}
	if len(tokenPresentations) >= 65 &&
		(tokenPresentations[62].name != "cookie:__Secure-next-auth.session-token" ||
			tokenPresentations[63].name != "header:x-guest-token" ||
			tokenPresentations[64].name != "query:visitor_id") {
		t.Errorf("NEXT55 presentations not appended after NEXT54 sixty-two")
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
	for _, want := range []string{"msgpack-x-read-only-fields", "ndjson-read-only-fields"} {
		if !seen[want] {
			t.Errorf("NEXT55 creation variant %q missing", want)
		}
	}
	if len(creationBodyVariants) >= 34 {
		if creationBodyVariants[32].name != "msgpack-x-read-only-fields" ||
			creationBodyVariants[33].name != "ndjson-read-only-fields" {
			t.Errorf("NEXT55 creation variants not appended after NEXT54 thirty-two")
		}
		if creationBodyVariants[32].contentType != "application/x-msgpack" {
			t.Errorf("msgpack-x content-type=%q", creationBodyVariants[32].contentType)
		}
		if creationBodyVariants[33].contentType != "application/x-ndjson" ||
			!strings.HasSuffix(string(creationBodyVariants[33].body), "\n") ||
			!strings.Contains(string(creationBodyVariants[33].body), `"scope":"read"`) {
			t.Errorf("ndjson variant body/ct=%q %q", creationBodyVariants[33].body, creationBodyVariants[33].contentType)
		}
	}
}

// __Secure-next-auth.session-token-cookie-only replay:
// 1 High naming the presentation, clean denied same
// presentation, guest denied. Read arm, write ran 0.
func TestNext55ShareReplaySecureNextAuthCookie(t *testing.T) {
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/share/labcreeptoken", "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		case "/api/chats":
			if strings.Contains(r.Header.Get("Cookie"), "__Secure-next-auth.session-token=labcreeptoken") {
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
		t.Fatalf("secure-next-auth candidates=%d high=%d want 1/1 %+v", rep.Candidates, rep.HighConfidence, cands)
	}
	if !strings.Contains(cands[0].Proof, "angle=token-replay-list") ||
		!strings.Contains(cands[0].Proof, "cookie:__Secure-next-auth.session-token") ||
		!strings.Contains(cands[0].Proof, "control:pass") ||
		strings.Contains(cands[0].Proof+cands[0].URL, "labcreeptoken") {
		t.Errorf("secure-next-auth proof: %s url=%s", cands[0].Proof, cands[0].URL)
	}
}

// X-Guest-Token-only API write (NEXT54 named baki): 1
// High, clean same header denied, guest denied; bina
// approve ran 0.
func TestNext55ShareAPIWriteXGuestTokenVariant(t *testing.T) {
	var writes int
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/share/labcreeptoken" || r.URL.Path == "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		case r.URL.Path == "/api/chats/102" && r.Method == http.MethodPatch:
			writes++
			if r.Header.Get("X-Guest-Token") == "labcreeptoken" {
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
		t.Fatalf("x-guest-token candidates=%d high=%d want 1/1 %+v", rep.Candidates, rep.HighConfidence, cands)
	}
	if !strings.Contains(cands[0].Proof, "via header:x-guest-token presentation") ||
		!strings.Contains(cands[0].Proof, "control:pass") ||
		strings.Contains(cands[0].Proof+cands[0].URL, "labcreeptoken") {
		t.Errorf("x-guest-token proof leaks token: %s url=%s", cands[0].Proof, cands[0].URL)
	}
}

// ?visitor_id=-only replay (NEXT54 named baki): 1 High
// naming query:visitor_id, clean denied same
// presentation, guest denied; query roop me bhi
// candidate URL/proof me raw token nahi.
func TestNext55ShareReplayVisitorIDQuery(t *testing.T) {
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/share/labcreeptoken", "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		case "/api/chats":
			if r.URL.Query().Get("visitor_id") == "labcreeptoken" {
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
		t.Fatalf("visitor_id query candidates=%d high=%d want 1/1 %+v", rep.Candidates, rep.HighConfidence, cands)
	}
	if !strings.Contains(cands[0].Proof, "angle=token-replay-list") ||
		!strings.Contains(cands[0].Proof, "query:visitor_id") ||
		!strings.Contains(cands[0].Proof, "control:pass") ||
		strings.Contains(cands[0].Proof+cands[0].URL, "labcreeptoken") {
		t.Errorf("visitor_id query proof leaks token: %s url=%s", cands[0].Proof, cands[0].URL)
	}
}

// application/x-msgpack-only creation (strict-CT row
// application/msgpack ko 415 deta hai, body ek jaisa):
// guest 32 validation + x-msgpack 401 = 33 sends.
func TestNext55ShareCreationMsgpackXVariant(t *testing.T) {
	next49CreationLabCT(t, func(body, contentType string) bool {
		return contentType == "application/x-msgpack" &&
			strings.HasPrefix(body, "\x84\xa6access\xa4view") &&
			strings.Contains(body, "\xa5scope\xa4read")
	}, "msgpack-x-read-only-fields", 33)
}

// NDJSON-only creation: guest 33 validation + NDJSON
// 401 = 34 sends decided, retry 0.
func TestNext55ShareCreationNDJSONVariant(t *testing.T) {
	next49CreationLabCT(t, func(body, contentType string) bool {
		return contentType == "application/x-ndjson" &&
			strings.HasPrefix(body, `{"access":"view"`) &&
			strings.HasSuffix(body, "\n")
	}, "ndjson-read-only-fields", 34)
}

// next55BareTokenCreationLab: owner creation jawab bare
// token= roop me (form / INI / JSON url query) — teeno
// core Redact ke secretParamRe se mask hote hain, isliye
// NEXT54 tak live flow me extraction khaali rehta tha
// aur angle not-decided padhta tha. Guest creation
// refused (401 decided, retry 0), fresh link extra
// scope de to 1 High, bina approve write ran 0, raw
// token proof/URL me kabhi nahi.
func next55BareTokenCreationLab(t *testing.T, respBody, respCT string) {
	t.Helper()
	eps := []discovery.Endpoint{
		{Path: "/share/labcleantoken"},
		{Method: "POST", Path: "/api/chats/101/share"},
	}
	guestSends := 0
	handler := func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.ReadAll(r.Body)
		switch {
		case r.URL.Path == "/api/chats/101/share" && r.Method == http.MethodPost:
			owner := strings.Contains(r.Header.Get("Cookie"), "twin-a")
			if !owner {
				guestSends++
				w.WriteHeader(401)
				return
			}
			w.Header().Set("Content-Type", respCT)
			_, _ = w.Write([]byte(respBody))
		case r.URL.Path == "/share/labcreatedtoken" ||
			(r.URL.Path == "/share" && r.URL.Query().Get("token") == "labcreatedtoken"):
			// URL-query roop me guest URL server wala hi
			// rehta hai (/share?token=...), path roop me
			// hunter /share/<token> banata hai — dono
			// par wahi extra-scope jawab.
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab","drive_items":[{"id":999}]}`))
		case r.URL.Path == "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		default:
			w.WriteHeader(401)
		}
	}
	_, rep := next35Run(t, handler, Options{}, eps...)
	if rep.WriteProbesRan != 0 || guestSends != 0 {
		t.Fatalf("bina approve write ran=%d guestSends=%d want 0/0", rep.WriteProbesRan, guestSends)
	}
	cands, rep := next35Run(t, handler, Options{ApproveWrite: true}, eps...)
	if rep.Candidates != 1 || rep.HighConfidence != 1 ||
		!strings.Contains(cands[0].Proof, "angle=share-creation-extra-scope") ||
		strings.Contains(cands[0].Proof+cands[0].URL, "labcreatedtoken") {
		t.Fatalf("bare token candidates=%d high=%d skips=%v %+v", rep.Candidates, rep.HighConfidence, rep.Skips, cands)
	}
	if guestSends != 1 {
		t.Errorf("guest sends=%d want 1 (auth 401 decided, retry 0)", guestSends)
	}
}

func TestNext55ShareCreationBareTokenFormResponse(t *testing.T) {
	next55BareTokenCreationLab(t,
		"access=view&token=labcreatedtoken&scope=read",
		"application/x-www-form-urlencoded")
}

func TestNext55ShareCreationBareTokenINIResponse(t *testing.T) {
	next55BareTokenCreationLab(t,
		"[share]\naccess=view\ntoken=labcreatedtoken\nscope=read\n",
		"application/x-ini")
}

func TestNext55ShareCreationBareTokenURLQueryResponse(t *testing.T) {
	// JSON url field ke andar ?token= — secretParamRe
	// use bhi mask karta tha, resolve khaali rehta tha.
	next55BareTokenCreationLab(t,
		`{"url":"/share?token=labcreatedtoken","access":"view"}`,
		"application/json")
}
