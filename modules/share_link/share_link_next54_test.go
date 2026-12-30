package share_link

// NEXT54 lab proofs (seeded httptest only; seeded !=
// payable, confirmed real 0, muse.ai NOT PROBED, raw
// token kabhi nahi): presentation 59 -> 62 (NEXT53 named
// baki header:x-link-key + query:guest_id, NextAuth
// next-auth.session-token cookie parity — uncertain
// redaction use NEXT53 se manta hai par replay pesh hi
// nahi karta tha; clean token same presentation me denied
// + guest denied, generic naam akela proof nahi),
// creation CBOR + BSON map variant 30 -> 32, aur creation
// jawab XML attribute + form-encoded token extraction
// (NEXT53 named baki). Bina approve write ran 0, auth
// refusal kabhi retry nahi, literal placeholder probe 0.

import (
	"bytes"
	"encoding/base64"
	"io"
	"net/http"
	"strings"
	"testing"

	"shikari/discovery"
)

func TestNext54SharePresentationSet62(t *testing.T) {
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
	for _, want := range []string{"cookie:next-auth.session-token", "header:x-link-key", "query:guest_id"} {
		if !names[want] {
			t.Errorf("NEXT54 presentation %q missing", want)
		}
	}
	if len(tokenPresentations) >= 62 &&
		(tokenPresentations[59].name != "cookie:next-auth.session-token" ||
			tokenPresentations[60].name != "header:x-link-key" ||
			tokenPresentations[61].name != "query:guest_id") {
		t.Errorf("NEXT54 presentations not appended after NEXT53 fifty-nine")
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
	for _, want := range []string{"cbor-read-only-fields", "bson-read-only-fields"} {
		if !seen[want] {
			t.Errorf("NEXT54 creation variant %q missing", want)
		}
	}
	if len(creationBodyVariants) >= 32 &&
		(creationBodyVariants[30].name != "cbor-read-only-fields" ||
			creationBodyVariants[31].name != "bson-read-only-fields") {
		t.Errorf("NEXT54 creation variants not appended after NEXT53 thirty")
	}
	// CBOR/BSON body exact map/document encoding hai:
	// chaar string key/value jodi, koi schema guess nahi.
	if len(creationBodyVariants) >= 32 {
		wantCBOR := []byte("\xa4\x66access\x64view\x6apermission\x64view\x6avisibility\x64link\x65scope\x64read")
		if !bytes.Equal(creationBodyVariants[30].body, wantCBOR) {
			t.Errorf("cbor body bytes=% x want % x", creationBodyVariants[30].body, wantCBOR)
		}
		if creationBodyVariants[30].contentType != "application/cbor" {
			t.Errorf("cbor content-type=%q", creationBodyVariants[30].contentType)
		}
		wantBSON := []byte("\x50\x00\x00\x00" +
			"\x02access\x00\x05\x00\x00\x00view\x00" +
			"\x02permission\x00\x05\x00\x00\x00view\x00" +
			"\x02visibility\x00\x05\x00\x00\x00link\x00" +
			"\x02scope\x00\x05\x00\x00\x00read\x00" +
			"\x00")
		if !bytes.Equal(creationBodyVariants[31].body, wantBSON) {
			t.Errorf("bson body bytes=% x want % x", creationBodyVariants[31].body, wantBSON)
		}
		if creationBodyVariants[31].contentType != "application/bson" {
			t.Errorf("bson content-type=%q", creationBodyVariants[31].contentType)
		}
	}
}

// next-auth.session-token-cookie-only replay (NextAuth
// purana framework naam, authjs se pehle wala): 1 High
// naming cookie:next-auth.session-token, clean denied
// same presentation, guest denied. Read arm, write ran 0.
func TestNext54ShareReplayNextAuthCookie(t *testing.T) {
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/share/labcreeptoken", "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		case "/api/chats":
			if strings.Contains(r.Header.Get("Cookie"), "next-auth.session-token=labcreeptoken") {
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
		t.Fatalf("next-auth candidates=%d high=%d want 1/1 %+v", rep.Candidates, rep.HighConfidence, cands)
	}
	if !strings.Contains(cands[0].Proof, "angle=token-replay-list") ||
		!strings.Contains(cands[0].Proof, "cookie:next-auth.session-token") ||
		!strings.Contains(cands[0].Proof, "control:pass") ||
		strings.Contains(cands[0].Proof+cands[0].URL, "labcreeptoken") {
		t.Errorf("next-auth proof: %s url=%s", cands[0].Proof, cands[0].URL)
	}
}

// X-Link-Key-only API write (NEXT53 named baki): 1 High,
// clean same header denied, guest denied; bina approve
// ran 0.
func TestNext54ShareAPIWriteXLinkKeyVariant(t *testing.T) {
	var writes int
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/share/labcreeptoken" || r.URL.Path == "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		case r.URL.Path == "/api/chats/102" && r.Method == http.MethodPatch:
			writes++
			if r.Header.Get("X-Link-Key") == "labcreeptoken" {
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
		t.Fatalf("x-link-key candidates=%d high=%d want 1/1 %+v", rep.Candidates, rep.HighConfidence, cands)
	}
	if !strings.Contains(cands[0].Proof, "via header:x-link-key presentation") ||
		!strings.Contains(cands[0].Proof, "control:pass") ||
		strings.Contains(cands[0].Proof+cands[0].URL, "labcreeptoken") {
		t.Errorf("x-link-key proof leaks token: %s url=%s", cands[0].Proof, cands[0].URL)
	}
}

// ?guest_id=-only replay (NEXT53 named baki): 1 High
// naming query:guest_id, clean denied same presentation,
// guest denied; query roop me bhi candidate URL/proof me
// raw token nahi.
func TestNext54ShareReplayGuestIDQuery(t *testing.T) {
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/share/labcreeptoken", "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		case "/api/chats":
			if r.URL.Query().Get("guest_id") == "labcreeptoken" {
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
		t.Fatalf("guest_id query candidates=%d high=%d want 1/1 %+v", rep.Candidates, rep.HighConfidence, cands)
	}
	if !strings.Contains(cands[0].Proof, "angle=token-replay-list") ||
		!strings.Contains(cands[0].Proof, "query:guest_id") ||
		!strings.Contains(cands[0].Proof, "control:pass") ||
		strings.Contains(cands[0].Proof+cands[0].URL, "labcreeptoken") {
		t.Errorf("guest_id query proof leaks token: %s url=%s", cands[0].Proof, cands[0].URL)
	}
}

// CBOR-only creation: guest 30 validation + CBOR map
// 401 = 31 sends decided, retry 0.
func TestNext54ShareCreationCBORVariant(t *testing.T) {
	next49CreationLabCT(t, func(body, contentType string) bool {
		return contentType == "application/cbor" &&
			strings.HasPrefix(body, "\xa4\x66access\x64view") &&
			strings.Contains(body, "\x65scope\x64read")
	}, "cbor-read-only-fields", 31)
}

// BSON-only creation: guest 31 validation + BSON
// document 401 = 32 sends decided, retry 0.
func TestNext54ShareCreationBSONVariant(t *testing.T) {
	next49CreationLabCT(t, func(body, contentType string) bool {
		return contentType == "application/bson" &&
			strings.HasPrefix(body, "\x50\x00\x00\x00\x02access\x00") &&
			strings.Contains(body, "\x02scope\x00\x05\x00\x00\x00read\x00")
	}, "bson-read-only-fields", 32)
}

// Creation jawab token-only naye roop: XML attribute
// (NEXT53 named baki) aur form-encoded ek line (NEXT53
// named baki); token_type/access_token dono roop me na
// padhe, chhota token na padhe.
func TestNext54ParseCreatedShareTokenOnlyShapes(t *testing.T) {
	base := "http://127.0.0.1/api/chats/101/share"
	for _, body := range []string{
		`<share token="labcreatedtoken" access="view"/>`,
		`<share share_token='labcreatedtoken' access="view"></share>`,
		`<link link-token="labcreatedtoken"/>`,
		"access=view&token=labcreatedtoken&scope=read",
		"share_token=labcreatedtoken&access=view",
		"access=view&link_token=labcreatedtoken",
	} {
		guestURL, tok := parseCreatedShare(body, base)
		if tok != "labcreatedtoken" || guestURL != "http://127.0.0.1/share/labcreatedtoken" {
			t.Errorf("token-only body %q -> url=%q tok=%q", body, guestURL, tok)
		}
	}
	for _, body := range []string{
		`<share token_type="bearer"/>`,
		`<share access_token="labcreatedtoken"/>`,
		`<share token="abc"/>`,
		"access=view&token_type=bearer",
		"access=view&access_token=labcreatedtoken",
		"access=view&token=abc&scope=read",
		"access=view&mytoken=labcreatedtoken",
	} {
		if guestURL, tok := parseCreatedShare(body, base); guestURL != "" || tok != "" {
			t.Errorf("non-token body %q wrongly parsed url=%q tok=%q", body, guestURL, tok)
		}
	}
	// /share/ path roop XML attribute token se pehle
	// authoritative.
	guestURL, tok := parseCreatedShare(
		`<share token="labothertoken"><share_url>/share/labcreatedtoken</share_url></share>`, base)
	if tok != "labcreatedtoken" || !strings.HasSuffix(guestURL, "/share/labcreatedtoken") {
		t.Errorf("path-first parse url=%q tok=%q", guestURL, tok)
	}
}

// Owner creation jawab form-encoded share_token: fresh
// link guest read extra-scope de to candidate, bina
// approve write ran 0, raw token proof/URL me nahi.
// Bare token= roop unit parse hota hai par live flow me
// core Redact use hunter se pehle mask kar deta hai
// (secretParamRe) — woh named baki hai, redaction kamzor
// karna is lane ka kaam nahi; share_token/link_token
// roop live hai kyunki underscore par word-boundary nahi
// banta.
func TestNext54ShareCreationFormTokenResponse(t *testing.T) {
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
			w.Header().Set("Content-Type", "application/x-www-form-urlencoded")
			_, _ = w.Write([]byte("access=view&share_token=labcreatedtoken&scope=read"))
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
		t.Fatalf("bina approve write ran=%d guestSends=%d want 0/0", rep.WriteProbesRan, guestSends)
	}
	cands, rep := next35Run(t, handler, Options{ApproveWrite: true}, eps...)
	if rep.Candidates != 1 || rep.HighConfidence != 1 ||
		!strings.Contains(cands[0].Proof, "angle=share-creation-extra-scope") ||
		strings.Contains(cands[0].Proof+cands[0].URL, "labcreatedtoken") {
		t.Fatalf("form token candidates=%d high=%d %+v", rep.Candidates, rep.HighConfidence, cands)
	}
	if guestSends != 1 {
		t.Errorf("guest sends=%d want 1 (auth 401 decided, retry 0)", guestSends)
	}
}
