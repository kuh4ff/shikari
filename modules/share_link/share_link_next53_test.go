package share_link

// NEXT53 lab proofs (seeded httptest only; seeded !=
// payable, confirmed real 0, muse.ai NOT PROBED, raw
// token kabhi nahi): presentation 56 -> 59 (NEXT52 named
// baki header:x-link-token + query:public_id, Auth.js
// authjs.session-token cookie — clean token same
// presentation me denied + guest denied, generic naam
// akela proof nahi), creation form-nested Rails params +
// msgpack map variant 28 -> 30, aur creation jawab
// token-only trailing-comment (YAML/TOML) + XML element
// roop extraction. Bina approve write ran 0, auth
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

func TestNext53SharePresentationSet59(t *testing.T) {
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
	for _, want := range []string{"cookie:authjs.session-token", "header:x-link-token", "query:public_id"} {
		if !names[want] {
			t.Errorf("NEXT53 presentation %q missing", want)
		}
	}
	if len(tokenPresentations) >= 59 &&
		(tokenPresentations[56].name != "cookie:authjs.session-token" ||
			tokenPresentations[57].name != "header:x-link-token" ||
			tokenPresentations[58].name != "query:public_id") {
		t.Errorf("NEXT53 presentations not appended after NEXT52 fifty-six")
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
	for _, want := range []string{"form-nested-read-only-fields", "msgpack-read-only-fields"} {
		if !seen[want] {
			t.Errorf("NEXT53 creation variant %q missing", want)
		}
	}
	if len(creationBodyVariants) >= 30 &&
		(creationBodyVariants[28].name != "form-nested-read-only-fields" ||
			creationBodyVariants[29].name != "msgpack-read-only-fields") {
		t.Errorf("NEXT53 creation variants not appended after NEXT52 twenty-eight")
	}
	// Msgpack body exact map encoding hai: fixmap 4,
	// chaar string key/value jodi, koi schema guess nahi.
	if len(creationBodyVariants) >= 30 {
		want := []byte("\x84\xa6access\xa4view\xaapermission\xa4view\xaavisibility\xa4link\xa5scope\xa4read")
		if !bytes.Equal(creationBodyVariants[29].body, want) {
			t.Errorf("msgpack body bytes=% x want % x", creationBodyVariants[29].body, want)
		}
		if creationBodyVariants[29].contentType != "application/msgpack" {
			t.Errorf("msgpack content-type=%q", creationBodyVariants[29].contentType)
		}
	}
}

// authjs.session-token-cookie-only replay (Auth.js session
// shape): 1 High naming cookie:authjs.session-token,
// clean denied same presentation, guest denied. Read
// arm, write ran 0.
func TestNext53ShareReplayAuthJSCookie(t *testing.T) {
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/share/labcreeptoken", "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		case "/api/chats":
			if strings.Contains(r.Header.Get("Cookie"), "authjs.session-token=labcreeptoken") {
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
		t.Fatalf("authjs candidates=%d high=%d want 1/1 %+v", rep.Candidates, rep.HighConfidence, cands)
	}
	if !strings.Contains(cands[0].Proof, "angle=token-replay-list") ||
		!strings.Contains(cands[0].Proof, "cookie:authjs.session-token") ||
		!strings.Contains(cands[0].Proof, "control:pass") ||
		strings.Contains(cands[0].Proof+cands[0].URL, "labcreeptoken") {
		t.Errorf("authjs proof: %s url=%s", cands[0].Proof, cands[0].URL)
	}
}

// X-Link-Token-only API write (NEXT52 named baki): 1 High,
// clean same header denied, guest denied; bina approve
// ran 0.
func TestNext53ShareAPIWriteXLinkTokenVariant(t *testing.T) {
	var writes int
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/share/labcreeptoken" || r.URL.Path == "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		case r.URL.Path == "/api/chats/102" && r.Method == http.MethodPatch:
			writes++
			if r.Header.Get("X-Link-Token") == "labcreeptoken" {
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
		t.Fatalf("x-link-token candidates=%d high=%d want 1/1 %+v", rep.Candidates, rep.HighConfidence, cands)
	}
	if !strings.Contains(cands[0].Proof, "via header:x-link-token presentation") ||
		!strings.Contains(cands[0].Proof, "control:pass") ||
		strings.Contains(cands[0].Proof+cands[0].URL, "labcreeptoken") {
		t.Errorf("x-link-token proof leaks token: %s url=%s", cands[0].Proof, cands[0].URL)
	}
}

// ?public_id=-only replay (NEXT52 named baki): 1 High
// naming query:public_id, clean denied same presentation,
// guest denied; query roop me bhi candidate URL/proof me
// raw token nahi.
func TestNext53ShareReplayPublicIDQuery(t *testing.T) {
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/share/labcreeptoken", "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		case "/api/chats":
			if r.URL.Query().Get("public_id") == "labcreeptoken" {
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
		t.Fatalf("public_id query candidates=%d high=%d want 1/1 %+v", rep.Candidates, rep.HighConfidence, cands)
	}
	if !strings.Contains(cands[0].Proof, "angle=token-replay-list") ||
		!strings.Contains(cands[0].Proof, "query:public_id") ||
		!strings.Contains(cands[0].Proof, "control:pass") ||
		strings.Contains(cands[0].Proof+cands[0].URL, "labcreeptoken") {
		t.Errorf("public_id query proof leaks token: %s url=%s", cands[0].Proof, cands[0].URL)
	}
}

// Rails nested form params-only creation: guest 28
// validation (sahit flat form 415 is lab me) +
// share[access]=view roop 401 = 29 sends decided, retry 0.
func TestNext53ShareCreationFormNestedVariant(t *testing.T) {
	next49CreationLabCT(t, func(body, contentType string) bool {
		return contentType == "application/x-www-form-urlencoded" &&
			strings.Contains(body, "share[access]=view") &&
			strings.Contains(body, "share[scope]=read")
	}, "form-nested-read-only-fields", 29)
}

// Msgpack-only creation: guest 29 validation + msgpack
// map 401 = 30 sends decided, retry 0.
func TestNext53ShareCreationMsgpackVariant(t *testing.T) {
	next49CreationLabCT(t, func(body, contentType string) bool {
		return contentType == "application/msgpack" &&
			strings.HasPrefix(body, "\x84\xa6access\xa4view") &&
			strings.Contains(body, "\xa5scope\xa4read")
	}, "msgpack-read-only-fields", 30)
}

// Creation jawab token-only naye roop: YAML/TOML trailing
// comment (NEXT52 named baki) aur XML element token;
// token_type/access_token XML roop me bhi na padhe,
// mismatched closing tag na padhe.
func TestNext53ParseCreatedShareTokenOnlyShapes(t *testing.T) {
	base := "http://127.0.0.1/api/chats/101/share"
	for _, body := range []string{
		"token: labcreatedtoken # created link\naccess: view\n",
		"share_token: \"labcreatedtoken\" # link\n",
		"token = \"labcreatedtoken\" # created\n",
		"<share><token>labcreatedtoken</token><access>view</access></share>",
		"<share><share_token>labcreatedtoken</share_token></share>",
		"<share>\n  <link-token>labcreatedtoken</link-token>\n</share>",
	} {
		guestURL, tok := parseCreatedShare(body, base)
		if tok != "labcreatedtoken" || guestURL != "http://127.0.0.1/share/labcreatedtoken" {
			t.Errorf("token-only body %q -> url=%q tok=%q", body, guestURL, tok)
		}
	}
	for _, body := range []string{
		"token_type: bearer # type\n",
		"access_token: labcreatedtoken # oauth\n",
		"token: abc # short\n",
		"<share><token_type>bearer</token_type></share>",
		"<share><access_token>labcreatedtoken</access_token></share>",
		"<share><token>labcreatedtoken</share_token></share>",
		"<share><token>abc</token></share>",
	} {
		if guestURL, tok := parseCreatedShare(body, base); guestURL != "" || tok != "" {
			t.Errorf("non-token body %q wrongly parsed url=%q tok=%q", body, guestURL, tok)
		}
	}
	// /share/ path roop XML token se pehle authoritative.
	guestURL, tok := parseCreatedShare(
		"<share><share_url>/share/labcreatedtoken</share_url><token>labothertoken</token></share>", base)
	if tok != "labcreatedtoken" || !strings.HasSuffix(guestURL, "/share/labcreatedtoken") {
		t.Errorf("path-first parse url=%q tok=%q", guestURL, tok)
	}
}

// Owner creation jawab XML token element: fresh link
// guest read extra-scope de to candidate, bina approve
// write ran 0, raw token proof/URL me nahi.
func TestNext53ShareCreationXMLTokenResponse(t *testing.T) {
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
			w.Header().Set("Content-Type", "application/xml")
			_, _ = w.Write([]byte("<share><token>labcreatedtoken</token><access>view</access></share>"))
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
		t.Fatalf("xml token candidates=%d high=%d %+v", rep.Candidates, rep.HighConfidence, cands)
	}
	if guestSends != 1 {
		t.Errorf("guest sends=%d want 1 (auth 401 decided, retry 0)", guestSends)
	}
}
