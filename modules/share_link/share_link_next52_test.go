package share_link

// NEXT52 lab proofs (seeded httptest only; seeded !=
// payable, confirmed real 0, muse.ai NOT PROBED, raw
// token kabhi nahi): presentation 53 -> 56 (NEXT51 named
// baki: cookie:remember_token Devise replay — naam
// uncertain credential list me NEXT48 se hai par replay
// pesh nahi karta tha, header:x-sharekey bina-hyphen
// API-write, query:link_id replay — clean token same
// presentation me denied + guest denied, generic naam
// akela proof nahi), creation XML text/xml + GraphQL raw
// application/graphql variant 26 -> 28, aur creation
// jawab token-only YAML/TOML/INI roop extraction
// (NEXT51 named baki). Bina approve write ran 0, auth
// refusal kabhi retry nahi, literal placeholder probe 0.

import (
	"encoding/base64"
	"io"
	"net/http"
	"strings"
	"testing"

	"shikari/discovery"
)

func TestNext52SharePresentationSet56(t *testing.T) {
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
	for _, want := range []string{"cookie:remember_token", "header:x-sharekey", "query:link_id"} {
		if !names[want] {
			t.Errorf("NEXT52 presentation %q missing", want)
		}
	}
	if len(tokenPresentations) >= 56 &&
		(tokenPresentations[53].name != "cookie:remember_token" ||
			tokenPresentations[54].name != "header:x-sharekey" ||
			tokenPresentations[55].name != "query:link_id") {
		t.Errorf("NEXT52 presentations not appended after NEXT51 fifty-three")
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
		for _, bad := range []string{`"edit"`, `"admin"`, `"write"`, "access=edit", "<access>edit</access>", "access: edit", `access = "edit"`, `access:"edit"`} {
			if strings.Contains(body, bad) {
				t.Errorf("creation variant %q asks for %s — least-privilege violated", v.name, bad)
			}
		}
	}
	for _, want := range []string{"xml-text-read-only-fields", "graphql-raw-read-only-fields"} {
		if !seen[want] {
			t.Errorf("NEXT52 creation variant %q missing", want)
		}
	}
	if len(creationBodyVariants) >= 28 &&
		(creationBodyVariants[26].name != "xml-text-read-only-fields" ||
			creationBodyVariants[27].name != "graphql-raw-read-only-fields") {
		t.Errorf("NEXT52 creation variants not appended after NEXT51 twenty-six")
	}
}

// remember_token-cookie-only replay (Devise remember-me
// shape): 1 High naming cookie:remember_token, clean
// denied same presentation, guest denied. Read arm,
// write ran 0.
func TestNext52ShareReplayRememberTokenCookie(t *testing.T) {
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/share/labcreeptoken", "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		case "/api/chats":
			if strings.Contains(r.Header.Get("Cookie"), "remember_token=labcreeptoken") {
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
		t.Fatalf("remember_token candidates=%d high=%d want 1/1 %+v", rep.Candidates, rep.HighConfidence, cands)
	}
	if !strings.Contains(cands[0].Proof, "angle=token-replay-list") ||
		!strings.Contains(cands[0].Proof, "cookie:remember_token") ||
		!strings.Contains(cands[0].Proof, "control:pass") ||
		strings.Contains(cands[0].Proof+cands[0].URL, "labcreeptoken") {
		t.Errorf("remember_token proof: %s url=%s", cands[0].Proof, cands[0].URL)
	}
}

// X-ShareKey-only API write (bina-hyphen roop, X-Share-Key
// se alag header naam): 1 High, clean same header denied,
// guest denied; bina approve ran 0.
func TestNext52ShareAPIWriteXShareKeyVariant(t *testing.T) {
	var writes int
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/share/labcreeptoken" || r.URL.Path == "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		case r.URL.Path == "/api/chats/102" && r.Method == http.MethodPatch:
			writes++
			if r.Header.Get("X-ShareKey") == "labcreeptoken" {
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
		t.Fatalf("x-sharekey candidates=%d high=%d want 1/1 %+v", rep.Candidates, rep.HighConfidence, cands)
	}
	if !strings.Contains(cands[0].Proof, "via header:x-sharekey presentation") ||
		!strings.Contains(cands[0].Proof, "control:pass") ||
		strings.Contains(cands[0].Proof+cands[0].URL, "labcreeptoken") {
		t.Errorf("x-sharekey proof leaks token: %s url=%s", cands[0].Proof, cands[0].URL)
	}
}

// ?link_id=-only replay: 1 High naming query:link_id,
// clean denied same presentation, guest denied; query
// roop me bhi candidate URL/proof me raw token nahi.
func TestNext52ShareReplayLinkIDQuery(t *testing.T) {
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/share/labcreeptoken", "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		case "/api/chats":
			if r.URL.Query().Get("link_id") == "labcreeptoken" {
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
		t.Fatalf("link_id query candidates=%d high=%d want 1/1 %+v", rep.Candidates, rep.HighConfidence, cands)
	}
	if !strings.Contains(cands[0].Proof, "angle=token-replay-list") ||
		!strings.Contains(cands[0].Proof, "query:link_id") ||
		!strings.Contains(cands[0].Proof, "control:pass") ||
		strings.Contains(cands[0].Proof+cands[0].URL, "labcreeptoken") {
		t.Errorf("link_id query proof leaks token: %s url=%s", cands[0].Proof, cands[0].URL)
	}
}

// text/xml-only creation: guest 26 validation (sahit
// application/xml 415 aur SOAP text/xml;charset 415) +
// text/xml 401 = 27 sends decided, retry 0.
func TestNext52ShareCreationXMLTextVariant(t *testing.T) {
	next49CreationLabCT(t, func(body, contentType string) bool {
		return contentType == "text/xml" &&
			strings.Contains(body, "<access>view</access>") &&
			strings.Contains(body, "<scope>read</scope>")
	}, "xml-text-read-only-fields", 27)
}

// GraphQL raw application/graphql-only creation: guest
// 27 validation (sahit JSON GraphQL variant 415) + raw
// 401 = 28 sends decided, retry 0.
func TestNext52ShareCreationGraphQLRawVariant(t *testing.T) {
	next49CreationLabCT(t, func(body, contentType string) bool {
		return contentType == "application/graphql" &&
			strings.Contains(body, "createShare") &&
			strings.Contains(body, `access:"view"`) &&
			strings.Contains(body, `scope:"read"`)
	}, "graphql-raw-read-only-fields", 28)
}

// Creation jawab token-only non-JSON roop: YAML/TOML/INI
// token field bina /share/ path ke extraction padhe,
// token_type/access_token jaise naam na padhe (canonical
// exact token/sharetoken/linktoken hi, JSON wala set).
func TestNext52ParseCreatedShareTokenOnlyShapes(t *testing.T) {
	base := "http://127.0.0.1/api/chats/101/share"
	for _, body := range []string{
		"token: labcreatedtoken\naccess: view\n",
		"share_token: \"labcreatedtoken\"\n",
		"token = \"labcreatedtoken\"\n",
		"link_token = 'labcreatedtoken'\n",
		"[share]\ntoken=labcreatedtoken\naccess=view\n",
		"  share-token: labcreatedtoken\n",
	} {
		guestURL, tok := parseCreatedShare(body, base)
		if tok != "labcreatedtoken" || guestURL != "http://127.0.0.1/share/labcreatedtoken" {
			t.Errorf("token-only body %q -> url=%q tok=%q", body, guestURL, tok)
		}
	}
	for _, body := range []string{
		"token_type: bearer\n",
		"access_token: labcreatedtoken\n",
		"token: abc\n",
		"mytoken: labcreatedtoken\n",
		"token: lab created token\n",
	} {
		if guestURL, tok := parseCreatedShare(body, base); guestURL != "" || tok != "" {
			t.Errorf("non-token body %q wrongly parsed url=%q tok=%q", body, guestURL, tok)
		}
	}
	// /share/ path roop token-only se pehle: share_url
	// authoritative hai, dusra token field use na badle.
	guestURL, tok := parseCreatedShare(
		"share_url: /share/labcreatedtoken\ntoken: labothertoken\n", base)
	if tok != "labcreatedtoken" || !strings.HasSuffix(guestURL, "/share/labcreatedtoken") {
		t.Errorf("path-first parse url=%q tok=%q", guestURL, tok)
	}
}

// Owner creation jawab YAML token-only: fresh link guest
// read extra-scope de to candidate, variant named, bina
// approve write ran 0, raw token proof/URL me nahi.
func TestNext52ShareCreationYAMLTokenOnlyResponse(t *testing.T) {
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
			w.Header().Set("Content-Type", "application/yaml")
			_, _ = w.Write([]byte("token: labcreatedtoken\naccess: view\n"))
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
		t.Fatalf("yaml token-only candidates=%d high=%d %+v", rep.Candidates, rep.HighConfidence, cands)
	}
	if guestSends != 1 {
		t.Errorf("guest sends=%d want 1 (auth 401 decided, retry 0)", guestSends)
	}
}
