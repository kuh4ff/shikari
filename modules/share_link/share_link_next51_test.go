package share_link

// NEXT51 lab proofs (seeded httptest only; seeded !=
// payable, confirmed real 0, muse.ai NOT PROBED, raw
// token kabhi nahi): presentation 50 -> 53 (NEXT50 named
// baki: cookie:_session_id Rails replay,
// header:x-sharetoken bina-hyphen API-write,
// query:share_id replay — clean token same presentation
// me denied + guest denied, generic naam akela proof
// nahi), creation TOML text/toml + INI text/plain
// variant 24 -> 26. Bina approve write ran 0, auth
// refusal kabhi retry nahi, literal placeholder probe 0.

import (
	"encoding/base64"
	"net/http"
	"strings"
	"testing"

	"shikari/discovery"
)

func TestNext51SharePresentationSet53(t *testing.T) {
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
	for _, want := range []string{"cookie:_session_id", "header:x-sharetoken", "query:share_id"} {
		if !names[want] {
			t.Errorf("NEXT51 presentation %q missing", want)
		}
	}
	if len(tokenPresentations) >= 53 &&
		(tokenPresentations[50].name != "cookie:_session_id" ||
			tokenPresentations[51].name != "header:x-sharetoken" ||
			tokenPresentations[52].name != "query:share_id") {
		t.Errorf("NEXT51 presentations not appended after NEXT50 fifty")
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
		for _, bad := range []string{`"edit"`, `"admin"`, `"write"`, "access=edit", "<access>edit</access>", "access: edit", `access = "edit"`} {
			if strings.Contains(body, bad) {
				t.Errorf("creation variant %q asks for %s — least-privilege violated", v.name, bad)
			}
		}
	}
	for _, want := range []string{"toml-text-read-only-fields", "ini-text-read-only-fields"} {
		if !seen[want] {
			t.Errorf("NEXT51 creation variant %q missing", want)
		}
	}
	if len(creationBodyVariants) >= 26 &&
		(creationBodyVariants[24].name != "toml-text-read-only-fields" ||
			creationBodyVariants[25].name != "ini-text-read-only-fields") {
		t.Errorf("NEXT51 creation variants not appended after NEXT50 twenty-four")
	}
}

// _session_id-cookie-only replay (Rails session shape):
// 1 High naming cookie:_session_id, clean denied same
// presentation, guest denied. Read arm, write ran 0.
func TestNext51ShareReplayRailsSessionCookie(t *testing.T) {
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/share/labcreeptoken", "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		case "/api/chats":
			if strings.Contains(r.Header.Get("Cookie"), "_session_id=labcreeptoken") {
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
		t.Fatalf("_session_id candidates=%d high=%d want 1/1 %+v", rep.Candidates, rep.HighConfidence, cands)
	}
	if !strings.Contains(cands[0].Proof, "angle=token-replay-list") ||
		!strings.Contains(cands[0].Proof, "cookie:_session_id") ||
		!strings.Contains(cands[0].Proof, "control:pass") ||
		strings.Contains(cands[0].Proof+cands[0].URL, "labcreeptoken") {
		t.Errorf("_session_id proof: %s url=%s", cands[0].Proof, cands[0].URL)
	}
}

// X-ShareToken-only API write (bina-hyphen roop,
// X-Share-Token se alag header naam): 1 High, clean same
// header denied, guest denied; bina approve ran 0.
func TestNext51ShareAPIWriteXShareTokenVariant(t *testing.T) {
	var writes int
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/share/labcreeptoken" || r.URL.Path == "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		case r.URL.Path == "/api/chats/102" && r.Method == http.MethodPatch:
			writes++
			if r.Header.Get("X-ShareToken") == "labcreeptoken" {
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
		t.Fatalf("x-sharetoken candidates=%d high=%d want 1/1 %+v", rep.Candidates, rep.HighConfidence, cands)
	}
	if !strings.Contains(cands[0].Proof, "via header:x-sharetoken presentation") ||
		!strings.Contains(cands[0].Proof, "control:pass") ||
		strings.Contains(cands[0].Proof+cands[0].URL, "labcreeptoken") {
		t.Errorf("x-sharetoken proof leaks token: %s url=%s", cands[0].Proof, cands[0].URL)
	}
}

// ?share_id=-only replay: 1 High naming query:share_id,
// clean denied same presentation, guest denied; query
// roop me bhi candidate URL/proof me raw token nahi.
func TestNext51ShareReplayShareIDQuery(t *testing.T) {
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/share/labcreeptoken", "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		case "/api/chats":
			if r.URL.Query().Get("share_id") == "labcreeptoken" {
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
		t.Fatalf("share_id query candidates=%d high=%d want 1/1 %+v", rep.Candidates, rep.HighConfidence, cands)
	}
	if !strings.Contains(cands[0].Proof, "angle=token-replay-list") ||
		!strings.Contains(cands[0].Proof, "query:share_id") ||
		!strings.Contains(cands[0].Proof, "control:pass") ||
		strings.Contains(cands[0].Proof+cands[0].URL, "labcreeptoken") {
		t.Errorf("share_id query proof leaks token: %s url=%s", cands[0].Proof, cands[0].URL)
	}
}

// text/toml-only creation: guest 24 validation (sahit
// application/toml 415) + text/toml 401 = 25 sends
// decided, retry 0.
func TestNext51ShareCreationTOMLTextVariant(t *testing.T) {
	next49CreationLabCT(t, func(body, contentType string) bool {
		return contentType == "text/toml" &&
			strings.Contains(body, `access = "view"`) &&
			strings.Contains(body, `scope = "read"`)
	}, "toml-text-read-only-fields", 25)
}

// INI text/plain-only creation: guest 25 validation +
// INI-text 401 = 26 sends decided, retry 0. Accept sirf
// INI roop text/plain CT ke saath — application/x-ini
// wala variant bhi is lab me 415 hi paata hai.
func TestNext51ShareCreationINITextVariant(t *testing.T) {
	next49CreationLabCT(t, func(body, contentType string) bool {
		return contentType == "text/plain" &&
			strings.Contains(body, "access=view\n") &&
			strings.Contains(body, "scope=read")
	}, "ini-text-read-only-fields", 26)
}
