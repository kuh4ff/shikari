package share_link

// NEXT50 lab proofs (seeded httptest only; seeded !=
// payable, confirmed real 0, muse.ai NOT PROBED, raw
// token kabhi nahi): presentation 47 -> 50 (NEXT49 named
// baki: cookie:asp.net_sessionid replay,
// header:x-csrftoken API-write, query:session_id replay —
// clean token same presentation me denied + guest denied,
// generic naam akela proof nahi), creation
// application/x-yaml + INI variant 22 -> 24. Bina approve
// write ran 0, auth refusal kabhi retry nahi, literal
// placeholder probe 0.

import (
	"encoding/base64"
	"net/http"
	"strings"
	"testing"

	"shikari/discovery"
)

func TestNext50SharePresentationSet50(t *testing.T) {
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
	for _, want := range []string{"cookie:asp.net_sessionid", "header:x-csrftoken", "query:session_id"} {
		if !names[want] {
			t.Errorf("NEXT50 presentation %q missing", want)
		}
	}
	if len(tokenPresentations) >= 50 &&
		(tokenPresentations[47].name != "cookie:asp.net_sessionid" ||
			tokenPresentations[48].name != "header:x-csrftoken" ||
			tokenPresentations[49].name != "query:session_id") {
		t.Errorf("NEXT50 presentations not appended after NEXT49 forty-seven")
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
	for _, want := range []string{"yaml-x-read-only-fields", "ini-read-only-fields"} {
		if !seen[want] {
			t.Errorf("NEXT50 creation variant %q missing", want)
		}
	}
	if len(creationBodyVariants) >= 24 &&
		(creationBodyVariants[22].name != "yaml-x-read-only-fields" ||
			creationBodyVariants[23].name != "ini-read-only-fields") {
		t.Errorf("NEXT50 creation variants not appended after NEXT49 twenty-two")
	}
}

// asp.net_sessionid-cookie-only replay: 1 High naming
// cookie:asp.net_sessionid, clean denied same
// presentation, guest denied. Read arm, write ran 0.
func TestNext50ShareReplayAspNetSessionCookie(t *testing.T) {
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/share/labcreeptoken", "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		case "/api/chats":
			if strings.Contains(r.Header.Get("Cookie"), "ASP.NET_SessionId=labcreeptoken") {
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
		t.Fatalf("asp.net_sessionid candidates=%d high=%d want 1/1 %+v", rep.Candidates, rep.HighConfidence, cands)
	}
	if !strings.Contains(cands[0].Proof, "angle=token-replay-list") ||
		!strings.Contains(cands[0].Proof, "cookie:asp.net_sessionid") ||
		!strings.Contains(cands[0].Proof, "control:pass") ||
		strings.Contains(cands[0].Proof+cands[0].URL, "labcreeptoken") {
		t.Errorf("asp.net_sessionid proof: %s url=%s", cands[0].Proof, cands[0].URL)
	}
}

// X-CSRFToken-only API write (Django bina-hyphen roop):
// 1 High, clean same header denied, guest denied; bina
// approve ran 0; proof me raw token nahi.
func TestNext50ShareAPIWriteXCSRFTokenVariant(t *testing.T) {
	var writes int
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/share/labcreeptoken" || r.URL.Path == "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		case r.URL.Path == "/api/chats/102" && r.Method == http.MethodPatch:
			writes++
			if r.Header.Get("X-CSRFToken") == "labcreeptoken" {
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
		t.Fatalf("x-csrftoken candidates=%d high=%d want 1/1 %+v", rep.Candidates, rep.HighConfidence, cands)
	}
	if !strings.Contains(cands[0].Proof, "via header:x-csrftoken presentation") ||
		!strings.Contains(cands[0].Proof, "control:pass") ||
		strings.Contains(cands[0].Proof+cands[0].URL, "labcreeptoken") {
		t.Errorf("x-csrftoken proof leaks token: %s url=%s", cands[0].Proof, cands[0].URL)
	}
}

// ?session_id=-only replay: 1 High naming
// query:session_id, clean denied same presentation, guest
// denied; query roop me bhi candidate URL/proof me raw
// token nahi. Read arm, write ran 0.
func TestNext50ShareReplaySessionIDQuery(t *testing.T) {
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/share/labcreeptoken", "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		case "/api/chats":
			if r.URL.Query().Get("session_id") == "labcreeptoken" {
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
		t.Fatalf("session_id query candidates=%d high=%d want 1/1 %+v", rep.Candidates, rep.HighConfidence, cands)
	}
	if !strings.Contains(cands[0].Proof, "angle=token-replay-list") ||
		!strings.Contains(cands[0].Proof, "query:session_id") ||
		!strings.Contains(cands[0].Proof, "control:pass") ||
		strings.Contains(cands[0].Proof+cands[0].URL, "labcreeptoken") {
		t.Errorf("session_id query proof leaks token: %s url=%s", cands[0].Proof, cands[0].URL)
	}
}

// application/x-yaml-only creation: guest 22 validation
// (sahit application/yaml + text/yaml 415) +
// application/x-yaml 401 = 23 sends decided, retry 0.
func TestNext50ShareCreationYAMLXVariant(t *testing.T) {
	next49CreationLabCT(t, func(body, contentType string) bool {
		return contentType == "application/x-yaml" &&
			strings.Contains(body, "access: view") &&
			strings.Contains(body, "scope: read")
	}, "yaml-x-read-only-fields", 23)
}

// INI-only creation: guest 23 validation + INI 401 = 24
// sends decided, retry 0. Accept sirf INI roop
// (access=view newline... application/x-ini) — form
// roop (access=view&...) CT se alag hai.
func TestNext50ShareCreationINIVariant(t *testing.T) {
	next49CreationLabCT(t, func(body, contentType string) bool {
		return contentType == "application/x-ini" &&
			strings.Contains(body, "access=view\n") &&
			strings.Contains(body, "scope=read")
	}, "ini-read-only-fields", 24)
}
