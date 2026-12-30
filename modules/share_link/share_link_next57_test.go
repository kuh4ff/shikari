package share_link

// NEXT57 lab proofs (seeded httptest only; seeded !=
// payable, confirmed real 0, muse.ai NOT PROBED, raw
// token kabhi nahi): presentation 68 -> 71 (NEXT56 named
// baki header:x-anonymous-token + query:share_secret,
// plus query:link_secret — uncertain redaction use
// NEXT56 se credential manta hai par replay pesh hi nahi
// karta tha, wahi parity gap), creation {"request":{...}}
// wrapper + CSV body variant 36 -> 38 (NEXT56 named
// baki). Bina approve write ran 0, auth refusal kabhi
// retry nahi, literal placeholder probe 0.

import (
	"encoding/base64"
	"net/http"
	"strings"
	"testing"

	"shikari/discovery"
)

func TestNext57SharePresentationSet71(t *testing.T) {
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
	for _, want := range []string{"header:x-anonymous-token", "query:share_secret", "query:link_secret"} {
		if !names[want] {
			t.Errorf("NEXT57 presentation %q missing", want)
		}
	}
	if len(tokenPresentations) >= 71 &&
		(tokenPresentations[68].name != "header:x-anonymous-token" ||
			tokenPresentations[69].name != "query:share_secret" ||
			tokenPresentations[70].name != "query:link_secret") {
		t.Errorf("NEXT57 presentations not appended after NEXT56 sixty-eight")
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
		for _, bad := range []string{`"edit"`, `"admin"`, `"write"`, "access=edit", "access]=edit", "<access>edit</access>", "access: edit", `access = "edit"`, `access:"edit"`, "\nedit,"} {
			if strings.Contains(body, bad) {
				t.Errorf("creation variant %q asks for %s — least-privilege violated", v.name, bad)
			}
		}
	}
	for _, want := range []string{"request-json-read-only-fields", "csv-read-only-fields"} {
		if !seen[want] {
			t.Errorf("NEXT57 creation variant %q missing", want)
		}
	}
	if len(creationBodyVariants) >= 38 {
		if creationBodyVariants[36].name != "request-json-read-only-fields" ||
			creationBodyVariants[37].name != "csv-read-only-fields" {
			t.Errorf("NEXT57 creation variants not appended after NEXT56 thirty-six")
		}
		if creationBodyVariants[36].contentType != "application/json" ||
			!strings.HasPrefix(string(creationBodyVariants[36].body), `{"request":{"access":"view"`) ||
			!strings.Contains(string(creationBodyVariants[36].body), `"scope":"read"}}`) {
			t.Errorf("request-json variant body/ct=%q %q", creationBodyVariants[36].body, creationBodyVariants[36].contentType)
		}
		if creationBodyVariants[37].contentType != "text/csv" ||
			string(creationBodyVariants[37].body) != "access,permission,visibility,scope\nview,view,link,read\n" {
			t.Errorf("csv variant body/ct=%q %q", creationBodyVariants[37].body, creationBodyVariants[37].contentType)
		}
	}
}

// X-Anonymous-Token-only API write (NEXT56 named baki):
// 1 High, clean same header denied, guest denied; bina
// approve ran 0.
func TestNext57ShareAPIWriteXAnonymousTokenVariant(t *testing.T) {
	var writes int
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/share/labcreeptoken" || r.URL.Path == "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		case r.URL.Path == "/api/chats/102" && r.Method == http.MethodPatch:
			writes++
			if r.Header.Get("X-Anonymous-Token") == "labcreeptoken" {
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
		t.Fatalf("x-anonymous-token candidates=%d high=%d want 1/1 %+v", rep.Candidates, rep.HighConfidence, cands)
	}
	if !strings.Contains(cands[0].Proof, "via header:x-anonymous-token presentation") ||
		!strings.Contains(cands[0].Proof, "control:pass") ||
		strings.Contains(cands[0].Proof+cands[0].URL, "labcreeptoken") {
		t.Errorf("x-anonymous-token proof leaks token: %s url=%s", cands[0].Proof, cands[0].URL)
	}
}

// share_secret query-only replay (NEXT56 named baki):
// 1 High naming query:share_secret, clean denied same
// presentation, guest denied; query roop me bhi
// candidate URL/proof me raw token nahi.
func TestNext57ShareReplayShareSecretQuery(t *testing.T) {
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/share/labcreeptoken", "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		case "/api/chats":
			if r.URL.Query().Get("share_secret") == "labcreeptoken" {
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
		t.Fatalf("share_secret query candidates=%d high=%d want 1/1 %+v", rep.Candidates, rep.HighConfidence, cands)
	}
	if !strings.Contains(cands[0].Proof, "angle=token-replay-list") ||
		!strings.Contains(cands[0].Proof, "query:share_secret") ||
		!strings.Contains(cands[0].Proof, "control:pass") ||
		strings.Contains(cands[0].Proof+cands[0].URL, "labcreeptoken") {
		t.Errorf("share_secret query proof leaks token: %s url=%s", cands[0].Proof, cands[0].URL)
	}
}

// link_secret query-only replay (redaction parity gap):
// 1 High naming query:link_secret, clean+guest denied,
// raw token proof/URL me nahi.
func TestNext57ShareReplayLinkSecretQuery(t *testing.T) {
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/share/labcreeptoken", "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		case "/api/chats":
			if r.URL.Query().Get("link_secret") == "labcreeptoken" {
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
		t.Fatalf("link_secret query candidates=%d high=%d want 1/1 %+v", rep.Candidates, rep.HighConfidence, cands)
	}
	if !strings.Contains(cands[0].Proof, "angle=token-replay-list") ||
		!strings.Contains(cands[0].Proof, "query:link_secret") ||
		!strings.Contains(cands[0].Proof, "control:pass") ||
		strings.Contains(cands[0].Proof+cands[0].URL, "labcreeptoken") {
		t.Errorf("link_secret query proof leaks token: %s url=%s", cands[0].Proof, cands[0].URL)
	}
}

// {"request":{...}}-only creation (NEXT56 named baki
// wrapper row flat/dusre wrapper sab ko validation deta
// hai): guest 36 validation + request 401 = 37 sends.
func TestNext57ShareCreationRequestJSONVariant(t *testing.T) {
	next49CreationLabCT(t, func(body, contentType string) bool {
		return contentType == "application/json" &&
			strings.HasPrefix(body, `{"request":{"access":"view"`) &&
			strings.Contains(body, `"scope":"read"}}`)
	}, "request-json-read-only-fields", 37)
}

// CSV-only creation (NEXT56 named baki; text/csv row har
// JSON/form/binary shape ko validation deta hai): guest
// 37 validation + csv 401 = 38 sends decided, retry 0.
func TestNext57ShareCreationCSVVariant(t *testing.T) {
	next49CreationLabCT(t, func(body, contentType string) bool {
		return contentType == "text/csv" &&
			body == "access,permission,visibility,scope\nview,view,link,read\n"
	}, "csv-read-only-fields", 38)
}
