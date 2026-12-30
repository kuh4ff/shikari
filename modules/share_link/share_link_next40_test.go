package share_link

// NEXT40 lab proofs (seeded httptest only; seeded !=
// payable, confirmed real 0, muse.ai NOT PROBED, raw token
// kabhi nahi): generic-auth presentation 17 -> 20
// (X-Auth-Token API-write, ?access_token= replay — clean
// token same presentation me denied + guest denied, generic
// naam akela proof nahi), creation nested-JSON + GraphQL
// variants (NEXT39 named baki). Bina approve write ran 0,
// auth refusal kabhi retry nahi.

import (
	"encoding/base64"
	"io"
	"net/http"
	"strings"
	"testing"

	"shikari/discovery"
)

func TestNext40SharePresentationSet20GenericAuth(t *testing.T) {
	// NEXT41: 20 -> 23, NEXT42: 23 -> 26 appended generic roop.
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
	for _, want := range []string{"header:x-auth-token", "query:access_token", "query:auth_token"} {
		if !names[want] {
			t.Errorf("NEXT40 presentation %q missing", want)
		}
	}
	if tokenPresentations[17].name != "header:x-auth-token" ||
		tokenPresentations[18].name != "query:access_token" ||
		tokenPresentations[19].name != "query:auth_token" {
		t.Errorf("NEXT40 presentations not appended after NEXT39 seventeen")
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
	// NEXT41: 7 -> 9, NEXT42: 9 -> 10 (input wrapper).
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
	for _, want := range []string{"nested-json-read-only-fields", "graphql-read-only-fields"} {
		if !seen[want] {
			t.Errorf("NEXT40 creation variant %q missing", want)
		}
	}
}

// X-Auth-Token-only API write: 1 High, clean same header
// denied, guest denied; bina approve ran 0.
func TestNext40ShareAPIWriteXAuthTokenVariant(t *testing.T) {
	var writes int
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/share/labcreeptoken" || r.URL.Path == "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		case r.URL.Path == "/api/chats/102" && r.Method == http.MethodPatch:
			writes++
			if r.Header.Get("X-Auth-Token") == "labcreeptoken" {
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
		t.Fatalf("x-auth-token candidates=%d high=%d want 1/1 %+v", rep.Candidates, rep.HighConfidence, cands)
	}
	if !strings.Contains(cands[0].Proof, "via header:x-auth-token presentation") ||
		!strings.Contains(cands[0].Proof, "control:pass") ||
		strings.Contains(cands[0].Proof, "labcreeptoken") {
		t.Errorf("x-auth-token proof: %s", cands[0].Proof)
	}
}

// ?access_token=-only replay: 1 High naming
// query:access_token, clean denied same presentation,
// guest denied. Read arm, write ran 0.
func TestNext40ShareReplayAccessTokenQuery(t *testing.T) {
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/share/labcreeptoken", "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		case "/api/chats":
			if r.URL.Query().Get("access_token") == "labcreeptoken" {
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
		t.Fatalf("access_token candidates=%d high=%d want 1/1 %+v", rep.Candidates, rep.HighConfidence, cands)
	}
	if !strings.Contains(cands[0].Proof, "angle=token-replay-list") ||
		!strings.Contains(cands[0].Proof, "query:access_token") ||
		!strings.Contains(cands[0].Proof, "control:pass") ||
		strings.Contains(cands[0].Proof+cands[0].URL, "labcreeptoken") {
		t.Errorf("access_token proof: %s url=%s", cands[0].Proof, cands[0].URL)
	}
}

func next40CreationLab(t *testing.T, accept func(body string) bool, wantVariant string, wantGuestSends int) {
	t.Helper()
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
			if !accept(string(body)) {
				w.WriteHeader(415)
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
		t.Fatalf("bina approve write ran=%d guestSends=%d want 0/0", rep.WriteProbesRan, guestSends)
	}
	cands, rep := next35Run(t, handler, Options{ApproveWrite: true}, eps...)
	if rep.Candidates != 1 || rep.HighConfidence != 1 ||
		!strings.Contains(cands[0].Proof, "angle=share-creation-extra-scope") ||
		!strings.Contains(cands[0].Proof, wantVariant+" body") {
		t.Fatalf("%s candidates=%d high=%d %+v", wantVariant, rep.Candidates, rep.HighConfidence, cands)
	}
	if guestSends != wantGuestSends {
		t.Errorf("guest sends=%d want %d (validation + auth 401 decided, retry 0)", guestSends, wantGuestSends)
	}
}

// Nested-JSON-only creation: guest 5 validation + nested
// 401 = 6 sends decided.
func TestNext40ShareCreationNestedJSONVariant(t *testing.T) {
	next40CreationLab(t, func(body string) bool {
		return strings.Contains(body, `"share":{`) &&
			strings.Contains(body, `"access":"view"`)
	}, "nested-json-read-only-fields", 6)
}

// GraphQL-only creation: guest 6 validation + GraphQL
// 401 = 7 sends decided.
func TestNext40ShareCreationGraphQLVariant(t *testing.T) {
	next40CreationLab(t, func(body string) bool {
		return strings.Contains(body, "createShare") &&
			strings.Contains(body, `"variables"`) &&
			strings.Contains(body, `"access":"view"`)
	}, "graphql-read-only-fields", 7)
}
