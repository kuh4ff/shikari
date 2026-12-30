package share_link

// NEXT45 lab proofs (seeded httptest only; seeded !=
// payable, confirmed real 0, muse.ai NOT PROBED, raw
// token kabhi nahi): presentation 32 -> 35 framework naam
// (NEXT44 named baki: cookie:connect.sid replay,
// header:x-apikey API-write, query:key replay — clean
// token same presentation me denied + guest denied,
// generic naam akela proof nahi), creation tRPC
// {"json":{...}} + persisted-query GraphQL variables-only
// variant 12 -> 14. Bina approve write ran 0, auth
// refusal kabhi retry nahi.

import (
	"encoding/base64"
	"net/http"
	"strings"
	"testing"

	"shikari/discovery"
)

func TestNext45SharePresentationSet35FrameworkNames(t *testing.T) {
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
	for _, want := range []string{"cookie:connect.sid", "header:x-apikey", "query:key"} {
		if !names[want] {
			t.Errorf("NEXT45 presentation %q missing", want)
		}
	}
	if tokenPresentations[32].name != "cookie:connect.sid" ||
		tokenPresentations[33].name != "header:x-apikey" ||
		tokenPresentations[34].name != "query:key" {
		t.Errorf("NEXT45 presentations not appended after NEXT44 thirty-two")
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
		for _, bad := range []string{`"edit"`, `"admin"`, `"write"`, "access=edit", "<access>edit</access>"} {
			if strings.Contains(body, bad) {
				t.Errorf("creation variant %q asks for %s — least-privilege violated", v.name, bad)
			}
		}
	}
	for _, want := range []string{"trpc-json-read-only-fields", "graphql-variables-read-only-fields"} {
		if !seen[want] {
			t.Errorf("NEXT45 creation variant %q missing", want)
		}
	}
	if creationBodyVariants[12].name != "trpc-json-read-only-fields" ||
		creationBodyVariants[13].name != "graphql-variables-read-only-fields" {
		t.Errorf("NEXT45 creation variants not appended after NEXT44 twelve")
	}
}

// connect.sid-cookie-only replay: 1 High naming
// cookie:connect.sid, clean denied same presentation,
// guest denied. Read arm, write ran 0.
func TestNext45ShareReplayConnectSidCookie(t *testing.T) {
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/share/labcreeptoken", "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		case "/api/chats":
			if strings.Contains(r.Header.Get("Cookie"), "connect.sid=labcreeptoken") {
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
		t.Fatalf("connect.sid candidates=%d high=%d want 1/1 %+v", rep.Candidates, rep.HighConfidence, cands)
	}
	if !strings.Contains(cands[0].Proof, "angle=token-replay-list") ||
		!strings.Contains(cands[0].Proof, "cookie:connect.sid") ||
		!strings.Contains(cands[0].Proof, "control:pass") ||
		strings.Contains(cands[0].Proof+cands[0].URL, "labcreeptoken") {
		t.Errorf("connect.sid proof: %s url=%s", cands[0].Proof, cands[0].URL)
	}
}

// X-ApiKey-only (bina hyphen) API write: 1 High, clean
// same header denied, guest denied; bina approve ran 0;
// proof me raw token nahi.
func TestNext45ShareAPIWriteXApiKeyVariant(t *testing.T) {
	var writes int
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/share/labcreeptoken" || r.URL.Path == "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		case r.URL.Path == "/api/chats/102" && r.Method == http.MethodPatch:
			writes++
			if r.Header.Get("X-ApiKey") == "labcreeptoken" {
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
		t.Fatalf("x-apikey candidates=%d high=%d want 1/1 %+v", rep.Candidates, rep.HighConfidence, cands)
	}
	if !strings.Contains(cands[0].Proof, "via header:x-apikey presentation") ||
		!strings.Contains(cands[0].Proof, "control:pass") ||
		strings.Contains(cands[0].Proof+cands[0].URL, "labcreeptoken") {
		t.Errorf("x-apikey proof leaks token: %s url=%s", cands[0].Proof, cands[0].URL)
	}
}

// ?key=-only replay: 1 High naming query:key, clean
// denied same presentation, guest denied; query roop me
// bhi candidate URL/proof me raw token nahi. Read arm,
// write ran 0.
func TestNext45ShareReplayKeyQuery(t *testing.T) {
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/share/labcreeptoken", "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		case "/api/chats":
			if r.URL.Query().Get("key") == "labcreeptoken" {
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
		t.Fatalf("key query candidates=%d high=%d want 1/1 %+v", rep.Candidates, rep.HighConfidence, cands)
	}
	if !strings.Contains(cands[0].Proof, "angle=token-replay-list") ||
		!strings.Contains(cands[0].Proof, "query:key") ||
		!strings.Contains(cands[0].Proof, "control:pass") ||
		strings.Contains(cands[0].Proof+cands[0].URL, "labcreeptoken") {
		t.Errorf("key query proof leaks token: %s url=%s", cands[0].Proof, cands[0].URL)
	}
}

// tRPC-envelope-only creation: guest 12 validation +
// trpc 401 = 13 sends decided, retry 0.
func TestNext45ShareCreationTrpcJSONVariant(t *testing.T) {
	next40CreationLab(t, func(body string) bool {
		return strings.Contains(body, `"json":{`) &&
			strings.Contains(body, `"access":"view"`)
	}, "trpc-json-read-only-fields", 13)
}

// Persisted-query variables-only creation: guest 13
// validation + variables 401 = 14 sends decided, retry 0.
// Accept sirf bina query text ke — graphql variant (query
// sahit) validation hi rehta hai is lab me.
func TestNext45ShareCreationGraphQLVariablesVariant(t *testing.T) {
	next40CreationLab(t, func(body string) bool {
		return strings.Contains(body, `"operationName":"CreateShare"`) &&
			strings.Contains(body, `"variables":{`) &&
			!strings.Contains(body, `"query"`)
	}, "graphql-variables-read-only-fields", 14)
}
