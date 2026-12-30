package share_link

// NEXT47 lab proofs (seeded httptest only; seeded !=
// payable, confirmed real 0, muse.ai NOT PROBED, raw
// token kabhi nahi): presentation 38 -> 41 (NEXT46 named
// baki: cookie:PHPSESSID replay, header:x-token API-write,
// query:session replay — clean token same presentation me
// denied + guest denied, generic naam akela proof nahi),
// creation JSON-RPC + JSON:API data-attributes variant
// 16 -> 18. Bina approve write ran 0, auth refusal kabhi
// retry nahi, literal placeholder probe 0.

import (
	"encoding/base64"
	"net/http"
	"strings"
	"testing"

	"shikari/discovery"
)

func TestNext47SharePresentationSet41(t *testing.T) {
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
	for _, want := range []string{"cookie:PHPSESSID", "header:x-token", "query:session"} {
		if !names[want] {
			t.Errorf("NEXT47 presentation %q missing", want)
		}
	}
	if tokenPresentations[38].name != "cookie:PHPSESSID" ||
		tokenPresentations[39].name != "header:x-token" ||
		tokenPresentations[40].name != "query:session" {
		t.Errorf("NEXT47 presentations not appended after NEXT46 thirty-eight")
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
	for _, want := range []string{"jsonrpc-read-only-fields", "jsonapi-data-attributes-read-only-fields"} {
		if !seen[want] {
			t.Errorf("NEXT47 creation variant %q missing", want)
		}
	}
	if creationBodyVariants[16].name != "jsonrpc-read-only-fields" ||
		creationBodyVariants[17].name != "jsonapi-data-attributes-read-only-fields" {
		t.Errorf("NEXT47 creation variants not appended after NEXT46 sixteen")
	}
}

// PHPSESSID-cookie-only replay: 1 High naming
// cookie:PHPSESSID, clean denied same presentation,
// guest denied. Read arm, write ran 0.
func TestNext47ShareReplayPHPSESSIDCookie(t *testing.T) {
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/share/labcreeptoken", "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		case "/api/chats":
			if strings.Contains(r.Header.Get("Cookie"), "PHPSESSID=labcreeptoken") {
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
		t.Fatalf("PHPSESSID candidates=%d high=%d want 1/1 %+v", rep.Candidates, rep.HighConfidence, cands)
	}
	if !strings.Contains(cands[0].Proof, "angle=token-replay-list") ||
		!strings.Contains(cands[0].Proof, "cookie:PHPSESSID") ||
		!strings.Contains(cands[0].Proof, "control:pass") ||
		strings.Contains(cands[0].Proof+cands[0].URL, "labcreeptoken") {
		t.Errorf("PHPSESSID proof: %s url=%s", cands[0].Proof, cands[0].URL)
	}
}

// X-Token-only API write: 1 High, clean same header
// denied, guest denied; bina approve ran 0; proof me raw
// token nahi.
func TestNext47ShareAPIWriteXTokenVariant(t *testing.T) {
	var writes int
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/share/labcreeptoken" || r.URL.Path == "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		case r.URL.Path == "/api/chats/102" && r.Method == http.MethodPatch:
			writes++
			if r.Header.Get("X-Token") == "labcreeptoken" {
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
		t.Fatalf("x-token candidates=%d high=%d want 1/1 %+v", rep.Candidates, rep.HighConfidence, cands)
	}
	if !strings.Contains(cands[0].Proof, "via header:x-token presentation") ||
		!strings.Contains(cands[0].Proof, "control:pass") ||
		strings.Contains(cands[0].Proof+cands[0].URL, "labcreeptoken") {
		t.Errorf("x-token proof leaks token: %s url=%s", cands[0].Proof, cands[0].URL)
	}
}

// ?session=-only replay: 1 High naming query:session,
// clean denied same presentation, guest denied; query
// roop me bhi candidate URL/proof me raw token nahi.
// Read arm, write ran 0.
func TestNext47ShareReplaySessionQuery(t *testing.T) {
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/share/labcreeptoken", "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		case "/api/chats":
			if r.URL.Query().Get("session") == "labcreeptoken" {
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
		t.Fatalf("session query candidates=%d high=%d want 1/1 %+v", rep.Candidates, rep.HighConfidence, cands)
	}
	if !strings.Contains(cands[0].Proof, "angle=token-replay-list") ||
		!strings.Contains(cands[0].Proof, "query:session") ||
		!strings.Contains(cands[0].Proof, "control:pass") ||
		strings.Contains(cands[0].Proof+cands[0].URL, "labcreeptoken") {
		t.Errorf("session query proof leaks token: %s url=%s", cands[0].Proof, cands[0].URL)
	}
}

// JSON-RPC-only creation: guest 16 validation + JSON-RPC
// 401 = 17 sends decided, retry 0. Accept sirf
// {"jsonrpc":"2.0","method":"createShare","params":{...}}
// roop — plain params wrapper validation hi rehta hai.
func TestNext47ShareCreationJSONRPCVariant(t *testing.T) {
	next40CreationLab(t, func(body string) bool {
		return strings.Contains(body, `"jsonrpc":"2.0"`) &&
			strings.Contains(body, `"method":"createShare"`) &&
			strings.Contains(body, `"access":"view"`)
	}, "jsonrpc-read-only-fields", 17)
}

// JSON:API data-attributes-only creation: guest 17
// validation + JSON:API 401 = 18 sends decided, retry 0.
// Accept sirf {"data":{"type":"shares","attributes":
// {...}}} roop — flat data / top attributes validation
// hi rehte hain is lab me.
func TestNext47ShareCreationJSONAPIDataAttributesVariant(t *testing.T) {
	next40CreationLab(t, func(body string) bool {
		return strings.Contains(body, `"data":{"type":"shares","attributes":{`) &&
			strings.Contains(body, `"access":"view"`)
	}, "jsonapi-data-attributes-read-only-fields", 18)
}
