package share_link

// NEXT48 lab proofs (seeded httptest only; seeded !=
// payable, confirmed real 0, muse.ai NOT PROBED, raw
// token kabhi nahi): presentation 41 -> 44 (NEXT47 named
// baki: cookie:laravel_session replay, header:x-csrf-token
// API-write, query:sid replay — clean token same
// presentation me denied + guest denied, generic naam
// akela proof nahi), creation JSON-RPC batch + YAML variant
// 18 -> 20. Bina approve write ran 0, auth refusal kabhi
// retry nahi, literal placeholder probe 0.

import (
	"encoding/base64"
	"net/http"
	"strings"
	"testing"

	"shikari/discovery"
)

func TestNext48SharePresentationSet44(t *testing.T) {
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
	for _, want := range []string{"cookie:laravel_session", "header:x-csrf-token", "query:sid"} {
		if !names[want] {
			t.Errorf("NEXT48 presentation %q missing", want)
		}
	}
	if tokenPresentations[41].name != "cookie:laravel_session" ||
		tokenPresentations[42].name != "header:x-csrf-token" ||
		tokenPresentations[43].name != "query:sid" {
		t.Errorf("NEXT48 presentations not appended after NEXT47 forty-one")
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
		for _, bad := range []string{`"edit"`, `"admin"`, `"write"`, "access=edit", "<access>edit</access>", "access: edit"} {
			if strings.Contains(body, bad) {
				t.Errorf("creation variant %q asks for %s — least-privilege violated", v.name, bad)
			}
		}
	}
	for _, want := range []string{"jsonrpc-batch-read-only-fields", "yaml-read-only-fields"} {
		if !seen[want] {
			t.Errorf("NEXT48 creation variant %q missing", want)
		}
	}
	if creationBodyVariants[18].name != "jsonrpc-batch-read-only-fields" ||
		creationBodyVariants[19].name != "yaml-read-only-fields" {
		t.Errorf("NEXT48 creation variants not appended after NEXT47 eighteen")
	}
}

// laravel_session-cookie-only replay: 1 High naming
// cookie:laravel_session, clean denied same presentation,
// guest denied. Read arm, write ran 0.
func TestNext48ShareReplayLaravelSessionCookie(t *testing.T) {
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/share/labcreeptoken", "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		case "/api/chats":
			if strings.Contains(r.Header.Get("Cookie"), "laravel_session=labcreeptoken") {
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
		t.Fatalf("laravel_session candidates=%d high=%d want 1/1 %+v", rep.Candidates, rep.HighConfidence, cands)
	}
	if !strings.Contains(cands[0].Proof, "angle=token-replay-list") ||
		!strings.Contains(cands[0].Proof, "cookie:laravel_session") ||
		!strings.Contains(cands[0].Proof, "control:pass") ||
		strings.Contains(cands[0].Proof+cands[0].URL, "labcreeptoken") {
		t.Errorf("laravel_session proof: %s url=%s", cands[0].Proof, cands[0].URL)
	}
}

// X-CSRF-Token-only API write: 1 High, clean same header
// denied, guest denied; bina approve ran 0; proof me raw
// token nahi.
func TestNext48ShareAPIWriteXCSRFTokenVariant(t *testing.T) {
	var writes int
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/share/labcreeptoken" || r.URL.Path == "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		case r.URL.Path == "/api/chats/102" && r.Method == http.MethodPatch:
			writes++
			if r.Header.Get("X-CSRF-Token") == "labcreeptoken" {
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
		t.Fatalf("x-csrf-token candidates=%d high=%d want 1/1 %+v", rep.Candidates, rep.HighConfidence, cands)
	}
	if !strings.Contains(cands[0].Proof, "via header:x-csrf-token presentation") ||
		!strings.Contains(cands[0].Proof, "control:pass") ||
		strings.Contains(cands[0].Proof+cands[0].URL, "labcreeptoken") {
		t.Errorf("x-csrf-token proof leaks token: %s url=%s", cands[0].Proof, cands[0].URL)
	}
}

// ?sid=-only replay: 1 High naming query:sid, clean denied
// same presentation, guest denied; query roop me bhi
// candidate URL/proof me raw token nahi. Read arm, write
// ran 0.
func TestNext48ShareReplaySidQuery(t *testing.T) {
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/share/labcreeptoken", "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		case "/api/chats":
			if r.URL.Query().Get("sid") == "labcreeptoken" {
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
		t.Fatalf("sid query candidates=%d high=%d want 1/1 %+v", rep.Candidates, rep.HighConfidence, cands)
	}
	if !strings.Contains(cands[0].Proof, "angle=token-replay-list") ||
		!strings.Contains(cands[0].Proof, "query:sid") ||
		!strings.Contains(cands[0].Proof, "control:pass") ||
		strings.Contains(cands[0].Proof+cands[0].URL, "labcreeptoken") {
		t.Errorf("sid query proof leaks token: %s url=%s", cands[0].Proof, cands[0].URL)
	}
}

// JSON-RPC-batch-only creation: guest 18 validation +
// batch 401 = 19 sends decided, retry 0. Accept sirf
// [{"jsonrpc":"2.0","method":"createShare","params":{...}}]
// array roop — single-object JSON-RPC validation hi rehta
// hai is lab me.
func TestNext48ShareCreationJSONRPCBatchVariant(t *testing.T) {
	next40CreationLab(t, func(body string) bool {
		return strings.HasPrefix(body, `[{"jsonrpc":"2.0"`) &&
			strings.Contains(body, `"method":"createShare"`) &&
			strings.Contains(body, `"access":"view"`)
	}, "jsonrpc-batch-read-only-fields", 19)
}

// YAML-only creation: guest 19 validation + YAML 401 = 20
// sends decided, retry 0. Accept sirf YAML mapping roop
// (access: view ...) — JSON/form/XML sab validation hi
// rehte hain is lab me.
func TestNext48ShareCreationYAMLVariant(t *testing.T) {
	next40CreationLab(t, func(body string) bool {
		return strings.Contains(body, "access: view") &&
			strings.Contains(body, "scope: read") &&
			!strings.Contains(body, "{")
	}, "yaml-read-only-fields", 20)
}

// JSON-RPC batch creation ka jawab bhi array hota hai:
// [{"jsonrpc":"2.0","result":{"token":"..."},"id":1}] —
// parseCreatedShare top-level array nahi padhta tha, token
// field wala batch jawab extraction miss karta tha (regex
// sirf /share/<token> path pakadta hai). Off-host batch
// link ab bhi reject, error batch se token nahi.
func TestNext48ParseCreatedShareBatchArray(t *testing.T) {
	gu, tok := parseCreatedShare(
		`[{"jsonrpc":"2.0","result":{"token":"labbatchtoken"},"id":1}]`,
		"https://example.test/api/chats/101/share")
	if tok != "labbatchtoken" || gu != "https://example.test/share/labbatchtoken" {
		t.Errorf("batch token parse gu=%q tok=%q", gu, tok)
	}
	gu, tok = parseCreatedShare(
		`[{"jsonrpc":"2.0","result":{"share_url":"/share/labbatchlink"},"id":1}]`,
		"https://example.test/api/chats/101/share")
	if tok != "labbatchlink" || !strings.HasSuffix(gu, "/share/labbatchlink") {
		t.Errorf("batch link parse gu=%q tok=%q", gu, tok)
	}
	gu, tok = parseCreatedShare(
		`[{"jsonrpc":"2.0","result":{"share_url":"https://evil.test/share/labbatchlink"},"id":1}]`,
		"https://example.test/api/chats/101/share")
	if gu != "" || tok != "" {
		t.Errorf("off-host batch link accepted gu=%q tok=%q", gu, tok)
	}
	gu, tok = parseCreatedShare(
		`[{"jsonrpc":"2.0","error":{"code":-32600,"message":"invalid"},"id":1}]`,
		"https://example.test/api/chats/101/share")
	if gu != "" || tok != "" {
		t.Errorf("error batch minted token gu=%q tok=%q", gu, tok)
	}
}
