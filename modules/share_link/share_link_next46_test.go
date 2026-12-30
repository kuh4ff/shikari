package share_link

// NEXT46 lab proofs (seeded httptest only; seeded !=
// payable, confirmed real 0, muse.ai NOT PROBED, raw
// token kabhi nahi): presentation 35 -> 38 framework naam
// (NEXT45 named baki: cookie:JSESSIONID replay,
// header:x-share-key API-write, query:auth replay — clean
// token same presentation me denied + guest denied,
// generic naam akela proof nahi), creation tRPC batch
// {"0":{"json":{...}}} + SOAP envelope variant 14 -> 16.
// Bina approve write ran 0, auth refusal kabhi retry nahi.

import (
	"encoding/base64"
	"net/http"
	"strings"
	"testing"

	"shikari/discovery"
)

func TestNext46SharePresentationSet38FrameworkNames(t *testing.T) {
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
	for _, want := range []string{"cookie:JSESSIONID", "header:x-share-key", "query:auth"} {
		if !names[want] {
			t.Errorf("NEXT46 presentation %q missing", want)
		}
	}
	if tokenPresentations[35].name != "cookie:JSESSIONID" ||
		tokenPresentations[36].name != "header:x-share-key" ||
		tokenPresentations[37].name != "query:auth" {
		t.Errorf("NEXT46 presentations not appended after NEXT45 thirty-five")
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
	for _, want := range []string{"trpc-batch-read-only-fields", "soap-envelope-read-only-fields"} {
		if !seen[want] {
			t.Errorf("NEXT46 creation variant %q missing", want)
		}
	}
	if creationBodyVariants[14].name != "trpc-batch-read-only-fields" ||
		creationBodyVariants[15].name != "soap-envelope-read-only-fields" {
		t.Errorf("NEXT46 creation variants not appended after NEXT45 fourteen")
	}
}

// JSESSIONID-cookie-only replay: 1 High naming
// cookie:JSESSIONID, clean denied same presentation,
// guest denied. Read arm, write ran 0.
func TestNext46ShareReplayJSessionIDCookie(t *testing.T) {
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/share/labcreeptoken", "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		case "/api/chats":
			if strings.Contains(r.Header.Get("Cookie"), "JSESSIONID=labcreeptoken") {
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
		t.Fatalf("JSESSIONID candidates=%d high=%d want 1/1 %+v", rep.Candidates, rep.HighConfidence, cands)
	}
	if !strings.Contains(cands[0].Proof, "angle=token-replay-list") ||
		!strings.Contains(cands[0].Proof, "cookie:JSESSIONID") ||
		!strings.Contains(cands[0].Proof, "control:pass") ||
		strings.Contains(cands[0].Proof+cands[0].URL, "labcreeptoken") {
		t.Errorf("JSESSIONID proof: %s url=%s", cands[0].Proof, cands[0].URL)
	}
}

// X-Share-Key-only API write: 1 High, clean same header
// denied, guest denied; bina approve ran 0; proof me raw
// token nahi.
func TestNext46ShareAPIWriteXShareKeyVariant(t *testing.T) {
	var writes int
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/share/labcreeptoken" || r.URL.Path == "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		case r.URL.Path == "/api/chats/102" && r.Method == http.MethodPatch:
			writes++
			if r.Header.Get("X-Share-Key") == "labcreeptoken" {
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
		t.Fatalf("x-share-key candidates=%d high=%d want 1/1 %+v", rep.Candidates, rep.HighConfidence, cands)
	}
	if !strings.Contains(cands[0].Proof, "via header:x-share-key presentation") ||
		!strings.Contains(cands[0].Proof, "control:pass") ||
		strings.Contains(cands[0].Proof+cands[0].URL, "labcreeptoken") {
		t.Errorf("x-share-key proof leaks token: %s url=%s", cands[0].Proof, cands[0].URL)
	}
}

// ?auth=-only replay: 1 High naming query:auth, clean
// denied same presentation, guest denied; query roop me
// bhi candidate URL/proof me raw token nahi. Read arm,
// write ran 0.
func TestNext46ShareReplayAuthQuery(t *testing.T) {
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/share/labcreeptoken", "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		case "/api/chats":
			if r.URL.Query().Get("auth") == "labcreeptoken" {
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
		t.Fatalf("auth query candidates=%d high=%d want 1/1 %+v", rep.Candidates, rep.HighConfidence, cands)
	}
	if !strings.Contains(cands[0].Proof, "angle=token-replay-list") ||
		!strings.Contains(cands[0].Proof, "query:auth") ||
		!strings.Contains(cands[0].Proof, "control:pass") ||
		strings.Contains(cands[0].Proof+cands[0].URL, "labcreeptoken") {
		t.Errorf("auth query proof leaks token: %s url=%s", cands[0].Proof, cands[0].URL)
	}
}

// tRPC-batch-only creation: guest 14 validation +
// batch 401 = 15 sends decided, retry 0. Accept sirf
// {"0":{"json":{...}}} roop — plain tRPC json envelope
// validation hi rehta hai is lab me.
func TestNext46ShareCreationTrpcBatchVariant(t *testing.T) {
	next40CreationLab(t, func(body string) bool {
		return strings.Contains(body, `"0":{"json":{`) &&
			strings.Contains(body, `"access":"view"`)
	}, "trpc-batch-read-only-fields", 15)
}

// SOAP-envelope-only creation: guest 15 validation +
// SOAP 401 = 16 sends decided, retry 0. Accept sirf
// Envelope roop — plain XML variant validation hi
// rehta hai is lab me.
func TestNext46ShareCreationSOAPEnvelopeVariant(t *testing.T) {
	next40CreationLab(t, func(body string) bool {
		return strings.Contains(body, "Envelope") &&
			strings.Contains(body, "<access>view</access>")
	}, "soap-envelope-read-only-fields", 16)
}
