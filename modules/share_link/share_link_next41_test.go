package share_link

// NEXT41 lab proofs (seeded httptest only; seeded !=
// payable, confirmed real 0, muse.ai NOT PROBED, raw token
// kabhi nahi): presentation 20 -> 23 generic naam ke bache
// roop (cookie:access_token replay, auth:apikey API-write —
// clean token same presentation me denied + guest denied,
// generic naam akela proof nahi), creation data/params
// wrapper variants 7 -> 9 (NEXT40 named baki). Bina approve
// write ran 0, auth refusal kabhi retry nahi.

import (
	"encoding/base64"
	"net/http"
	"strings"
	"testing"

	"shikari/discovery"
)

func TestNext41SharePresentationSet23GenericForms(t *testing.T) {
	if len(tokenPresentations) != 230 {
		t.Fatalf("token presentations=%d want 230 (NEXT47: 38 -> 41 PHPSESSID/x-token/session) (NEXT42: 23 -> 26)", len(tokenPresentations))
	}
	names := map[string]bool{}
	for _, pres := range tokenPresentations {
		if names[pres.name] {
			t.Errorf("duplicate presentation name %q", pres.name)
		}
		names[pres.name] = true
		u, headers := pres.apply("http://127.0.0.1/api/chats", "labtokenvalue")
		// NEXT42 auth:basic carries base64(token+":") —
		// reversible, so it counts as carrying, and
		// must never reach proof/URL (next42 lab).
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
	for _, want := range []string{"cookie:access_token", "header:x-access-token", "auth:apikey"} {
		if !names[want] {
			t.Errorf("NEXT41 presentation %q missing", want)
		}
	}
	if tokenPresentations[20].name != "cookie:access_token" ||
		tokenPresentations[21].name != "header:x-access-token" ||
		tokenPresentations[22].name != "auth:apikey" {
		t.Errorf("NEXT41 presentations not appended after NEXT40 twenty")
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
		t.Fatalf("creation variants=%d want 144 (NEXT47 jsonrpc+jsonapi) (NEXT42 input wrapper)", len(creationBodyVariants))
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
	for _, want := range []string{"data-json-read-only-fields", "params-json-read-only-fields"} {
		if !seen[want] {
			t.Errorf("NEXT41 creation variant %q missing", want)
		}
	}
	if creationBodyVariants[7].name != "data-json-read-only-fields" ||
		creationBodyVariants[8].name != "params-json-read-only-fields" {
		t.Errorf("NEXT41 creation variants not appended after NEXT40 seven")
	}
}

// Authorization: ApiKey-only API write: 1 High, clean same
// scheme denied, guest denied; bina approve ran 0.
func TestNext41ShareAPIWriteApiKeySchemeVariant(t *testing.T) {
	var writes int
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/share/labcreeptoken" || r.URL.Path == "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		case r.URL.Path == "/api/chats/102" && r.Method == http.MethodPatch:
			writes++
			if r.Header.Get("Authorization") == "ApiKey labcreeptoken" {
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
		t.Fatalf("apikey candidates=%d high=%d want 1/1 %+v", rep.Candidates, rep.HighConfidence, cands)
	}
	if !strings.Contains(cands[0].Proof, "via auth:apikey presentation") ||
		!strings.Contains(cands[0].Proof, "control:pass") ||
		strings.Contains(cands[0].Proof, "labcreeptoken") {
		t.Errorf("apikey proof: %s", cands[0].Proof)
	}
}

// access_token-cookie-only replay: 1 High naming
// cookie:access_token, clean denied same presentation,
// guest denied. Read arm, write ran 0.
func TestNext41ShareReplayAccessTokenCookie(t *testing.T) {
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/share/labcreeptoken", "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		case "/api/chats":
			if strings.Contains(r.Header.Get("Cookie"), "access_token=labcreeptoken") {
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
		t.Fatalf("access_token cookie candidates=%d high=%d want 1/1 %+v", rep.Candidates, rep.HighConfidence, cands)
	}
	if !strings.Contains(cands[0].Proof, "angle=token-replay-list") ||
		!strings.Contains(cands[0].Proof, "cookie:access_token") ||
		!strings.Contains(cands[0].Proof, "control:pass") ||
		strings.Contains(cands[0].Proof+cands[0].URL, "labcreeptoken") {
		t.Errorf("access_token cookie proof: %s url=%s", cands[0].Proof, cands[0].URL)
	}
}

// Data-wrapper-only creation: guest 7 validation + data
// 401 = 8 sends decided, retry 0.
func TestNext41ShareCreationDataWrapperVariant(t *testing.T) {
	next40CreationLab(t, func(body string) bool {
		return strings.Contains(body, `"data":{`) &&
			strings.Contains(body, `"access":"view"`)
	}, "data-json-read-only-fields", 8)
}

// Params-wrapper-only creation: guest 8 validation +
// params 401 = 9 sends decided, retry 0.
func TestNext41ShareCreationParamsWrapperVariant(t *testing.T) {
	next40CreationLab(t, func(body string) bool {
		return strings.Contains(body, `"params":{`) &&
			strings.Contains(body, `"access":"view"`)
	}, "params-json-read-only-fields", 9)
}
