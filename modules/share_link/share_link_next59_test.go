package share_link

// NEXT59 lab proofs (seeded httptest only; seeded !=
// payable, confirmed real 0, muse.ai NOT PROBED, raw
// token kabhi nahi): presentation 74 -> 77 (NEXT58 named
// baki header:x-link-secret + query:anonymous_secret,
// plus header:x-anonymous-secret — uncertain redaction
// x-link-secret/anonymous_secret ko credential manta tha
// par replay pesh hi nahi karta tha, wahi parity gap;
// x-anonymous-token/key header the, secret roop baki
// tha), creation TSV application/tsv media-type +
// semicolon-CSV body variant 40 -> 42 (NEXT58 named
// baki). Bina approve write ran 0, auth refusal kabhi
// retry nahi, literal placeholder probe 0.

import (
	"encoding/base64"
	"net/http"
	"strings"
	"testing"

	"shikari/discovery"
)

func TestNext59SharePresentationSet77(t *testing.T) {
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
	for _, want := range []string{"header:x-link-secret", "query:anonymous_secret", "header:x-anonymous-secret"} {
		if !names[want] {
			t.Errorf("NEXT59 presentation %q missing", want)
		}
	}
	if len(tokenPresentations) >= 77 &&
		(tokenPresentations[74].name != "header:x-link-secret" ||
			tokenPresentations[75].name != "query:anonymous_secret" ||
			tokenPresentations[76].name != "header:x-anonymous-secret") {
		t.Errorf("NEXT59 presentations not appended after NEXT58 seventy-four")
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
		for _, bad := range []string{`"edit"`, `"admin"`, `"write"`, "access=edit", "access]=edit", "<access>edit</access>", "access: edit", `access = "edit"`, `access:"edit"`, "\nedit,", "\nedit\t", "\nedit;"} {
			if strings.Contains(body, bad) {
				t.Errorf("creation variant %q asks for %s — least-privilege violated", v.name, bad)
			}
		}
	}
	for _, want := range []string{"tsv-app-read-only-fields", "csv-semicolon-read-only-fields"} {
		if !seen[want] {
			t.Errorf("NEXT59 creation variant %q missing", want)
		}
	}
	if len(creationBodyVariants) >= 42 {
		if creationBodyVariants[40].name != "tsv-app-read-only-fields" ||
			creationBodyVariants[41].name != "csv-semicolon-read-only-fields" {
			t.Errorf("NEXT59 creation variants not appended after NEXT58 forty")
		}
		if creationBodyVariants[40].contentType != "application/tsv" ||
			string(creationBodyVariants[40].body) != "access\tpermission\tvisibility\tscope\nview\tview\tlink\tread\n" {
			t.Errorf("tsv-app variant body/ct=%q %q", creationBodyVariants[40].body, creationBodyVariants[40].contentType)
		}
		if creationBodyVariants[41].contentType != "text/csv" ||
			string(creationBodyVariants[41].body) != "access;permission;visibility;scope\nview;view;link;read\n" {
			t.Errorf("csv-semicolon variant body/ct=%q %q", creationBodyVariants[41].body, creationBodyVariants[41].contentType)
		}
	}
}

// X-Link-Secret-only API write (NEXT58 named baki):
// 1 High, clean same header denied, guest denied; bina
// approve ran 0.
func TestNext59ShareAPIWriteXLinkSecretVariant(t *testing.T) {
	var writes int
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/share/labcreeptoken" || r.URL.Path == "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		case r.URL.Path == "/api/chats/102" && r.Method == http.MethodPatch:
			writes++
			if r.Header.Get("X-Link-Secret") == "labcreeptoken" {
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
		t.Fatalf("x-link-secret candidates=%d high=%d want 1/1 %+v", rep.Candidates, rep.HighConfidence, cands)
	}
	if !strings.Contains(cands[0].Proof, "via header:x-link-secret presentation") ||
		!strings.Contains(cands[0].Proof, "control:pass") ||
		strings.Contains(cands[0].Proof+cands[0].URL, "labcreeptoken") {
		t.Errorf("x-link-secret proof leaks token: %s url=%s", cands[0].Proof, cands[0].URL)
	}
}

// anonymous_secret query-only replay (NEXT58 named baki):
// 1 High naming query:anonymous_secret, clean denied same
// presentation, guest denied; query roop me bhi
// candidate URL/proof me raw token nahi.
func TestNext59ShareReplayAnonymousSecretQuery(t *testing.T) {
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/share/labcreeptoken", "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		case "/api/chats":
			if r.URL.Query().Get("anonymous_secret") == "labcreeptoken" {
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
		t.Fatalf("anonymous_secret query candidates=%d high=%d want 1/1 %+v", rep.Candidates, rep.HighConfidence, cands)
	}
	if !strings.Contains(cands[0].Proof, "angle=token-replay-list") ||
		!strings.Contains(cands[0].Proof, "query:anonymous_secret") ||
		!strings.Contains(cands[0].Proof, "control:pass") ||
		strings.Contains(cands[0].Proof+cands[0].URL, "labcreeptoken") {
		t.Errorf("anonymous_secret query proof leaks token: %s url=%s", cands[0].Proof, cands[0].URL)
	}
}

// X-Anonymous-Secret-only API write (x-anonymous-token/
// key header the, secret roop baki tha): 1 High, clean
// same header denied, guest denied; bina approve ran 0.
func TestNext59ShareAPIWriteXAnonymousSecretVariant(t *testing.T) {
	var writes int
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/share/labcreeptoken" || r.URL.Path == "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		case r.URL.Path == "/api/chats/102" && r.Method == http.MethodPatch:
			writes++
			if r.Header.Get("X-Anonymous-Secret") == "labcreeptoken" {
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
		t.Fatalf("x-anonymous-secret candidates=%d high=%d want 1/1 %+v", rep.Candidates, rep.HighConfidence, cands)
	}
	if !strings.Contains(cands[0].Proof, "via header:x-anonymous-secret presentation") ||
		!strings.Contains(cands[0].Proof, "control:pass") ||
		strings.Contains(cands[0].Proof+cands[0].URL, "labcreeptoken") {
		t.Errorf("x-anonymous-secret proof leaks token: %s url=%s", cands[0].Proof, cands[0].URL)
	}
}

// TSV application/tsv-only creation (NEXT58 named baki;
// strict-CT row text/tab-separated-values ko 415 deta
// hai, body ek jaisa sirf media type alag): guest 40
// validation + tsv-app 401 = 41 sends decided, retry 0.
func TestNext59ShareCreationTSVAppVariant(t *testing.T) {
	next49CreationLabCT(t, func(body, contentType string) bool {
		return contentType == "application/tsv" &&
			body == "access\tpermission\tvisibility\tscope\nview\tview\tlink\tread\n"
	}, "tsv-app-read-only-fields", 41)
}

// Semicolon-CSV-only creation (NEXT58 named baki;
// European-Excel delimiter row comma-CSV/TSV/JSON sab ko
// validation deta hai): guest 41 validation +
// csv-semicolon 401 = 42 sends decided, retry 0.
func TestNext59ShareCreationCSVSemicolonVariant(t *testing.T) {
	next49CreationLabCT(t, func(body, contentType string) bool {
		return contentType == "text/csv" &&
			body == "access;permission;visibility;scope\nview;view;link;read\n"
	}, "csv-semicolon-read-only-fields", 42)
}
