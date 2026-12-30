package share_link

// NEXT64 lab proofs (seeded httptest only; seeded !=
// payable, confirmed real 0, muse.ai NOT PROBED, raw
// token kabhi nahi): presentation 89 -> 92
// (query:public_link_token + query:shared_link_token
// + query:invite_link_token -- uncertain redaction
// inhe NEXT63 se credential manta tha par replay pesh
// hi nahi karta tha, wahi parity gap), creation comma-CSV
// text/plain media-type variant + TSV text/plain
// media-type variant 50 -> 52. Bina approve write ran
// 0, auth refusal kabhi retry nahi, literal
// placeholder probe 0.

import (
	"encoding/base64"
	"net/http"
	"strings"
	"testing"

	"shikari/discovery"
)

func TestNext64SharePresentationSet92(t *testing.T) {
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
	for _, want := range []string{"query:public_link_token", "query:shared_link_token", "query:invite_link_token"} {
		if !names[want] {
			t.Errorf("NEXT64 presentation %q missing", want)
		}
	}
	if len(tokenPresentations) >= 92 &&
		(tokenPresentations[89].name != "query:public_link_token" ||
			tokenPresentations[90].name != "query:shared_link_token" ||
			tokenPresentations[91].name != "query:invite_link_token") {
		t.Errorf("NEXT64 presentations not appended after NEXT63 eighty-nine")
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
		for _, bad := range []string{`"edit"`, `"admin"`, `"write"`, "access=edit", "access]=edit", "<access>edit</access>", "access: edit", `access = "edit"`, `access:"edit"`, "\nedit,", "\nedit\t", "\nedit;", "\nedit|"} {
			if strings.Contains(body, bad) {
				t.Errorf("creation variant %q asks for %s -- least-privilege violated", v.name, bad)
			}
		}
	}
	for _, want := range []string{"csv-plain-read-only-fields", "tsv-plain-read-only-fields"} {
		if !seen[want] {
			t.Errorf("NEXT64 creation variant %q missing", want)
		}
	}
	if len(creationBodyVariants) >= 52 {
		if creationBodyVariants[50].name != "csv-plain-read-only-fields" ||
			creationBodyVariants[51].name != "tsv-plain-read-only-fields" {
			t.Errorf("NEXT64 creation variants not appended after NEXT63 fifty")
		}
		if creationBodyVariants[50].contentType != "text/plain" ||
			string(creationBodyVariants[50].body) != "access,permission,visibility,scope\nview,view,link,read\n" {
			t.Errorf("csv-plain variant body/ct=%q %q", creationBodyVariants[50].body, creationBodyVariants[50].contentType)
		}
		if creationBodyVariants[51].contentType != "text/plain" ||
			string(creationBodyVariants[51].body) != "access\tpermission\tvisibility\tscope\nview\tview\tlink\tread\n" {
			t.Errorf("tsv-plain variant body/ct=%q %q", creationBodyVariants[51].body, creationBodyVariants[51].contentType)
		}
	}
}

// public_link_token query-only API write (uncertain
// redaction ise NEXT62 se credential manta tha par
// replay pesh nahi karta tha -- parity gap): 1 High,
// clean same query denied, guest denied; bina approve
// ran 0.
func TestNext64ShareAPIWritePublicLinkTokenQueryVariant(t *testing.T) {
	var writes int
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/share/labcreeptoken" || r.URL.Path == "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		case r.URL.Path == "/api/chats/102" && r.Method == http.MethodPatch:
			writes++
			if r.URL.Query().Get("public_link_token") == "labcreeptoken" {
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
		t.Fatalf("public_link_token candidates=%d high=%d want 1/1 %+v", rep.Candidates, rep.HighConfidence, cands)
	}
	if !strings.Contains(cands[0].Proof, "via query:public_link_token presentation") ||
		!strings.Contains(cands[0].Proof, "control:pass") ||
		strings.Contains(cands[0].Proof+cands[0].URL, "labcreeptoken") {
		t.Errorf("public_link_token proof leaks token: %s url=%s", cands[0].Proof, cands[0].URL)
	}
}

// shared_link_token query-only replay (NEXT63
// redaction parity gap): 1 High naming
// query:shared_link_token, clean denied same
// presentation, guest denied; read arm write ran 0,
// candidate proof/URL me raw token nahi.
func TestNext64ShareReplaySharedLinkTokenQueryVariant(t *testing.T) {
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/share/labcreeptoken", "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		case "/api/chats":
			if r.URL.Query().Get("shared_link_token") == "labcreeptoken" {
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
		t.Fatalf("shared_link_token candidates=%d high=%d want 1/1 %+v", rep.Candidates, rep.HighConfidence, cands)
	}
	if !strings.Contains(cands[0].Proof, "angle=token-replay-list") ||
		!strings.Contains(cands[0].Proof, "query:shared_link_token") ||
		!strings.Contains(cands[0].Proof, "control:pass") ||
		strings.Contains(cands[0].Proof+cands[0].URL, "labcreeptoken") {
		t.Errorf("shared_link_token proof leaks token: %s url=%s", cands[0].Proof, cands[0].URL)
	}
}

// invite_link_token query-only API write (NEXT63
// redaction parity gap): 1 High, clean same query
// denied, guest denied; bina approve ran 0, proof/URL
// me raw token nahi.
func TestNext64ShareAPIWriteInviteLinkTokenQueryVariant(t *testing.T) {
	var writes int
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/share/labcreeptoken" || r.URL.Path == "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		case r.URL.Path == "/api/chats/102" && r.Method == http.MethodPatch:
			writes++
			if r.URL.Query().Get("invite_link_token") == "labcreeptoken" {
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
		t.Fatalf("invite_link_token candidates=%d high=%d want 1/1 %+v", rep.Candidates, rep.HighConfidence, cands)
	}
	if !strings.Contains(cands[0].Proof, "via query:invite_link_token presentation") ||
		!strings.Contains(cands[0].Proof, "control:pass") ||
		strings.Contains(cands[0].Proof+cands[0].URL, "labcreeptoken") {
		t.Errorf("invite_link_token proof leaks token: %s url=%s", cands[0].Proof, cands[0].URL)
	}
}

// comma-CSV text/plain-only creation (strict-CT row
// comma-CSV body ko text/csv, application/csv aur
// application/x-csv teeno par 415 deta hai, sirf
// text/plain media type kabul; ini-text wala hi
// tark): guest 50 validation + csv-plain 401 = 51
// sends decided, retry 0.
func TestNext64ShareCreationCSVPlainVariant(t *testing.T) {
	next49CreationLabCT(t, func(body, contentType string) bool {
		return contentType == "text/plain" &&
			body == "access,permission,visibility,scope\nview,view,link,read\n"
	}, "csv-plain-read-only-fields", 51)
}

// TSV text/plain-only creation (strict-CT row TSV
// body ko chaaro TSV media type par 415 deta hai,
// sirf text/plain kabul): guest 51 validation +
// tsv-plain 401 = 52 sends decided, retry 0.
func TestNext64ShareCreationTSVPlainVariant(t *testing.T) {
	next49CreationLabCT(t, func(body, contentType string) bool {
		return contentType == "text/plain" &&
			body == "access\tpermission\tvisibility\tscope\nview\tview\tlink\tread\n"
	}, "tsv-plain-read-only-fields", 52)
}
