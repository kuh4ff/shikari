package share_link

// NEXT63 lab proofs (seeded httptest only; seeded !=
// payable, confirmed real 0, muse.ai NOT PROBED, raw
// token kabhi nahi): presentation 86 -> 89
// (query:public_access_token + query:shared_access_token
// + query:invite_access_token -- uncertain redaction
// inhe NEXT62 se credential manta tha par replay pesh
// hi nahi karta tha, wahi parity gap), creation TSV
// text/tsv media-type variant + TSV application/x-tsv
// media-type variant 48 -> 50. Bina approve write ran
// 0, auth refusal kabhi retry nahi, literal
// placeholder probe 0.

import (
	"encoding/base64"
	"net/http"
	"strings"
	"testing"

	"shikari/discovery"
)

func TestNext63SharePresentationSet89(t *testing.T) {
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
	for _, want := range []string{"query:public_access_token", "query:shared_access_token", "query:invite_access_token"} {
		if !names[want] {
			t.Errorf("NEXT63 presentation %q missing", want)
		}
	}
	if len(tokenPresentations) >= 89 &&
		(tokenPresentations[86].name != "query:public_access_token" ||
			tokenPresentations[87].name != "query:shared_access_token" ||
			tokenPresentations[88].name != "query:invite_access_token") {
		t.Errorf("NEXT63 presentations not appended after NEXT62 eighty-six")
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
	for _, want := range []string{"tsv-text-read-only-fields", "tsv-x-read-only-fields"} {
		if !seen[want] {
			t.Errorf("NEXT63 creation variant %q missing", want)
		}
	}
	if len(creationBodyVariants) >= 50 {
		if creationBodyVariants[48].name != "tsv-text-read-only-fields" ||
			creationBodyVariants[49].name != "tsv-x-read-only-fields" {
			t.Errorf("NEXT63 creation variants not appended after NEXT62 forty-eight")
		}
		if creationBodyVariants[48].contentType != "text/tsv" ||
			string(creationBodyVariants[48].body) != "access\tpermission\tvisibility\tscope\nview\tview\tlink\tread\n" {
			t.Errorf("tsv-text variant body/ct=%q %q", creationBodyVariants[48].body, creationBodyVariants[48].contentType)
		}
		if creationBodyVariants[49].contentType != "application/x-tsv" ||
			string(creationBodyVariants[49].body) != "access\tpermission\tvisibility\tscope\nview\tview\tlink\tread\n" {
			t.Errorf("tsv-x variant body/ct=%q %q", creationBodyVariants[49].body, creationBodyVariants[49].contentType)
		}
	}
}

// public_access_token query-only API write (uncertain
// redaction ise NEXT62 se credential manta tha par
// replay pesh nahi karta tha -- parity gap): 1 High,
// clean same query denied, guest denied; bina approve
// ran 0.
func TestNext63ShareAPIWritePublicAccessTokenQueryVariant(t *testing.T) {
	var writes int
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/share/labcreeptoken" || r.URL.Path == "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		case r.URL.Path == "/api/chats/102" && r.Method == http.MethodPatch:
			writes++
			if r.URL.Query().Get("public_access_token") == "labcreeptoken" {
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
		t.Fatalf("public_access_token candidates=%d high=%d want 1/1 %+v", rep.Candidates, rep.HighConfidence, cands)
	}
	if !strings.Contains(cands[0].Proof, "via query:public_access_token presentation") ||
		!strings.Contains(cands[0].Proof, "control:pass") ||
		strings.Contains(cands[0].Proof+cands[0].URL, "labcreeptoken") {
		t.Errorf("public_access_token proof leaks token: %s url=%s", cands[0].Proof, cands[0].URL)
	}
}

// shared_access_token query-only replay (NEXT62
// redaction parity gap): 1 High naming
// query:shared_access_token, clean denied same
// presentation, guest denied; read arm write ran 0,
// candidate proof/URL me raw token nahi.
func TestNext63ShareReplaySharedAccessTokenQueryVariant(t *testing.T) {
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/share/labcreeptoken", "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		case "/api/chats":
			if r.URL.Query().Get("shared_access_token") == "labcreeptoken" {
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
		t.Fatalf("shared_access_token candidates=%d high=%d want 1/1 %+v", rep.Candidates, rep.HighConfidence, cands)
	}
	if !strings.Contains(cands[0].Proof, "angle=token-replay-list") ||
		!strings.Contains(cands[0].Proof, "query:shared_access_token") ||
		!strings.Contains(cands[0].Proof, "control:pass") ||
		strings.Contains(cands[0].Proof+cands[0].URL, "labcreeptoken") {
		t.Errorf("shared_access_token proof leaks token: %s url=%s", cands[0].Proof, cands[0].URL)
	}
}

// invite_access_token query-only API write (NEXT62
// redaction parity gap): 1 High, clean same query
// denied, guest denied; bina approve ran 0, proof/URL
// me raw token nahi.
func TestNext63ShareAPIWriteInviteAccessTokenQueryVariant(t *testing.T) {
	var writes int
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/share/labcreeptoken" || r.URL.Path == "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		case r.URL.Path == "/api/chats/102" && r.Method == http.MethodPatch:
			writes++
			if r.URL.Query().Get("invite_access_token") == "labcreeptoken" {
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
		t.Fatalf("invite_access_token candidates=%d high=%d want 1/1 %+v", rep.Candidates, rep.HighConfidence, cands)
	}
	if !strings.Contains(cands[0].Proof, "via query:invite_access_token presentation") ||
		!strings.Contains(cands[0].Proof, "control:pass") ||
		strings.Contains(cands[0].Proof+cands[0].URL, "labcreeptoken") {
		t.Errorf("invite_access_token proof leaks token: %s url=%s", cands[0].Proof, cands[0].URL)
	}
}

// TSV text/tsv-only creation (strict-CT row TSV body
// ko text/tab-separated-values aur application/tsv
// dono par 415 deta hai, sirf text/tsv media type
// kabul; csv media-type wala hi tark): guest 48
// validation + tsv-text 401 = 49 sends decided,
// retry 0.
func TestNext63ShareCreationTSVTextVariant(t *testing.T) {
	next49CreationLabCT(t, func(body, contentType string) bool {
		return contentType == "text/tsv" &&
			body == "access\tpermission\tvisibility\tscope\nview\tview\tlink\tread\n"
	}, "tsv-text-read-only-fields", 49)
}

// TSV application/x-tsv-only creation (strict-CT row
// TSV body ko text/tab-separated-values,
// application/tsv aur text/tsv teeno par 415 deta
// hai, sirf x-tsv kabul): guest 49 validation +
// tsv-x 401 = 50 sends decided, retry 0.
func TestNext63ShareCreationTSVXVariant(t *testing.T) {
	next49CreationLabCT(t, func(body, contentType string) bool {
		return contentType == "application/x-tsv" &&
			body == "access\tpermission\tvisibility\tscope\nview\tview\tlink\tread\n"
	}, "tsv-x-read-only-fields", 50)
}
