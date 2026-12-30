package share_link

// NEXT60 lab proofs (seeded httptest only; seeded !=
// payable, confirmed real 0, muse.ai NOT PROBED, raw
// token kabhi nahi): presentation 77 -> 80 (NEXT59 named
// baki header:x-guest-secret + header:x-visitor-secret —
// uncertain redaction inhe NEXT58 se credential manta tha
// par replay pesh hi nahi karta tha, wahi parity gap —
// plus header:x-guest-key, x-guest-token header tha key
// roop baki tha), creation pipe-delimited CSV body +
// semicolon-CSV application/csv media-type variant
// 42 -> 44 (NEXT59 named baki pipe-delimited roop).
// Bina approve write ran 0, auth refusal kabhi retry
// nahi, literal placeholder probe 0.

import (
	"encoding/base64"
	"net/http"
	"strings"
	"testing"

	"shikari/discovery"
)

func TestNext60SharePresentationSet80(t *testing.T) {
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
	for _, want := range []string{"header:x-guest-secret", "header:x-visitor-secret", "header:x-guest-key"} {
		if !names[want] {
			t.Errorf("NEXT60 presentation %q missing", want)
		}
	}
	if len(tokenPresentations) >= 80 &&
		(tokenPresentations[77].name != "header:x-guest-secret" ||
			tokenPresentations[78].name != "header:x-visitor-secret" ||
			tokenPresentations[79].name != "header:x-guest-key") {
		t.Errorf("NEXT60 presentations not appended after NEXT59 seventy-seven")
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
				t.Errorf("creation variant %q asks for %s — least-privilege violated", v.name, bad)
			}
		}
	}
	for _, want := range []string{"csv-pipe-read-only-fields", "csv-semicolon-app-read-only-fields"} {
		if !seen[want] {
			t.Errorf("NEXT60 creation variant %q missing", want)
		}
	}
	if len(creationBodyVariants) >= 44 {
		if creationBodyVariants[42].name != "csv-pipe-read-only-fields" ||
			creationBodyVariants[43].name != "csv-semicolon-app-read-only-fields" {
			t.Errorf("NEXT60 creation variants not appended after NEXT59 forty-two")
		}
		if creationBodyVariants[42].contentType != "text/csv" ||
			string(creationBodyVariants[42].body) != "access|permission|visibility|scope\nview|view|link|read\n" {
			t.Errorf("csv-pipe variant body/ct=%q %q", creationBodyVariants[42].body, creationBodyVariants[42].contentType)
		}
		if creationBodyVariants[43].contentType != "application/csv" ||
			string(creationBodyVariants[43].body) != "access;permission;visibility;scope\nview;view;link;read\n" {
			t.Errorf("csv-semicolon-app variant body/ct=%q %q", creationBodyVariants[43].body, creationBodyVariants[43].contentType)
		}
	}
}

// X-Guest-Secret-only API write (NEXT59 named baki):
// 1 High, clean same header denied, guest denied; bina
// approve ran 0.
func TestNext60ShareAPIWriteXGuestSecretVariant(t *testing.T) {
	var writes int
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/share/labcreeptoken" || r.URL.Path == "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		case r.URL.Path == "/api/chats/102" && r.Method == http.MethodPatch:
			writes++
			if r.Header.Get("X-Guest-Secret") == "labcreeptoken" {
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
		t.Fatalf("x-guest-secret candidates=%d high=%d want 1/1 %+v", rep.Candidates, rep.HighConfidence, cands)
	}
	if !strings.Contains(cands[0].Proof, "via header:x-guest-secret presentation") ||
		!strings.Contains(cands[0].Proof, "control:pass") ||
		strings.Contains(cands[0].Proof+cands[0].URL, "labcreeptoken") {
		t.Errorf("x-guest-secret proof leaks token: %s url=%s", cands[0].Proof, cands[0].URL)
	}
}

// X-Visitor-Secret-only replay (NEXT59 named baki):
// 1 High naming header:x-visitor-secret, clean denied
// same presentation, guest denied; read arm write ran 0,
// candidate proof/URL me raw token nahi.
func TestNext60ShareReplayXVisitorSecretVariant(t *testing.T) {
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/share/labcreeptoken", "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		case "/api/chats":
			if r.Header.Get("X-Visitor-Secret") == "labcreeptoken" {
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
		t.Fatalf("x-visitor-secret candidates=%d high=%d want 1/1 %+v", rep.Candidates, rep.HighConfidence, cands)
	}
	if !strings.Contains(cands[0].Proof, "angle=token-replay-list") ||
		!strings.Contains(cands[0].Proof, "header:x-visitor-secret") ||
		!strings.Contains(cands[0].Proof, "control:pass") ||
		strings.Contains(cands[0].Proof+cands[0].URL, "labcreeptoken") {
		t.Errorf("x-visitor-secret proof leaks token: %s url=%s", cands[0].Proof, cands[0].URL)
	}
}

// X-Guest-Key-only API write (x-guest-token/secret header
// the, key roop baki tha): 1 High, clean same header
// denied, guest denied; bina approve ran 0.
func TestNext60ShareAPIWriteXGuestKeyVariant(t *testing.T) {
	var writes int
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/share/labcreeptoken" || r.URL.Path == "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		case r.URL.Path == "/api/chats/102" && r.Method == http.MethodPatch:
			writes++
			if r.Header.Get("X-Guest-Key") == "labcreeptoken" {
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
		t.Fatalf("x-guest-key candidates=%d high=%d want 1/1 %+v", rep.Candidates, rep.HighConfidence, cands)
	}
	if !strings.Contains(cands[0].Proof, "via header:x-guest-key presentation") ||
		!strings.Contains(cands[0].Proof, "control:pass") ||
		strings.Contains(cands[0].Proof+cands[0].URL, "labcreeptoken") {
		t.Errorf("x-guest-key proof leaks token: %s url=%s", cands[0].Proof, cands[0].URL)
	}
}

// Pipe-delimited CSV-only creation (NEXT59 named baki;
// pipe row comma/semicolon-CSV/TSV/JSON sab ko
// validation deta hai): guest 42 validation + csv-pipe
// 401 = 43 sends decided, retry 0.
func TestNext60ShareCreationCSVPipeVariant(t *testing.T) {
	next49CreationLabCT(t, func(body, contentType string) bool {
		return contentType == "text/csv" &&
			body == "access|permission|visibility|scope\nview|view|link|read\n"
	}, "csv-pipe-read-only-fields", 43)
}

// Semicolon-CSV application/csv-only creation (strict-CT
// row semicolon body ko text/csv par 415 deta hai, body
// ek jaisa sirf media type alag; csv-app wala hi tark):
// guest 43 validation + csv-semicolon-app 401 = 44 sends
// decided, retry 0.
func TestNext60ShareCreationCSVSemicolonAppVariant(t *testing.T) {
	next49CreationLabCT(t, func(body, contentType string) bool {
		return contentType == "application/csv" &&
			body == "access;permission;visibility;scope\nview;view;link;read\n"
	}, "csv-semicolon-app-read-only-fields", 44)
}
