package share_link

// NEXT62 lab proofs (seeded httptest only; seeded !=
// payable, confirmed real 0, muse.ai NOT PROBED, raw
// token kabhi nahi): presentation 83 -> 86 (NEXT61 named
// baki query:visitor_key + query:anonymous_key --
// uncertain redaction inhe NEXT55 se credential manta tha
// par replay pesh hi nahi karta tha, wahi parity gap --
// plus query:link_key, linkkey uncertain naam NEXT54 se
// hai par query roop pesh nahi hota tha; header
// x-link-key pehle se tha), creation semicolon-CSV
// application/x-csv media-type variant + pipe-CSV
// application/x-csv media-type variant 46 -> 48. Bina
// approve write ran 0, auth refusal kabhi retry nahi,
// literal placeholder probe 0.

import (
	"encoding/base64"
	"net/http"
	"strings"
	"testing"

	"shikari/discovery"
)

func TestNext62SharePresentationSet86(t *testing.T) {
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
	for _, want := range []string{"query:visitor_key", "query:anonymous_key", "query:link_key"} {
		if !names[want] {
			t.Errorf("NEXT62 presentation %q missing", want)
		}
	}
	if len(tokenPresentations) >= 86 &&
		(tokenPresentations[83].name != "query:visitor_key" ||
			tokenPresentations[84].name != "query:anonymous_key" ||
			tokenPresentations[85].name != "query:link_key") {
		t.Errorf("NEXT62 presentations not appended after NEXT61 eighty-three")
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
	for _, want := range []string{"csv-semicolon-x-read-only-fields", "csv-pipe-x-read-only-fields"} {
		if !seen[want] {
			t.Errorf("NEXT62 creation variant %q missing", want)
		}
	}
	if len(creationBodyVariants) >= 48 {
		if creationBodyVariants[46].name != "csv-semicolon-x-read-only-fields" ||
			creationBodyVariants[47].name != "csv-pipe-x-read-only-fields" {
			t.Errorf("NEXT62 creation variants not appended after NEXT61 forty-six")
		}
		if creationBodyVariants[46].contentType != "application/x-csv" ||
			string(creationBodyVariants[46].body) != "access;permission;visibility;scope\nview;view;link;read\n" {
			t.Errorf("csv-semicolon-x variant body/ct=%q %q", creationBodyVariants[46].body, creationBodyVariants[46].contentType)
		}
		if creationBodyVariants[47].contentType != "application/x-csv" ||
			string(creationBodyVariants[47].body) != "access|permission|visibility|scope\nview|view|link|read\n" {
			t.Errorf("csv-pipe-x variant body/ct=%q %q", creationBodyVariants[47].body, creationBodyVariants[47].contentType)
		}
	}
}

// visitor_key query-only API write (NEXT61 named baki;
// visitorkey uncertain credential naam NEXT55 se hai,
// query presentation roop baki tha): 1 High, clean same
// query denied, guest denied; bina approve ran 0.
func TestNext62ShareAPIWriteVisitorKeyQueryVariant(t *testing.T) {
	var writes int
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/share/labcreeptoken" || r.URL.Path == "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		case r.URL.Path == "/api/chats/102" && r.Method == http.MethodPatch:
			writes++
			if r.URL.Query().Get("visitor_key") == "labcreeptoken" {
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
		t.Fatalf("visitor_key candidates=%d high=%d want 1/1 %+v", rep.Candidates, rep.HighConfidence, cands)
	}
	if !strings.Contains(cands[0].Proof, "via query:visitor_key presentation") ||
		!strings.Contains(cands[0].Proof, "control:pass") ||
		strings.Contains(cands[0].Proof+cands[0].URL, "labcreeptoken") {
		t.Errorf("visitor_key proof leaks token: %s url=%s", cands[0].Proof, cands[0].URL)
	}
}

// anonymous_key query-only replay (NEXT61 named baki;
// anonymouskey uncertain naam NEXT55 se hai): 1 High
// naming query:anonymous_key, clean denied same
// presentation, guest denied; read arm write ran 0,
// candidate proof/URL me raw token nahi.
func TestNext62ShareReplayAnonymousKeyQueryVariant(t *testing.T) {
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/share/labcreeptoken", "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		case "/api/chats":
			if r.URL.Query().Get("anonymous_key") == "labcreeptoken" {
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
		t.Fatalf("anonymous_key candidates=%d high=%d want 1/1 %+v", rep.Candidates, rep.HighConfidence, cands)
	}
	if !strings.Contains(cands[0].Proof, "angle=token-replay-list") ||
		!strings.Contains(cands[0].Proof, "query:anonymous_key") ||
		!strings.Contains(cands[0].Proof, "control:pass") ||
		strings.Contains(cands[0].Proof+cands[0].URL, "labcreeptoken") {
		t.Errorf("anonymous_key proof leaks token: %s url=%s", cands[0].Proof, cands[0].URL)
	}
}

// link_key query-only API write (linkkey uncertain
// credential naam NEXT54 se hai, header x-link-key
// pehle se tha par query roop baki tha): 1 High, clean
// same query denied, guest denied; bina approve ran 0,
// proof/URL me raw token nahi.
func TestNext62ShareAPIWriteLinkKeyQueryVariant(t *testing.T) {
	var writes int
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/share/labcreeptoken" || r.URL.Path == "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		case r.URL.Path == "/api/chats/102" && r.Method == http.MethodPatch:
			writes++
			if r.URL.Query().Get("link_key") == "labcreeptoken" {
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
		t.Fatalf("link_key candidates=%d high=%d want 1/1 %+v", rep.Candidates, rep.HighConfidence, cands)
	}
	if !strings.Contains(cands[0].Proof, "via query:link_key presentation") ||
		!strings.Contains(cands[0].Proof, "control:pass") ||
		strings.Contains(cands[0].Proof+cands[0].URL, "labcreeptoken") {
		t.Errorf("link_key proof leaks token: %s url=%s", cands[0].Proof, cands[0].URL)
	}
}

// Semicolon-CSV application/x-csv-only creation
// (strict-CT row semicolon body ko text/csv aur
// application/csv dono par 415 deta hai, sirf x-csv
// media type kabul; csv-x wala hi tark): guest 46
// validation + csv-semicolon-x 401 = 47 sends decided,
// retry 0.
func TestNext62ShareCreationCSVSemicolonXVariant(t *testing.T) {
	next49CreationLabCT(t, func(body, contentType string) bool {
		return contentType == "application/x-csv" &&
			body == "access;permission;visibility;scope\nview;view;link;read\n"
	}, "csv-semicolon-x-read-only-fields", 47)
}

// Pipe-CSV application/x-csv-only creation (strict-CT
// row pipe body ko text/csv aur application/csv dono
// par 415 deta hai, sirf x-csv kabul): guest 47
// validation + csv-pipe-x 401 = 48 sends decided,
// retry 0.
func TestNext62ShareCreationCSVPipeXVariant(t *testing.T) {
	next49CreationLabCT(t, func(body, contentType string) bool {
		return contentType == "application/x-csv" &&
			body == "access|permission|visibility|scope\nview|view|link|read\n"
	}, "csv-pipe-x-read-only-fields", 48)
}
