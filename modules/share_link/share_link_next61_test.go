package share_link

// NEXT61 lab proofs (seeded httptest only; seeded !=
// payable, confirmed real 0, muse.ai NOT PROBED, raw
// token kabhi nahi): presentation 80 -> 83 (NEXT60 named
// baki header:x-visitor-key + header:x-anonymous-key —
// uncertain redaction inhe NEXT57 se credential manta tha
// par replay pesh hi nahi karta tha, wahi parity gap —
// plus query:guest_key, guestkey uncertain naam NEXT55 se
// hai par query roop pesh nahi hota tha), creation
// pipe-CSV application/csv media-type variant +
// comma-CSV application/x-csv media-type variant
// 44 -> 46. Bina approve write ran 0, auth refusal kabhi
// retry nahi, literal placeholder probe 0.

import (
	"encoding/base64"
	"net/http"
	"strings"
	"testing"

	"shikari/discovery"
)

func TestNext61SharePresentationSet83(t *testing.T) {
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
	for _, want := range []string{"header:x-visitor-key", "header:x-anonymous-key", "query:guest_key"} {
		if !names[want] {
			t.Errorf("NEXT61 presentation %q missing", want)
		}
	}
	if len(tokenPresentations) >= 83 &&
		(tokenPresentations[80].name != "header:x-visitor-key" ||
			tokenPresentations[81].name != "header:x-anonymous-key" ||
			tokenPresentations[82].name != "query:guest_key") {
		t.Errorf("NEXT61 presentations not appended after NEXT60 eighty")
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
	for _, want := range []string{"csv-pipe-app-read-only-fields", "csv-x-read-only-fields"} {
		if !seen[want] {
			t.Errorf("NEXT61 creation variant %q missing", want)
		}
	}
	if len(creationBodyVariants) >= 46 {
		if creationBodyVariants[44].name != "csv-pipe-app-read-only-fields" ||
			creationBodyVariants[45].name != "csv-x-read-only-fields" {
			t.Errorf("NEXT61 creation variants not appended after NEXT60 forty-four")
		}
		if creationBodyVariants[44].contentType != "application/csv" ||
			string(creationBodyVariants[44].body) != "access|permission|visibility|scope\nview|view|link|read\n" {
			t.Errorf("csv-pipe-app variant body/ct=%q %q", creationBodyVariants[44].body, creationBodyVariants[44].contentType)
		}
		if creationBodyVariants[45].contentType != "application/x-csv" ||
			string(creationBodyVariants[45].body) != "access,permission,visibility,scope\nview,view,link,read\n" {
			t.Errorf("csv-x variant body/ct=%q %q", creationBodyVariants[45].body, creationBodyVariants[45].contentType)
		}
	}
}

// X-Visitor-Key-only API write (NEXT60 named baki):
// 1 High, clean same header denied, guest denied; bina
// approve ran 0.
func TestNext61ShareAPIWriteXVisitorKeyVariant(t *testing.T) {
	var writes int
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/share/labcreeptoken" || r.URL.Path == "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		case r.URL.Path == "/api/chats/102" && r.Method == http.MethodPatch:
			writes++
			if r.Header.Get("X-Visitor-Key") == "labcreeptoken" {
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
		t.Fatalf("x-visitor-key candidates=%d high=%d want 1/1 %+v", rep.Candidates, rep.HighConfidence, cands)
	}
	if !strings.Contains(cands[0].Proof, "via header:x-visitor-key presentation") ||
		!strings.Contains(cands[0].Proof, "control:pass") ||
		strings.Contains(cands[0].Proof+cands[0].URL, "labcreeptoken") {
		t.Errorf("x-visitor-key proof leaks token: %s url=%s", cands[0].Proof, cands[0].URL)
	}
}

// X-Anonymous-Key-only replay (NEXT60 named baki):
// 1 High naming header:x-anonymous-key, clean denied
// same presentation, guest denied; read arm write ran 0,
// candidate proof/URL me raw token nahi.
func TestNext61ShareReplayXAnonymousKeyVariant(t *testing.T) {
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/share/labcreeptoken", "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		case "/api/chats":
			if r.Header.Get("X-Anonymous-Key") == "labcreeptoken" {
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
		t.Fatalf("x-anonymous-key candidates=%d high=%d want 1/1 %+v", rep.Candidates, rep.HighConfidence, cands)
	}
	if !strings.Contains(cands[0].Proof, "angle=token-replay-list") ||
		!strings.Contains(cands[0].Proof, "header:x-anonymous-key") ||
		!strings.Contains(cands[0].Proof, "control:pass") ||
		strings.Contains(cands[0].Proof+cands[0].URL, "labcreeptoken") {
		t.Errorf("x-anonymous-key proof leaks token: %s url=%s", cands[0].Proof, cands[0].URL)
	}
}

// guest_key query-only API write (guestkey uncertain
// credential naam NEXT55 se hai, query presentation roop
// baki tha): 1 High, clean same query denied, guest
// denied; bina approve ran 0, proof/URL me raw token
// nahi.
func TestNext61ShareAPIWriteGuestKeyQueryVariant(t *testing.T) {
	var writes int
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/share/labcreeptoken" || r.URL.Path == "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		case r.URL.Path == "/api/chats/102" && r.Method == http.MethodPatch:
			writes++
			if r.URL.Query().Get("guest_key") == "labcreeptoken" {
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
		t.Fatalf("guest_key candidates=%d high=%d want 1/1 %+v", rep.Candidates, rep.HighConfidence, cands)
	}
	if !strings.Contains(cands[0].Proof, "via query:guest_key presentation") ||
		!strings.Contains(cands[0].Proof, "control:pass") ||
		strings.Contains(cands[0].Proof+cands[0].URL, "labcreeptoken") {
		t.Errorf("guest_key proof leaks token: %s url=%s", cands[0].Proof, cands[0].URL)
	}
}

// Pipe-CSV application/csv-only creation (strict-CT row
// pipe body ko text/csv par 415 deta hai, body ek jaisa
// sirf media type alag; csv-semicolon-app wala hi tark):
// guest 44 validation + csv-pipe-app 401 = 45 sends
// decided, retry 0.
func TestNext61ShareCreationCSVPipeAppVariant(t *testing.T) {
	next49CreationLabCT(t, func(body, contentType string) bool {
		return contentType == "application/csv" &&
			body == "access|permission|visibility|scope\nview|view|link|read\n"
	}, "csv-pipe-app-read-only-fields", 45)
}

// Comma-CSV application/x-csv-only creation (strict-CT
// row comma body ko text/csv aur application/csv dono
// par 415 deta hai, sirf x-csv media type kabul):
// guest 45 validation + csv-x 401 = 46 sends decided,
// retry 0.
func TestNext61ShareCreationCSVXVariant(t *testing.T) {
	next49CreationLabCT(t, func(body, contentType string) bool {
		return contentType == "application/x-csv" &&
			body == "access,permission,visibility,scope\nview,view,link,read\n"
	}, "csv-x-read-only-fields", 46)
}
