package share_link

// NEXT58 lab proofs (seeded httptest only; seeded !=
// payable, confirmed real 0, muse.ai NOT PROBED, raw
// token kabhi nahi): presentation 71 -> 74 (NEXT57 named
// baki header:x-share-secret + query:guest_secret, plus
// query:visitor_secret — uncertain redaction inhe NEXT57
// se credential manta hai par replay pesh hi nahi karta
// tha, wahi parity gap), creation CSV application/csv
// media-type + TSV body variant 38 -> 40 (NEXT57 named
// baki). Bina approve write ran 0, auth refusal kabhi
// retry nahi, literal placeholder probe 0.

import (
	"encoding/base64"
	"net/http"
	"strings"
	"testing"

	"shikari/discovery"
)

func TestNext58SharePresentationSet74(t *testing.T) {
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
	for _, want := range []string{"header:x-share-secret", "query:guest_secret", "query:visitor_secret"} {
		if !names[want] {
			t.Errorf("NEXT58 presentation %q missing", want)
		}
	}
	if len(tokenPresentations) >= 74 &&
		(tokenPresentations[71].name != "header:x-share-secret" ||
			tokenPresentations[72].name != "query:guest_secret" ||
			tokenPresentations[73].name != "query:visitor_secret") {
		t.Errorf("NEXT58 presentations not appended after NEXT57 seventy-one")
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
		for _, bad := range []string{`"edit"`, `"admin"`, `"write"`, "access=edit", "access]=edit", "<access>edit</access>", "access: edit", `access = "edit"`, `access:"edit"`, "\nedit,", "\nedit\t"} {
			if strings.Contains(body, bad) {
				t.Errorf("creation variant %q asks for %s — least-privilege violated", v.name, bad)
			}
		}
	}
	for _, want := range []string{"csv-app-read-only-fields", "tsv-read-only-fields"} {
		if !seen[want] {
			t.Errorf("NEXT58 creation variant %q missing", want)
		}
	}
	if len(creationBodyVariants) >= 40 {
		if creationBodyVariants[38].name != "csv-app-read-only-fields" ||
			creationBodyVariants[39].name != "tsv-read-only-fields" {
			t.Errorf("NEXT58 creation variants not appended after NEXT57 thirty-eight")
		}
		if creationBodyVariants[38].contentType != "application/csv" ||
			string(creationBodyVariants[38].body) != "access,permission,visibility,scope\nview,view,link,read\n" {
			t.Errorf("csv-app variant body/ct=%q %q", creationBodyVariants[38].body, creationBodyVariants[38].contentType)
		}
		if creationBodyVariants[39].contentType != "text/tab-separated-values" ||
			string(creationBodyVariants[39].body) != "access\tpermission\tvisibility\tscope\nview\tview\tlink\tread\n" {
			t.Errorf("tsv variant body/ct=%q %q", creationBodyVariants[39].body, creationBodyVariants[39].contentType)
		}
	}
}

// X-Share-Secret-only API write (NEXT57 named baki):
// 1 High, clean same header denied, guest denied; bina
// approve ran 0.
func TestNext58ShareAPIWriteXShareSecretVariant(t *testing.T) {
	var writes int
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/share/labcreeptoken" || r.URL.Path == "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		case r.URL.Path == "/api/chats/102" && r.Method == http.MethodPatch:
			writes++
			if r.Header.Get("X-Share-Secret") == "labcreeptoken" {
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
		t.Fatalf("x-share-secret candidates=%d high=%d want 1/1 %+v", rep.Candidates, rep.HighConfidence, cands)
	}
	if !strings.Contains(cands[0].Proof, "via header:x-share-secret presentation") ||
		!strings.Contains(cands[0].Proof, "control:pass") ||
		strings.Contains(cands[0].Proof+cands[0].URL, "labcreeptoken") {
		t.Errorf("x-share-secret proof leaks token: %s url=%s", cands[0].Proof, cands[0].URL)
	}
}

// guest_secret query-only replay (NEXT57 named baki):
// 1 High naming query:guest_secret, clean denied same
// presentation, guest denied; query roop me bhi
// candidate URL/proof me raw token nahi.
func TestNext58ShareReplayGuestSecretQuery(t *testing.T) {
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/share/labcreeptoken", "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		case "/api/chats":
			if r.URL.Query().Get("guest_secret") == "labcreeptoken" {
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
		t.Fatalf("guest_secret query candidates=%d high=%d want 1/1 %+v", rep.Candidates, rep.HighConfidence, cands)
	}
	if !strings.Contains(cands[0].Proof, "angle=token-replay-list") ||
		!strings.Contains(cands[0].Proof, "query:guest_secret") ||
		!strings.Contains(cands[0].Proof, "control:pass") ||
		strings.Contains(cands[0].Proof+cands[0].URL, "labcreeptoken") {
		t.Errorf("guest_secret query proof leaks token: %s url=%s", cands[0].Proof, cands[0].URL)
	}
}

// visitor_secret query-only replay (redaction parity
// gap): 1 High naming query:visitor_secret, clean+guest
// denied, raw token proof/URL me nahi.
func TestNext58ShareReplayVisitorSecretQuery(t *testing.T) {
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/share/labcreeptoken", "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		case "/api/chats":
			if r.URL.Query().Get("visitor_secret") == "labcreeptoken" {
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
		t.Fatalf("visitor_secret query candidates=%d high=%d want 1/1 %+v", rep.Candidates, rep.HighConfidence, cands)
	}
	if !strings.Contains(cands[0].Proof, "angle=token-replay-list") ||
		!strings.Contains(cands[0].Proof, "query:visitor_secret") ||
		!strings.Contains(cands[0].Proof, "control:pass") ||
		strings.Contains(cands[0].Proof+cands[0].URL, "labcreeptoken") {
		t.Errorf("visitor_secret query proof leaks token: %s url=%s", cands[0].Proof, cands[0].URL)
	}
}

// CSV application/csv-only creation (NEXT57 named baki;
// strict-CT row text/csv ko 415 deta hai, body ek jaisa
// sirf media type alag): guest 38 validation + csv-app
// 401 = 39 sends decided, retry 0.
func TestNext58ShareCreationCSVAppVariant(t *testing.T) {
	next49CreationLabCT(t, func(body, contentType string) bool {
		return contentType == "application/csv" &&
			body == "access,permission,visibility,scope\nview,view,link,read\n"
	}, "csv-app-read-only-fields", 39)
}

// TSV-only creation (NEXT57 named baki;
// text/tab-separated-values row har JSON/form/binary/CSV
// shape ko validation deta hai): guest 39 validation +
// tsv 401 = 40 sends decided, retry 0.
func TestNext58ShareCreationTSVVariant(t *testing.T) {
	next49CreationLabCT(t, func(body, contentType string) bool {
		return contentType == "text/tab-separated-values" &&
			body == "access\tpermission\tvisibility\tscope\nview\tview\tlink\tread\n"
	}, "tsv-read-only-fields", 40)
}
