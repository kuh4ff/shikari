package share_link

// NEXT106 lab proofs (seeded httptest only; seeded !=
// payable, confirmed real 0, muse.ai NOT PROBED, raw
// token kabhi nahi): presentation 215 -> 218
// (query:bawl_share_key + query:squeal_share_key
// + query:squawk_share_key -- uncertain redaction
// inhe NEXT105 se credential manta tha par replay pesh
// hi nahi karta tha, wahi parity gap HUNT-NEXT105 me
// named tha; share_link presentation me teeno base
// me absent verify), creation chapter_access_link-wrapper JSON +
// lesson_access_link-wrapper JSON variant 134 -> 136
// (chapter HUNT-NEXT105 named candidate, sirf comment me tha;
// lesson base me truly absent verify; module/unit
// wrapper pehle se hain). Bina approve write ran
// 0, auth refusal kabhi retry nahi, literal
// placeholder probe 0.

import (
	"encoding/base64"
	"net/http"
	"strings"
	"testing"

	"shikari/discovery"
)

func TestNext106SharePresentationSet218(t *testing.T) {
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
	for _, want := range []string{"query:bawl_share_key", "query:squeal_share_key", "query:squawk_share_key"} {
		if !names[want] {
			t.Errorf("NEXT106 presentation %q missing", want)
		}
	}
	if len(tokenPresentations) >= 218 &&
		(tokenPresentations[215].name != "query:bawl_share_key" ||
			tokenPresentations[216].name != "query:squeal_share_key" ||
			tokenPresentations[217].name != "query:squawk_share_key") {
		t.Errorf("NEXT106 presentations not appended after NEXT105 two-hundred-fifteen")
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
	for _, want := range []string{"chapter-access-link-json-read-only-fields", "lesson-access-link-json-read-only-fields"} {
		if !seen[want] {
			t.Errorf("NEXT106 creation variant %q missing", want)
		}
	}
	if len(creationBodyVariants) >= 136 {
		if creationBodyVariants[134].name != "chapter-access-link-json-read-only-fields" ||
			creationBodyVariants[135].name != "lesson-access-link-json-read-only-fields" {
			t.Errorf("NEXT106 creation variants not appended after NEXT105 one-hundred-thirty-four")
		}
		if creationBodyVariants[134].contentType != "application/json" ||
			string(creationBodyVariants[134].body) != "{\"chapter_access_link\":{\"access\":\"view\",\"permission\":\"view\",\"visibility\":\"link\",\"scope\":\"read\"}}" {
			t.Errorf("chapter-access-link-json variant body/ct=%q %q", creationBodyVariants[134].body, creationBodyVariants[134].contentType)
		}
		if creationBodyVariants[135].contentType != "application/json" ||
			string(creationBodyVariants[135].body) != "{\"lesson_access_link\":{\"access\":\"view\",\"permission\":\"view\",\"visibility\":\"link\",\"scope\":\"read\"}}" {
			t.Errorf("lesson-access-link-json variant body/ct=%q %q", creationBodyVariants[135].body, creationBodyVariants[135].contentType)
		}
	}
}

// bawl_share_key query-only API write (uncertain
// redaction ise NEXT105 se credential manta tha par
// replay pesh nahi karta tha -- parity gap): 1 High,
// clean same query denied, guest denied; bina approve
// ran 0.
func TestNext106ShareAPIWriteBawlShareKeyQueryVariant(t *testing.T) {
	var writes int
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/share/labcreeptoken" || r.URL.Path == "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		case r.URL.Path == "/api/chats/102" && r.Method == http.MethodPatch:
			writes++
			if r.URL.Query().Get("bawl_share_key") == "labcreeptoken" {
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
		t.Fatalf("bawl_share_key candidates=%d high=%d want 1/1 %+v", rep.Candidates, rep.HighConfidence, cands)
	}
	if !strings.Contains(cands[0].Proof, "via query:bawl_share_key presentation") ||
		!strings.Contains(cands[0].Proof, "control:pass") ||
		strings.Contains(cands[0].Proof+cands[0].URL, "labcreeptoken") {
		t.Errorf("bawl_share_key proof leaks token: %s url=%s", cands[0].Proof, cands[0].URL)
	}
}

// squeal_share_key query-only replay (NEXT105
// redaction parity gap): 1 High naming
// query:squeal_share_key, clean denied same
// presentation, guest denied; read arm write ran 0,
// candidate proof/URL me raw token nahi.
func TestNext106ShareReplaySquealShareKeyQueryVariant(t *testing.T) {
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/share/labcreeptoken", "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		case "/api/chats":
			if r.URL.Query().Get("squeal_share_key") == "labcreeptoken" {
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
		t.Fatalf("squeal_share_key candidates=%d high=%d want 1/1 %+v", rep.Candidates, rep.HighConfidence, cands)
	}
	if !strings.Contains(cands[0].Proof, "angle=token-replay-list") ||
		!strings.Contains(cands[0].Proof, "query:squeal_share_key") ||
		!strings.Contains(cands[0].Proof, "control:pass") ||
		strings.Contains(cands[0].Proof+cands[0].URL, "labcreeptoken") {
		t.Errorf("squeal_share_key proof leaks token: %s url=%s", cands[0].Proof, cands[0].URL)
	}
}

// squawk_share_key query-only API write (NEXT105
// redaction parity gap): 1 High, clean same query
// denied, guest denied; bina approve ran 0, proof/URL
// me raw token nahi.
func TestNext106ShareAPIWriteSquawkShareKeyQueryVariant(t *testing.T) {
	var writes int
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/share/labcreeptoken" || r.URL.Path == "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		case r.URL.Path == "/api/chats/102" && r.Method == http.MethodPatch:
			writes++
			if r.URL.Query().Get("squawk_share_key") == "labcreeptoken" {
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
		t.Fatalf("squawk_share_key candidates=%d high=%d want 1/1 %+v", rep.Candidates, rep.HighConfidence, cands)
	}
	if !strings.Contains(cands[0].Proof, "via query:squawk_share_key presentation") ||
		!strings.Contains(cands[0].Proof, "control:pass") ||
		strings.Contains(cands[0].Proof+cands[0].URL, "labcreeptoken") {
		t.Errorf("squawk_share_key proof leaks token: %s url=%s", cands[0].Proof, cands[0].URL)
	}
}

// chapter_access_link-wrapper JSON-only creation (creation row
// sirf {"chapter_access_link":{...}} wrapper kabul karta hai,
// HUNT-NEXT105 named candidate, base me sirf comment me tha;
// purana wrapper parivar module_access_link/
// unit_access_link tak pehle se hai): guest 134
// validation + chapter-access-link-json 401 = 135 sends
// decided, retry 0.
func TestNext106ShareCreationChapterAccessLinkJSONVariant(t *testing.T) {
	next49CreationLabCT(t, func(body, contentType string) bool {
		return contentType == "application/json" &&
			body == `{"chapter_access_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`
	}, "chapter-access-link-json-read-only-fields", 135)
}

// lesson_access_link-wrapper JSON-only creation (row sirf
// {"lesson_access_link":{...}} wrapper kabul, base me
// truly absent verify): guest 135
// validation + lesson-access-link-json 401 = 136 sends
// decided, retry 0.
func TestNext106ShareCreationLessonAccessLinkJSONVariant(t *testing.T) {
	next49CreationLabCT(t, func(body, contentType string) bool {
		return contentType == "application/json" &&
			body == `{"lesson_access_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`
	}, "lesson-access-link-json-read-only-fields", 136)
}
