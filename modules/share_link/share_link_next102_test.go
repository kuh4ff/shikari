package share_link

// NEXT102 lab proofs (seeded httptest only; seeded !=
// payable, confirmed real 0, muse.ai NOT PROBED, raw
// token kabhi nahi): presentation 203 -> 206
// (query:cackle_share_key + query:guffaw_share_key
// + query:titter_share_key -- uncertain redaction
// inhe NEXT101 se credential manta tha par replay pesh
// hi nahi karta tha, wahi parity gap NEXT101 report me
// named tha; share_link presentation me teeno base
// me absent verify), creation seminar_access_link-wrapper JSON +
// colloquium_access_link-wrapper JSON variant 126 -> 128
// (seminar NEXT101 named candidate, sirf comment me tha;
// colloquium base me truly absent verify). Bina approve write ran
// 0, auth refusal kabhi retry nahi, literal
// placeholder probe 0.

import (
	"encoding/base64"
	"net/http"
	"strings"
	"testing"

	"shikari/discovery"
)

func TestNext102SharePresentationSet206(t *testing.T) {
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
	for _, want := range []string{"query:cackle_share_key", "query:guffaw_share_key", "query:titter_share_key"} {
		if !names[want] {
			t.Errorf("NEXT102 presentation %q missing", want)
		}
	}
	if len(tokenPresentations) >= 206 &&
		(tokenPresentations[203].name != "query:cackle_share_key" ||
			tokenPresentations[204].name != "query:guffaw_share_key" ||
			tokenPresentations[205].name != "query:titter_share_key") {
		t.Errorf("NEXT102 presentations not appended after NEXT101 two-hundred-three")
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
	for _, want := range []string{"seminar-access-link-json-read-only-fields", "colloquium-access-link-json-read-only-fields"} {
		if !seen[want] {
			t.Errorf("NEXT102 creation variant %q missing", want)
		}
	}
	if len(creationBodyVariants) >= 128 {
		if creationBodyVariants[126].name != "seminar-access-link-json-read-only-fields" ||
			creationBodyVariants[127].name != "colloquium-access-link-json-read-only-fields" {
			t.Errorf("NEXT102 creation variants not appended after NEXT101 one-hundred-twenty-six")
		}
		if creationBodyVariants[126].contentType != "application/json" ||
			string(creationBodyVariants[126].body) != "{\"seminar_access_link\":{\"access\":\"view\",\"permission\":\"view\",\"visibility\":\"link\",\"scope\":\"read\"}}" {
			t.Errorf("seminar-access-link-json variant body/ct=%q %q", creationBodyVariants[126].body, creationBodyVariants[126].contentType)
		}
		if creationBodyVariants[127].contentType != "application/json" ||
			string(creationBodyVariants[127].body) != "{\"colloquium_access_link\":{\"access\":\"view\",\"permission\":\"view\",\"visibility\":\"link\",\"scope\":\"read\"}}" {
			t.Errorf("colloquium-access-link-json variant body/ct=%q %q", creationBodyVariants[127].body, creationBodyVariants[127].contentType)
		}
	}
}

// cackle_share_key query-only API write (uncertain
// redaction ise NEXT101 se credential manta tha par
// replay pesh nahi karta tha -- parity gap): 1 High,
// clean same query denied, guest denied; bina approve
// ran 0.
func TestNext102ShareAPIWriteCackleShareKeyQueryVariant(t *testing.T) {
	var writes int
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/share/labcreeptoken" || r.URL.Path == "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		case r.URL.Path == "/api/chats/102" && r.Method == http.MethodPatch:
			writes++
			if r.URL.Query().Get("cackle_share_key") == "labcreeptoken" {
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
		t.Fatalf("cackle_share_key candidates=%d high=%d want 1/1 %+v", rep.Candidates, rep.HighConfidence, cands)
	}
	if !strings.Contains(cands[0].Proof, "via query:cackle_share_key presentation") ||
		!strings.Contains(cands[0].Proof, "control:pass") ||
		strings.Contains(cands[0].Proof+cands[0].URL, "labcreeptoken") {
		t.Errorf("cackle_share_key proof leaks token: %s url=%s", cands[0].Proof, cands[0].URL)
	}
}

// guffaw_share_key query-only replay (NEXT101
// redaction parity gap): 1 High naming
// query:guffaw_share_key, clean denied same
// presentation, guest denied; read arm write ran 0,
// candidate proof/URL me raw token nahi.
func TestNext102ShareReplayGuffawShareKeyQueryVariant(t *testing.T) {
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/share/labcreeptoken", "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		case "/api/chats":
			if r.URL.Query().Get("guffaw_share_key") == "labcreeptoken" {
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
		t.Fatalf("guffaw_share_key candidates=%d high=%d want 1/1 %+v", rep.Candidates, rep.HighConfidence, cands)
	}
	if !strings.Contains(cands[0].Proof, "angle=token-replay-list") ||
		!strings.Contains(cands[0].Proof, "query:guffaw_share_key") ||
		!strings.Contains(cands[0].Proof, "control:pass") ||
		strings.Contains(cands[0].Proof+cands[0].URL, "labcreeptoken") {
		t.Errorf("guffaw_share_key proof leaks token: %s url=%s", cands[0].Proof, cands[0].URL)
	}
}

// titter_share_key query-only API write (NEXT101
// redaction parity gap): 1 High, clean same query
// denied, guest denied; bina approve ran 0, proof/URL
// me raw token nahi.
func TestNext102ShareAPIWriteTitterShareKeyQueryVariant(t *testing.T) {
	var writes int
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/share/labcreeptoken" || r.URL.Path == "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		case r.URL.Path == "/api/chats/102" && r.Method == http.MethodPatch:
			writes++
			if r.URL.Query().Get("titter_share_key") == "labcreeptoken" {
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
		t.Fatalf("titter_share_key candidates=%d high=%d want 1/1 %+v", rep.Candidates, rep.HighConfidence, cands)
	}
	if !strings.Contains(cands[0].Proof, "via query:titter_share_key presentation") ||
		!strings.Contains(cands[0].Proof, "control:pass") ||
		strings.Contains(cands[0].Proof+cands[0].URL, "labcreeptoken") {
		t.Errorf("titter_share_key proof leaks token: %s url=%s", cands[0].Proof, cands[0].URL)
	}
}

// seminar_access_link-wrapper JSON-only creation (creation row
// sirf {"seminar_access_link":{...}} wrapper kabul karta hai,
// NEXT101 named candidate, base me sirf comment me tha;
// purana wrapper parivar panel_access_link/
// symposium_access_link tak pehle se hai): guest 126
// validation + seminar-access-link-json 401 = 127 sends
// decided, retry 0.
func TestNext102ShareCreationSeminarAccessLinkJSONVariant(t *testing.T) {
	next49CreationLabCT(t, func(body, contentType string) bool {
		return contentType == "application/json" &&
			body == `{"seminar_access_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`
	}, "seminar-access-link-json-read-only-fields", 127)
}

// colloquium_access_link-wrapper JSON-only creation (row sirf
// {"colloquium_access_link":{...}} wrapper kabul, base me
// truly absent verify): guest 127
// validation + colloquium-access-link-json 401 = 128 sends
// decided, retry 0.
func TestNext102ShareCreationColloquiumAccessLinkJSONVariant(t *testing.T) {
	next49CreationLabCT(t, func(body, contentType string) bool {
		return contentType == "application/json" &&
			body == `{"colloquium_access_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`
	}, "colloquium-access-link-json-read-only-fields", 128)
}
