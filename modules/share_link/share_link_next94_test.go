package share_link

// NEXT94 lab proofs (seeded httptest only; seeded !=
// payable, confirmed real 0, muse.ai NOT PROBED, raw
// token kabhi nahi): presentation 179 -> 182
// (query:share_share_key + query:favorite_share_key
// + query:subscribe_share_key -- uncertain redaction
// inhe NEXT93 se credential manta tha par replay pesh
// hi nahi karta tha, wahi parity gap NEXT93 report me
// named tha; share_link presentation me teeno base
// me absent verify), creation meeting_access_link-wrapper JSON +
// session_access_link-wrapper JSON variant 110 -> 112
// (meeting NEXT93 named candidate, sirf comment me tha;
// session base me truly absent verify). Bina approve write ran
// 0, auth refusal kabhi retry nahi, literal
// placeholder probe 0.

import (
	"encoding/base64"
	"net/http"
	"strings"
	"testing"

	"shikari/discovery"
)

func TestNext94SharePresentationSet182(t *testing.T) {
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
	for _, want := range []string{"query:share_share_key", "query:favorite_share_key", "query:subscribe_share_key"} {
		if !names[want] {
			t.Errorf("NEXT94 presentation %q missing", want)
		}
	}
	if len(tokenPresentations) >= 182 &&
		(tokenPresentations[179].name != "query:share_share_key" ||
			tokenPresentations[180].name != "query:favorite_share_key" ||
			tokenPresentations[181].name != "query:subscribe_share_key") {
		t.Errorf("NEXT94 presentations not appended after NEXT93 one-hundred-seventy-nine")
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
	for _, want := range []string{"meeting-access-link-json-read-only-fields", "session-access-link-json-read-only-fields"} {
		if !seen[want] {
			t.Errorf("NEXT94 creation variant %q missing", want)
		}
	}
	if len(creationBodyVariants) >= 112 {
		if creationBodyVariants[110].name != "meeting-access-link-json-read-only-fields" ||
			creationBodyVariants[111].name != "session-access-link-json-read-only-fields" {
			t.Errorf("NEXT94 creation variants not appended after NEXT93 one-hundred-ten")
		}
		if creationBodyVariants[110].contentType != "application/json" ||
			string(creationBodyVariants[110].body) != "{\"meeting_access_link\":{\"access\":\"view\",\"permission\":\"view\",\"visibility\":\"link\",\"scope\":\"read\"}}" {
			t.Errorf("meeting-access-link-json variant body/ct=%q %q", creationBodyVariants[110].body, creationBodyVariants[110].contentType)
		}
		if creationBodyVariants[111].contentType != "application/json" ||
			string(creationBodyVariants[111].body) != "{\"session_access_link\":{\"access\":\"view\",\"permission\":\"view\",\"visibility\":\"link\",\"scope\":\"read\"}}" {
			t.Errorf("session-access-link-json variant body/ct=%q %q", creationBodyVariants[111].body, creationBodyVariants[111].contentType)
		}
	}
}

// share_share_key query-only API write (uncertain
// redaction ise NEXT93 se credential manta tha par
// replay pesh nahi karta tha -- parity gap): 1 High,
// clean same query denied, guest denied; bina approve
// ran 0.
func TestNext94ShareAPIWriteShareShareKeyQueryVariant(t *testing.T) {
	var writes int
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/share/labcreeptoken" || r.URL.Path == "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		case r.URL.Path == "/api/chats/102" && r.Method == http.MethodPatch:
			writes++
			if r.URL.Query().Get("share_share_key") == "labcreeptoken" {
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
		t.Fatalf("share_share_key candidates=%d high=%d want 1/1 %+v", rep.Candidates, rep.HighConfidence, cands)
	}
	if !strings.Contains(cands[0].Proof, "via query:share_share_key presentation") ||
		!strings.Contains(cands[0].Proof, "control:pass") ||
		strings.Contains(cands[0].Proof+cands[0].URL, "labcreeptoken") {
		t.Errorf("share_share_key proof leaks token: %s url=%s", cands[0].Proof, cands[0].URL)
	}
}

// favorite_share_key query-only replay (NEXT93
// redaction parity gap): 1 High naming
// query:favorite_share_key, clean denied same
// presentation, guest denied; read arm write ran 0,
// candidate proof/URL me raw token nahi.
func TestNext94ShareReplayFavoriteShareKeyQueryVariant(t *testing.T) {
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/share/labcreeptoken", "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		case "/api/chats":
			if r.URL.Query().Get("favorite_share_key") == "labcreeptoken" {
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
		t.Fatalf("favorite_share_key candidates=%d high=%d want 1/1 %+v", rep.Candidates, rep.HighConfidence, cands)
	}
	if !strings.Contains(cands[0].Proof, "angle=token-replay-list") ||
		!strings.Contains(cands[0].Proof, "query:favorite_share_key") ||
		!strings.Contains(cands[0].Proof, "control:pass") ||
		strings.Contains(cands[0].Proof+cands[0].URL, "labcreeptoken") {
		t.Errorf("favorite_share_key proof leaks token: %s url=%s", cands[0].Proof, cands[0].URL)
	}
}

// subscribe_share_key query-only API write (NEXT93
// redaction parity gap): 1 High, clean same query
// denied, guest denied; bina approve ran 0, proof/URL
// me raw token nahi.
func TestNext94ShareAPIWriteSubscribeShareKeyQueryVariant(t *testing.T) {
	var writes int
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/share/labcreeptoken" || r.URL.Path == "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		case r.URL.Path == "/api/chats/102" && r.Method == http.MethodPatch:
			writes++
			if r.URL.Query().Get("subscribe_share_key") == "labcreeptoken" {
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
		t.Fatalf("subscribe_share_key candidates=%d high=%d want 1/1 %+v", rep.Candidates, rep.HighConfidence, cands)
	}
	if !strings.Contains(cands[0].Proof, "via query:subscribe_share_key presentation") ||
		!strings.Contains(cands[0].Proof, "control:pass") ||
		strings.Contains(cands[0].Proof+cands[0].URL, "labcreeptoken") {
		t.Errorf("subscribe_share_key proof leaks token: %s url=%s", cands[0].Proof, cands[0].URL)
	}
}

// meeting_access_link-wrapper JSON-only creation (creation row
// sirf {"meeting_access_link":{...}} wrapper kabul karta hai,
// NEXT93 named candidate, base me sirf comment me tha;
// purana wrapper parivar channel_access_link/
// room_access_link tak pehle se hai): guest 110
// validation + meeting-access-link-json 401 = 111 sends
// decided, retry 0.
func TestNext94ShareCreationMeetingAccessLinkJSONVariant(t *testing.T) {
	next49CreationLabCT(t, func(body, contentType string) bool {
		return contentType == "application/json" &&
			body == `{"meeting_access_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`
	}, "meeting-access-link-json-read-only-fields", 111)
}

// session_access_link-wrapper JSON-only creation (row sirf
// {"session_access_link":{...}} wrapper kabul, base me
// truly absent verify): guest 111
// validation + session-access-link-json 401 = 112 sends
// decided, retry 0.
func TestNext94ShareCreationSessionAccessLinkJSONVariant(t *testing.T) {
	next49CreationLabCT(t, func(body, contentType string) bool {
		return contentType == "application/json" &&
			body == `{"session_access_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`
	}, "session-access-link-json-read-only-fields", 112)
}
