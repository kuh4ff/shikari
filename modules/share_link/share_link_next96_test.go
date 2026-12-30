package share_link

// NEXT96 lab proofs (seeded httptest only; seeded !=
// payable, confirmed real 0, muse.ai NOT PROBED, raw
// token kabhi nahi): presentation 185 -> 188
// (query:react_share_key + query:heart_share_key
// + query:love_share_key -- uncertain redaction
// inhe NEXT95 se credential manta tha par replay pesh
// hi nahi karta tha, wahi parity gap NEXT95 report me
// named tha; share_link presentation me teeno base
// me absent verify), creation voice_access_link-wrapper JSON +
// chat_access_link-wrapper JSON variant 114 -> 116
// (voice NEXT95 named candidate, sirf comment me tha;
// chat base me truly absent verify). Bina approve write ran
// 0, auth refusal kabhi retry nahi, literal
// placeholder probe 0.

import (
	"encoding/base64"
	"net/http"
	"strings"
	"testing"

	"shikari/discovery"
)

func TestNext96SharePresentationSet188(t *testing.T) {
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
	for _, want := range []string{"query:react_share_key", "query:heart_share_key", "query:love_share_key"} {
		if !names[want] {
			t.Errorf("NEXT96 presentation %q missing", want)
		}
	}
	if len(tokenPresentations) >= 188 &&
		(tokenPresentations[185].name != "query:react_share_key" ||
			tokenPresentations[186].name != "query:heart_share_key" ||
			tokenPresentations[187].name != "query:love_share_key") {
		t.Errorf("NEXT96 presentations not appended after NEXT95 one-hundred-eighty-five")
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
	for _, want := range []string{"voice-access-link-json-read-only-fields", "chat-access-link-json-read-only-fields"} {
		if !seen[want] {
			t.Errorf("NEXT96 creation variant %q missing", want)
		}
	}
	if len(creationBodyVariants) >= 116 {
		if creationBodyVariants[114].name != "voice-access-link-json-read-only-fields" ||
			creationBodyVariants[115].name != "chat-access-link-json-read-only-fields" {
			t.Errorf("NEXT96 creation variants not appended after NEXT95 one-hundred-fourteen")
		}
		if creationBodyVariants[114].contentType != "application/json" ||
			string(creationBodyVariants[114].body) != "{\"voice_access_link\":{\"access\":\"view\",\"permission\":\"view\",\"visibility\":\"link\",\"scope\":\"read\"}}" {
			t.Errorf("voice-access-link-json variant body/ct=%q %q", creationBodyVariants[114].body, creationBodyVariants[114].contentType)
		}
		if creationBodyVariants[115].contentType != "application/json" ||
			string(creationBodyVariants[115].body) != "{\"chat_access_link\":{\"access\":\"view\",\"permission\":\"view\",\"visibility\":\"link\",\"scope\":\"read\"}}" {
			t.Errorf("chat-access-link-json variant body/ct=%q %q", creationBodyVariants[115].body, creationBodyVariants[115].contentType)
		}
	}
}

// react_share_key query-only API write (uncertain
// redaction ise NEXT95 se credential manta tha par
// replay pesh nahi karta tha -- parity gap): 1 High,
// clean same query denied, guest denied; bina approve
// ran 0.
func TestNext96ShareAPIWriteReactShareKeyQueryVariant(t *testing.T) {
	var writes int
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/share/labcreeptoken" || r.URL.Path == "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		case r.URL.Path == "/api/chats/102" && r.Method == http.MethodPatch:
			writes++
			if r.URL.Query().Get("react_share_key") == "labcreeptoken" {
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
		t.Fatalf("react_share_key candidates=%d high=%d want 1/1 %+v", rep.Candidates, rep.HighConfidence, cands)
	}
	if !strings.Contains(cands[0].Proof, "via query:react_share_key presentation") ||
		!strings.Contains(cands[0].Proof, "control:pass") ||
		strings.Contains(cands[0].Proof+cands[0].URL, "labcreeptoken") {
		t.Errorf("react_share_key proof leaks token: %s url=%s", cands[0].Proof, cands[0].URL)
	}
}

// heart_share_key query-only replay (NEXT95
// redaction parity gap): 1 High naming
// query:heart_share_key, clean denied same
// presentation, guest denied; read arm write ran 0,
// candidate proof/URL me raw token nahi.
func TestNext96ShareReplayHeartShareKeyQueryVariant(t *testing.T) {
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/share/labcreeptoken", "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		case "/api/chats":
			if r.URL.Query().Get("heart_share_key") == "labcreeptoken" {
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
		t.Fatalf("heart_share_key candidates=%d high=%d want 1/1 %+v", rep.Candidates, rep.HighConfidence, cands)
	}
	if !strings.Contains(cands[0].Proof, "angle=token-replay-list") ||
		!strings.Contains(cands[0].Proof, "query:heart_share_key") ||
		!strings.Contains(cands[0].Proof, "control:pass") ||
		strings.Contains(cands[0].Proof+cands[0].URL, "labcreeptoken") {
		t.Errorf("heart_share_key proof leaks token: %s url=%s", cands[0].Proof, cands[0].URL)
	}
}

// love_share_key query-only API write (NEXT95
// redaction parity gap): 1 High, clean same query
// denied, guest denied; bina approve ran 0, proof/URL
// me raw token nahi.
func TestNext96ShareAPIWriteLoveShareKeyQueryVariant(t *testing.T) {
	var writes int
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/share/labcreeptoken" || r.URL.Path == "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		case r.URL.Path == "/api/chats/102" && r.Method == http.MethodPatch:
			writes++
			if r.URL.Query().Get("love_share_key") == "labcreeptoken" {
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
		t.Fatalf("love_share_key candidates=%d high=%d want 1/1 %+v", rep.Candidates, rep.HighConfidence, cands)
	}
	if !strings.Contains(cands[0].Proof, "via query:love_share_key presentation") ||
		!strings.Contains(cands[0].Proof, "control:pass") ||
		strings.Contains(cands[0].Proof+cands[0].URL, "labcreeptoken") {
		t.Errorf("love_share_key proof leaks token: %s url=%s", cands[0].Proof, cands[0].URL)
	}
}

// voice_access_link-wrapper JSON-only creation (creation row
// sirf {"voice_access_link":{...}} wrapper kabul karta hai,
// NEXT95 named candidate, base me sirf comment me tha;
// purana wrapper parivar call_access_link/
// webinar_access_link tak pehle se hai): guest 114
// validation + voice-access-link-json 401 = 115 sends
// decided, retry 0.
func TestNext96ShareCreationVoiceAccessLinkJSONVariant(t *testing.T) {
	next49CreationLabCT(t, func(body, contentType string) bool {
		return contentType == "application/json" &&
			body == `{"voice_access_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`
	}, "voice-access-link-json-read-only-fields", 115)
}

// chat_access_link-wrapper JSON-only creation (row sirf
// {"chat_access_link":{...}} wrapper kabul, base me
// truly absent verify): guest 115
// validation + chat-access-link-json 401 = 116 sends
// decided, retry 0.
func TestNext96ShareCreationChatAccessLinkJSONVariant(t *testing.T) {
	next49CreationLabCT(t, func(body, contentType string) bool {
		return contentType == "application/json" &&
			body == `{"chat_access_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`
	}, "chat-access-link-json-read-only-fields", 116)
}
