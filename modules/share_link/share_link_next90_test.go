package share_link

// NEXT90 lab proofs (seeded httptest only; seeded !=
// payable, confirmed real 0, muse.ai NOT PROBED, raw
// token kabhi nahi): presentation 167 -> 170
// (query:chat_share_key + query:message_share_key
// + query:comment_share_key -- uncertain redaction
// inhe NEXT89 se credential manta tha par replay pesh
// hi nahi karta tha, wahi parity gap NEXT89 report me
// named tha; share_link presentation me teeno base
// me absent verify), creation media_access_link-wrapper JSON +
// image_access_link-wrapper JSON variant 102 -> 104
// (media NEXT89 named candidate, sirf comment me tha;
// image base me truly absent verify). Bina approve write ran
// 0, auth refusal kabhi retry nahi, literal
// placeholder probe 0.

import (
	"encoding/base64"
	"net/http"
	"strings"
	"testing"

	"shikari/discovery"
)

func TestNext90SharePresentationSet170(t *testing.T) {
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
	for _, want := range []string{"query:chat_share_key", "query:message_share_key", "query:comment_share_key"} {
		if !names[want] {
			t.Errorf("NEXT90 presentation %q missing", want)
		}
	}
	if len(tokenPresentations) >= 170 &&
		(tokenPresentations[167].name != "query:chat_share_key" ||
			tokenPresentations[168].name != "query:message_share_key" ||
			tokenPresentations[169].name != "query:comment_share_key") {
		t.Errorf("NEXT90 presentations not appended after NEXT89 one-hundred-sixty-seven")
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
	for _, want := range []string{"media-access-link-json-read-only-fields", "image-access-link-json-read-only-fields"} {
		if !seen[want] {
			t.Errorf("NEXT90 creation variant %q missing", want)
		}
	}
	if len(creationBodyVariants) >= 104 {
		if creationBodyVariants[102].name != "media-access-link-json-read-only-fields" ||
			creationBodyVariants[103].name != "image-access-link-json-read-only-fields" {
			t.Errorf("NEXT90 creation variants not appended after NEXT89 one-hundred-two")
		}
		if creationBodyVariants[102].contentType != "application/json" ||
			string(creationBodyVariants[102].body) != "{\"media_access_link\":{\"access\":\"view\",\"permission\":\"view\",\"visibility\":\"link\",\"scope\":\"read\"}}" {
			t.Errorf("media-access-link-json variant body/ct=%q %q", creationBodyVariants[102].body, creationBodyVariants[102].contentType)
		}
		if creationBodyVariants[103].contentType != "application/json" ||
			string(creationBodyVariants[103].body) != "{\"image_access_link\":{\"access\":\"view\",\"permission\":\"view\",\"visibility\":\"link\",\"scope\":\"read\"}}" {
			t.Errorf("image-access-link-json variant body/ct=%q %q", creationBodyVariants[103].body, creationBodyVariants[103].contentType)
		}
	}
}

// chat_share_key query-only API write (uncertain
// redaction ise NEXT89 se credential manta tha par
// replay pesh nahi karta tha -- parity gap): 1 High,
// clean same query denied, guest denied; bina approve
// ran 0.
func TestNext90ShareAPIWriteChatShareKeyQueryVariant(t *testing.T) {
	var writes int
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/share/labcreeptoken" || r.URL.Path == "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		case r.URL.Path == "/api/chats/102" && r.Method == http.MethodPatch:
			writes++
			if r.URL.Query().Get("chat_share_key") == "labcreeptoken" {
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
		t.Fatalf("chat_share_key candidates=%d high=%d want 1/1 %+v", rep.Candidates, rep.HighConfidence, cands)
	}
	if !strings.Contains(cands[0].Proof, "via query:chat_share_key presentation") ||
		!strings.Contains(cands[0].Proof, "control:pass") ||
		strings.Contains(cands[0].Proof+cands[0].URL, "labcreeptoken") {
		t.Errorf("chat_share_key proof leaks token: %s url=%s", cands[0].Proof, cands[0].URL)
	}
}

// message_share_key query-only replay (NEXT89
// redaction parity gap): 1 High naming
// query:message_share_key, clean denied same
// presentation, guest denied; read arm write ran 0,
// candidate proof/URL me raw token nahi.
func TestNext90ShareReplayMessageShareKeyQueryVariant(t *testing.T) {
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/share/labcreeptoken", "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		case "/api/chats":
			if r.URL.Query().Get("message_share_key") == "labcreeptoken" {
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
		t.Fatalf("message_share_key candidates=%d high=%d want 1/1 %+v", rep.Candidates, rep.HighConfidence, cands)
	}
	if !strings.Contains(cands[0].Proof, "angle=token-replay-list") ||
		!strings.Contains(cands[0].Proof, "query:message_share_key") ||
		!strings.Contains(cands[0].Proof, "control:pass") ||
		strings.Contains(cands[0].Proof+cands[0].URL, "labcreeptoken") {
		t.Errorf("message_share_key proof leaks token: %s url=%s", cands[0].Proof, cands[0].URL)
	}
}

// comment_share_key query-only API write (NEXT89
// redaction parity gap): 1 High, clean same query
// denied, guest denied; bina approve ran 0, proof/URL
// me raw token nahi.
func TestNext90ShareAPIWriteCommentShareKeyQueryVariant(t *testing.T) {
	var writes int
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/share/labcreeptoken" || r.URL.Path == "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		case r.URL.Path == "/api/chats/102" && r.Method == http.MethodPatch:
			writes++
			if r.URL.Query().Get("comment_share_key") == "labcreeptoken" {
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
		t.Fatalf("comment_share_key candidates=%d high=%d want 1/1 %+v", rep.Candidates, rep.HighConfidence, cands)
	}
	if !strings.Contains(cands[0].Proof, "via query:comment_share_key presentation") ||
		!strings.Contains(cands[0].Proof, "control:pass") ||
		strings.Contains(cands[0].Proof+cands[0].URL, "labcreeptoken") {
		t.Errorf("comment_share_key proof leaks token: %s url=%s", cands[0].Proof, cands[0].URL)
	}
}

// media_access_link-wrapper JSON-only creation (creation row
// sirf {"media_access_link":{...}} wrapper kabul karta hai,
// NEXT89 named candidate, base me sirf comment me tha;
// purana wrapper parivar share/data/.../item_access_link/
// page_access_link/board_access_link/
// card_access_link/list_access_link/
// task_access_link/note_access_link/
// album_access_link/photo_access_link/
// video_access_link tak pehle se hai): guest 102
// validation + media-access-link-json 401 = 103 sends
// decided, retry 0.
func TestNext90ShareCreationMediaAccessLinkJSONVariant(t *testing.T) {
	next49CreationLabCT(t, func(body, contentType string) bool {
		return contentType == "application/json" &&
			body == `{"media_access_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`
	}, "media-access-link-json-read-only-fields", 103)
}

// image_access_link-wrapper JSON-only creation (row sirf
// {"image_access_link":{...}} wrapper kabul, base me
// truly absent verify): guest 103
// validation + image-access-link-json 401 = 104 sends
// decided, retry 0.
func TestNext90ShareCreationImageAccessLinkJSONVariant(t *testing.T) {
	next49CreationLabCT(t, func(body, contentType string) bool {
		return contentType == "application/json" &&
			body == `{"image_access_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`
	}, "image-access-link-json-read-only-fields", 104)
}
