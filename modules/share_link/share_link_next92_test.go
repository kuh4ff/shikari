package share_link

// NEXT92 lab proofs (seeded httptest only; seeded !=
// payable, confirmed real 0, muse.ai NOT PROBED, raw
// token kabhi nahi): presentation 173 -> 176
// (query:reaction_share_key + query:mention_share_key
// + query:notification_share_key -- uncertain redaction
// inhe NEXT91 se credential manta tha par replay pesh
// hi nahi karta tha, wahi parity gap NEXT91 report me
// named tha; share_link presentation me teeno base
// me absent verify), creation live_access_link-wrapper JSON +
// broadcast_access_link-wrapper JSON variant 106 -> 108
// (live NEXT91 named candidate, sirf comment me tha;
// broadcast base me truly absent verify). Bina approve write ran
// 0, auth refusal kabhi retry nahi, literal
// placeholder probe 0.

import (
	"encoding/base64"
	"net/http"
	"strings"
	"testing"

	"shikari/discovery"
)

func TestNext92SharePresentationSet176(t *testing.T) {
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
	for _, want := range []string{"query:reaction_share_key", "query:mention_share_key", "query:notification_share_key"} {
		if !names[want] {
			t.Errorf("NEXT92 presentation %q missing", want)
		}
	}
	if len(tokenPresentations) >= 176 &&
		(tokenPresentations[173].name != "query:reaction_share_key" ||
			tokenPresentations[174].name != "query:mention_share_key" ||
			tokenPresentations[175].name != "query:notification_share_key") {
		t.Errorf("NEXT92 presentations not appended after NEXT91 one-hundred-seventy-three")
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
	for _, want := range []string{"live-access-link-json-read-only-fields", "broadcast-access-link-json-read-only-fields"} {
		if !seen[want] {
			t.Errorf("NEXT92 creation variant %q missing", want)
		}
	}
	if len(creationBodyVariants) >= 108 {
		if creationBodyVariants[106].name != "live-access-link-json-read-only-fields" ||
			creationBodyVariants[107].name != "broadcast-access-link-json-read-only-fields" {
			t.Errorf("NEXT92 creation variants not appended after NEXT91 one-hundred-six")
		}
		if creationBodyVariants[106].contentType != "application/json" ||
			string(creationBodyVariants[106].body) != "{\"live_access_link\":{\"access\":\"view\",\"permission\":\"view\",\"visibility\":\"link\",\"scope\":\"read\"}}" {
			t.Errorf("live-access-link-json variant body/ct=%q %q", creationBodyVariants[106].body, creationBodyVariants[106].contentType)
		}
		if creationBodyVariants[107].contentType != "application/json" ||
			string(creationBodyVariants[107].body) != "{\"broadcast_access_link\":{\"access\":\"view\",\"permission\":\"view\",\"visibility\":\"link\",\"scope\":\"read\"}}" {
			t.Errorf("broadcast-access-link-json variant body/ct=%q %q", creationBodyVariants[107].body, creationBodyVariants[107].contentType)
		}
	}
}

// reaction_share_key query-only API write (uncertain
// redaction ise NEXT91 se credential manta tha par
// replay pesh nahi karta tha -- parity gap): 1 High,
// clean same query denied, guest denied; bina approve
// ran 0.
func TestNext92ShareAPIWriteReactionShareKeyQueryVariant(t *testing.T) {
	var writes int
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/share/labcreeptoken" || r.URL.Path == "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		case r.URL.Path == "/api/chats/102" && r.Method == http.MethodPatch:
			writes++
			if r.URL.Query().Get("reaction_share_key") == "labcreeptoken" {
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
		t.Fatalf("reaction_share_key candidates=%d high=%d want 1/1 %+v", rep.Candidates, rep.HighConfidence, cands)
	}
	if !strings.Contains(cands[0].Proof, "via query:reaction_share_key presentation") ||
		!strings.Contains(cands[0].Proof, "control:pass") ||
		strings.Contains(cands[0].Proof+cands[0].URL, "labcreeptoken") {
		t.Errorf("reaction_share_key proof leaks token: %s url=%s", cands[0].Proof, cands[0].URL)
	}
}

// mention_share_key query-only replay (NEXT91
// redaction parity gap): 1 High naming
// query:mention_share_key, clean denied same
// presentation, guest denied; read arm write ran 0,
// candidate proof/URL me raw token nahi.
func TestNext92ShareReplayMentionShareKeyQueryVariant(t *testing.T) {
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/share/labcreeptoken", "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		case "/api/chats":
			if r.URL.Query().Get("mention_share_key") == "labcreeptoken" {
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
		t.Fatalf("mention_share_key candidates=%d high=%d want 1/1 %+v", rep.Candidates, rep.HighConfidence, cands)
	}
	if !strings.Contains(cands[0].Proof, "angle=token-replay-list") ||
		!strings.Contains(cands[0].Proof, "query:mention_share_key") ||
		!strings.Contains(cands[0].Proof, "control:pass") ||
		strings.Contains(cands[0].Proof+cands[0].URL, "labcreeptoken") {
		t.Errorf("mention_share_key proof leaks token: %s url=%s", cands[0].Proof, cands[0].URL)
	}
}

// notification_share_key query-only API write (NEXT91
// redaction parity gap): 1 High, clean same query
// denied, guest denied; bina approve ran 0, proof/URL
// me raw token nahi.
func TestNext92ShareAPIWriteNotificationShareKeyQueryVariant(t *testing.T) {
	var writes int
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/share/labcreeptoken" || r.URL.Path == "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		case r.URL.Path == "/api/chats/102" && r.Method == http.MethodPatch:
			writes++
			if r.URL.Query().Get("notification_share_key") == "labcreeptoken" {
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
		t.Fatalf("notification_share_key candidates=%d high=%d want 1/1 %+v", rep.Candidates, rep.HighConfidence, cands)
	}
	if !strings.Contains(cands[0].Proof, "via query:notification_share_key presentation") ||
		!strings.Contains(cands[0].Proof, "control:pass") ||
		strings.Contains(cands[0].Proof+cands[0].URL, "labcreeptoken") {
		t.Errorf("notification_share_key proof leaks token: %s url=%s", cands[0].Proof, cands[0].URL)
	}
}

// live_access_link-wrapper JSON-only creation (creation row
// sirf {"live_access_link":{...}} wrapper kabul karta hai,
// NEXT91 named candidate, base me sirf comment me tha;
// purana wrapper parivar share/data/.../item_access_link/
// page_access_link/board_access_link/
// card_access_link/list_access_link/
// task_access_link/note_access_link/
// album_access_link/photo_access_link/
// video_access_link/media_access_link/
// image_access_link/audio_access_link/
// stream_access_link tak pehle se hai): guest 106
// validation + live-access-link-json 401 = 107 sends
// decided, retry 0.
func TestNext92ShareCreationLiveAccessLinkJSONVariant(t *testing.T) {
	next49CreationLabCT(t, func(body, contentType string) bool {
		return contentType == "application/json" &&
			body == `{"live_access_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`
	}, "live-access-link-json-read-only-fields", 107)
}

// broadcast_access_link-wrapper JSON-only creation (row sirf
// {"broadcast_access_link":{...}} wrapper kabul, base me
// truly absent verify): guest 107
// validation + broadcast-access-link-json 401 = 108 sends
// decided, retry 0.
func TestNext92ShareCreationBroadcastAccessLinkJSONVariant(t *testing.T) {
	next49CreationLabCT(t, func(body, contentType string) bool {
		return contentType == "application/json" &&
			body == `{"broadcast_access_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`
	}, "broadcast-access-link-json-read-only-fields", 108)
}
