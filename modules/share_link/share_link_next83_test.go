package share_link

// NEXT83 lab proofs (seeded httptest only; seeded !=
// payable, confirmed real 0, muse.ai NOT PROBED, raw
// token kabhi nahi): presentation 146 -> 149
// (query:list_share_key + query:task_share_key
// + query:note_share_key -- uncertain redaction
// inhe NEXT82 se credential manta tha par replay pesh
// hi nahi karta tha, wahi parity gap NEXT82 report me
// named tha; share_link presentation me teeno base
// me absent verify), creation folder_access_link-wrapper JSON +
// file_access_link-wrapper JSON variant 88 -> 90
// (folder NEXT82 named candidate, sirf comment me tha;
// file base me truly absent verify). Bina approve write ran
// 0, auth refusal kabhi retry nahi, literal
// placeholder probe 0.

import (
	"encoding/base64"
	"net/http"
	"strings"
	"testing"

	"shikari/discovery"
)

func TestNext83SharePresentationSet149(t *testing.T) {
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
	for _, want := range []string{"query:list_share_key", "query:task_share_key", "query:note_share_key"} {
		if !names[want] {
			t.Errorf("NEXT83 presentation %q missing", want)
		}
	}
	if len(tokenPresentations) >= 152 &&
		(tokenPresentations[146].name != "query:list_share_key" ||
			tokenPresentations[147].name != "query:task_share_key" ||
			tokenPresentations[148].name != "query:note_share_key") {
		t.Errorf("NEXT83 presentations not appended after NEXT82 one-hundred-forty-six")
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
	for _, want := range []string{"folder-access-link-json-read-only-fields", "file-access-link-json-read-only-fields"} {
		if !seen[want] {
			t.Errorf("NEXT83 creation variant %q missing", want)
		}
	}
	if len(creationBodyVariants) >= 92 {
		if creationBodyVariants[88].name != "folder-access-link-json-read-only-fields" ||
			creationBodyVariants[89].name != "file-access-link-json-read-only-fields" {
			t.Errorf("NEXT83 creation variants not appended after NEXT82 eighty-eight")
		}
		if creationBodyVariants[88].contentType != "application/json" ||
			string(creationBodyVariants[88].body) != "{\"folder_access_link\":{\"access\":\"view\",\"permission\":\"view\",\"visibility\":\"link\",\"scope\":\"read\"}}" {
			t.Errorf("folder-access-link-json variant body/ct=%q %q", creationBodyVariants[88].body, creationBodyVariants[88].contentType)
		}
		if creationBodyVariants[89].contentType != "application/json" ||
			string(creationBodyVariants[89].body) != "{\"file_access_link\":{\"access\":\"view\",\"permission\":\"view\",\"visibility\":\"link\",\"scope\":\"read\"}}" {
			t.Errorf("file-access-link-json variant body/ct=%q %q", creationBodyVariants[89].body, creationBodyVariants[89].contentType)
		}
	}
}

// list_share_key query-only API write (uncertain
// redaction ise NEXT82 se credential manta tha par
// replay pesh nahi karta tha -- parity gap): 1 High,
// clean same query denied, guest denied; bina approve
// ran 0.
func TestNext83ShareAPIWriteListShareKeyQueryVariant(t *testing.T) {
	var writes int
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/share/labcreeptoken" || r.URL.Path == "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		case r.URL.Path == "/api/chats/102" && r.Method == http.MethodPatch:
			writes++
			if r.URL.Query().Get("list_share_key") == "labcreeptoken" {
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
		t.Fatalf("list_share_key candidates=%d high=%d want 1/1 %+v", rep.Candidates, rep.HighConfidence, cands)
	}
	if !strings.Contains(cands[0].Proof, "via query:list_share_key presentation") ||
		!strings.Contains(cands[0].Proof, "control:pass") ||
		strings.Contains(cands[0].Proof+cands[0].URL, "labcreeptoken") {
		t.Errorf("list_share_key proof leaks token: %s url=%s", cands[0].Proof, cands[0].URL)
	}
}

// task_share_key query-only replay (NEXT82
// redaction parity gap): 1 High naming
// query:task_share_key, clean denied same
// presentation, guest denied; read arm write ran 0,
// candidate proof/URL me raw token nahi.
func TestNext83ShareReplayTaskShareKeyQueryVariant(t *testing.T) {
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/share/labcreeptoken", "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		case "/api/chats":
			if r.URL.Query().Get("task_share_key") == "labcreeptoken" {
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
		t.Fatalf("task_share_key candidates=%d high=%d want 1/1 %+v", rep.Candidates, rep.HighConfidence, cands)
	}
	if !strings.Contains(cands[0].Proof, "angle=token-replay-list") ||
		!strings.Contains(cands[0].Proof, "query:task_share_key") ||
		!strings.Contains(cands[0].Proof, "control:pass") ||
		strings.Contains(cands[0].Proof+cands[0].URL, "labcreeptoken") {
		t.Errorf("task_share_key proof leaks token: %s url=%s", cands[0].Proof, cands[0].URL)
	}
}

// note_share_key query-only API write (NEXT82
// redaction parity gap): 1 High, clean same query
// denied, guest denied; bina approve ran 0, proof/URL
// me raw token nahi.
func TestNext83ShareAPIWriteNoteShareKeyQueryVariant(t *testing.T) {
	var writes int
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/share/labcreeptoken" || r.URL.Path == "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		case r.URL.Path == "/api/chats/102" && r.Method == http.MethodPatch:
			writes++
			if r.URL.Query().Get("note_share_key") == "labcreeptoken" {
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
		t.Fatalf("note_share_key candidates=%d high=%d want 1/1 %+v", rep.Candidates, rep.HighConfidence, cands)
	}
	if !strings.Contains(cands[0].Proof, "via query:note_share_key presentation") ||
		!strings.Contains(cands[0].Proof, "control:pass") ||
		strings.Contains(cands[0].Proof+cands[0].URL, "labcreeptoken") {
		t.Errorf("note_share_key proof leaks token: %s url=%s", cands[0].Proof, cands[0].URL)
	}
}

// folder_access_link-wrapper JSON-only creation (creation row
// sirf {"folder_access_link":{...}} wrapper kabul karta hai,
// NEXT82 named candidate, base me sirf comment me tha;
// share/data/params/input/payload/attributes/body/
// request/link/share_link/sharing/shared_link/
// public_link/invite_link/guest_link/visitor_link/
// anonymous_link/access_link/external_link/direct_link/
// public_access_link/shared_access_link/
// guest_access_link/visitor_access_link/
// anonymous_access_link/external_access_link/
// direct_access_link/open_access_link/view_access_link/
// edit_access_link/read_access_link/write_access_link/
// delete_access_link/manage_access_link/admin_access_link/
// owner_access_link/member_access_link/team_access_link/
// group_access_link/workspace_access_link/
// org_access_link/project_access_link wrapper
// parivar pehle se hai): guest 88
// validation + folder-access-link-json 401 = 89 sends
// decided, retry 0.
func TestNext83ShareCreationFolderAccessLinkJSONVariant(t *testing.T) {
	next49CreationLabCT(t, func(body, contentType string) bool {
		return contentType == "application/json" &&
			body == `{"folder_access_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`
	}, "folder-access-link-json-read-only-fields", 89)
}

// file_access_link-wrapper JSON-only creation (row sirf
// {"file_access_link":{...}} wrapper kabul, base me
// truly absent verify): guest 89
// validation + file-access-link-json 401 = 90 sends
// decided, retry 0.
func TestNext83ShareCreationFileAccessLinkJSONVariant(t *testing.T) {
	next49CreationLabCT(t, func(body, contentType string) bool {
		return contentType == "application/json" &&
			body == `{"file_access_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`
	}, "file-access-link-json-read-only-fields", 90)
}
