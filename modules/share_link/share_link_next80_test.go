package share_link

// NEXT80 lab proofs (seeded httptest only; seeded !=
// payable, confirmed real 0, muse.ai NOT PROBED, raw
// token kabhi nahi): presentation 137 -> 140
// (query:project_share_key + query:folder_share_key
// + query:file_share_key -- uncertain redaction
// inhe NEXT79 se credential manta tha par replay pesh
// hi nahi karta tha, wahi parity gap NEXT79 report me
// named tha), creation member_access_link-wrapper JSON +
// team_access_link-wrapper JSON variant 82 -> 84. Bina approve write ran
// 0, auth refusal kabhi retry nahi, literal
// placeholder probe 0.

import (
	"encoding/base64"
	"net/http"
	"strings"
	"testing"

	"shikari/discovery"
)

func TestNext80SharePresentationSet140(t *testing.T) {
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
	for _, want := range []string{"query:project_share_key", "query:folder_share_key", "query:file_share_key"} {
		if !names[want] {
			t.Errorf("NEXT80 presentation %q missing", want)
		}
	}
	if len(tokenPresentations) >= 152 &&
		(tokenPresentations[137].name != "query:project_share_key" ||
			tokenPresentations[138].name != "query:folder_share_key" ||
			tokenPresentations[139].name != "query:file_share_key") {
		t.Errorf("NEXT80 presentations not appended after NEXT79 one-hundred-thirty-seven")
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
	for _, want := range []string{"member-access-link-json-read-only-fields", "team-access-link-json-read-only-fields"} {
		if !seen[want] {
			t.Errorf("NEXT80 creation variant %q missing", want)
		}
	}
	if len(creationBodyVariants) >= 84 {
		if creationBodyVariants[82].name != "member-access-link-json-read-only-fields" ||
			creationBodyVariants[83].name != "team-access-link-json-read-only-fields" {
			t.Errorf("NEXT80 creation variants not appended after NEXT79 eighty-two")
		}
		if creationBodyVariants[82].contentType != "application/json" ||
			string(creationBodyVariants[82].body) != "{\"member_access_link\":{\"access\":\"view\",\"permission\":\"view\",\"visibility\":\"link\",\"scope\":\"read\"}}" {
			t.Errorf("member-access-link-json variant body/ct=%q %q", creationBodyVariants[82].body, creationBodyVariants[82].contentType)
		}
		if creationBodyVariants[83].contentType != "application/json" ||
			string(creationBodyVariants[83].body) != "{\"team_access_link\":{\"access\":\"view\",\"permission\":\"view\",\"visibility\":\"link\",\"scope\":\"read\"}}" {
			t.Errorf("team-access-link-json variant body/ct=%q %q", creationBodyVariants[83].body, creationBodyVariants[83].contentType)
		}
	}
}

// project_share_key query-only API write (uncertain
// redaction ise NEXT79 se credential manta tha par
// replay pesh nahi karta tha -- parity gap): 1 High,
// clean same query denied, guest denied; bina approve
// ran 0.
func TestNext80ShareAPIWriteProjectShareKeyQueryVariant(t *testing.T) {
	var writes int
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/share/labcreeptoken" || r.URL.Path == "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		case r.URL.Path == "/api/chats/102" && r.Method == http.MethodPatch:
			writes++
			if r.URL.Query().Get("project_share_key") == "labcreeptoken" {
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
		t.Fatalf("project_share_key candidates=%d high=%d want 1/1 %+v", rep.Candidates, rep.HighConfidence, cands)
	}
	if !strings.Contains(cands[0].Proof, "via query:project_share_key presentation") ||
		!strings.Contains(cands[0].Proof, "control:pass") ||
		strings.Contains(cands[0].Proof+cands[0].URL, "labcreeptoken") {
		t.Errorf("project_share_key proof leaks token: %s url=%s", cands[0].Proof, cands[0].URL)
	}
}

// folder_share_key query-only replay (NEXT79
// redaction parity gap): 1 High naming
// query:folder_share_key, clean denied same
// presentation, guest denied; read arm write ran 0,
// candidate proof/URL me raw token nahi.
func TestNext80ShareReplayFolderShareKeyQueryVariant(t *testing.T) {
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/share/labcreeptoken", "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		case "/api/chats":
			if r.URL.Query().Get("folder_share_key") == "labcreeptoken" {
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
		t.Fatalf("folder_share_key candidates=%d high=%d want 1/1 %+v", rep.Candidates, rep.HighConfidence, cands)
	}
	if !strings.Contains(cands[0].Proof, "angle=token-replay-list") ||
		!strings.Contains(cands[0].Proof, "query:folder_share_key") ||
		!strings.Contains(cands[0].Proof, "control:pass") ||
		strings.Contains(cands[0].Proof+cands[0].URL, "labcreeptoken") {
		t.Errorf("folder_share_key proof leaks token: %s url=%s", cands[0].Proof, cands[0].URL)
	}
}

// file_share_key query-only API write (NEXT79
// redaction parity gap): 1 High, clean same query
// denied, guest denied; bina approve ran 0, proof/URL
// me raw token nahi.
func TestNext80ShareAPIWriteFileShareKeyQueryVariant(t *testing.T) {
	var writes int
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/share/labcreeptoken" || r.URL.Path == "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		case r.URL.Path == "/api/chats/102" && r.Method == http.MethodPatch:
			writes++
			if r.URL.Query().Get("file_share_key") == "labcreeptoken" {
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
		t.Fatalf("file_share_key candidates=%d high=%d want 1/1 %+v", rep.Candidates, rep.HighConfidence, cands)
	}
	if !strings.Contains(cands[0].Proof, "via query:file_share_key presentation") ||
		!strings.Contains(cands[0].Proof, "control:pass") ||
		strings.Contains(cands[0].Proof+cands[0].URL, "labcreeptoken") {
		t.Errorf("file_share_key proof leaks token: %s url=%s", cands[0].Proof, cands[0].URL)
	}
}

// member_access_link-wrapper JSON-only creation (creation row
// sirf {"member_access_link":{...}} wrapper kabul karta hai,
// NEXT79 named candidate; share/data/params/input/
// payload/attributes/body/request/link/share_link/
// sharing/shared_link/public_link/invite_link/guest_link/
// visitor_link/anonymous_link/access_link/
// external_link/direct_link/public_access_link/
// shared_access_link/guest_access_link/visitor_access_link/
// anonymous_access_link/external_access_link/direct_access_link/
// open_access_link/view_access_link/edit_access_link/
// read_access_link/write_access_link/delete_access_link/
// manage_access_link/admin_access_link/owner_access_link wrapper
// parivar pehle se hai): guest 82
// validation + member-access-link-json 401 = 83 sends
// decided, retry 0.
func TestNext80ShareCreationMemberAccessLinkJSONVariant(t *testing.T) {
	next49CreationLabCT(t, func(body, contentType string) bool {
		return contentType == "application/json" &&
			body == `{"member_access_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`
	}, "member-access-link-json-read-only-fields", 83)
}

// team_access_link-wrapper JSON-only creation (row sirf
// {"team_access_link":{...}} wrapper kabul): guest 83
// validation + team-access-link-json 401 = 84 sends
// decided, retry 0.
func TestNext80ShareCreationTeamAccessLinkJSONVariant(t *testing.T) {
	next49CreationLabCT(t, func(body, contentType string) bool {
		return contentType == "application/json" &&
			body == `{"team_access_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`
	}, "team-access-link-json-read-only-fields", 84)
}
