package share_link

// NEXT78 lab proofs (seeded httptest only; seeded !=
// payable, confirmed real 0, muse.ai NOT PROBED, raw
// token kabhi nahi): presentation 131 -> 134
// (query:owner_share_key + query:member_share_key
// + query:team_share_key -- uncertain redaction
// inhe NEXT77 se credential manta tha par replay pesh
// hi nahi karta tha, wahi parity gap NEXT77 report me
// named tha), creation delete_access_link-wrapper JSON +
// manage_access_link-wrapper JSON variant 78 -> 80. Bina approve write ran
// 0, auth refusal kabhi retry nahi, literal
// placeholder probe 0.

import (
	"encoding/base64"
	"net/http"
	"strings"
	"testing"

	"shikari/discovery"
)

func TestNext78SharePresentationSet134(t *testing.T) {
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
	for _, want := range []string{"query:owner_share_key", "query:member_share_key", "query:team_share_key"} {
		if !names[want] {
			t.Errorf("NEXT78 presentation %q missing", want)
		}
	}
	if len(tokenPresentations) >= 152 &&
		(tokenPresentations[131].name != "query:owner_share_key" ||
			tokenPresentations[132].name != "query:member_share_key" ||
			tokenPresentations[133].name != "query:team_share_key") {
		t.Errorf("NEXT78 presentations not appended after NEXT77 one-hundred-thirty-one")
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
	for _, want := range []string{"delete-access-link-json-read-only-fields", "manage-access-link-json-read-only-fields"} {
		if !seen[want] {
			t.Errorf("NEXT78 creation variant %q missing", want)
		}
	}
	if len(creationBodyVariants) >= 80 {
		if creationBodyVariants[78].name != "delete-access-link-json-read-only-fields" ||
			creationBodyVariants[79].name != "manage-access-link-json-read-only-fields" {
			t.Errorf("NEXT78 creation variants not appended after NEXT77 seventy-eight")
		}
		if creationBodyVariants[78].contentType != "application/json" ||
			string(creationBodyVariants[78].body) != "{\"delete_access_link\":{\"access\":\"view\",\"permission\":\"view\",\"visibility\":\"link\",\"scope\":\"read\"}}" {
			t.Errorf("delete-access-link-json variant body/ct=%q %q", creationBodyVariants[78].body, creationBodyVariants[78].contentType)
		}
		if creationBodyVariants[79].contentType != "application/json" ||
			string(creationBodyVariants[79].body) != "{\"manage_access_link\":{\"access\":\"view\",\"permission\":\"view\",\"visibility\":\"link\",\"scope\":\"read\"}}" {
			t.Errorf("manage-access-link-json variant body/ct=%q %q", creationBodyVariants[79].body, creationBodyVariants[79].contentType)
		}
	}
}

// owner_share_key query-only API write (uncertain
// redaction ise NEXT77 se credential manta tha par
// replay pesh nahi karta tha -- parity gap): 1 High,
// clean same query denied, guest denied; bina approve
// ran 0.
func TestNext78ShareAPIWriteOwnerShareKeyQueryVariant(t *testing.T) {
	var writes int
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/share/labcreeptoken" || r.URL.Path == "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		case r.URL.Path == "/api/chats/102" && r.Method == http.MethodPatch:
			writes++
			if r.URL.Query().Get("owner_share_key") == "labcreeptoken" {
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
		t.Fatalf("owner_share_key candidates=%d high=%d want 1/1 %+v", rep.Candidates, rep.HighConfidence, cands)
	}
	if !strings.Contains(cands[0].Proof, "via query:owner_share_key presentation") ||
		!strings.Contains(cands[0].Proof, "control:pass") ||
		strings.Contains(cands[0].Proof+cands[0].URL, "labcreeptoken") {
		t.Errorf("owner_share_key proof leaks token: %s url=%s", cands[0].Proof, cands[0].URL)
	}
}

// member_share_key query-only replay (NEXT77
// redaction parity gap): 1 High naming
// query:member_share_key, clean denied same
// presentation, guest denied; read arm write ran 0,
// candidate proof/URL me raw token nahi.
func TestNext78ShareReplayMemberShareKeyQueryVariant(t *testing.T) {
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/share/labcreeptoken", "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		case "/api/chats":
			if r.URL.Query().Get("member_share_key") == "labcreeptoken" {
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
		t.Fatalf("member_share_key candidates=%d high=%d want 1/1 %+v", rep.Candidates, rep.HighConfidence, cands)
	}
	if !strings.Contains(cands[0].Proof, "angle=token-replay-list") ||
		!strings.Contains(cands[0].Proof, "query:member_share_key") ||
		!strings.Contains(cands[0].Proof, "control:pass") ||
		strings.Contains(cands[0].Proof+cands[0].URL, "labcreeptoken") {
		t.Errorf("member_share_key proof leaks token: %s url=%s", cands[0].Proof, cands[0].URL)
	}
}

// team_share_key query-only API write (NEXT77
// redaction parity gap): 1 High, clean same query
// denied, guest denied; bina approve ran 0, proof/URL
// me raw token nahi.
func TestNext78ShareAPIWriteTeamShareKeyQueryVariant(t *testing.T) {
	var writes int
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/share/labcreeptoken" || r.URL.Path == "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		case r.URL.Path == "/api/chats/102" && r.Method == http.MethodPatch:
			writes++
			if r.URL.Query().Get("team_share_key") == "labcreeptoken" {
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
		t.Fatalf("team_share_key candidates=%d high=%d want 1/1 %+v", rep.Candidates, rep.HighConfidence, cands)
	}
	if !strings.Contains(cands[0].Proof, "via query:team_share_key presentation") ||
		!strings.Contains(cands[0].Proof, "control:pass") ||
		strings.Contains(cands[0].Proof+cands[0].URL, "labcreeptoken") {
		t.Errorf("team_share_key proof leaks token: %s url=%s", cands[0].Proof, cands[0].URL)
	}
}

// delete_access_link-wrapper JSON-only creation (creation row
// sirf {"delete_access_link":{...}} wrapper kabul karta hai,
// NEXT77 named candidate; share/data/params/input/
// payload/attributes/body/request/link/share_link/
// sharing/shared_link/public_link/invite_link/guest_link/
// visitor_link/anonymous_link/access_link/
// external_link/direct_link/public_access_link/
// shared_access_link/guest_access_link/visitor_access_link wrapper parivar pehle se hai): guest 78
// validation + delete-access-link-json 401 = 79 sends
// decided, retry 0.
func TestNext78ShareCreationDeleteAccessLinkJSONVariant(t *testing.T) {
	next49CreationLabCT(t, func(body, contentType string) bool {
		return contentType == "application/json" &&
			body == `{"delete_access_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`
	}, "delete-access-link-json-read-only-fields", 79)
}

// manage_access_link-wrapper JSON-only creation (row sirf
// {"manage_access_link":{...}} wrapper kabul): guest 79
// validation + manage-access-link-json 401 = 80 sends
// decided, retry 0.
func TestNext78ShareCreationManageAccessLinkJSONVariant(t *testing.T) {
	next49CreationLabCT(t, func(body, contentType string) bool {
		return contentType == "application/json" &&
			body == `{"manage_access_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`
	}, "manage-access-link-json-read-only-fields", 80)
}
