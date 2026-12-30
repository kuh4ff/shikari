package share_link

// NEXT76 lab proofs (seeded httptest only; seeded !=
// payable, confirmed real 0, muse.ai NOT PROBED, raw
// token kabhi nahi): presentation 125 -> 128
// (query:edit_share_key + query:read_share_key
// + query:write_share_key -- uncertain redaction
// inhe NEXT75 se credential manta tha par replay pesh
// hi nahi karta tha, wahi parity gap NEXT75 report me
// named tha), creation view_access_link-wrapper JSON +
// edit_access_link-wrapper JSON variant 74 -> 76. Bina approve write ran
// 0, auth refusal kabhi retry nahi, literal
// placeholder probe 0.

import (
	"encoding/base64"
	"net/http"
	"strings"
	"testing"

	"shikari/discovery"
)

func TestNext76SharePresentationSet128(t *testing.T) {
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
	for _, want := range []string{"query:edit_share_key", "query:read_share_key", "query:write_share_key"} {
		if !names[want] {
			t.Errorf("NEXT76 presentation %q missing", want)
		}
	}
	if len(tokenPresentations) >= 152 &&
		(tokenPresentations[125].name != "query:edit_share_key" ||
			tokenPresentations[126].name != "query:read_share_key" ||
			tokenPresentations[127].name != "query:write_share_key") {
		t.Errorf("NEXT76 presentations not appended after NEXT75 one-hundred-twenty-five")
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
	for _, want := range []string{"view-access-link-json-read-only-fields", "edit-access-link-json-read-only-fields"} {
		if !seen[want] {
			t.Errorf("NEXT76 creation variant %q missing", want)
		}
	}
	if len(creationBodyVariants) >= 76 {
		if creationBodyVariants[74].name != "view-access-link-json-read-only-fields" ||
			creationBodyVariants[75].name != "edit-access-link-json-read-only-fields" {
			t.Errorf("NEXT76 creation variants not appended after NEXT75 seventy-four")
		}
		if creationBodyVariants[74].contentType != "application/json" ||
			string(creationBodyVariants[74].body) != "{\"view_access_link\":{\"access\":\"view\",\"permission\":\"view\",\"visibility\":\"link\",\"scope\":\"read\"}}" {
			t.Errorf("view-access-link-json variant body/ct=%q %q", creationBodyVariants[74].body, creationBodyVariants[74].contentType)
		}
		if creationBodyVariants[75].contentType != "application/json" ||
			string(creationBodyVariants[75].body) != "{\"edit_access_link\":{\"access\":\"view\",\"permission\":\"view\",\"visibility\":\"link\",\"scope\":\"read\"}}" {
			t.Errorf("edit-access-link-json variant body/ct=%q %q", creationBodyVariants[75].body, creationBodyVariants[75].contentType)
		}
	}
}

// edit_share_key query-only API write (uncertain
// redaction ise NEXT75 se credential manta tha par
// replay pesh nahi karta tha -- parity gap): 1 High,
// clean same query denied, guest denied; bina approve
// ran 0.
func TestNext76ShareAPIWriteEditShareKeyQueryVariant(t *testing.T) {
	var writes int
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/share/labcreeptoken" || r.URL.Path == "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		case r.URL.Path == "/api/chats/102" && r.Method == http.MethodPatch:
			writes++
			if r.URL.Query().Get("edit_share_key") == "labcreeptoken" {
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
		t.Fatalf("edit_share_key candidates=%d high=%d want 1/1 %+v", rep.Candidates, rep.HighConfidence, cands)
	}
	if !strings.Contains(cands[0].Proof, "via query:edit_share_key presentation") ||
		!strings.Contains(cands[0].Proof, "control:pass") ||
		strings.Contains(cands[0].Proof+cands[0].URL, "labcreeptoken") {
		t.Errorf("edit_share_key proof leaks token: %s url=%s", cands[0].Proof, cands[0].URL)
	}
}

// read_share_key query-only replay (NEXT75
// redaction parity gap): 1 High naming
// query:read_share_key, clean denied same
// presentation, guest denied; read arm write ran 0,
// candidate proof/URL me raw token nahi.
func TestNext76ShareReplayReadShareKeyQueryVariant(t *testing.T) {
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/share/labcreeptoken", "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		case "/api/chats":
			if r.URL.Query().Get("read_share_key") == "labcreeptoken" {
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
		t.Fatalf("read_share_key candidates=%d high=%d want 1/1 %+v", rep.Candidates, rep.HighConfidence, cands)
	}
	if !strings.Contains(cands[0].Proof, "angle=token-replay-list") ||
		!strings.Contains(cands[0].Proof, "query:read_share_key") ||
		!strings.Contains(cands[0].Proof, "control:pass") ||
		strings.Contains(cands[0].Proof+cands[0].URL, "labcreeptoken") {
		t.Errorf("read_share_key proof leaks token: %s url=%s", cands[0].Proof, cands[0].URL)
	}
}

// write_share_key query-only API write (NEXT75
// redaction parity gap): 1 High, clean same query
// denied, guest denied; bina approve ran 0, proof/URL
// me raw token nahi.
func TestNext76ShareAPIWriteWriteShareKeyQueryVariant(t *testing.T) {
	var writes int
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/share/labcreeptoken" || r.URL.Path == "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		case r.URL.Path == "/api/chats/102" && r.Method == http.MethodPatch:
			writes++
			if r.URL.Query().Get("write_share_key") == "labcreeptoken" {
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
		t.Fatalf("write_share_key candidates=%d high=%d want 1/1 %+v", rep.Candidates, rep.HighConfidence, cands)
	}
	if !strings.Contains(cands[0].Proof, "via query:write_share_key presentation") ||
		!strings.Contains(cands[0].Proof, "control:pass") ||
		strings.Contains(cands[0].Proof+cands[0].URL, "labcreeptoken") {
		t.Errorf("write_share_key proof leaks token: %s url=%s", cands[0].Proof, cands[0].URL)
	}
}

// view_access_link-wrapper JSON-only creation (creation row
// sirf {"view_access_link":{...}} wrapper kabul karta hai,
// NEXT75 named candidate; share/data/params/input/
// payload/attributes/body/request/link/share_link/
// sharing/shared_link/public_link/invite_link/guest_link/
// visitor_link/anonymous_link/access_link/
// external_link/direct_link/public_access_link/
// shared_access_link/guest_access_link/visitor_access_link wrapper parivar pehle se hai): guest 74
// validation + view-access-link-json 401 = 75 sends
// decided, retry 0.
func TestNext76ShareCreationViewAccessLinkJSONVariant(t *testing.T) {
	next49CreationLabCT(t, func(body, contentType string) bool {
		return contentType == "application/json" &&
			body == `{"view_access_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`
	}, "view-access-link-json-read-only-fields", 75)
}

// edit_access_link-wrapper JSON-only creation (row sirf
// {"edit_access_link":{...}} wrapper kabul): guest 75
// validation + edit-access-link-json 401 = 76 sends
// decided, retry 0.
func TestNext76ShareCreationEditAccessLinkJSONVariant(t *testing.T) {
	next49CreationLabCT(t, func(body, contentType string) bool {
		return contentType == "application/json" &&
			body == `{"edit_access_link":{"access":"view","permission":"view","visibility":"link","scope":"read"}}`
	}, "edit-access-link-json-read-only-fields", 76)
}
