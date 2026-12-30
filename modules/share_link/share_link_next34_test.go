package share_link

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// NEXT34 lab proofs for generic presentation variants. Each
// lab grants ONLY through a renamed path (bearer / share-token
// cookie / ?token= query, /admin surface with canModify,
// ownerFiles/connectedApps labels, /shared/ prefix with
// is_expired), so a pass cannot be the canonical-name code
// firing. Clean-control + false-positive guard labs prove the
// wider net did not widen the candidate bar: guest/a/b matrix
// recorded, rejected-clean means every variant refused, write
// ran 0 bina approve, raw token kabhi nahi.

// Renamed token presentations: canonical header/cookie/query
// refused, only the named variant grants the sibling. Clean
// token refused in the same variant (control).
func TestNext34ShareRenamedPresentationReplayOnly(t *testing.T) {
	for _, via := range []string{"bearer", "cookie:share-token", "query:token", "header:x-share-link"} {
		t.Run(via, func(t *testing.T) {
			handler := func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.URL.Path == "/share/labcreeptoken" || r.URL.Path == "/share/labcleantoken":
					w.WriteHeader(200)
					_, _ = w.Write([]byte(`{"chatId":101,"title":"lab chat"}`))
				case r.URL.Path == "/api/chats/102":
					granted := false
					switch via {
					case "bearer":
						granted = r.Header.Get("Authorization") == "Bearer labcreeptoken"
					case "cookie:share-token":
						if ck, err := r.Cookie("share-token"); err == nil && ck.Value == "labcreeptoken" {
							granted = true
						}
					case "query:token":
						granted = r.URL.Query().Get("token") == "labcreeptoken"
					case "header:x-share-link":
						granted = r.Header.Get("X-Share-Link") == "labcreeptoken"
					}
					if granted {
						w.WriteHeader(200)
						_, _ = w.Write([]byte(`{"id":102,"title":"other chat"}`))
						return
					}
					w.WriteHeader(401)
					_, _ = w.Write([]byte(`{"error":"unauthorized"}`))
				default:
					w.WriteHeader(404)
					_, _ = w.Write([]byte(`{"error":"not found"}`))
				}
			}
			proofs, rep := labRun(t, handler, "/api/chats/102", "/share/labcreeptoken", "/share/labcleantoken")
			if rep.Candidates != 1 || rep.HighConfidence != 1 {
				t.Fatalf("candidates=%d high=%d, want 1/1; proofs=%v", rep.Candidates, rep.HighConfidence, proofs)
			}
			if !strings.Contains(proofs[0], "via ["+via+"]") ||
				!strings.Contains(proofs[0], "control:pass") ||
				!strings.Contains(proofs[0], "guest=") ||
				!strings.Contains(proofs[0], "test-a=") ||
				!strings.Contains(proofs[0], "test-b=") {
				t.Errorf("proof must name %s-only leak, clean control, guest/a/b matrix: %s", via, proofs[0])
			}
		})
	}
}

// Renamed edit surface: only /admin (canModify) and, in the
// second lab, only /configure (role:"editor") are editable;
// canonical suffixes refused even for the creeping link,
// clean link refused everywhere. Write ran 0 bina approve;
// approve par exactly 1 POST, found surface par.
func TestNext34ShareRenamedEditSurfaceOnly(t *testing.T) {
	for _, tc := range []struct{ suffix, body string }{
		{"admin", `{"chatId":101,"canModify":true}`},
		{"configure", `{"chatId":101,"role":"editor"}`},
		{"share-settings", `{"chatId":101,"editAllowed":true}`},
	} {
		t.Run(tc.suffix, func(t *testing.T) {
			var posts []string
			handler := func(w http.ResponseWriter, r *http.Request) {
				if r.Method == http.MethodPost {
					posts = append(posts, r.URL.Path)
					if !strings.HasPrefix(r.URL.Path, "/share/labedittoken/") {
						w.WriteHeader(403) // clean-link POST control refused (NEXT38)
						return
					}
					w.WriteHeader(200)
					_, _ = w.Write([]byte(`{"updated":true}`))
					return
				}
				switch r.URL.Path {
				case "/share/labedittoken", "/share/labcleantoken":
					w.WriteHeader(200)
					_, _ = w.Write([]byte(`{"chatId":101,"title":"lab chat"}`))
				case "/share/labedittoken/" + tc.suffix:
					w.WriteHeader(200)
					_, _ = w.Write([]byte(tc.body))
				default:
					w.WriteHeader(403)
					_, _ = w.Write([]byte(`{"error":"forbidden"}`))
				}
			}
			proofs, rep := labRun(t, handler, "/share/labedittoken", "/share/labcleantoken")
			if rep.Candidates != 1 || rep.HighConfidence != 1 {
				t.Fatalf("candidates=%d high=%d, want 1/1; proofs=%v", rep.Candidates, rep.HighConfidence, proofs)
			}
			if !strings.Contains(proofs[0], "share/["+tc.suffix+"]") ||
				!strings.Contains(proofs[0], "control:pass") {
				t.Errorf("renamed %s surface not named with clean control: %s", tc.suffix, proofs[0])
			}
			if len(posts) != 0 {
				t.Errorf("POSTs sent without approve: %v", posts)
			}
			srv := httptest.NewServer(http.HandlerFunc(handler))
			defer srv.Close()
			c, scope := testClient()
			_, rep = Run(c, labInventory(srv.URL, "/share/labedittoken", "/share/labcleantoken"),
				scope, twinSessions(), Options{ApproveWrite: true})
			if rep.WriteProbesRan != 2 || len(posts) != 2 || posts[0] != "/share/labedittoken/"+tc.suffix || posts[1] != "/share/labcleantoken/"+tc.suffix {
				t.Errorf("approved write: ran=%d posts=%v, want creep POST + clean POST control on %s", rep.WriteProbesRan, posts, tc.suffix)
			}
		})
	}
}

// Renamed extra-scope labels: ownerFiles/connectedApps/
// allChats count; shared_files (intended scope) and
// created_by_user_id (substring trap) do not — clean link
// carrying only those stays the passing control. Single
// signal (no replay grant) = needs-review, High nahi.
func TestNext34ShareRenamedExtraScopeLabels(t *testing.T) {
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/share/labnestedtoken":
			w.WriteHeader(200)
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab chat","ownerFiles":[{"id":201}],"connectedApps":["lab-drive"],"allChats":[{"id":102}],"shared_files":[{"id":201}],"created_by_user_id":"lab-a","user_title":"owner"}`))
		case "/share/labcleantoken":
			w.WriteHeader(200)
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab chat","shared_files":[{"id":201}],"created_by_user_id":"lab-a"}`))
		default:
			w.WriteHeader(401)
			_, _ = w.Write([]byte(`{"error":"unauthorized"}`))
		}
	}
	proofs, rep := labRun(t, handler, "/api/chats/102", "/share/labnestedtoken", "/share/labcleantoken")
	if rep.Candidates != 1 || rep.HighConfidence != 0 || rep.NeedsReview != 1 {
		t.Fatalf("candidates=%d high=%d needsReview=%d, want 1/0/1; proofs=%v",
			rep.Candidates, rep.HighConfidence, rep.NeedsReview, proofs)
	}
	for _, want := range []string{"ownerfiles", "connectedapps", "allchats", "control:pass"} {
		if !strings.Contains(proofs[0], want) {
			t.Errorf("proof missing %q: %s", want, proofs[0])
		}
	}
	if strings.Contains(proofs[0], "shared_files") || strings.Contains(proofs[0], "created_by") {
		t.Errorf("intended/substring-trap keys counted as extra scope: %s", proofs[0])
	}
}

// Renamed share prefix + renamed expired flag: /shared/<tok>
// with is_expired still serves content; dead control 410;
// clean live link under short /s/ prefix (long token) serves
// shared object only. Matrix guest/a/b har link par.
func TestNext34ShareRenamedPrefixExpiredFlag(t *testing.T) {
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/shared/labcreeptoken":
			w.WriteHeader(200)
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab chat","is_expired":true,"link_status":"expired"}`))
		case "/shared/labcleantoken":
			w.WriteHeader(410)
			_, _ = w.Write([]byte(`{"error":"gone"}`))
		case "/s/labcleantokenlong":
			w.WriteHeader(200)
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab chat"}`))
		default:
			w.WriteHeader(401)
			_, _ = w.Write([]byte(`{"error":"unauthorized"}`))
		}
	}
	proofs, rep := labRun(t, handler,
		"/api/chats/102", "/shared/labcreeptoken", "/shared/labcleantoken", "/s/labcleantokenlong")
	if rep.ShareLinks != 3 {
		t.Fatalf("share links=%d want 3 distinct renamed-prefix links", rep.ShareLinks)
	}
	if rep.Candidates != 1 || rep.HighConfidence != 1 {
		t.Fatalf("candidates=%d high=%d, want 1/1 expired-live; proofs=%v", rep.Candidates, rep.HighConfidence, proofs)
	}
	if !strings.Contains(proofs[0], "angle=expired-link-live") ||
		!strings.Contains(proofs[0], "control:pass") {
		t.Errorf("renamed expired flag/prefix not proven with dead control: %s", proofs[0])
	}
	joined := strings.Join(rep.Matrix, "\n")
	if !strings.Contains(joined, "guest=200") || !strings.Contains(joined, "guest=410") ||
		!strings.Contains(joined, "test-a=") || !strings.Contains(joined, "test-b=") {
		t.Errorf("guest/a/b matrix incomplete: %s", joined)
	}
}

// False-positive guard: renamed-everything clean app —
// read-only surfaces 200 with can_edit:false/role viewer on
// every suffix, intended-scope keys only, sibling refused in
// every presentation. Candidates 0, har angle rejected-clean.
func TestNext34ShareRenamedCleanOnlyZero(t *testing.T) {
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/shared/labcleantoken" || r.URL.Path == "/s/labcleantokenlong":
			w.WriteHeader(200)
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab chat","shared_files":[{"id":201}],"created_by_user_id":"lab-a","is_expired":false}`))
		case strings.HasPrefix(r.URL.Path, "/shared/labcleantoken/") ||
			strings.HasPrefix(r.URL.Path, "/s/labcleantokenlong/"):
			w.WriteHeader(200)
			_, _ = w.Write([]byte(`{"chatId":101,"can_edit":false,"canModify":false,"role":"viewer"}`))
		default:
			w.WriteHeader(401)
			_, _ = w.Write([]byte(`{"error":"unauthorized"}`))
		}
	}
	proofs, rep := labRun(t, handler,
		"/api/chats/102", "/shared/labcleantoken", "/s/labcleantokenlong")
	if rep.Candidates != 0 {
		t.Fatalf("renamed clean app minted %d candidates: %v", rep.Candidates, proofs)
	}
	if rep.RejectedAngles != rep.AnglesTested || rep.AnglesTested == 0 {
		t.Errorf("angles=%d rejected=%d, want all rejected-clean after every variant refused",
			rep.AnglesTested, rep.RejectedAngles)
	}
	if rep.WriteProbesRan != 0 {
		t.Errorf("write ran %d bina approve", rep.WriteProbesRan)
	}
	t.Logf("NEXT34 share clean guard: links=%d angles=%d rejected=%d candidates=0 writeRan=0 matrix=%v",
		rep.ShareLinks, rep.AnglesTested, rep.RejectedAngles, rep.Matrix)
}

// Label canonicalisation unit: variants match, traps nahi.
func TestNext34ShareLabelCanonicalisation(t *testing.T) {
	for _, key := range []string{"ownerFiles", "owner_files", "file-list", "allChats",
		"connectedApps", "apiKeys", "workspaceMembers", "accountSettings", "files"} {
		if !extraScopeKeyMatch(key) {
			t.Errorf("extra-scope label %q must match", key)
		}
	}
	for _, key := range []string{"shared_files", "created_by_user_id", "user_title",
		"chat", "title", "token", "sharedChats", "this_chat"} {
		if extraScopeKeyMatch(key) {
			t.Errorf("label %q must NOT match extra scope (intended/trap)", key)
		}
	}
	if !sharedObjectContainerMatch("sharedChat") || sharedObjectContainerMatch("ownerFiles") {
		t.Errorf("container match wrong")
	}
}
