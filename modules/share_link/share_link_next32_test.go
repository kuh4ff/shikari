package share_link

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"shikari/discovery"
)

// NEXT32 lab proofs for the three NEXT31 named gaps. Each lab
// server grants ONLY through the new path (cookie-only,
// query-only, nested-only, settings-only), so a pass cannot
// be the old header//edit/top-level code firing. Own lab
// links only, guest shared-object read never a finding, raw
// token never in candidate output, write ran 0 bina approve.

func labInventory(base string, paths ...string) discovery.Inventory {
	inv := discovery.Inventory{Target: "127.0.0.1"}
	for _, p := range paths {
		inv.Endpoints = append(inv.Endpoints, discovery.Endpoint{
			Subdomain: "127.0.0.1", Method: "GET", Path: p, URL: base + p,
			Protocol: "rest", Source: "lab",
		})
	}
	return inv
}

func labRun(t *testing.T, handler http.HandlerFunc, paths ...string) ([]string, *Report) {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	c, scope := testClient()
	cands, rep := Run(c, labInventory(srv.URL, paths...), scope, twinSessions(), Options{})
	var proofs []string
	for _, cd := range cands {
		proofs = append(proofs, cd.Title+" | "+cd.URL+" | "+cd.Confidence+" | "+cd.Proof)
		for _, raw := range []string{"labcreeptoken", "labcleantoken", "labnestedtoken", "labedittoken"} {
			if strings.Contains(cd.URL, raw) || strings.Contains(cd.Proof, raw) || strings.Contains(cd.Title, raw) {
				t.Errorf("candidate leaks raw lab token %q: %s", raw, cd.Proof)
			}
		}
	}
	if rep.WriteProbesRan != 0 {
		t.Errorf("write probes ran %d without approve, want 0", rep.WriteProbesRan)
	}
	if rep.AnglesTested != rep.RejectedAngles+rep.Candidates {
		t.Errorf("angles %d != rejected %d + candidates %d", rep.AnglesTested, rep.RejectedAngles, rep.Candidates)
	}
	return proofs, rep
}

// NEXT32 gap 1: token presentation cookie/query replay. The
// sibling grants ONLY via the named presentation; header (and
// the other new presentation) are refused, clean token is
// refused in the leaking presentation too (control).
func TestNext32ShareCookieQueryReplayOnly(t *testing.T) {
	for _, via := range []string{"cookie", "query"} {
		t.Run(via, func(t *testing.T) {
			handler := func(w http.ResponseWriter, r *http.Request) {
				switch {
				case r.URL.Path == "/share/labcreeptoken" || r.URL.Path == "/share/labcleantoken":
					w.WriteHeader(200)
					_, _ = w.Write([]byte(`{"chat":101,"title":"lab chat"}`))
				case r.URL.Path == "/api/chats/102":
					granted := false
					if via == "cookie" {
						if ck, err := r.Cookie("share_token"); err == nil && ck.Value == "labcreeptoken" {
							granted = true
						}
					} else if r.URL.Query().Get("share_token") == "labcreeptoken" {
						granted = true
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
			if !strings.Contains(proofs[0], "angle=token-replay-cross-object") ||
				!strings.Contains(proofs[0], "via ["+via+"]") ||
				!strings.Contains(proofs[0], "control:pass") {
				t.Errorf("proof does not name %s-only leak with clean control: %s", via, proofs[0])
			}
		})
	}
}

// NEXT32 gap 3: extra-scope keys nested below top level.
// Nested-only leak = one signal, so needs-review (never High
// without the independent replay signal). Empty values and
// keys inside the shared-object container mint nothing.
func TestNext32ShareNestedExtraScope(t *testing.T) {
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/share/labnestedtoken":
			w.WriteHeader(200)
			_, _ = w.Write([]byte(`{"chat":101,"title":"lab chat","owner":{"members":["lab-a"]},"data":{"integrations":["lab-drive"]}}`))
		case "/share/labcleantoken":
			w.WriteHeader(200)
			_, _ = w.Write([]byte(`{"chat":101,"title":"lab chat"}`))
		default:
			w.WriteHeader(401)
			_, _ = w.Write([]byte(`{"error":"unauthorized"}`))
		}
	}
	proofs, rep := labRun(t, handler, "/api/chats/102", "/share/labnestedtoken", "/share/labcleantoken")
	if rep.Candidates != 1 || rep.HighConfidence != 0 || rep.NeedsReview != 1 {
		t.Fatalf("candidates=%d high=%d needsReview=%d, want 1/0/1 (nested single-signal); proofs=%v",
			rep.Candidates, rep.HighConfidence, rep.NeedsReview, proofs)
	}
	if !strings.Contains(proofs[0], "owner.members") || !strings.Contains(proofs[0], "data.integrations") {
		t.Errorf("nested paths not named: %s", proofs[0])
	}

	emptyHandler := func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/share/labnestedtoken":
			w.WriteHeader(200)
			// Empty placeholders + shared-object container
			// contents: intended/ambiguous, never a finding.
			_, _ = w.Write([]byte(`{"id":101,"chat":{"id":101,"files":[{"id":201}]},"files":[],"connectors":null,"owner":{"members":[]}}`))
		case "/share/labcleantoken":
			w.WriteHeader(200)
			_, _ = w.Write([]byte(`{"chat":101,"title":"lab chat"}`))
		default:
			w.WriteHeader(401)
			_, _ = w.Write([]byte(`{"error":"unauthorized"}`))
		}
	}
	proofs, rep = labRun(t, emptyHandler, "/api/chats/102", "/share/labnestedtoken", "/share/labcleantoken")
	if rep.Candidates != 0 {
		t.Fatalf("empty/container extra keys minted %d candidates: %v", rep.Candidates, proofs)
	}
}

// NEXT32 gap 2: edit surface beyond /edit. Only /settings is
// editable (edit/manage/permissions refused even for the
// creeping link); clean link refused everywhere. Write probe
// ran 0 bina approve; with approve exactly 1 POST, to the
// found /settings surface.
func TestNext32ShareEditSurfaceBeyondEdit(t *testing.T) {
	var posts []string
	handler := func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			posts = append(posts, r.URL.Path)
			if r.URL.Path != "/share/labedittoken/settings" {
				w.WriteHeader(403) // clean-link POST control refused (NEXT38)
				return
			}
			w.WriteHeader(200)
			_, _ = w.Write([]byte(`{"updated":true}`))
			return
		}
		switch r.URL.Path {
		case "/share/labedittoken":
			w.WriteHeader(200)
			_, _ = w.Write([]byte(`{"chat":101,"title":"lab chat"}`))
		case "/share/labcleantoken":
			w.WriteHeader(200)
			_, _ = w.Write([]byte(`{"chat":101,"title":"lab chat"}`))
		case "/share/labedittoken/settings":
			w.WriteHeader(200)
			_, _ = w.Write([]byte(`{"chat":101,"can_manage":true}`))
		default:
			w.WriteHeader(403)
			_, _ = w.Write([]byte(`{"error":"forbidden"}`))
		}
	}
	proofs, rep := labRun(t, handler, "/share/labedittoken", "/share/labcleantoken")
	if rep.Candidates != 1 || rep.HighConfidence != 1 {
		t.Fatalf("candidates=%d high=%d, want 1/1; proofs=%v", rep.Candidates, rep.HighConfidence, proofs)
	}
	if !strings.Contains(proofs[0], "angle=read-link-edit-surface") ||
		!strings.Contains(proofs[0], "share/[settings]") ||
		!strings.Contains(proofs[0], "control:pass") {
		t.Errorf("settings-only surface not named with clean control: %s", proofs[0])
	}
	if len(posts) != 0 {
		t.Errorf("POSTs sent without approve: %v", posts)
	}

	// With explicit approve: one write probe to the found
	// surface + NEXT38 clean-link POST control.
	srv := httptest.NewServer(http.HandlerFunc(handler))
	defer srv.Close()
	c, scope := testClient()
	_, rep = Run(c, labInventory(srv.URL, "/share/labedittoken", "/share/labcleantoken"),
		scope, twinSessions(), Options{ApproveWrite: true})
	if rep.WriteProbesRan != 2 || len(posts) != 2 || posts[0] != "/share/labedittoken/settings" || posts[1] != "/share/labcleantoken/settings" {
		t.Errorf("approved write: ran=%d posts=%v, want creep POST + clean POST control", rep.WriteProbesRan, posts)
	}
}
