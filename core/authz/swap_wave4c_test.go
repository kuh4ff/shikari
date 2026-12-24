package authz

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// Lab: 3 peer accounts + admin + anon. Planted IDOR on
// /api/orders/{id} for GET/POST/PUT/PATCH/DELETE, enforced
// /api/safe/{id}, public /api/public/{id}, soft-200
// /api/soft/{id}. Controls must produce 0 false bypassed.
func swapLab(t *testing.T) (*httptest.Server, *int) {
	t.Helper()
	var mu sync.Mutex
	hits := 0
	owners := map[string]string{"100": "a", "200": "b", "300": "c"}
	mux := http.NewServeMux()
	handle := func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		hits++
		mu.Unlock()
		user := ""
		if c, err := r.Cookie("sess"); err == nil {
			user = c.Value
		}
		parts := strings.Split(strings.Trim(r.URL.Path, "/"), "/")
		id := parts[len(parts)-1]
		kind := parts[1]
		owner := owners[id]
		switch kind {
		case "public":
			fmt.Fprintf(w, `{"id":%q,"title":"public-%s"}`, id, id)
		case "safe":
			if user == "" {
				w.WriteHeader(401)
				fmt.Fprint(w, `{"error":"login required"}`)
			} else if user != owner && user != "admin" {
				w.WriteHeader(403)
				fmt.Fprint(w, `{"error":"forbidden"}`)
			} else {
				fmt.Fprintf(w, `{"id":%q,"owner":%q,"marker":"MARK-%s"}`, id, owner, id)
			}
		case "soft":
			if user != owner {
				fmt.Fprint(w, `{"error":"tenant_mismatch","data":[]}`)
			} else {
				fmt.Fprintf(w, `{"id":%q,"owner":%q,"marker":"MARK-%s"}`, id, owner, id)
			}
		default: // orders: planted IDOR, any authenticated user, any method
			if user == "" {
				w.WriteHeader(401)
				fmt.Fprint(w, `{"error":"login required"}`)
				return
			}
			if owner == "" {
				w.WriteHeader(404)
				fmt.Fprint(w, `{"error":"not found"}`)
				return
			}
			fmt.Fprintf(w, `{"id":%q,"owner":%q,"marker":"MARK-%s","method":%q}`, id, owner, id, r.Method)
		}
	}
	mux.HandleFunc("/api/", handle)
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv, &hits
}

func labArm(name, user, expected string, srv *httptest.Server) SwapArm {
	return SwapArm{Name: name, Expected: expected, Send: func(method, url string, body []byte) *ArmResult {
		req, _ := http.NewRequest(method, url, strings.NewReader(string(body)))
		if user != "" {
			req.AddCookie(&http.Cookie{Name: "sess", Value: user})
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return &ArmResult{Arm: name, Error: err.Error()}
		}
		defer resp.Body.Close()
		buf := make([]byte, 8192)
		n, _ := resp.Body.Read(buf)
		return &ArmResult{Arm: name, Status: resp.StatusCode, Body: string(buf[:n]), BodyLength: n}
	}}
}

func TestWave4CSwapLabThreeAccountsAllMethods(t *testing.T) {
	srv, _ := swapLab(t)
	arms := []SwapArm{
		labArm("test-a", "a", "allow", srv),
		labArm("test-b", "b", "deny", srv),
		labArm("test-c", "c", "deny", srv),
		labArm("test-admin", "admin", "allow", srv),
		labArm("no-session", "", "deny", srv),
	}
	tmpls := []SwapTemplate{
		{ID: "r1", Method: "GET", URL: srv.URL + "/api/orders/100", OwnerArm: "test-a", ObjectID: "100", OtherObjectIDs: []string{"200", "300"}, ObjectOwners: map[string]string{"200": "test-b", "300": "test-c"}, Markers: []string{"MARK-100"}},
		{ID: "r2", Method: "GET", URL: srv.URL + "/api/safe/100", OwnerArm: "test-a", ObjectID: "100", OtherObjectIDs: []string{"200"}, ObjectOwners: map[string]string{"200": "test-b"}, Markers: []string{"MARK-100"}},
		{ID: "r3", Method: "GET", URL: srv.URL + "/api/public/100", OwnerArm: "test-a", ObjectID: "100", OtherObjectIDs: []string{"200"}, ObjectOwners: map[string]string{"200": "test-b"}, Markers: []string{"public-100"}},
		{ID: "r4", Method: "GET", URL: srv.URL + "/api/soft/100", OwnerArm: "test-a", ObjectID: "100", OtherObjectIDs: []string{"200"}, ObjectOwners: map[string]string{"200": "test-b"}, Markers: []string{"MARK-100"}},
	}
	journal := filepath.Join(t.TempDir(), "cells.jsonl")
	eng := &SwapEngine{Arms: arms, Templates: tmpls, Approved: true, JournalPath: journal}
	sum, cells, err := eng.Run()
	if err != nil {
		t.Fatal(err)
	}
	if sum.CellsPlanned == 0 || sum.CellsRun == 0 {
		t.Fatalf("no cells run: %+v", sum)
	}
	// Read method bypassed; write methods are CANDIDATE
	// (needs-review) until own-clone re-read confirm
	// (IDOR remaining lane, improvement 6).
	for _, m := range []string{"GET", "POST", "PUT", "PATCH", "DELETE"} {
		want := "bypassed"
		if m != "GET" {
			want = "needs-review"
		}
		found := false
		for _, c := range cells {
			if c.TemplateID == "r1" && c.Arm == "test-b" && c.Method == m && c.Verdict == want && c.ObjectClass == "original" {
				found = true
			}
		}
		if !found {
			t.Fatalf("planted IDOR method %s for test-b not %s; cells=%+v", m, want, cells)
		}
	}
	// test-c too (no stop-at-first), anon enforced.
	cBypass, anonBypass := 0, 0
	for _, c := range cells {
		if c.Arm == "test-c" && c.Verdict == "bypassed" {
			cBypass++
		}
		if c.Arm == "no-session" && c.Verdict == "bypassed" {
			anonBypass++
		}
		// Controls: safe/public/soft never bypassed (0 FP).
		if c.TemplateID != "r1" && c.Verdict == "bypassed" {
			t.Fatalf("false positive on control template: %+v", c)
		}
	}
	if cBypass == 0 {
		t.Fatal("test-c never bypassed — engine stopped at first peer")
	}
	if anonBypass != 0 {
		t.Fatal("anon bypassed on lab (should be enforced/public)")
	}
	if sum.DistinctFindings == 0 {
		t.Fatal("distinct findings 0")
	}
	// Journal exists and resume sends nothing new for verdict cells.
	if _, err := os.Stat(journal); err != nil {
		t.Fatal(err)
	}
	eng2 := &SwapEngine{Arms: arms, Templates: tmpls, Approved: true, JournalPath: journal}
	sum2, _, err := eng2.Run()
	if err != nil {
		t.Fatal(err)
	}
	if sum2.CellsResumed == 0 || sum2.CellsSent != 0 {
		t.Fatalf("resume should reuse journal, sent=%d resumed=%d", sum2.CellsSent, sum2.CellsResumed)
	}
	_ = json.Marshal
}

func TestWave4CSwapWriteGateAnd429(t *testing.T) {
	srv, _ := swapLab(t)
	arms := []SwapArm{labArm("test-a", "a", "allow", srv), labArm("test-b", "b", "deny", srv), labArm("no-session", "", "deny", srv)}
	tmpls := []SwapTemplate{{ID: "r1", Method: "GET", URL: srv.URL + "/api/orders/100", OwnerArm: "test-a", ObjectID: "100", OtherObjectIDs: []string{"200"}, ObjectOwners: map[string]string{"200": "test-b"}, Markers: []string{"MARK-100"}}}
	eng := &SwapEngine{Arms: arms, Templates: tmpls, Approved: false}
	sum, cells, err := eng.Run()
	if err != nil {
		t.Fatal(err)
	}
	skippedWrites := 0
	for _, c := range cells {
		if (c.Method == "PUT" || c.Method == "DELETE" || c.Method == "PATCH") && c.Verdict == "skipped" {
			skippedWrites++
		}
		if (c.Method == "PUT" || c.Method == "DELETE") && c.Verdict == "bypassed" {
			t.Fatalf("write cell sent without approve: %+v", c)
		}
	}
	if skippedWrites == 0 || sum.CellsSkipped == 0 {
		t.Fatal("unapproved writes must be planned + skipped with reason")
	}
}
