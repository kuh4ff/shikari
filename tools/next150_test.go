package tools

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
)

// Auth5 lab twin: guest 401, session 200 owner; marker
// session cookie, control guest. Shape har tool, farak
// journal row alag, leak 0. Asal binary run cewl/jwt_tool
// scratch journal me; baki 3 binary absent named-baki,
// shape proof ran daava nahi, distinct +0.
func TestAuth5LabLoginTwin(t *testing.T) {
	var mu sync.Mutex
	seen := map[string]int{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		c, err := r.Cookie("session")
		mu.Lock()
		if err == nil && c.Value == "lab-test-a" {
			seen["session"]++
		} else {
			seen["guest"]++
		}
		mu.Unlock()
		if err != nil || c.Value != "lab-test-a" {
			w.WriteHeader(401)
			w.Write([]byte(`{"error":"unauthorized"}`))
			return
		}
		w.Write([]byte(`{"id":"test-a","owner":true}`))
	}))
	defer srv.Close()
	secret := "lab-test-a"
	for _, tool := range Auth5Tools {
		t.Run(tool, func(t *testing.T) {
			argv, note, ok := Auth5LabShape(tool, srv.URL)
			if !ok || len(argv) == 0 || note == "" {
				t.Fatalf("shape: %v %q", argv, note)
			}
			if Auth5LeakScan(secret, strings.Join(argv, " "), note) {
				t.Fatalf("shape me secret leak: %v", argv)
			}
			if tool == "jwt_tool" && !strings.Contains(note, "process-list exposure") {
				t.Fatalf("jwt argv exposure named: %q", note)
			}
			if tool == "cewl" && !strings.Contains(note, "brute-force 0") {
				t.Fatalf("cewl seema: %q", note)
			}
			if tool == "zaproxy" && !strings.Contains(strings.Join(argv, " "), "127.0.0.1") {
				t.Fatalf("zaproxy lab-local: %v", argv)
			}
			// Farak: guest arm 401, session arm 200 owner,
			// alag journal row.
			var rows []Auth5JournalRow
			for _, arm := range []string{"guest", "session"} {
				req, _ := http.NewRequest(http.MethodGet, srv.URL+"/api/me", nil)
				if arm == "session" {
					req.AddCookie(&http.Cookie{Name: "session", Value: secret})
				}
				resp, err := http.DefaultClient.Do(req)
				if err != nil {
					t.Fatal(err)
				}
				resp.Body.Close()
				rows = append(rows, Auth5JournalRow{Tool: tool, Arm: arm,
					Status: resp.StatusCode, Owner: resp.StatusCode == 200,
					Leak: Auth5LeakScan(secret, strings.Join(argv, " "))})
			}
			if rows[0].Status != 401 || rows[1].Status != 200 || rows[0].Leak || rows[1].Leak {
				t.Fatalf("guest/session farak: %+v", rows)
			}
		})
	}
	if seen["session"] != 5 || seen["guest"] != 5 {
		t.Fatalf("twin server-side dekha: %v", seen)
	}
}
