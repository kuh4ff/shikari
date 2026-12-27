package twin

import (
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestNext27ProfileSurface(t *testing.T) {
	srv := New(0)
	addr, stop, err := srv.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	get := func(path, cookie string) (int, string) {
		req, _ := http.NewRequest("GET", "http://"+addr+path, nil)
		if cookie != "" {
			req.AddCookie(&http.Cookie{Name: SessionCookie, Value: cookie})
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	if code, body := get("/api/chats/101", "twin-b"); code != 200 || !strings.Contains(body, `"owner":"twin-a"`) {
		t.Errorf("seeded chat BOLA: %d %s", code, body)
	}
	if code, _ := get("/api/chats/102", "twin-b"); code != 403 {
		t.Errorf("clean chat control: %d", code)
	}
	if code, body := get("/share/seeded-share-token", ""); code != 200 || !strings.Contains(body, `"files"`) {
		t.Errorf("share scope-creep seed: %d %s", code, body)
	}
	if code, body := get("/share/clean-token", ""); code != 200 || strings.Contains(body, `"files"`) {
		t.Errorf("share clean control: %d %s", code, body)
	}
	if code, body := get("/static/chat.js", ""); code != 200 || !strings.Contains(body, "/api/chats/${id}/messages") {
		t.Errorf("chat chunk: %d", code)
	}
	if code, _ := get("/api/connectors", ""); code != 401 {
		t.Errorf("connectors guest: %d", code)
	}
}
