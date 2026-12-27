package twin

import (
	"io"
	"net/http"
	"strings"
	"testing"
)

// NEXT30: every share angle seeded WITH its clean control.
func TestNext30ShareSeeds(t *testing.T) {
	srv := New(0)
	addr, stop, err := srv.Start()
	if err != nil {
		t.Fatal(err)
	}
	defer stop()
	req := func(method, path, cookie, shareToken string) (int, string) {
		r, _ := http.NewRequest(method, "http://"+addr+path, strings.NewReader(`{"title":"x"}`))
		if cookie != "" {
			r.AddCookie(&http.Cookie{Name: SessionCookie, Value: cookie})
		}
		if shareToken != "" {
			r.Header.Set("X-Share-Token", shareToken)
		}
		resp, err := http.DefaultClient.Do(r)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(b)
	}
	// Expired/revoked leak vs clean 410 controls.
	if code, body := req("GET", "/share/expired-share-token", "", ""); code != 200 || !strings.Contains(body, `"expired":true`) || !strings.Contains(body, "seeded chat") {
		t.Errorf("expired seed: %d %s", code, body)
	}
	if code, body := req("GET", "/share/revoked-share-token", "", ""); code != 200 || !strings.Contains(body, `"revoked":true`) {
		t.Errorf("revoked seed: %d %s", code, body)
	}
	for _, p := range []string{"/share/clean-expired-token", "/share/clean-revoked-token"} {
		if code, body := req("GET", p, "", ""); code != 410 || strings.Contains(body, "seeded chat") {
			t.Errorf("dead control %s: %d %s", p, code, body)
		}
	}
	// Edit surface: seeded editable, clean refused both methods.
	if code, body := req("GET", "/share/seeded-share-token/edit", "", ""); code != 200 || !strings.Contains(body, `"editable":true`) {
		t.Errorf("edit seed: %d %s", code, body)
	}
	if code, _ := req("GET", "/share/clean-token/edit", "", ""); code != 403 {
		t.Errorf("edit clean control: %d", code)
	}
	if code, _ := req("POST", "/share/seeded-share-token/edit", "", ""); code != 200 {
		t.Errorf("write seed: %d", code)
	}
	if code, _ := req("POST", "/share/clean-token/edit", "", ""); code != 403 {
		t.Errorf("write clean control: %d", code)
	}
	// Token replay: seeded grants list/other/file/connectors,
	// clean grants nothing, guest denied.
	for _, p := range []string{"/api/chats", "/api/chats/102", "/api/files/201/download", "/api/connectors"} {
		if code, _ := req("GET", p, "", "seeded-share-token"); code != 200 {
			t.Errorf("seeded replay %s: %d", p, code)
		}
		if code, _ := req("GET", p, "", "clean-token"); code == 200 {
			t.Errorf("clean replay %s granted (control broken)", p)
		}
		if code, _ := req("GET", p, "", ""); code == 200 {
			t.Errorf("guest %s granted (baseline broken)", p)
		}
	}
}
