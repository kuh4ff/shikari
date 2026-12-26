package twin

import (
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
)

func TestNext20LabLoginSetsHttpOnlyCookieAndTokenPage(t *testing.T) {
	srv := httptest.NewServer(New(0).Handler())
	defer srv.Close()

	resp, err := http.Get(srv.URL + LabLoginPath)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(body), `name="username"`) {
		t.Fatalf("login page: %d %s", resp.StatusCode, body)
	}

	form := url.Values{"username": {"twin-a"}, "password": {"twin-a"}}
	resp, err = http.PostForm(srv.URL+LabLoginPath, form)
	if err != nil {
		t.Fatal(err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(body), "logged in as twin-a") {
		t.Fatalf("login post: %d %s", resp.StatusCode, body)
	}
	var sess *http.Cookie
	for _, c := range resp.Cookies() {
		if c.Name == SessionCookie {
			sess = c
		}
	}
	if sess == nil || sess.Value != "twin-a" || !sess.HttpOnly {
		t.Fatalf("session cookie must be HttpOnly twin-a: %+v", sess)
	}
	if !strings.Contains(string(body), `localStorage.setItem("access_token"`) {
		t.Fatal("token page must seed localStorage access_token")
	}

	// Wrong password: 401, no cookie.
	form = url.Values{"username": {"twin-a"}, "password": {"wrong"}}
	resp, err = http.PostForm(srv.URL+LabLoginPath, form)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("wrong password status %d", resp.StatusCode)
	}
	for _, c := range resp.Cookies() {
		if c.Name == SessionCookie && c.Value != "" {
			t.Fatal("failed login must not set session cookie")
		}
	}
}
