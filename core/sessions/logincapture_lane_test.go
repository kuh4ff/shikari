package sessions

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// labDriver simulates CDP cookie read after a real HTTP login
// against a local twin: login sets HttpOnly session cookie.
type labDriver struct {
	base, user string
	jar        []*http.Cookie
}

func (d *labDriver) OpenLogin(url string) error {
	resp, err := http.Post(d.base+"/login", "application/x-www-form-urlencoded",
		strings.NewReader("user="+d.user))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	d.jar = resp.Cookies()
	return nil
}
func (d *labDriver) Cookies(host string) ([]Cookie, error) {
	var out []Cookie
	for _, c := range d.jar {
		out = append(out, Cookie{Name: c.Name, Value: c.Value, Domain: host, HTTPOnly: c.HttpOnly, FlagsKnown: true})
	}
	// foreign cookie must be filtered out
	out = append(out, Cookie{Name: "tracker", Value: "x", Domain: "evil.example"})
	return out, nil
}
func (d *labDriver) StorageTokens() (map[string]string, error) {
	return map[string]string{"access_token": "lab-token-" + d.user, "theme": "dark"}, nil
}
func (d *labDriver) Close() error { return nil }

func TestBrowserLoginCaptureLab(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/login", func(w http.ResponseWriter, r *http.Request) {
		r.ParseForm()
		http.SetCookie(w, &http.Cookie{Name: "session", Value: "sess-" + r.FormValue("user"), HttpOnly: true, Path: "/"})
		http.SetCookie(w, &http.Cookie{Name: "refresh_token", Value: "ref-" + r.FormValue("user"), HttpOnly: true, Path: "/"})
	})
	mux.HandleFunc("/me", func(w http.ResponseWriter, r *http.Request) {
		c, _ := r.Cookie("session")
		if c == nil {
			w.WriteHeader(401)
			return
		}
		w.Write([]byte(`{"id":"` + strings.TrimPrefix(c.Value, "sess-") + `"}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://")

	capture := func(role, user string) Session {
		res, err := CaptureViaBrowserLogin(&labDriver{base: srv.URL, user: user},
			CaptureRequest{Role: role, Target: host, LoginURL: srv.URL + "/login", OwnAccount: true})
		if err != nil {
			t.Fatal(err)
		}
		if res.CookieCount != 2 || res.TokenCount != 1 {
			t.Fatalf("cookies=%d tokens=%d want 2/1 (foreign filtered)", res.CookieCount, res.TokenCount)
		}
		s := res.Session
		// identity probe like hunt does
		req, _ := http.NewRequest("GET", srv.URL+"/me", nil)
		req.Header.Set("Cookie", s.Header())
		resp, err := http.DefaultClient.Do(req)
		if err != nil || resp.StatusCode != 200 {
			t.Fatalf("me probe %v %v", resp, err)
		}
		buf := make([]byte, 128)
		n, _ := resp.Body.Read(buf)
		s.IdentityHash = ExtractIdentityHash(string(buf[:n]))
		if s.IdentityHash == "" {
			t.Fatal("identity hash empty")
		}
		return s
	}
	a := capture("test-a", "alice")
	b := capture("test-b", "bob")
	if ok, why := PairReady(a, b, true, true); !ok {
		t.Fatal(why)
	}
	// same account twice must fail closed
	a2 := capture("test-b", "alice")
	if ok, _ := PairReady(a, a2, true, true); ok {
		t.Fatal("same account pair must not be ready")
	}
	// no attestation refused
	if _, err := CaptureViaBrowserLogin(&labDriver{base: srv.URL, user: "x"},
		CaptureRequest{Role: "test-a", Target: host, LoginURL: srv.URL}); err == nil {
		t.Fatal("own-account attestation must be required")
	}
	// refresh decisions
	if DecideRefresh(a, true, time.Now()) != RefreshNone {
		t.Fatal("live -> none")
	}
	if DecideRefresh(a, false, time.Now()) != RefreshToken {
		t.Fatal("expired + refresh cookie -> silent refresh")
	}
	noRef := Session{Cookies: []Cookie{{Name: "session", Value: "x"}}}
	if DecideRefresh(noRef, false, time.Now()) != RefreshRelogin {
		t.Fatal("expired no refresh -> relogin")
	}
}
