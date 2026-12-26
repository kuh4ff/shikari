package sessions

// NEXT25: login-incomplete exact next step + junk-cookie warning.

import (
	"strings"
	"testing"
)

type next25Driver struct {
	cookies []Cookie
	tokens  map[string]string
}

func (d next25Driver) OpenLogin(string) error           { return nil }
func (d next25Driver) Cookies(string) ([]Cookie, error) { return d.cookies, nil }
func (d next25Driver) StorageTokens() (map[string]string, error) {
	return d.tokens, nil
}
func (d next25Driver) Close() error { return nil }

func TestNext25LoginIncompleteExactStep(t *testing.T) {
	_, err := CaptureViaBrowserLogin(next25Driver{}, CaptureRequest{
		Role: "test-a", Target: "127.0.0.1", LoginURL: "http://127.0.0.1/lab-login", OwnAccount: true,
	})
	if err == nil || !strings.Contains(err.Error(), "nothing stored") ||
		!strings.Contains(err.Error(), "press Enter only after the logged-in page") ||
		!strings.Contains(err.Error(), "auth add --role test-a --paste") {
		t.Fatalf("login-incomplete error lacks exact next step: %v", err)
	}
}

func TestNext25JunkCookieWarning(t *testing.T) {
	res, err := CaptureViaBrowserLogin(next25Driver{
		cookies: []Cookie{{Name: "_ga", Value: "x", Domain: "127.0.0.1"}},
	}, CaptureRequest{
		Role: "test-a", Target: "127.0.0.1", LoginURL: "http://127.0.0.1/lab-login", OwnAccount: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(res.Warning, "pre-login tracking cookie") {
		t.Fatalf("junk cookie stored without warning: %+v", res)
	}
	res2, err := CaptureViaBrowserLogin(next25Driver{
		cookies: []Cookie{{Name: "twin-session", Value: "x", Domain: "127.0.0.1", HTTPOnly: true}},
	}, CaptureRequest{
		Role: "test-a", Target: "127.0.0.1", LoginURL: "http://127.0.0.1/lab-login", OwnAccount: true,
	})
	if err != nil {
		t.Fatal(err)
	}
	if res2.Warning != "" {
		t.Fatalf("auth cookie warned wrongly: %q", res2.Warning)
	}
}
