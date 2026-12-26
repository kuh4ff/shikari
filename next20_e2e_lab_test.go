package main

// NEXT20 lab E2E: asal Chrome (headless CDP) -> twin /lab-login
// -> capture test-a + test-b (HttpOnly cookie + access token)
// -> identity probe distinct -> store validate -> IDOR swap
// matrix two-signal + benign control. Sirf lab: twin seeded
// accounts, 127.0.0.1. Run:
//   SHIKARI_NEXT20_LAB=1 SHIKARI_AUTH_HEADLESS=1 \
//   CHROME_PATH=<chrome> go test -run TestNext20LabE2E -v .

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"shikari/core/authz"
	"shikari/core/browser"
	"shikari/core/sessions"
	"shikari/twin"
)

func TestNext20LabE2EAuthCaptureToIDOR(t *testing.T) {
	if os.Getenv("SHIKARI_NEXT20_LAB") != "1" {
		t.Skip("lab only: set SHIKARI_NEXT20_LAB=1 + CHROME_PATH")
	}
	chromePath, err := browser.ResolveChromePath("")
	if err != nil {
		t.Fatalf("chrome resolve: %v", err)
	}
	srv := httptest.NewServer(twin.New(0).Handler())
	defer srv.Close()
	loginURL := srv.URL + twin.LabLoginPath

	capture := func(role, user string) sessions.Session {
		profile := filepath.Join(t.TempDir(), "p")
		drv := browser.NewCDPLoginDriver(chromePath, profile)
		defer drv.Close()
		drv.WaitEnter = func() error {
			// Lab typing: form bharo, submit, token page ka wait.
			js := fmt.Sprintf(`(()=>{document.querySelector('input[name=username]').value=%q;document.querySelector('input[name=password]').value=%q;document.querySelector('form').submit();return true})()`, user, user)
			if err := drv.EvalJS(js); err != nil {
				return err
			}
			// Poll until the post-login page seeded storage.
			for i := 0; i < 30; i++ {
				time.Sleep(500 * time.Millisecond)
				if err := drv.EvalJS(`(()=>{if(!localStorage.getItem("access_token")) throw new Error("not yet"); return true})()`); err == nil {
					return nil
				}
			}
			return fmt.Errorf("post-login page never seeded access_token")
		}
		res, err := sessions.CaptureViaBrowserLogin(drv, sessions.CaptureRequest{
			Role: role, Target: "127.0.0.1", LoginURL: loginURL, OwnAccount: true,
		})
		if err != nil {
			t.Fatalf("capture %s: %v", role, err)
		}
		if res.CookieCount == 0 {
			t.Fatalf("capture %s: 0 cookies (HttpOnly CDP read failed)", role)
		}
		foundHTTPOnly := false
		for _, c := range res.Session.Cookies {
			if c.Name == twin.SessionCookie && c.HTTPOnly {
				foundHTTPOnly = true
			}
		}
		if !foundHTTPOnly {
			t.Fatalf("capture %s: HttpOnly %s cookie missing: %+v", role, twin.SessionCookie, res.Session.Cookies)
		}
		if auth := res.Session.Headers["Authorization"]; !strings.Contains(auth, "lab-access-") {
			t.Fatalf("capture %s: Authorization must carry access token, got %q", role, auth)
		}
		hash, route := probeCapturedIdentity(loginURL, res.Session)
		if hash == "" {
			t.Fatalf("capture %s: identity probe found no route", role)
		}
		t.Logf("capture %s: cookies=%d tokens=%d identity via %s hash=%s", role, res.CookieCount, res.TokenCount, route, hash[:12])
		res.Session.IdentityHash = hash
		return res.Session
	}

	a := capture("test-a", "twin-a")
	b := capture("test-b", "twin-b")
	if a.IdentityHash == b.IdentityHash {
		t.Fatal("test-a/test-b identity hashes must differ")
	}
	if ok, why := sessions.PairReady(a, b, true, true); !ok {
		t.Fatalf("PairReady: %s", why)
	}
	// Store + validate chain (same-account recapture must fail).
	store := sessions.NewStore(filepath.Join(t.TempDir(), "config", "sessions.json"))
	if err := sessions.ValidateCapture(a, "127.0.0.1", nil); err != nil {
		t.Fatal(err)
	}
	if err := store.Add(a); err != nil {
		t.Fatal(err)
	}
	existing, _ := store.Load()
	if err := sessions.ValidateCapture(b, "127.0.0.1", existing); err != nil {
		t.Fatal(err)
	}
	if err := store.Add(b); err != nil {
		t.Fatal(err)
	}
	dup := a
	dup.Role = "test-b"
	if err := sessions.ValidateCapture(dup, "127.0.0.1", existing); err == nil {
		t.Fatal("same account as test-b must FAIL validate")
	}

	// IDOR swap matrix: A object /api/deal/123, arms A/B/guest +
	// benign control /api/order/78 (twin-c object, B forbidden)
	// + missing-id control.
	get := func(path string, sess *sessions.Session) (int, string) {
		req, _ := http.NewRequest(http.MethodGet, srv.URL+path, nil)
		if sess != nil {
			if c := sess.HeaderForURL(srv.URL + path); c != "" {
				req.Header.Set("Cookie", c)
			}
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(resp.Body)
		return resp.StatusCode, string(body)
	}
	aStatus, aBody := get("/api/deal/123", &a)
	bStatus, bBody := get("/api/deal/123", &b)
	gStatus, _ := get("/api/deal/123", nil)
	t.Logf("deal/123 A=%d B=%d guest=%d", aStatus, bStatus, gStatus)
	if aStatus != 200 || bStatus != 200 || gStatus != 401 {
		t.Fatalf("swap arms: A=%d B=%d guest=%d", aStatus, bStatus, gStatus)
	}
	// Two signals: (1) B body == A body byte-equal incl owner,
	// (2) authz verdict confirmed.
	if aBody != bBody || !strings.Contains(bBody, `"owner":"twin-a"`) {
		t.Fatalf("signal1 body mismatch: A=%s B=%s", aBody, bBody)
	}
	verdict := authz.VerdictFor(
		&authz.ArmResult{Arm: "baseline", Status: aStatus, Body: aBody},
		&authz.ArmResult{Arm: "account-b", Status: bStatus, Body: bBody},
		true)
	t.Logf("authz verdict deal/123: %s", verdict)
	if !strings.Contains(strings.ToLower(verdict), "bypass") && !strings.Contains(strings.ToLower(verdict), "confirm") && !strings.Contains(strings.ToLower(verdict), "bola") && !strings.Contains(strings.ToLower(verdict), "idor") {
		t.Fatalf("signal2 verdict not confirmed-grade: %s", verdict)
	}
	// Benign control: order/78 is twin-c's; B must be refused.
	cStatus, _ := get("/api/order/78", &b)
	mStatus, _ := get("/api/deal/999999999", &b)
	t.Logf("control order/78 as B=%d missing=%d", cStatus, mStatus)
	if cStatus == 200 {
		t.Fatal("benign control leaked: order/78 as test-b returned 200")
	}
	if mStatus != 404 {
		t.Fatalf("missing-id control: %d", mStatus)
	}
	// Clean route: /api/user/me per-role own profile, no leak.
	_, meA := get("/api/user/me", &a)
	_, meB := get("/api/user/me", &b)
	if meA == meB {
		t.Fatal("/api/user/me must differ per role (clean route)")
	}
	t.Logf("E2E PASS: capture a/b distinct, IDOR seeded confirmed, controls clean, payable 0 (lab seeded)")
}
