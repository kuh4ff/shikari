package main

// NEXT21 lab E2E (twin seeded, 127.0.0.1 only):
//  1. Headed capture: real Chrome HEADED under Xvfb (no
//     SHIKARI_AUTH_HEADLESS), Enter-flow simulation seam types
//     the lab login + submits, capture reads HttpOnly cookie
//     + token. Human typing on a real desktop stays named
//     unproven (no xdotool in VM) -- this proves headed
//     launch + navigate + Enter seam + CDP read, the whole
//     chain except physical keystrokes.
//  2. Session expiry: captured test-b cookie corrupted
//     (lab) -> live-check Expired (401, guest control) ->
//     degraded prompt + exact re-capture step; test-a stays
//     live, pair degraded named, never "authenticated".
// Run: SHIKARI_NEXT21_LAB=1 CHROME_PATH=<chrome> \
//   xvfb-run -a go test -run TestNext21LabE2E -v .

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

	"shikari/core/browser"
	"shikari/core/sessions"
	"shikari/twin"
)

func TestNext21LabE2EHeadedCaptureAndExpiry(t *testing.T) {
	if os.Getenv("SHIKARI_NEXT21_LAB") != "1" {
		t.Skip("lab only: set SHIKARI_NEXT21_LAB=1 + CHROME_PATH, run under xvfb-run")
	}
	if os.Getenv("SHIKARI_AUTH_HEADLESS") == "1" {
		t.Fatal("headed proof requires SHIKARI_AUTH_HEADLESS unset")
	}
	if os.Getenv("DISPLAY") == "" {
		t.Fatal("headed proof requires DISPLAY (xvfb-run -a)")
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
			// Enter-flow simulation seam: lab typing only.
			js := fmt.Sprintf(`(()=>{document.querySelector('input[name=username]').value=%q;document.querySelector('input[name=password]').value=%q;document.querySelector('form').submit();return true})()`, user, user)
			if err := drv.EvalJS(js); err != nil {
				return err
			}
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
			t.Fatalf("headed capture %s: %v", role, err)
		}
		if res.CookieCount == 0 || res.TokenCount == 0 {
			t.Fatalf("headed capture %s: cookies=%d tokens=%d, want both >0", role, res.CookieCount, res.TokenCount)
		}
		t.Logf("headed capture %s: cookies=%d tokens=%d (values never shown)", role, res.CookieCount, res.TokenCount)
		return res.Session
	}
	sessA := capture("test-a", "twin-a")
	sessB := capture("test-b", "twin-b")

	probe := func(u string, headers map[string]string) (int, error) {
		req, err := http.NewRequest(http.MethodGet, u, nil)
		if err != nil {
			return 0, err
		}
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			return 0, err
		}
		defer resp.Body.Close()
		_, _ = io.Copy(io.Discard, resp.Body)
		return resp.StatusCode, nil
	}
	liveA := sessions.LiveCheckHeadersWithRoutes(probe, srv.URL, sessA, nil)
	if liveA.State != sessions.Live {
		t.Fatalf("test-a live-check = %s (%s), want live", liveA.State, liveA.Note)
	}
	// Expire test-b: corrupt cookie + token (lab only).
	expiredB := sessB
	expiredB.Cookies = append([]sessions.Cookie(nil), sessB.Cookies...)
	for i := range expiredB.Cookies {
		expiredB.Cookies[i].Value = "lab-expired-value"
	}
	expiredB.Headers = map[string]string{"Authorization": "Bearer lab-expired-token"}
	liveB := sessions.LiveCheckHeadersWithRoutes(probe, srv.URL, expiredB, nil)
	if liveB.State != sessions.Expired {
		t.Fatalf("expired test-b live-check = %s (%s), want expired", liveB.State, liveB.Note)
	}
	msg := sessions.RecaptureMessage("test-b", "127.0.0.1")
	if !strings.Contains(msg, "auth capture --role test-b --target 127.0.0.1 --own-account") {
		t.Fatalf("re-capture step not exact: %q", msg)
	}
	if prompt := authSessionPrompt(1); !strings.Contains(prompt, "degraded") {
		t.Fatalf("hunt degraded prompt missing: %q", prompt)
	}
	t.Logf("expiry proof: test-a live, test-b expired (%s), degraded named, re-capture exact", liveB.Note)
}
