package main

// NEXT22 lab E2E (twin seeded, 127.0.0.1 only): headed auth
// capture with REAL CDP keystrokes. VM me xdotool nahi hai,
// physical typing ka daava nahi -- par Input.dispatchKeyEvent
// wahi keydown/input/keyup event path hai jo physical typing
// page me banati hai (JS .value set koi key event nahi bhejta).
// Proof: page-side listener keydown+input ginata hai, Enter
// form submit karta hai, capture HttpOnly cookie + token
// padhta hai, identity A!=B, test-b expire -> degraded named,
// re-capture (phir keystrokes) -> pair live + benign control
// (guest refused, own session ok).
// Run: SHIKARI_NEXT22_LAB=1 CHROME_PATH=<chrome> \
//   xvfb-run -a go test -run TestNext22LabE2E -v .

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

func TestNext22LabE2EHeadedKeystrokeCaptureExpiryRecapture(t *testing.T) {
	if os.Getenv("SHIKARI_NEXT22_LAB") != "1" {
		t.Skip("lab only: set SHIKARI_NEXT22_LAB=1 + CHROME_PATH, run under xvfb-run")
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
			// Count real key/input events page-side first.
			if err := drv.EvalJS(`(()=>{window.__keys=0;window.__inputs=0;addEventListener('keydown',()=>window.__keys++);addEventListener('input',()=>window.__inputs++);return true})()`); err != nil {
				return err
			}
			if err := drv.TypeKeysLab("input[name=username]", user); err != nil {
				return fmt.Errorf("type username: %w", err)
			}
			if err := drv.TypeKeysLab("input[name=password]", user); err != nil {
				return fmt.Errorf("type password: %w", err)
			}
			// Keystroke proof BEFORE submit navigates away:
			// every typed char must have produced keydown+input.
			var counts string
			_ = counts
			if err := drv.EvalJS(fmt.Sprintf(`(()=>{if(window.__keys<%d||window.__inputs<%d) throw new Error("keys="+window.__keys+" inputs="+window.__inputs); return true})()`, 2*len(user), 2*len(user))); err != nil {
				return fmt.Errorf("keystroke events missing (JS value-set would look like this): %w", err)
			}
			// Enter submits the form -- human login path.
			if err := drv.PressKeyLab("\r"); err != nil {
				return fmt.Errorf("press enter: %w", err)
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
			t.Fatalf("headed keystroke capture %s: %v", role, err)
		}
		if res.CookieCount == 0 || res.TokenCount == 0 {
			t.Fatalf("capture %s: cookies=%d tokens=%d, want both >0", role, res.CookieCount, res.TokenCount)
		}
		httpOnly := false
		for _, c := range res.Session.Cookies {
			if c.HTTPOnly {
				httpOnly = true
			}
		}
		if !httpOnly {
			t.Fatalf("capture %s: no HttpOnly cookie captured (CDP read proof missing)", role)
		}
		t.Logf("headed keystroke capture %s: cookies=%d tokens=%d httpOnly=true (values never shown)", role, res.CookieCount, res.TokenCount)
		return res.Session
	}

	sessA := capture("test-a", "twin-a")
	sessB := capture("test-b", "twin-b")

	// Identity distinct (hash only).
	hashA, _ := probeCapturedIdentity(loginURL, sessA)
	hashB, _ := probeCapturedIdentity(loginURL, sessB)
	if hashA == "" || hashB == "" || hashA == hashB {
		t.Fatalf("identity distinct proof failed: hashA set=%v hashB set=%v equal=%v", hashA != "", hashB != "", hashA == hashB)
	}
	t.Logf("identity distinct: test-a != test-b (hash-only)")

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
	if live := sessions.LiveCheckHeadersWithRoutes(probe, srv.URL, sessA, nil); live.State != sessions.Live {
		t.Fatalf("test-a live-check=%s (%s) want live", live.State, live.Note)
	}
	if live := sessions.LiveCheckHeadersWithRoutes(probe, srv.URL, sessB, nil); live.State != sessions.Live {
		t.Fatalf("test-b live-check=%s (%s) want live", live.State, live.Note)
	}

	// Expire test-b -> degraded named everywhere it matters.
	expiredB := sessB
	expiredB.Cookies = append([]sessions.Cookie(nil), sessB.Cookies...)
	for i := range expiredB.Cookies {
		expiredB.Cookies[i].Value = "lab-expired-value"
	}
	expiredB.Headers = map[string]string{"Authorization": "Bearer lab-expired-token"}
	if live := sessions.LiveCheckHeadersWithRoutes(probe, srv.URL, expiredB, nil); live.State != sessions.Expired {
		t.Fatalf("expired test-b live-check=%s (%s) want expired", live.State, live.Note)
	}
	if prompt := authSessionPrompt(1); !strings.Contains(prompt, "degraded") {
		t.Fatalf("hunt degraded prompt missing: %q", prompt)
	}
	if msg := sessions.RecaptureMessage("test-b", "127.0.0.1"); !strings.Contains(msg, "auth capture --role test-b --target 127.0.0.1 --own-account") {
		t.Fatalf("exact re-capture step missing: %q", msg)
	}
	t.Logf("expiry degraded named + exact re-capture step")

	// Re-capture test-b (keystrokes again) -> pair live.
	sessB2 := capture("test-b", "twin-b")
	if live := sessions.LiveCheckHeadersWithRoutes(probe, srv.URL, sessB2, nil); live.State != sessions.Live {
		t.Fatalf("re-captured test-b live-check=%s (%s) want live", live.State, live.Note)
	}
	hashB2, _ := probeCapturedIdentity(loginURL, sessB2)
	if hashB2 == "" || hashB2 == hashA {
		t.Fatalf("re-captured identity distinct failed")
	}

	// Benign control: guest refused on identity route, own
	// session accepted -- the pair-live verdict rests on a
	// route that actually differentiates.
	guestStatus, _ := probe(srv.URL+"/api/user/me", nil)
	if guestStatus == 200 {
		t.Fatalf("benign control failed: guest got 200 on /api/user/me")
	}
	t.Logf("benign control: guest /api/user/me=%d (refused), pair live after re-capture", guestStatus)
}
