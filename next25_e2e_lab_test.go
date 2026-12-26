package main

// NEXT25 lab E2E (twin seeded, 127.0.0.1 only): Chrome asal
// kese khulta hai + auth kese leta hai, poora proof.
// Headed Chrome (Xvfb, headless OFF), CDP keystrokes (physical
// typing daava nahi), login-page screenshot, launch info
// (binary/profile/CDP port/flags), HttpOnly cookie + token
// capture hash-only, identity A!=B, store 0600, IDOR deal/123
// A=200 B=200 guest=401, benign deal/456 B=403, auth-only
// vertical BAC /api/admin/users guest=401 A=200, login-fail
// exact step, self-signed https exact step nothing stored.
// Run: SHIKARI_NEXT25_LAB=1 CHROME_PATH=<chrome> \
//   SHIKARI_NEXT25_SHOTS=<dir> SHIKARI_NEXT25_STORE=<path> \
//   xvfb-run -a go test -run TestNext25LabE2E -v .

import (
	"crypto/sha256"
	"encoding/hex"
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

func TestNext25LabE2EChromeOpenAuthCapture(t *testing.T) {
	if os.Getenv("SHIKARI_NEXT25_LAB") != "1" {
		t.Skip("lab only: set SHIKARI_NEXT25_LAB=1 + CHROME_PATH, run under xvfb-run")
	}
	if os.Getenv("SHIKARI_AUTH_HEADLESS") == "1" || os.Getenv("DISPLAY") == "" {
		t.Fatal("headed proof requires DISPLAY (xvfb-run -a) and headless OFF")
	}
	chromePath, err := browser.ResolveChromePath("")
	if err != nil {
		t.Fatalf("chrome resolve: %v", err)
	}
	t.Logf("chrome binary: %s version %s", chromePath, chromeVersionOrUnknown(chromePath))
	srv := httptest.NewServer(twin.New(0).Handler())
	defer srv.Close()
	loginURL := srv.URL + twin.LabLoginPath
	shots := os.Getenv("SHIKARI_NEXT25_SHOTS")

	capture := func(role, user string) sessions.Session {
		profile := filepath.Join(t.TempDir(), "p")
		drv := browser.NewCDPLoginDriver(chromePath, profile)
		defer drv.Close()
		if shots != "" {
			drv.ScreenshotPath = filepath.Join(shots, "login-"+role+".png")
		}
		drv.WaitEnter = func() error {
			if err := drv.TypeKeysLab("input[name=username]", user); err != nil {
				return err
			}
			if err := drv.TypeKeysLab("input[name=password]", user); err != nil {
				return err
			}
			if err := drv.PressKeyLab("\r"); err != nil {
				return err
			}
			for i := 0; i < 30; i++ {
				time.Sleep(500 * time.Millisecond)
				if err := drv.EvalJS(`(()=>{if(!localStorage.getItem("access_token")) throw new Error("not yet"); return true})()`); err == nil {
					if shots != "" {
						_ = drv.Screenshot(filepath.Join(shots, "loggedin-"+role+".png"))
					}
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
		info := drv.LaunchInfo()
		if info.CDPPort == "" || info.ProfileDir != profile || info.Headless {
			t.Fatalf("launch info incomplete/headless: %+v", info)
		}
		t.Logf("launch %s: profile=%s cdp_port=%s headed=true flags=%s", role, info.ProfileDir, info.CDPPort, info.Flags)
		var names []string
		httpOnly := false
		for _, c := range res.Session.Cookies {
			sum := sha256.Sum256([]byte(c.Value))
			names = append(names, fmt.Sprintf("%s(httpOnly=%v,sha256:%s)", c.Name, c.HTTPOnly, hex.EncodeToString(sum[:])[:8]))
			httpOnly = httpOnly || c.HTTPOnly
		}
		tokenType := "none"
		if res.Session.Headers["Authorization"] != "" {
			tokenType = "Bearer (localStorage access_token)"
		}
		t.Logf("capture %s: cookies=%v tokens=%d token_type=%s warning=%q (values never shown)", role, names, res.TokenCount, tokenType, res.Warning)
		if !httpOnly || res.TokenCount == 0 || res.Warning != "" {
			t.Fatalf("capture %s: httpOnly=%v tokens=%d warning=%q", role, httpOnly, res.TokenCount, res.Warning)
		}
		if shots != "" {
			fi, err := os.Stat(filepath.Join(shots, "login-"+role+".png"))
			if err != nil || fi.Size() < 1000 {
				t.Fatalf("login screenshot %s missing/small: %v", role, err)
			}
		}
		return res.Session
	}

	sessA := capture("test-a", "twin-a")
	sessB := capture("test-b", "twin-b")
	hashA, _ := probeCapturedIdentity(loginURL, sessA)
	hashB, _ := probeCapturedIdentity(loginURL, sessB)
	if hashA == "" || hashB == "" || hashA == hashB {
		t.Fatalf("identity distinct failed: A set=%v B set=%v equal=%v", hashA != "", hashB != "", hashA == hashB)
	}
	sessA.IdentityHash, sessB.IdentityHash = hashA, hashB
	t.Logf("identity distinct: test-a sha256:%s != test-b sha256:%s", hashA[:12], hashB[:12])

	// Store 0600 (journey lab store when env set, else temp).
	storePath := os.Getenv("SHIKARI_NEXT25_STORE")
	if storePath == "" {
		storePath = filepath.Join(t.TempDir(), "sessions.json")
	}
	st := sessions.NewStore(storePath)
	if err := st.Add(sessA); err != nil {
		t.Fatal(err)
	}
	if err := st.Add(sessB); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Stat(storePath); err != nil || fi.Mode().Perm() != 0o600 {
		t.Fatalf("store perms: %v mode=%v want 0600", err, fi.Mode().Perm())
	}
	t.Logf("store %s mode 0600, test-a+test-b stored", storePath)

	probe := func(path string, sess *sessions.Session) int {
		req, _ := http.NewRequest(http.MethodGet, srv.URL+path, nil)
		if sess != nil {
			if c := sess.HeaderForURL(srv.URL + path); c != "" {
				req.Header.Set("Cookie", c)
			}
			for k, v := range sess.Headers {
				req.Header.Set(k, v)
			}
		}
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		_, _ = io.Copy(io.Discard, resp.Body)
		return resp.StatusCode
	}
	// IDOR seeded + benign control + auth-only vertical BAC.
	if a, b, g := probe("/api/deal/123", &sessA), probe("/api/deal/123", &sessB), probe("/api/deal/123", nil); a != 200 || b != 200 || g != 401 {
		t.Fatalf("deal/123 A=%d B=%d guest=%d want 200/200/401", a, b, g)
	}
	if b := probe("/api/deal/456", &sessB); b != 403 {
		t.Fatalf("benign deal/456 B=%d want 403", b)
	}
	if a, g := probe("/api/admin/users", &sessA), probe("/api/admin/users", nil); a != 200 || g != 401 {
		t.Fatalf("admin/users A=%d guest=%d want 200/401 (auth-only vertical BAC seeded)", a, g)
	}
	t.Logf("seeded: deal/123 A=200 B=200 guest=401 (IDOR), deal/456 B=403 benign, admin/users A=200 guest=401 (vertical BAC) - payable 0, real 0")

	// Login fail: wrong password, Enter, exact next step.
	{
		drv := browser.NewCDPLoginDriver(chromePath, filepath.Join(t.TempDir(), "p"))
		defer drv.Close()
		drv.WaitEnter = func() error {
			_ = drv.TypeKeysLab("input[name=username]", "twin-a")
			_ = drv.TypeKeysLab("input[name=password]", "wrong-lab-pass")
			_ = drv.PressKeyLab("\r")
			time.Sleep(1500 * time.Millisecond)
			return nil
		}
		_, err := sessions.CaptureViaBrowserLogin(drv, sessions.CaptureRequest{
			Role: "test-a", Target: "127.0.0.1", LoginURL: loginURL, OwnAccount: true,
		})
		if err == nil || !strings.Contains(err.Error(), "login incomplete, nothing stored") ||
			!strings.Contains(err.Error(), "press Enter only after the logged-in page") {
			t.Fatalf("login-fail error lacks exact step: %v", err)
		}
		t.Logf("login-fail: exact next step, nothing stored")
	}

	// Self-signed https twin: cert rejected, exact step.
	{
		tlsSrv := httptest.NewTLSServer(twin.New(0).Handler())
		defer tlsSrv.Close()
		drv := browser.NewCDPLoginDriver(chromePath, filepath.Join(t.TempDir(), "p"))
		defer drv.Close()
		drv.WaitEnter = func() error { return nil }
		_, err := sessions.CaptureViaBrowserLogin(drv, sessions.CaptureRequest{
			Role: "test-a", Target: "127.0.0.1", LoginURL: tlsSrv.URL + twin.LabLoginPath, OwnAccount: true,
		})
		if err == nil || !strings.Contains(err.Error(), "TLS certificate was rejected") ||
			!strings.Contains(err.Error(), "never clicks through cert warnings") {
			t.Fatalf("self-signed error lacks exact step: %v", err)
		}
		t.Logf("self-signed https: cert rejected named, exact step, nothing stored, fake PASS 0")
	}
}
