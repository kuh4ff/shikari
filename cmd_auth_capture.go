package main

// shikari auth capture --role test-a --target host --login-url URL --own-account
// Browser-login capture: user sirf login + Enter, tool CDP se
// HttpOnly cookie + token khud padhta hai. Value kabhi print nahi.
//
// NEXT20 chain fix: attestation/role/URL validation Chrome
// resolve se PEHLE (pehle --own-account bhulne par bhi Chrome
// error aata tha - user galat cheez fix karta rehta tha),
// capture ke baad identity probe (IdentityHash kabhi set hi
// nahi hota tha, isliye PairReady hamesha "identity not
// verified" par atka tha), aur exact next-step print.

import (
	"crypto/tls"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"shikari/core"
	"shikari/core/browser"
	"shikari/core/sessions"
)

// captureLoginURL derives the login page URL (NEXT25). The
// user-typed origin (scheme+host+port from --target, else the
// scope seed_origin) is preserved: before, --target
// http://127.0.0.1:12925 silently opened https://127.0.0.1/login
// (port+scheme dropped, connection refused on a healthy lab
// target - live-caught NEXT25). Explicit --login-url wins.
func captureLoginURL(explicit, targetRaw, scopeOrigin, target string) string {
	if explicit != "" {
		return explicit
	}
	if origin, host, err := core.ParseSeedOrigin(targetRaw); err == nil && origin != "" && host == target {
		return origin + "/login"
	}
	if scopeOrigin != "" {
		if origin, host, err := core.ParseSeedOrigin(scopeOrigin); err == nil && origin != "" && host == target {
			return origin + "/login"
		}
	}
	return "https://" + target + "/login"
}

func chromeVersionOrUnknown(path string) string {
	if v := chromeVersion(path); v != "" {
		return v
	}
	return "unreadable"
}

func cmdAuthCapture(args []string) error {
	role := flagVal(args, "--role", "test-a")
	// 1. Attestation first - safety gate, exact step.
	if !hasFlag(args, "--own-account") {
		return fmt.Errorf("auth capture: --own-account attestation required (only your OWN test accounts, never anyone else's) - re-run: `shikari auth capture --role %s --target <host> --own-account`", role)
	}
	if role != "test-a" && role != "test-b" && role != "test-admin" {
		return fmt.Errorf("auth capture: --role must be test-a, test-b or test-admin (got %q) - IDOR needs two distinct own accounts: capture test-a first, then test-b", role)
	}
	targetRaw := flagVal(args, "--target", "")
	target := sessions.NormalizeTarget(targetRaw)
	scopeOrigin := ""
	if sc, err := loadScope(args); err == nil {
		scopeOrigin = sc.SeedOrigin
		if target == "" {
			target = sessions.NormalizeTarget(sc.Target)
		}
	}
	loginURL := ""
	if target != "" {
		loginURL = captureLoginURL(flagVal(args, "--login-url", ""), targetRaw, scopeOrigin, target)
	}
	if target == "" {
		return fmt.Errorf("usage: shikari auth capture --role test-a --target <host> [--login-url <url>] --own-account (target = the host you own/are authorized to test)")
	}
	if u, err := url.Parse(loginURL); err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return fmt.Errorf("auth capture: --login-url %q is not a valid http(s) URL - pass the full login page URL, e.g. --login-url https://%s/login", loginURL, target)
	} else if sessions.NormalizeTarget(u.Hostname()) != target {
		return fmt.Errorf("auth capture: login URL host %s does not match --target %s - capture is target-bound so cookies can never leak to another host; fix one of the two", u.Hostname(), target)
	}
	// 2. Chrome resolve - error carries exact install step.
	chromePath, err := browser.ResolveChromePath(flagVal(args, "--chrome", ""))
	if err != nil {
		return fmt.Errorf("auth capture: %w (no Chrome? paste fallback: `shikari auth add --role %s --paste`)", err, role)
	}
	profile, err := os.MkdirTemp("", "shikari-auth-"+role+"-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(profile)
	drv := browser.NewCDPLoginDriver(chromePath, filepath.Join(profile, "p"))
	drv.ScreenshotPath = flagVal(args, "--screenshot", "")
	defer drv.Close()
	// NEXT25 observability: exactly which Chrome, which page,
	// which isolated profile - "Chrome PASS" alone proved
	// nothing about how auth capture opens (user order).
	fmt.Printf("auth capture: opening %s in Chrome at %s (version %s), isolated profile %s\n",
		loginURL, chromePath, chromeVersionOrUnknown(chromePath), filepath.Join(profile, "p"))
	res, err := sessions.CaptureViaBrowserLogin(drv, sessions.CaptureRequest{
		Role: role, Target: target, LoginURL: loginURL, OwnAccount: true,
	})
	if info := drv.LaunchInfo(); info.CDPPort != "" {
		fmt.Printf("auth capture: Chrome launched headed, CDP port %s, flags %s\n", info.CDPPort, info.Flags)
	}
	if err != nil {
		return err
	}
	if res.Warning != "" {
		fmt.Println("auth capture: warning - " + res.Warning)
	}
	// 3. Identity probe: guest-refused /me-class route se
	// IdentityHash. Na mile to named unknown - fake nahi.
	if hash, route := probeCapturedIdentity(loginURL, res.Session); hash != "" {
		res.Session.IdentityHash = hash
		res.IdentityHash = hash
		fmt.Printf("auth capture: identity verified via %s (hash only, value never shown)\n", route)
	} else {
		fmt.Println("auth capture: identity route not found (no /me-class route differentiated guest vs session) - session stored, distinctness stays unproven until `shikari auth test` / hunt live-check")
	}
	st := sessions.NewStore(sessionStorePath(args))
	existing, _ := st.Load()
	if err := sessions.ValidateCapture(res.Session, target, existing); err != nil {
		return fmt.Errorf("auth capture: %v (nothing stored)", err)
	}
	if err := st.Add(res.Session); err != nil {
		return err
	}
	fmt.Printf("auth capture: %s for %s stored (%d cookie(s), %d token(s), value never shown) in %s\n", role, target, res.CookieCount, res.TokenCount, st.Path)
	// 4. Exact next step - chain yahi se aage badhta hai.
	stored, _ := st.Load()
	have := map[string]bool{}
	for _, s := range sessions.ForTarget(stored, target) {
		have[s.Role] = true
	}
	switch {
	case !have["test-a"]:
		fmt.Printf("next: capture the first account: `shikari auth capture --role test-a --target %s --own-account`\n", target)
	case !have["test-b"]:
		fmt.Printf("next: capture the SECOND distinct own account: `shikari auth capture --role test-b --target %s --own-account` (different login than test-a, warna IDOR prove nahi hoga)\n", target)
	default:
		fmt.Println("next: test-a + test-b dono stored - `shikari auth test` (live-check) phir `shikari hunt --safe` / `shikari idor` (sessions auto-use hote hain)")
	}
	return nil
}

// probeCapturedIdentity tries the /me-class identity routes on
// the login origin: guest must be refused and the captured
// session must return a stable identity field. Hash only.
func probeCapturedIdentity(loginURL string, sess sessions.Session) (string, string) {
	u, err := url.Parse(loginURL)
	if err != nil {
		return "", ""
	}
	origin := u.Scheme + "://" + u.Host
	client := &http.Client{
		Timeout: 10 * time.Second,
		// Lab/self-signed targets: identity probe is read-only
		// GET on the capture target itself.
		Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}, //nolint:gosec // own target, read-only
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	get := func(path string, withSession bool) (int, string) {
		req, err := http.NewRequest(http.MethodGet, origin+path, nil)
		if err != nil {
			return 0, ""
		}
		if withSession {
			if c := sess.HeaderForURL(origin + path); c != "" {
				req.Header.Set("Cookie", c)
			}
			for k, v := range sess.Headers {
				req.Header.Set(k, v)
			}
		}
		resp, err := client.Do(req)
		if err != nil {
			return 0, ""
		}
		defer resp.Body.Close()
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
		return resp.StatusCode, string(body)
	}
	for _, path := range sessions.IdentityRoutes {
		guestStatus, _ := get(path, false)
		if guestStatus == 200 || guestStatus == 0 {
			continue // public/unreachable route proves nothing
		}
		status, body := get(path, true)
		if status != 200 {
			continue
		}
		if hash := sessions.ExtractIdentityHash(body); hash != "" {
			return hash, path
		}
	}
	// NEXT150 /me-absent fallback: owner-response identity
	// field + guest refused, provenance named, /me daava nahi.
	probe := func(u string, headers map[string]string) (int, string, error) {
		path := strings.TrimPrefix(u, origin)
		if headers == nil {
			st, body := get(path, false)
			return st, body, nil
		}
		st, body := get(path, true)
		return st, body, nil
	}
	if fb := sessions.OwnerResponseIdentity(probe, origin, sess); fb.Hash != "" {
		return fb.Hash, "identity_source: " + fb.Source
	}
	return "", ""
}
