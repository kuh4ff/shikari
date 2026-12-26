package sessions

// Browser-login capture (auth plan, 25 Dec 2026): user effort
// minimal — SHIKARI opens the target login page in a fresh
// isolated browser profile, the user only logs in (own test
// account), presses Enter, and SHIKARI reads cookies (incl.
// HttpOnly, via CDP Network.getCookies) + localStorage tokens
// itself. No DevTools, no copy-paste, no cookie editor.
//
// Safety: fresh profile per role (never the user's personal
// profile), explicit own-account attestation before capture,
// target-bound store key, identity fingerprint recorded,
// test-a/test-b must prove DISTINCT identities or capture
// fails closed, values never printed (hash-only views).

import (
	"fmt"
	"strings"
	"time"
)

// LoginDriver is the browser surface capture needs. The real
// driver is chromedp/CDP; tests inject a lab driver.
type LoginDriver interface {
	// OpenLogin opens url in a fresh isolated profile and
	// blocks until the user confirms login done.
	OpenLogin(url string) error
	// Cookies returns all cookies for the target host,
	// including HttpOnly (CDP can; document.cookie cannot).
	Cookies(host string) ([]Cookie, error)
	// StorageTokens returns localStorage/sessionStorage
	// auth-looking entries (name -> value, secret).
	StorageTokens() (map[string]string, error)
	Close() error
}

// CaptureRequest is one role capture.
type CaptureRequest struct {
	Role       string // test-a / test-b / test-admin
	Target     string // host, scope-bound
	LoginURL   string
	OwnAccount bool // explicit attestation, required
}

// CaptureResult is hash-only safe to print.
type CaptureResult struct {
	Session      Session
	CookieCount  int
	TokenCount   int
	IdentityHash string
	// Warning names a stored-but-unproven capture (NEXT25):
	// cookies exist but none looks like an auth cookie and no
	// token was found - the classic pre-login tracking cookie
	// stored as a "session". Stored, never silently trusted.
	Warning string
}

func CaptureViaBrowserLogin(d LoginDriver, req CaptureRequest) (CaptureResult, error) {
	if !req.OwnAccount {
		return CaptureResult{}, fmt.Errorf("auth capture: --own-account attestation required (only your own test accounts)")
	}
	if req.Role == "" || req.Target == "" || req.LoginURL == "" {
		return CaptureResult{}, fmt.Errorf("auth capture: role, target and login URL required")
	}
	if err := d.OpenLogin(req.LoginURL); err != nil {
		return CaptureResult{}, fmt.Errorf("auth capture %s: browser login: %w", req.Role, err)
	}
	cookies, err := d.Cookies(req.Target)
	if err != nil {
		return CaptureResult{}, fmt.Errorf("auth capture %s: read cookies: %w", req.Role, err)
	}
	// Keep only cookies bound to the target host or its parent.
	var kept []Cookie
	for _, c := range cookies {
		dom := strings.TrimPrefix(strings.ToLower(c.Domain), ".")
		if dom == "" || dom == strings.ToLower(req.Target) || strings.HasSuffix(strings.ToLower(req.Target), "."+dom) {
			kept = append(kept, c)
		}
	}
	tokens, _ := d.StorageTokens()
	headers := map[string]string{}
	// NEXT20: deterministic token choice. Map iteration made
	// the stored Bearer token random when storage held several
	// auth-looking keys (access + refresh + csrf) - a refresh
	// token stored as Bearer then failed every live-check.
	if name, val := PickStorageToken(tokens); val != "" {
		_ = name
		headers["Authorization"] = "Bearer " + val
	}
	if len(kept) == 0 && len(headers) == 0 {
		return CaptureResult{}, fmt.Errorf("auth capture %s: no cookies or tokens after login - login incomplete, nothing stored. Next step: re-run the same capture command, finish the login in the Chrome window (credentials/MFA/captcha), and press Enter only after the logged-in page is visible; if the site sets no cookie/token at all, use the paste fallback `shikari auth add --role %s --paste`", req.Role, req.Role)
	}
	sess := Session{Role: req.Role, Target: req.Target, Cookies: kept}
	if len(headers) > 0 {
		sess.Headers = headers
	}
	res := CaptureResult{Session: sess, CookieCount: len(kept), TokenCount: len(headers)}
	if len(headers) == 0 && !hasAuthLookingCookie(kept) {
		res.Warning = "stored cookies do not look like an auth session (no session/auth/token cookie, no storage token) - this may be a pre-login tracking cookie; verify with `shikari auth test`, and if it is not live re-capture after a completed login"
	}
	return res, nil
}

func hasAuthLookingCookie(cookies []Cookie) bool {
	for _, c := range cookies {
		n := strings.ToLower(c.Name)
		for _, k := range []string{"session", "auth", "token", "jwt", "sid", "login", "identity", "remember"} {
			if strings.Contains(n, k) {
				return true
			}
		}
	}
	return false
}

func looksAuthToken(name string) bool {
	n := strings.ToLower(name)
	for _, k := range []string{"token", "jwt", "auth", "session", "access"} {
		if strings.Contains(n, k) {
			return true
		}
	}
	return false
}

// RefreshAction decides session maintenance with zero user
// effort until re-login is truly needed.
type RefreshAction string

const (
	RefreshNone    RefreshAction = "none"    // still live
	RefreshToken   RefreshAction = "refresh" // try refresh-token endpoint silently
	RefreshRelogin RefreshAction = "relogin" // open browser, user logs in again (one step)
)

// DecideRefresh: live -> none; expired with refresh cookie/
// token present -> silent refresh; otherwise one-step relogin.
func DecideRefresh(sess Session, live bool, now time.Time) RefreshAction {
	if live {
		return RefreshNone
	}
	for _, c := range sess.Cookies {
		if strings.Contains(strings.ToLower(c.Name), "refresh") {
			if c.Expires == nil || c.Expires.After(now) {
				return RefreshToken
			}
		}
	}
	return RefreshRelogin
}

// PairReady is the hunt gate: both roles live + distinct
// identities. Anything less is named, never faked.
func PairReady(a, b Session, aLive, bLive bool) (bool, string) {
	switch {
	case !aLive && !bLive:
		return false, "test-a and test-b both missing/expired - capture both (browser login, one step each)"
	case !aLive:
		return false, "test-a missing/expired - re-capture test-a"
	case !bLive:
		return false, "test-b missing/expired - re-capture test-b"
	case a.IdentityHash == "" || b.IdentityHash == "":
		return false, "identity not verified - run identity probe before IDOR claims"
	case a.IdentityHash == b.IdentityHash:
		return false, "test-a and test-b are the SAME account - IDOR swap would be meaningless, capture a second own account"
	}
	return true, "test-a/test-b live and distinct"
}

// PickStorageToken chooses the access-token-looking storage
// entry deterministically: access/auth/jwt names beat generic
// token, refresh/csrf/session-id names are deprioritised (a
// refresh token is not a Bearer credential). Ties break by
// name so capture is reproducible. Returns ("","") when no
// auth-looking entry exists.
func PickStorageToken(tokens map[string]string) (string, string) {
	bestName, bestVal, bestScore := "", "", -1
	for name, val := range tokens {
		if val == "" || !looksAuthToken(name) {
			continue
		}
		n := strings.ToLower(name)
		score := 10
		switch {
		case strings.Contains(n, "refresh") || strings.Contains(n, "csrf") || strings.Contains(n, "xsrf"):
			score = 1
		case strings.Contains(n, "access"):
			score = 40
		case strings.Contains(n, "jwt") || strings.Contains(n, "bearer"):
			score = 35
		case strings.Contains(n, "auth"):
			score = 30
		case strings.Contains(n, "token"):
			score = 20
		}
		if score > bestScore || (score == bestScore && name < bestName) {
			bestName, bestVal, bestScore = name, val, score
		}
	}
	return bestName, bestVal
}
