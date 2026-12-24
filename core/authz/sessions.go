package authz

// sessions.go — R2 session store (DESIGN.md §4.3, Gap 1).
//
// The R2 driver reads R1 proxy session files ONLY:
// runs/<run-dir>/sessions/<account>.json, written by
// Recorder.WriteSessionFile (0600, intercept.SessionFile shape).
// The Wave-1 store (config/sessions.json, populated by
// `shikari auth add`) is NOT read here: the two stores have
// different identity models (proxy-run account labels vs
// pasted-cookie roles) and inventing a mapping risks
// mislabelling evidence. The sanctioned meeting point is
// explicit import: --import-session copies a session INTO the
// run dir's sessions/ (0600), by operator action, never
// implicitly. A missing session file is never faked: the driver
// reports "sessions: 0, authz not run".
//
// Permissions are asserted on every load: a session file that
// is group/world-readable is refused. On Windows Go reports
// 0666 for files written with 0600 (no Unix permission bits),
// so the refusal is gated on GOOS != "windows" — the same
// precedent as the R1 fixround's 0600 test gate. On Windows the
// loader warns instead of refusing; the 0600 is still
// requested at write time on every OS.

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"time"

	"shikari/core/intercept"
)

// LoadSessionFile reads one R1 proxy session file and refuses
// it when group/world-readable (0600 required). The returned
// SessionFile holds live credential values: callers must never
// copy it into evidence files and never print it.
func LoadSessionFile(path string) (*intercept.SessionFile, error) {
	info, err := os.Stat(path)
	if err != nil {
		return nil, fmt.Errorf("authz session: stat %s: %w", path, err)
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("authz session: refusing %s: permissions %04o, want 0600 (group/world-readable session file)", path, info.Mode().Perm())
	}
	if runtime.GOOS == "windows" {
		fmt.Printf("authz session: warning — cannot assert 0600 on Windows for %s (Go reports 0666 for every file); the file was written 0600, verify its ACLs by hand\n", filepath.Base(path))
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("authz session: read %s: %w", path, err)
	}
	var sf intercept.SessionFile
	if err := json.Unmarshal(data, &sf); err != nil {
		return nil, fmt.Errorf("authz session: parse %s: %w", path, err)
	}
	if sf.Account == "" {
		return nil, fmt.Errorf("authz session: %s has no account label — refusing an unattributed session file", path)
	}
	if len(sf.Hosts) == 0 {
		return nil, fmt.Errorf("authz session: %s holds no hosts — refusing an empty session file", path)
	}
	return &sf, nil
}

// SessionHeaders returns the live cookie values and the
// Authorization header for one host from a loaded session file.
// The second return is "" when the session holds no
// Authorization header for the host. Callers build the send
// headers from these; the values are never logged.
// normalizeSessionHost lowercases, strips port and a leading
// www. (www.example.com and example.com are the same capture
// host for domain-cookie purposes).
func normalizeSessionHost(host string) string {
	h := strings.ToLower(strings.TrimSpace(host))
	if bare, _, err := net.SplitHostPort(h); err == nil {
		h = bare
	}
	return strings.TrimPrefix(h, "www.")
}

func SessionHeaders(sf *intercept.SessionFile, host string) (map[string]string, string) {
	if sf == nil {
		return nil, ""
	}
	want := normalizeSessionHost(host)
	// Exact (normalised) match first, then parent-domain: a
	// session captured on example.com / www.example.com must
	// ride to api.example.com requests — the old exact-host
	// lookup sent a guest arm labelled test-b (P0-2). The
	// longest matching parent wins. A sibling subdomain
	// (other.example.com) never matches: only ancestors of
	// the request host do.
	var best *intercept.SessionHost
	bestLen := -1
	for key, sh := range sf.Hosts {
		k := normalizeSessionHost(key)
		if k == want || (k != "" && strings.HasSuffix(want, "."+k)) {
			if len(k) > bestLen {
				cp := sh
				best = &cp
				bestLen = len(k)
			}
		}
	}
	if best == nil {
		return nil, ""
	}
	sh := *best
	cookies := map[string]string{}
	for name, value := range sh.Cookies {
		cookies[name] = value
	}
	return cookies, sh.Headers["Authorization"]
}

// ResolveSessionAccounts lists the account labels available in
// <run-dir>/sessions/, sorted by account name. Gap 10: the
// defaults for --account-a/--account-b are the first two of
// this list (A = first, B = second).
func ResolveSessionAccounts(runDir string) ([]string, error) {
	entries, err := os.ReadDir(filepath.Join(runDir, "sessions"))
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("authz sessions: read %s: %w", filepath.Join(runDir, "sessions"), err)
	}
	var accounts []string
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".json") {
			continue
		}
		accounts = append(accounts, strings.TrimSuffix(e.Name(), ".json"))
	}
	sort.Strings(accounts)
	return accounts, nil
}

// editThisCookieEntry is one entry of the EditThisCookie export
// shape: {"domain","name","value", ...}. Only the three fields
// are read; every other field is ignored.
type editThisCookieEntry struct {
	Domain string `json:"domain"`
	Name   string `json:"name"`
	Value  string `json:"value"`
}

// ImportSession copies a session INTO <run-dir>/sessions/
// <account>.json at 0600 (Gap 1 sanctioned meeting point). The
// source file may be in either of two shapes:
//   - SessionFile-Hosts shape: {"account","session_id",
//     "captured_at","source","hosts":{"example.com":
//     {"cookies":{...},"headers":{"Authorization":...}}}}
//   - EditThisCookie array shape: [{"domain","name","value"}, ...]
//
// The imported file's account label is replaced by --account:
// the operator's label is the identity, never the file's.
// The source file itself is never modified. Session values are
// never printed.
func ImportSession(account, fromPath, runDir string) (string, error) {
	if account == "" {
		return "", fmt.Errorf("authz import-session: --account is required")
	}
	if fromPath == "" {
		return "", fmt.Errorf("authz import-session: --from is required")
	}
	if runDir == "" {
		return "", fmt.Errorf("authz import-session: --run-dir is required")
	}
	data, err := os.ReadFile(fromPath)
	if err != nil {
		return "", fmt.Errorf("authz import-session: read %s: %w", fromPath, err)
	}
	trimmed := strings.TrimSpace(string(data))
	var sf intercept.SessionFile
	if strings.HasPrefix(trimmed, "[") {
		// EditThisCookie array shape.
		var entries []editThisCookieEntry
		if err := json.Unmarshal(data, &entries); err != nil {
			return "", fmt.Errorf("authz import-session: parse %s as EditThisCookie array: %w", fromPath, err)
		}
		if len(entries) == 0 {
			return "", fmt.Errorf("authz import-session: %s holds no cookies", fromPath)
		}
		sf = intercept.SessionFile{
			Account:    account,
			SessionID:  "imported",
			CapturedAt: time.Now(),
			Source:     "import-session",
			Hosts:      map[string]intercept.SessionHost{},
		}
		for _, e := range entries {
			if e.Name == "" || e.Value == "" {
				continue
			}
			host := strings.TrimPrefix(strings.ToLower(e.Domain), ".")
			if host == "" {
				continue
			}
			sh := sf.Hosts[host]
			if sh.Cookies == nil {
				sh.Cookies = map[string]string{}
			}
			sh.Cookies[e.Name] = e.Value
			sf.Hosts[host] = sh
		}
		if len(sf.Hosts) == 0 {
			return "", fmt.Errorf("authz import-session: %s holds no usable cookies (empty names/values/domains)", fromPath)
		}
	} else {
		// SessionFile-Hosts shape.
		if err := json.Unmarshal(data, &sf); err != nil {
			return "", fmt.Errorf("authz import-session: parse %s: %w (want SessionFile-Hosts shape or EditThisCookie array)", fromPath, err)
		}
		if len(sf.Hosts) == 0 {
			return "", fmt.Errorf("authz import-session: %s holds no hosts", fromPath)
		}
		sf.Account = account
		if sf.SessionID == "" {
			sf.SessionID = "imported"
		}
		if sf.CapturedAt.IsZero() {
			sf.CapturedAt = time.Now()
		}
		if sf.Source == "" {
			sf.Source = "import-session"
		}
	}
	dir := filepath.Join(runDir, "sessions")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("authz import-session: mkdir %s: %w", dir, err)
	}
	out, err := json.MarshalIndent(sf, "", "  ")
	if err != nil {
		return "", fmt.Errorf("authz import-session: marshal: %w", err)
	}
	dest := filepath.Join(dir, account+".json")
	if err := os.WriteFile(dest, out, 0o600); err != nil {
		return "", fmt.Errorf("authz import-session: write %s: %w", dest, err)
	}
	return dest, nil
}

// SessionHeadersEx returns cookies + ALL captured auth
// headers (Authorization, CSRF) for one host. CSRF tokens
// ride only from the arm's own session - a recorded
// request's CSRF value is never carried across arms.
func SessionHeadersEx(sf *intercept.SessionFile, host string) (map[string]string, map[string]string) {
	cookies, _ := SessionHeaders(sf, host)
	if sf == nil {
		return cookies, nil
	}
	want := normalizeSessionHost(host)
	var best *intercept.SessionHost
	bestLen := -1
	for key, sh := range sf.Hosts {
		k := normalizeSessionHost(key)
		if k == want || (k != "" && strings.HasSuffix(want, "."+k)) {
			if len(k) > bestLen {
				cp := sh
				best = &cp
				bestLen = len(k)
			}
		}
	}
	if best == nil {
		return cookies, nil
	}
	headers := map[string]string{}
	for name, v := range best.Headers {
		headers[name] = v
	}
	return cookies, headers
}

// CSRFHeaderNames are carried/refreshed per arm.
var CSRFHeaderNames = []string{"X-Csrf-Token", "X-Xsrf-Token", "X-CSRFToken"}

// ExtractCSRFToken pulls a fresh CSRF token from response
// headers or a csrf Set-Cookie. Value stays in memory for
// the arm; only its hash may be recorded.
func ExtractCSRFToken(respHeaders map[string][]string) (name, value string) {
	for _, hn := range CSRFHeaderNames {
		for k, vs := range respHeaders {
			if strings.EqualFold(k, hn) && len(vs) > 0 && vs[0] != "" {
				return hn, vs[0]
			}
		}
	}
	for k, vs := range respHeaders {
		if !strings.EqualFold(k, "Set-Cookie") {
			continue
		}
		for _, sc := range vs {
			pair := strings.TrimSpace(strings.SplitN(sc, ";", 2)[0])
			if eq := strings.Index(pair, "="); eq > 0 {
				cn := strings.ToLower(pair[:eq])
				if strings.Contains(cn, "csrf") || strings.Contains(cn, "xsrf") {
					return "X-Csrf-Token", pair[eq+1:]
				}
			}
		}
	}
	return "", ""
}
