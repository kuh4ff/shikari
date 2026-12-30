// Package core holds the SHIKARI core: Scope Guard, HTTP engine, diff
// engine, event bus and redaction. Phase 0 MVP.
// Canonical rules (see plan/00-OVERVIEW.md):
//   - No request without Scope Guard allow.
//   - No secret/token is ever written to disk, logs or reports in full.
package core

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	neturl "net/url"
)

// Scope is the parsed form of config/scope.yaml.
type Scope struct {
	Target           string
	InScope          []string
	OutOfScope       []string
	RateLimitPerSec  int
	DestructiveTests bool
	AllowedMethods   []string
	BlockedPaths     []string
	Accounts         []string // names only, never passwords
	// H1User is the HackerOne username for the X-Bug-Bounty header
	// (plan/74). Empty means "not set in scope.yaml" — resolve it
	// with ResolveH1User, which applies the env override and the
	// default. It is a username, not a secret: it is printed in
	// dry-run output and sent in clear on every request, by design.
	H1User string
	// OASTURL is the collaborator base URL for SSRF out-of-band
	// confirmation (plan/84 Batch B): scope.yaml `oast_url`, or
	// $SHIKARI_OAST_URL. Empty means "not configured" — the SSRF
	// probe loop then uses example.com markers only, and no
	// callback is ever expected. It is the researcher's own
	// service address, not a secret, and it is validated where it
	// is used (never a metadata host, never the target itself
	// outside a loopback lab run).
	OASTURL string
	// OASTHome/OASTLogPaths are runtime-only (wave4): the home
	// whose config/oast-correlations.jsonl records token ->
	// injection-point mappings, and the callback logs hunters
	// poll for managed-interactsh hits (the payload URL has no
	// /oast-check endpoint). Set by loadScope; never in yaml.
	OASTHome     string
	OASTLogPaths []string
	// Bases is the ordered crawl-base list for this run, e.g.
	// ["https://example.com"] or ["http://127.0.0.1:3000"].
	// Runtime-only: set after loadScope from --base-url or from
	// the port scan; never written to scope.yaml. Empty means the
	// default single base "https://"+Target.
	Bases []string
	// SeedOrigin is the scheme+host+port the user actually typed
	// for the target (NEXT21): scope.yaml `seed_origin:
	// http://127.0.0.1:12841`, or set runtime-only by
	// `hunt|discover --target http://host:port`. Scope MATCHING
	// stays bare-host (Target/InScope/HostAllowed unchanged, OOS
	// still wins); the origin only picks the crawl base, so a
	// lab/custom-port user hunts the port they named instead of
	// a fabricated https://host:443 (INSTALL-YES-NEXT20 named
	// gap). Validate refuses an origin whose host is not the
	// target/in_scope, so it can never widen scope.
	SeedOrigin string
	// DNSResolvers / DoHURL / AllowPrivateIPs are the
	// operator's legitimate resolver choice (wave7 Worker C):
	// scope.yaml `dns_resolvers` (ordered failover list),
	// `doh_url` (RFC 8484 endpoint) and `allow_private_ips`
	// (internal lab targets only). Env overrides live in
	// DNSConfigFromScope. There is no rotation/evasion mode.
	DNSResolvers    []string
	DoHURL          string
	AllowPrivateIPs bool
	// WhoisServer is the operator-configured whois server
	// (NEXT138): scope.yaml `whois_server: host[:port]`.
	// Empty = system whois referral chain, as before. Set
	// (twin lab: 127.0.0.1:15443) it is the ONLY server
	// whois queries -- an IP target with named in_scope
	// domains then still gets its org-terms producer from
	// the configured server instead of leaking a twin.lab
	// query to a public registry or starving signal-absent.
	WhoisServer string
}

// CrawlBases returns the bases to crawl: Bases when set, else the
// default single base.
// OriginForHost returns the fabricated base for a host with no
// probed URL evidence (NEXT22): the user-typed seed origin's
// scheme+port applied to that host, else https://host. Before
// this, secondary bases fabricated https://host / http://host
// (default port) even when the user named http://host:12951,
// so discover added a bina-port secondary base beside the
// pinned seed base and tools could crawl :80/:443 instead of
// the named port (INSTALL-NEXT21 named gap). Probed-evidence
// bases (httpx URL) are NOT rewritten by callers; only
// fabricated ones come through here. Scope matching is
// unchanged: this picks a base, never widens HostAllowed.
func (s *Scope) OriginForHost(host string) string {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if host == "" {
		return ""
	}
	if s != nil && s.SeedOrigin != "" {
		if u, err := neturl.Parse(s.SeedOrigin); err == nil && u.Hostname() != "" {
			origin := u.Scheme + "://" + host
			if u.Port() != "" {
				origin += ":" + u.Port()
			}
			return origin
		}
	}
	return "https://" + host
}

func (s *Scope) CrawlBases() []string {
	if s == nil {
		return nil
	}
	if len(s.Bases) > 0 {
		return s.Bases
	}
	if s.SeedOrigin != "" {
		return []string{s.SeedOrigin}
	}
	return []string{"https://" + s.Target}
}

// ParseSeedOrigin extracts the user-typed origin (scheme+host+
// port) from a target input, or "" when the input carried no
// explicit scheme/port worth preserving (bare host, or the
// scheme's default port: https://host / https://host:443 /
// http://host:80 all mean the default base already). A bare
// host:port keeps the port; the scheme is http for loopback/
// localhost (lab shape) and https otherwise. Userinfo, query,
// fragment and non-root paths are refused: an origin is not a
// URL to crawl, and a credential must never land in scope.yaml.
func ParseSeedOrigin(raw string) (origin, host string, err error) {
	host, err = NormalizeTargetInput(raw)
	if err != nil {
		return "", "", err
	}
	s := strings.ToLower(strings.TrimSpace(raw))
	scheme, port := "", ""
	if strings.Contains(s, "://") {
		u, perr := neturl.Parse(s)
		if perr != nil {
			return "", "", fmt.Errorf("target %q is not a valid URL: %w", raw, perr)
		}
		if u.Scheme != "http" && u.Scheme != "https" {
			return "", "", fmt.Errorf("target %q scheme %q is not http/https", raw, u.Scheme)
		}
		if u.User != nil {
			return "", "", fmt.Errorf("target %q must not contain credentials (user:pass@)", raw)
		}
		// Path/query/fragment are discarded, never stored:
		// seed_origin is scheme://host[:port] only, so a
		// pasted deep link still yields its host+origin and
		// no query secret can land in scope.yaml.
		scheme, port = u.Scheme, u.Port()
	} else {
		trimmed := s
		if i := strings.Index(trimmed, "/"); i >= 0 {
			trimmed = trimmed[:i]
		}
		if _, p, serr := net.SplitHostPort(trimmed); serr == nil {
			port = p
			scheme = "https"
			if host == "localhost" || (net.ParseIP(host) != nil && net.ParseIP(host).IsLoopback()) {
				scheme = "http"
			}
		}
	}
	if port != "" {
		n, cerr := strconv.Atoi(port)
		if cerr != nil || n < 1 || n > 65535 {
			return "", "", fmt.Errorf("target %q port %q is not 1..65535", raw, port)
		}
	}
	// Default-port / no-port https is the fabricated default
	// base already; preserving it would only add noise. An
	// explicit http (any port) or a non-default port is real
	// user intent and is preserved.
	if scheme == "" || (scheme == "https" && (port == "" || port == "443")) ||
		(scheme == "http" && port == "80" && false) {
		if scheme == "http" && port == "" {
			// http://host (no port): user said plain http,
			// default base would fabricate https:443.
			return "http://" + host, host, nil
		}
		return "", host, nil
	}
	origin = scheme + "://" + host
	if port != "" && !(scheme == "http" && port == "80") {
		origin += ":" + port
	}
	return origin, host, nil
}

// H1UserEnv is the env var that overrides scope.yaml `h1_user`.
// There is deliberately NO default username: a hardcoded personal
// handle would attribute every fresh user's traffic to someone
// else's HackerOne account (wave-2 Worker S). Unset means no
// X-Bug-Bounty header until the user sets their own handle.
const (
	H1UserEnv = "SHIKARI_H1_USER"
	// H1UserDefault is intentionally empty: no personal handle
	// is baked into the shipped binary.
	H1UserDefault = ""
)

// OASTEnv is the env var that overrides scope.yaml `oast_url`.
const OASTEnv = "SHIKARI_OAST_URL"

// ResolveOASTURL resolves the SSRF collaborator URL.
// Precedence: $SHIKARI_OAST_URL (non-empty) > scope.yaml
// `oast_url` > unset. The second return is where the value came
// from: "env", "scope" or "unset". Shape validation (metadata /
// self-target guards) happens where the URL is used, not here —
// an unset or invalid collaborator must never fail a run, only
// the SSRF callback path.
func ResolveOASTURL(scopeVal string) (string, string) {
	if v := strings.TrimSpace(os.Getenv(OASTEnv)); v != "" {
		return v, "env"
	}
	if v := strings.TrimSpace(scopeVal); v != "" {
		return v, "scope"
	}
	return H1UserDefault, "unset"
}

// ParseOASTYAML extracts the collaborator URL from
// config/oast.yaml content: the first non-comment, non-empty
// line, either `collaborator: <url>` (the provisioner format,
// core/env) or a bare URL. Returns "" when none is set. This is
// the ONE parser every OAST consumer shares (wave3-W1: scope
// oast_url, tui oast.txt and config/oast.yaml had drifted into
// three conventions; config/oast.yaml + env is canonical, the
// scope value stays a read-only legacy fallback).
func ParseOASTYAML(data string) string {
	for _, line := range strings.Split(data, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		return strings.Trim(strings.TrimSpace(strings.TrimPrefix(line, "collaborator:")), ` \"'`)
	}
	return ""
}

// ReadOASTYAML reads config/oast.yaml under home ("" when the
// file is absent or holds no collaborator).
func ReadOASTYAML(home string) string {
	data, err := os.ReadFile(filepath.Join(home, "config", "oast.yaml"))
	if err != nil {
		return ""
	}
	return ParseOASTYAML(string(data))
}

// ResolveOASTURLAt resolves the collaborator for a home dir:
// $SHIKARI_OAST_URL > config/oast.yaml `collaborator:` >
// scope.yaml `oast_url` (legacy) > unset. The diff --oast arm
// and the SSRF provisioner both end up here, so a collaborator
// the setup wizard writes to config/oast.yaml is the one every
// arm actually uses.
func ResolveOASTURLAt(home, scopeVal string) (string, string) {
	if v := strings.TrimSpace(os.Getenv(OASTEnv)); v != "" {
		return v, "env"
	}
	if v := ReadOASTYAML(home); v != "" {
		return v, "oast.yaml"
	}
	if v := strings.TrimSpace(scopeVal); v != "" {
		return v, "scope"
	}
	return "", "unset"
}

// h1UserRe is the username shape accepted for the header value:
// HackerOne usernames are alphanumerics, hyphens and underscores.
// Anything else is refused so a crafted value can never inject a
// newline or a second header line.
var h1UserRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,63}$`)

// ValidH1User reports whether u is safe to put in the X-Bug-Bounty
// header value.
func ValidH1User(u string) bool { return h1UserRe.MatchString(u) }

// ResolveH1User resolves the HackerOne username for the header.
// Precedence: $SHIKARI_H1_USER (non-empty) > scope.yaml `h1_user`
// > unset ("", "unset" — no header). The returned username is
// always ValidH1User-clean: an invalid env/scope value resolves
// to unset rather than ever emitting a malformed header.
func ResolveH1User(scopeVal string) (user, source string) {
	if v := strings.TrimSpace(os.Getenv(H1UserEnv)); v != "" {
		if ValidH1User(v) {
			return v, "env"
		}
	}
	if v := strings.TrimSpace(scopeVal); v != "" {
		if ValidH1User(v) {
			return v, "scope"
		}
	}
	return H1UserDefault, "unset"
}

// H1HeaderValue is the exact header value sent on requests:
// "HackerOne-<username>", or "" when no username is configured
// (callers then omit the header entirely).
func H1HeaderValue(user string) string {
	if user == "" {
		return ""
	}
	return "HackerOne-" + user
}

// LoadScope parses a small, fixed subset of YAML: `key: value` lines and
// `key:` followed by `- item` lines. Unknown keys are ignored.
//
// Strictness (plan/47 — production hardening): a bad scope file is a
// startup error, never a half-run. A non-empty, non-comment line that
// is neither a list item nor a `key: value` line is an error, and an
// unparseable `rate_limit:` value is an error. Use Validate on the
// result for the semantic checks (target present, rate within cap).
func LoadScope(path string) (*Scope, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("open scope file: %w", err)
	}
	defer f.Close()

	s := &Scope{RateLimitPerSec: 5}
	var curList *[]string
	sc := bufio.NewScanner(f)
	lineNo := 0
	for sc.Scan() {
		lineNo++
		line := sc.Text()
		if lineNo == 1 {
			// A UTF-8 BOM (PowerShell Out-File -Encoding utf8)
			// must not turn the first key into BOM+target and
			// silently drop it (proven live 2026-11-24).
			line = strings.TrimPrefix(line, "\ufeff")
		}
		trim := strings.TrimSpace(line)
		if trim == "" || strings.HasPrefix(trim, "#") {
			continue
		}
		if strings.HasPrefix(trim, "- ") || trim == "-" {
			if curList != nil {
				*curList = append(*curList, strings.TrimSpace(strings.TrimPrefix(trim, "- ")))
			}
			continue
		}
		curList = nil
		parts := strings.SplitN(trim, ":", 2)
		if len(parts) != 2 {
			return nil, fmt.Errorf("scope file %s line %d: malformed line %q (want `key: value`)", path, lineNo, trim)
		}
		key := strings.TrimSpace(parts[0])
		val := strings.TrimSpace(parts[1])
		val = strings.Trim(val, `"'`)
		switch key {
		case "target":
			s.Target = val
		case "rate_limit":
			n, err := strconv.Atoi(val)
			if err != nil {
				return nil, fmt.Errorf("scope file %s line %d: rate_limit %q is not an integer", path, lineNo, val)
			}
			s.RateLimitPerSec = n
			if false {
				return nil, fmt.Errorf("scope file %s line %d: rate_limit %q is not an integer", path, lineNo, val)
			}
		case "destructive_tests":
			s.DestructiveTests = val == "true"
		case "aggressive":
			// Cred-lane Batch 6 (DESIGN.md §4.1): a scope file
			// may NOT enable aggressive mode. Aggression is a
			// per-run, explicit choice (--aggressive on the
			// command line, or the TUI per-run toggle) and is
			// never persisted as a default. `aggressive: false`
			// is accepted and ignored; `aggressive: true` is a
			// startup error, never a silent enable.
			if val == "true" {
				return nil, fmt.Errorf("scope file %s line %d: aggressive mode may not be enabled from a scope file — use --aggressive on the command line for one run", path, lineNo)
			}
		case "auto_approve", "auto-approve", "autoapprove":
			// Auto-approve is per-run only (--auto-approve on
			// the command line, or the TUI per-run toggle): a
			// scope file may NOT enable it, exactly like
			// aggressive. `auto_approve: false` is accepted
			// and ignored; true is a startup error, never a
			// silent enable.
			if val == "true" {
				return nil, fmt.Errorf("scope file %s line %d: auto-approve may not be enabled from a scope file — use --auto-approve on the command line for one run", path, lineNo)
			}
		case "h1_user":
			s.H1User = val
		case "oast_url":
			s.OASTURL = val
		case "seed_origin":
			s.SeedOrigin = val
		case "doh_url":
			s.DoHURL = val
		case "whois_server":
			s.WhoisServer = val
		case "allow_private_ips":
			s.AllowPrivateIPs = val == "true"
		case "dns_resolvers":
			curList = &s.DNSResolvers
		case "in_scope":
			curList = &s.InScope
		case "out_of_scope":
			curList = &s.OutOfScope
		case "allowed":
			curList = &s.AllowedMethods
		case "blocked_paths":
			curList = &s.BlockedPaths
		case "accounts":
			curList = &s.Accounts
		}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if s.RateLimitPerSec <= 0 {
		s.RateLimitPerSec = 5
	}
	return s, nil
}

// Validate checks the parsed scope for the semantic errors that
// would otherwise produce a half-run: no target, an unusable
// target, or a rate above the 5/sec cap. Callers that load a scope
// at startup (main.loadScope, serve) must call this and fail the
// command on error — never proceed with a default target.
func (s *Scope) Validate() error {
	if s == nil {
		return fmt.Errorf("scope validation: scope is nil")
	}
	if strings.TrimSpace(s.Target) == "" {
		return fmt.Errorf("scope validation: target is empty — set `target: <host>` in config/scope.yaml")
	}
	if !validScopeTarget(s.Target) {
		return fmt.Errorf("scope validation: target %q is not a valid hostname or IP", s.Target)
	}
	// The 5/sec cap protects an external program. A loopback
	// target is the operator's own machine (twin/lab), so an
	// explicitly configured higher rate is allowed there; the
	// per-host gate still hard-caps any non-loopback host in
	// in_scope at 5/sec regardless of this value.
	if maxRate := MaxRatePerSecForHost(s.Target); s.RateLimitPerSec < 1 || s.RateLimitPerSec > maxRate {
		return fmt.Errorf("scope validation: rate_limit %d/sec is outside the allowed 1..%d/sec", s.RateLimitPerSec, maxRate)
	}
	if s.SeedOrigin != "" {
		origin, host, err := ParseSeedOrigin(s.SeedOrigin)
		if err != nil || origin == "" || origin != strings.ToLower(strings.TrimSpace(s.SeedOrigin)) {
			return fmt.Errorf("scope validation: seed_origin %q is not a clean scheme://host[:port] origin", s.SeedOrigin)
		}
		if !s.HostAllowed(host) {
			return fmt.Errorf("scope validation: seed_origin host %q is not target/in_scope (or is out_of_scope) - refusing to widen scope", host)
		}
	}
	if err := DNSConfigFromScope(s).Validate(); err != nil {
		return fmt.Errorf("scope validation: dns config: %w", err)
	}
	if s.WhoisServer != "" {
		if _, _, err := ParseWhoisServer(s.WhoisServer); err != nil {
			return fmt.Errorf("scope validation: whois_server: %w", err)
		}
	}
	return nil
}

// ParseWhoisServer splits a scope whois_server value
// (host or host:port, no scheme) into host and port (""
// port = whois default 43). Anything else is refused --
// the value lands in whois -h/-p argv, never a shell.
func ParseWhoisServer(v string) (host, port string, err error) {
	v = strings.TrimSpace(v)
	if v == "" || strings.ContainsAny(v, " /:?#@") && !strings.Contains(v, ":") {
		return "", "", fmt.Errorf("%q is not host[:port]", v)
	}
	if strings.Contains(v, "://") || strings.ContainsAny(v, " /?#@") {
		return "", "", fmt.Errorf("%q is not host[:port]", v)
	}
	if h, p, serr := net.SplitHostPort(v); serr == nil {
		n, aerr := strconv.Atoi(p)
		if aerr != nil || n < 1 || n > 65535 || h == "" {
			return "", "", fmt.Errorf("%q is not host[:port]", v)
		}
		return h, p, nil
	}
	if strings.Contains(v, ":") {
		return "", "", fmt.Errorf("%q is not host[:port]", v)
	}
	return v, "", nil
}

// validScopeTarget accepts localhost, IPv4 and dotted hostnames.
// (A small local copy of the targets package's rule — core must not
// import core/targets.)
var scopeTargetLabelRe = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?$`)

func validScopeTarget(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "" || strings.ContainsAny(h, " /:?#@") {
		return false
	}
	if h == "localhost" {
		return true
	}
	if ip := net.ParseIP(h); ip != nil {
		return true
	}
	if !strings.Contains(h, ".") {
		return false
	}
	for _, label := range strings.Split(h, ".") {
		if !scopeTargetLabelRe.MatchString(label) {
			return false
		}
	}
	return true
}

// NormalizeTargetInput turns what a user typed (a bare host like
// "api.example.com" or a full URL like "https://api.example.com/x")
// into the bare lowercase host the scope guard matches on. It
// accepts nothing else: a missing/empty host, a host with a bad
// shape, or a URL that does not parse is an error. Normalization
// alone never authorizes anything — callers must still check
// HostAllowed against the scope list; matching is exact equality
// against target/in_scope, so a crafted input can never smuggle in
// a host that is not listed (userinfo, sub-domain suffixes and
// ports are all stripped or rejected by the parse).
func NormalizeTargetInput(raw string) (string, error) {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return "", fmt.Errorf("target is empty")
	}
	if strings.Contains(s, "://") {
		u, err := neturl.Parse(s)
		if err != nil {
			return "", fmt.Errorf("target %q is not a valid URL: %w", raw, err)
		}
		s = u.Hostname()
		if s == "" {
			return "", fmt.Errorf("target %q has no host", raw)
		}
	} else {
		// Bare host, optionally with a path or :port suffix.
		if i := strings.Index(s, "/"); i >= 0 {
			s = s[:i]
		}
		if h, _, err := net.SplitHostPort(s); err == nil {
			s = h
		} else if i := strings.Index(s, ":"); i >= 0 {
			// A lone ":" with no valid port — not a host.
			return "", fmt.Errorf("target %q is not a valid host", raw)
		}
	}
	s = strings.TrimSuffix(s, ".")
	if !validScopeTarget(s) {
		return "", fmt.Errorf("target %q is not a valid hostname or IP", raw)
	}
	return s, nil
}

// ScopeTargets returns the hosts a scan may run against, in order:
// the scope target first, then in_scope, deduplicated, with
// out_of_scope entries removed. It contains hostnames only — no
// secrets, no paths — so it is safe to expose read-only to the
// dashboard for its target dropdown.
func (s *Scope) ScopeTargets() []string {
	if s == nil {
		return nil
	}
	seen := map[string]bool{}
	out := []string{}
	add := func(h string) {
		h = strings.ToLower(strings.TrimSpace(h))
		if h == "" || seen[h] {
			return
		}
		for _, bad := range s.OutOfScope {
			if h == strings.ToLower(strings.TrimSpace(bad)) {
				return
			}
		}
		seen[h] = true
		out = append(out, h)
	}
	add(s.Target)
	for _, h := range s.InScope {
		add(h)
	}
	return out
}

// hostMatchesScopeEntry: exact, or "*.example.com" wildcard
// (any subdomain depth, never the apex itself via wildcard,
// never a suffix lookalike). Wave9: scope-filtered subdomain
// surface needs wildcard entries; apex-only scopes stay apex-only.
func hostMatchesScopeEntry(host, entry string) bool {
	entry = strings.ToLower(strings.TrimSpace(entry))
	if strings.HasPrefix(entry, "*.") {
		return strings.HasSuffix(host, entry[1:]) && host != entry[2:]
	}
	return host == entry
}

// HasWildcard reports whether scope explicitly grants a wildcard
// entry (e.g. *.example.com). Tools that widen crawl scope to all
// subdomains (cariddi -intensive, katana -fs rdn) may only do so
// when this is true; apex-only scope stays apex-only (phase374).
func (s *Scope) HasWildcard() bool {
	if s == nil {
		return false
	}
	for _, e := range s.InScope {
		if strings.HasPrefix(strings.TrimSpace(e), "*.") {
			return true
		}
	}
	return false
}

// HostAllowed reports whether a host may be touched at all.
// Out-of-scope always wins over in-scope/wildcard.
func (s *Scope) HostAllowed(host string) bool {
	if s == nil {
		return false // fail-closed: no scope, no dispatch
	}
	host = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(host, ".")))
	for _, bad := range s.OutOfScope {
		if hostMatchesScopeEntry(host, bad) {
			return false
		}
	}
	if host == strings.TrimSuffix(strings.ToLower(strings.TrimSpace(s.Target)), ".") {
		return true
	}
	for _, ok := range s.InScope {
		if hostMatchesScopeEntry(host, ok) {
			return true
		}
	}
	return false
}

// PathBlocked reports whether a URL path is on the blocked list.
func (s *Scope) PathBlocked(p string) bool {
	if s == nil {
		return true // fail-closed: no scope, no dispatch
	}
	// Normalise dot-segments / duplicate slashes so
	// /./admin, //admin and /x/../admin cannot slip past a
	// blocked /admin prefix. EscapedPath-style %2e is already
	// decoded into URL.Path by net/url.
	clean := path.Clean("/" + p)
	for _, b := range s.BlockedPaths {
		b = strings.TrimSpace(b)
		if b == "" {
			continue // an empty entry must not block everything
		}
		cb := path.Clean("/" + b)
		if clean == cb || cb == "/" || strings.HasPrefix(clean, cb+"/") {
			return true
		}
	}
	return false
}

// MethodAllowed reports whether an HTTP method may be used.
func (s *Scope) MethodAllowed(method string) bool {
	if s == nil {
		return false // fail-closed
	}
	method = strings.ToUpper(strings.TrimSpace(method))
	if len(s.AllowedMethods) == 0 {
		return method == "GET" || method == "HEAD"
	}
	for _, m := range s.AllowedMethods {
		if strings.EqualFold(strings.TrimSpace(m), method) {
			return true
		}
	}
	return false
}
