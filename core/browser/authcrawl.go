package browser

// authcrawl.go — authenticated crawl hooks (next-wave lane B,
// 18 Dec 2026). The R6 crawl was unauthenticated unless the
// operator lent his whole Chrome profile; the authenticated
// surface (where IDOR/BOLA lives) stayed dark. Now one own
// test account (test-a/test-b session from the 0600 store:
// cookies + Bearer/CSRF headers) can be injected into a fresh
// profile crawl, role-tagged, with fail-closed rules:
//
//   - Own-account only: NewAuthPlan requires an explicit
//     ownAccount attestation + a role; there is no path that
//     injects a stranger's session.
//   - Target-bound: a session captured for host X is refused
//     for bases on host Y; an unbound legacy session needs an
//     explicit allowUnbound say.
//   - Scope-bound: every base must be in scope; cookies are
//     domain-filtered per base host; extra headers (Bearer)
//     are set only when every base shares the session target
//     host family — CDP extra headers ride every request the
//     page makes, so a multi-host crawl with a Bearer token
//     would leak it to sibling hosts. Cookie injection is
//     domain-scoped by Chrome itself and stays safe.
//   - Fail-closed injection: if the driver cannot inject
//     (no AuthInjector), Crawl errors instead of silently
//     crawling unauthenticated and reporting it as auth
//     surface. Values are never logged; only role + counts.

import (
	"context"
	"fmt"
	"net/url"
	"sort"
	"strings"

	"shikari/core"
	"shikari/core/sessions"
)

// AuthCookie is one cookie to inject (value is secret material:
// never log it, never put it in a result/report).
type AuthCookie struct {
	Name     string
	Value    string
	Domain   string
	Path     string
	Secure   bool
	HTTPOnly bool
	SameSite string
	URL      string // base URL the cookie is associated with
}

// AuthPlan is a validated own-account injection plan.
type AuthPlan struct {
	Role    string
	Cookies []AuthCookie
	// Headers are Bearer/CSRF extra headers. Empty when the
	// crawl spans hosts outside the session target family
	// (leak guard) — HeadersWithheld says so honestly.
	Headers         map[string]string
	HeadersWithheld bool
}

// AuthInjector is the optional driver capability for auth
// injection. ChromedpDriver implements it via CDP
// Network.setCookies + Network.setExtraHTTPHeaders.
type AuthInjector interface {
	SetAuthCookies(ctx context.Context, cookies []AuthCookie) error
	SetExtraHeaders(ctx context.Context, headers map[string]string) error
}

// NewAuthPlan validates a session for an authenticated crawl
// over bases. ownAccount is the operator's explicit attestation
// that this is his own test account (CLI --own-account).
func NewAuthPlan(sess sessions.Session, scope *core.Scope, bases []string, ownAccount, allowUnbound bool) (*AuthPlan, error) {
	if !ownAccount {
		return nil, fmt.Errorf("browser: authenticated crawl needs explicit own-account attestation (--own-account); refusing to inject a session without it")
	}
	if sess.Role == "" {
		return nil, fmt.Errorf("browser: session has no role (test-a/test-b expected)")
	}
	if scope == nil {
		return nil, fmt.Errorf("browser: authenticated crawl needs a scope (fail-closed)")
	}
	if len(bases) == 0 {
		return nil, fmt.Errorf("browser: authenticated crawl needs at least one base")
	}
	if sess.Expired() {
		return nil, fmt.Errorf("browser: session %s is expired; re-capture it before an authenticated crawl", sess.Role)
	}
	if !sess.HasAuthMaterial() {
		return nil, fmt.Errorf("browser: session %s carries no cookies or auth headers (sessions stored: capture test-a first)", sess.Role)
	}
	plan := &AuthPlan{Role: sess.Role, Headers: map[string]string{}}
	allBasesInFamily := true
	for _, b := range bases {
		u, err := url.Parse(b)
		if err != nil || u.Hostname() == "" {
			return nil, fmt.Errorf("browser: base %q is not a URL", b)
		}
		host := strings.ToLower(u.Hostname())
		if !scope.HostAllowed(host) {
			return nil, fmt.Errorf("browser: base host %s out of scope; auth never rides out of scope", host)
		}
		if sess.Target != "" {
			target := strings.ToLower(sess.Target)
			if host != target && !strings.HasSuffix(host, "."+target) {
				return nil, fmt.Errorf("browser: session %s was captured for %s, base host is %s; refusing cross-target injection", sess.Role, sess.Target, host)
			}
		} else if !allowUnbound {
			return nil, fmt.Errorf("browser: session %s has no target binding; pass allowUnbound explicitly or re-capture it for this target", sess.Role)
		}
		if sess.Target == "" || (host != strings.ToLower(sess.Target) &&
			!strings.HasSuffix(host, "."+strings.ToLower(sess.Target))) {
			allBasesInFamily = false
		}
		// Domain-filtered cookies for this base host.
		for _, c := range sess.Cookies {
			if c.Domain != "" && !cookieDomainMatches(c.Domain, host, c.HostOnly) {
				continue
			}
			domain := c.Domain
			if domain == "" {
				domain = host
			}
			path := c.Path
			if path == "" {
				path = "/"
			}
			plan.Cookies = append(plan.Cookies, AuthCookie{
				Name: c.Name, Value: c.Value, Domain: domain, Path: path,
				Secure: c.Secure, HTTPOnly: c.HTTPOnly, SameSite: c.SameSite,
				URL: b,
			})
		}
	}
	plan.Cookies = dedupCookies(plan.Cookies)
	if len(sess.Headers) > 0 {
		if allBasesInFamily && sess.Target != "" {
			for k, v := range sess.Headers {
				if v != "" {
					plan.Headers[k] = v
				}
			}
		} else {
			// CDP extra headers ride EVERY request incl.
			// cross-host subresources: withhold rather than leak.
			plan.HeadersWithheld = true
		}
	}
	if len(plan.Cookies) == 0 && len(plan.Headers) == 0 {
		return nil, fmt.Errorf("browser: session %s has no auth material usable on these bases (domain mismatch or headers withheld)", sess.Role)
	}
	return plan, nil
}

func cookieDomainMatches(domain, host string, hostOnly bool) bool {
	d := strings.ToLower(strings.TrimPrefix(domain, "."))
	host = strings.ToLower(host)
	if hostOnly {
		return host == d
	}
	return host == d || strings.HasSuffix(host, "."+d)
}

func dedupCookies(in []AuthCookie) []AuthCookie {
	seen := map[string]bool{}
	var out []AuthCookie
	for _, c := range in {
		key := c.Domain + "|" + c.Path + "|" + c.Name
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, c)
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i].Domain+out[i].Name < out[j].Domain+out[j].Name
	})
	return out
}

// Summary renders the plan for banners/logs: role + counts +
// header NAMES only, never values.
func (p *AuthPlan) Summary() string {
	if p == nil {
		return "unauthenticated"
	}
	names := make([]string, 0, len(p.Headers))
	for k := range p.Headers {
		names = append(names, k)
	}
	sort.Strings(names)
	s := fmt.Sprintf("authenticated as own account %s (%d cookie(s) injected", p.Role, len(p.Cookies))
	if len(names) > 0 {
		s += ", headers: " + strings.Join(names, ",")
	}
	if p.HeadersWithheld {
		s += ", Bearer/CSRF headers WITHHELD (multi-host leak guard)"
	}
	return s + ")"
}

// inject applies the plan through the driver, fail-closed.
func (p *AuthPlan) inject(ctx context.Context, driver BrowserDriver) error {
	if p == nil {
		return nil
	}
	inj, ok := driver.(AuthInjector)
	if !ok {
		return fmt.Errorf("browser: driver cannot inject auth; refusing to crawl unauthenticated and call it %s surface", p.Role)
	}
	if len(p.Cookies) > 0 {
		if err := inj.SetAuthCookies(ctx, p.Cookies); err != nil {
			return fmt.Errorf("browser: cookie injection for %s failed: %w", p.Role, err)
		}
	}
	if len(p.Headers) > 0 {
		if err := inj.SetExtraHeaders(ctx, p.Headers); err != nil {
			return fmt.Errorf("browser: header injection for %s failed: %w", p.Role, err)
		}
	}
	return nil
}

// DiffAuthSurface diffs two roles' crawled endpoint keys
// (CrawlResult.Endpoints): onlyA is the IDOR/BOLA seed
// (surface A reaches that B does not), both is shared.
func DiffAuthSurface(a, b []string) (onlyA, onlyB, both []string) {
	setA, setB := map[string]bool{}, map[string]bool{}
	for _, k := range a {
		setA[k] = true
	}
	for _, k := range b {
		setB[k] = true
	}
	for k := range setA {
		if setB[k] {
			both = append(both, k)
		} else {
			onlyA = append(onlyA, k)
		}
	}
	for k := range setB {
		if !setA[k] {
			onlyB = append(onlyB, k)
		}
	}
	sort.Strings(onlyA)
	sort.Strings(onlyB)
	sort.Strings(both)
	return onlyA, onlyB, both
}
