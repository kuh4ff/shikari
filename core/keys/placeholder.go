package keys

import (
	"fmt"
	"regexp"
	"strings"
)

// LooksPlaceholder is the CANONICAL placeholder predicate
// (cred-lane Batch 1). It is byte-for-byte the behaviour of the
// old modules/external valueLooksPlaceholder — same fragments,
// same order, same empty/xxx/... cases — and recon.go now
// delegates to it, so there is exactly one definition in the
// tree. A pasted placeholder can never be saved as a valid key,
// and presence detection must never count a shipped template as
// "configured" (the wpscan 401-on-placeholder lesson, DESIGN
// §2.2). TestLooksPlaceholderMatchesRecon pins the behaviour
// against the old cases; any change here must update that test
// and recon's callers together.
func LooksPlaceholder(v string) bool {
	l := strings.ToLower(strings.TrimSpace(v))
	if l == "" || l == "xxx" || l == "..." {
		return true
	}
	for _, frag := range []string{"your", "placeholder", "example", "<", "changeme", "replace"} {
		if strings.Contains(l, frag) {
			return true
		}
	}
	return false
}

var (
	uuidRe  = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	emailRe = regexp.MustCompile(`^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$`)
	hexRe   = regexp.MustCompile(`^[0-9a-fA-F]+$`)
)

// ShapeError is a per-provider shape rejection: the value is
// shaped wrong for that provider before any network call is made.
func shapeErr(format string, args ...any) error {
	return fmt.Errorf(format, args...)
}

// shapeAnyNonEmpty accepts any non-placeholder value. Used where
// the vendor publishes no stable prefix/length (WPScan,
// Censys PAT, Netlas, Quake, CriminalIP, cloud/recon families):
// over-strict shape checks would reject real keys, so the live
// validation endpoint is the real gate for these.
func shapeAnyNonEmpty(v string) error {
	if strings.TrimSpace(v) == "" {
		return shapeErr("value is empty")
	}
	if LooksPlaceholder(v) {
		return shapeErr("value looks like a placeholder — paste the real key, not a template value")
	}
	return nil
}

// shapeMinLen is shapeAnyNonEmpty plus a minimum length, for
// providers whose keys are always long opaque strings.
func shapeMinLen(n int) func(string) error {
	return func(v string) error {
		if err := shapeAnyNonEmpty(v); err != nil {
			return err
		}
		if len(strings.TrimSpace(v)) < n {
			return shapeErr("value is only %d characters — too short for this provider (want at least %d)", len(strings.TrimSpace(v)), n)
		}
		return nil
	}
}

// shapeUUID requires the UUID form (PDCP, ZoomEye API keys).
func shapeUUID(v string) error {
	if err := shapeAnyNonEmpty(v); err != nil {
		return err
	}
	if !uuidRe.MatchString(strings.TrimSpace(v)) {
		return shapeErr("value is not a UUID (want 8-4-4-4-12 hex, e.g. 01234567-89ab-cdef-0123-456789abcdef)")
	}
	return nil
}

// shapeGitHub accepts classic PATs (ghp_…) and fine-grained PATs
// (github_pat_…). OAuth tokens (gho_/ghu_) and anything else are
// rejected with the reason — a wrong-kind token fails live
// validation with a confusing 401, so the shape check fails fast
// with the fix instead.
func shapeGitHub(v string) error {
	if err := shapeAnyNonEmpty(v); err != nil {
		return err
	}
	t := strings.TrimSpace(v)
	if strings.HasPrefix(t, "ghp_") || strings.HasPrefix(t, "github_pat_") {
		return nil
	}
	return shapeErr("GitHub token must start with ghp_ (classic PAT) or github_pat_ (fine-grained PAT)")
}

// shapeGitLab requires the glpat- prefix (DESIGN §1 A8).
func shapeGitLab(v string) error {
	if err := shapeAnyNonEmpty(v); err != nil {
		return err
	}
	if !strings.HasPrefix(strings.TrimSpace(v), "glpat-") {
		return shapeErr("GitLab token must start with glpat-")
	}
	return nil
}

// shapeShodan requires a 32-character alphanumeric key (the
// published Shodan API-key form).
func shapeShodan(v string) error {
	if err := shapeAnyNonEmpty(v); err != nil {
		return err
	}
	t := strings.TrimSpace(v)
	if len(t) != 32 {
		return shapeErr("Shodan API key is 32 characters (got %d)", len(t))
	}
	for _, ch := range t {
		if !(ch >= '0' && ch <= '9' || ch >= 'a' && ch <= 'z' || ch >= 'A' && ch <= 'Z') {
			return shapeErr("Shodan API key must be alphanumeric")
		}
	}
	return nil
}

// shapeCensysLegacy checks the legacy pair: a UUID API ID and a
// non-trivial secret.
func shapeCensysLegacy(id, secret string) error {
	if err := shapeAnyNonEmpty(id); err != nil {
		return fmt.Errorf("Censys API ID: %w", err)
	}
	if !uuidRe.MatchString(strings.TrimSpace(id)) {
		return shapeErr("Censys API ID is a UUID (want 8-4-4-4-12 hex)")
	}
	if err := shapeAnyNonEmpty(secret); err != nil {
		return fmt.Errorf("Censys API secret: %w", err)
	}
	if len(strings.TrimSpace(secret)) < 16 {
		return shapeErr("Censys API secret is too short (want at least 16 characters)")
	}
	return nil
}

// shapeFOFAEmail is the placeholder rule for the email half of
// the FOFA pair. The canonical LooksPlaceholder cannot be applied
// to an email verbatim: it flags the fragment "your" anywhere, so
// a real address like yourname@domain.com would be rejected, and
// it flags "example" anywhere, so user@example.com would be
// rejected for the wrong reason (it IS a placeholder address, but
// only because example.com is a reserved placeholder domain).
// This rule therefore checks the shape an email actually needs:
// a well-formed address whose local part is not a bare placeholder
// word and whose domain is not a reserved example domain. The KEY
// half still uses the canonical predicate (shapeFOFA below).
func shapeFOFAEmail(email string) error {
	e := strings.TrimSpace(email)
	if e == "" {
		return shapeErr("FOFA email is empty")
	}
	if !emailRe.MatchString(e) {
		return shapeErr("FOFA email %q does not look like an email address", e)
	}
	local := strings.ToLower(e[:strings.Index(e, "@")])
	domain := strings.ToLower(e[strings.Index(e, "@")+1:])
	for _, w := range []string{"your", "xxx", "...", "placeholder", "changeme", "example"} {
		if local == w {
			return shapeErr("FOFA email looks like a placeholder — paste the real account email, not a template value")
		}
	}
	for _, d := range []string{"example.com", "example.org", "example.net"} {
		if domain == d {
			return shapeErr("FOFA email looks like a placeholder — paste the real account email, not a template value")
		}
	}
	if strings.Contains(e, "<") || strings.Contains(strings.ToLower(e), "placeholder") || strings.Contains(strings.ToLower(e), "changeme") || strings.Contains(strings.ToLower(e), "replace") {
		return shapeErr("FOFA email looks like a placeholder — paste the real account email, not a template value")
	}
	return nil
}

// shapeFOFA checks the pair: an email address and a key.
func shapeFOFA(email, key string) error {
	if err := shapeFOFAEmail(email); err != nil {
		return fmt.Errorf("FOFA email: %w", err)
	}
	if err := shapeAnyNonEmpty(key); err != nil {
		return fmt.Errorf("FOFA key: %w", err)
	}
	if len(strings.TrimSpace(key)) < 8 {
		return shapeErr("FOFA key is too short (want at least 8 characters)")
	}
	return nil
}

// shapeHunter requires a 40-hex key (the published Hunter key
// form). Hex-only is checked with hexRe so a pasted UUID or
// word-shaped value fails fast instead of burning a live call.
func shapeHunter(v string) error {
	if err := shapeAnyNonEmpty(v); err != nil {
		return err
	}
	t := strings.TrimSpace(v)
	if len(t) != 40 || !hexRe.MatchString(t) {
		return shapeErr("Hunter API key is 40 hex characters (got %d characters)", len(t))
	}
	return nil
}

// ValidateShape runs the registry shape check for an identity
// against an entry: placeholder rejection first (always), then
// the per-provider shape. It never touches the network.
func ValidateShape(id string, e Entry) error {
	ident, ok := Lookup(id)
	if !ok {
		return shapeErr("unknown credential identity %q (see `shikari keys list`)", id)
	}
	if ident.Pair {
		if ident.PairShape != nil {
			return ident.PairShape(e.ID, e.Secret)
		}
		if err := shapeAnyNonEmpty(e.ID); err != nil {
			return err
		}
		return shapeAnyNonEmpty(e.Secret)
	}
	if ident.Shape != nil {
		return ident.Shape(e.Value)
	}
	return shapeAnyNonEmpty(e.Value)
}
