package pack

import (
	"net"
	"strings"
)

// DanglingSuffixes are provider domains whose CNAME target, if the
// provider resource no longer exists, is a takeover (H32).
var DanglingSuffixes = []string{
	"github.io", "herokuapp.com", "s3.amazonaws.com",
	"azurewebsites.net", "cloudfront.net", "trafficmanager.net",
	"wordpress.com", "shopify.com", "zendesk.com",
}

// resourceHostSuffixes are provider suffixes where the CNAME target
// hostname IS the resource itself (an App Service / Traffic Manager
// hostname): if it still resolves, the resource exists and nothing
// is dangling. For the other suffixes (github.io, S3, CloudFront…)
// the target is shared provider infra that always resolves, so
// resolution proves nothing and is not used as a filter.
var resourceHostSuffixes = []string{
	"azurewebsites.net", "trafficmanager.net",
}

// lookupCNAME / lookupHost are package vars (default: net package)
// so tests can stub the resolver. Production behaviour is unchanged.
var (
	lookupCNAME = net.LookupCNAME
	lookupHost  = net.LookupHost
)

// IsDanglingCNAME reports whether a CNAME target ends in a known
// dangling-provider suffix. The takeover itself is NOT proven here —
// proving it needs a claim attempt, which is out of scope.
func IsDanglingCNAME(target string) bool {
	t := normalizeHost(target)
	for _, suf := range DanglingSuffixes {
		if t == suf || strings.HasSuffix(t, "."+suf) {
			return true
		}
	}
	return false
}

// DanglingResult is one H32 outcome: a subdomain whose CNAME points
// at a provider suffix AND whose target does not resolve.
type DanglingResult struct {
	Sub        string // the inventoried subdomain
	CNAME      string // the CNAME target (no trailing dot)
	Unresolved bool   // LookupHost(target) failed — resource looks gone
}

// CheckDNS runs H32 over inventory subdomains: CNAME lookup, and a
// result only when the shape is really a dangling alias.
//
// Rules, in order (plan/29 §2 — EV-H32-002 was a false positive
// that broke the first two):
//  1. No CNAME record: Go's LookupCNAME returns the queried name
//     itself when no CNAME exists. That is "no CNAME", not a CNAME
//     pointing at itself — skip.
//  2. The queried host IS on a provider suffix (e.g. an
//     *.azurewebsites.net App Service hostname): it is the provider
//     resource itself, not a customer alias pointing at it — no
//     takeover shape at all. Skip.
//  3. The CNAME target must end in a dangling-provider suffix.
//  4. For resource-host suffixes only (azurewebsites.net,
//     trafficmanager.net): the target must also fail to resolve.
//     A live App Service answers 403 "Web App - Unavailable"
//     when stopped — it exists, so it is not dangling.
func CheckDNS(subdomains []string) []DanglingResult {
	var out []DanglingResult
	for _, sub := range subdomains {
		q := normalizeHost(sub)
		cname, err := lookupCNAME(sub)
		if err != nil || cname == "" {
			continue
		}
		cn := normalizeHost(cname)
		if cn == q {
			continue
		}
		if IsDanglingCNAME(q) {
			continue
		}
		if !IsDanglingCNAME(cn) {
			continue
		}
		if isResourceHostSuffix(cn) {
			if _, err := lookupHost(cn); err == nil {
				continue
			}
		}
		out = append(out, DanglingResult{Sub: sub, CNAME: cn, Unresolved: true})
	}
	return out
}

func isResourceHostSuffix(host string) bool {
	for _, suf := range resourceHostSuffixes {
		if host == suf || strings.HasSuffix(host, "."+suf) {
			return true
		}
	}
	return false
}

func normalizeHost(h string) string {
	return strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h), "."))
}
