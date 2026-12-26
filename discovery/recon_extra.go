// Recon helpers for Batch 7 (tools lane, 2026-11-27): whois / dig /
// openssl-conditional. This file is the DISCOVERY side of the
// batch — the small exported helpers the external runners need.
// The binary runners themselves live in
// modules/external/recon_extra.go (package external), NOT here,
// and that placement is deliberate, not an oversight:
//
//   - All three tools are Linux-only (apt method in the catalog:
//     whois, dnsutils, openssl) and run on Windows through the
//     Batch 4 WSL layer — resolveLinuxTool / runResolvedTool /
//     linuxTool.path() in modules/external/webscan.go.
//   - Package external already imports package discovery, so
//     discovery importing external for that layer would be an
//     import cycle. Re-implementing the WSL resolution here
//     would duplicate the layer the task forbids duplicating.
//   - So: external runs the binaries (reusing Batch 4's layer
//     directly, same package), and this file holds only what
//     MUST live in discovery — the scope predicate export, the
//     dig host selection over SubdomainResult, and the CNAME
//     merge through addURL (unexported, so no other package
//     can call it).
//
// Dependency: this batch requires Batch 4 to be applied first
// (apply order 1->2->3->4->5->6->7); without webscan.go the
// external file does not compile (undefined resolveLinuxTool /
// runResolvedTool / linuxTool).
package discovery

import (
	"net"
	"sort"
	"strings"

	"shikari/core"
)

// SubdomainInScope is the exported form of Batch 5's
// subdomainInScope (discovery/dns_extra.go): OutOfScope vetoes
// first; then the target itself, HostAllowed, or a proper
// subdomain of the target (suffix "."+target, so
// evil-example.com and example.com.evil.com do NOT pass). It
// is exported as a one-line wrapper — not a copy — so the
// external dig runner can filter its binary input through the
// same rule the subdomain chain uses, without duplicating the
// predicate.
func SubdomainInScope(s *core.Scope, host string) bool {
	return subdomainInScope(s, host)
}

// DigHosts returns the hosts dig may query: the target itself
// first (when it is a domain, not an IP — dig queries names,
// and an IP target has no DNS records to ask for), then the
// Live names RunSubdomains produced, scope-filtered through
// SubdomainInScope and sorted for a stable run. Live-only is
// deliberate: a name httpx never confirmed live is not worth
// a DNS round trip, and the cap bounds the run. Capped at
// capN; the caller names the cap in its status note when hit.
func DigHosts(s *core.Scope, results []SubdomainResult, capN int) []string {
	if s == nil || capN <= 0 {
		return nil
	}
	var out []string
	seen := map[string]bool{}
	add := func(h string) {
		if len(out) >= capN {
			return
		}
		h = strings.ToLower(strings.TrimSpace(h))
		// dig queries NAMES: an address is never a query, even
		// when it is the target itself (HostAllowed would pass
		// it — the target always matches itself — so the IP
		// check has to live here, not in the scope predicate).
		if h == "" || seen[h] || net.ParseIP(h) != nil || !SubdomainInScope(s, h) {
			return
		}
		seen[h] = true
		out = append(out, h)
	}
	// The target first (add() drops it when it is an IP).
	add(s.Target)
	var live, nonLive []string
	for _, r := range results {
		if r.Live {
			live = append(live, r.Name)
		} else {
			nonLive = append(nonLive, r.Name)
		}
	}
	sort.Strings(live)
	sort.Strings(nonLive)
	for _, h := range live {
		add(h)
	}
	// phase374 B4: dangling-CNAME takeover candidates are by
	// definition NOT live; query non-live in-scope names after
	// live ones within the same cap (DNS query only, no probe
	// of the CNAME target).
	for _, h := range nonLive {
		add(h)
	}
	return out
}

// MergeDigCNAMEs merges dig's CNAME targets into the inventory
// as GET https://<target>/ rows through addURL — the
// scope-guarded merge the census sketch prescribes, in the
// same shape as the crawl tools (Batch 0/1). It returns how
// many targets addURL actually added.
//
// HONEST LIMIT, read before expecting rows: addURL dedups on
// (method, path), host-blind, so a CNAME root ("/") collides
// with the inventory's existing GET "/" row (the target root)
// and is NOT added as a distinct endpoint — the existing row
// keeps its own host. A CNAME target only materialises as a
// new row when the inventory has no GET "/" row yet. The
// records themselves are still the value: dig.json keeps every
// CNAME target whether or not it became a row, so the hunter
// sees the aliasing. No path is invented to force the merge —
// a fabricated path would be a fake endpoint.
func MergeDigCNAMEs(s *core.Scope, inv *Inventory, targets []string) int {
	if s == nil || inv == nil {
		return 0
	}
	added := 0
	for _, t := range targets {
		t = strings.ToLower(strings.TrimSpace(t))
		if t == "" || !SubdomainInScope(s, t) {
			continue
		}
		if addURL(inv, s, "GET", s.OriginForHost(t)+"/", "dig") {
			added++
		}
	}
	return added
}

// MergeOSINTSubdomains merges OSINT subdomain names
// (theharvester, recon-ng, spiderfoot - wire-all Phase 2
// Batch 6) into the inventory as GET https://<host>/ rows
// through addURL - the scope-guarded merge, in the same shape
// as MergeDigCNAMEs. It returns how many hosts addURL
// actually added.
//
// HONEST LIMIT, read before expecting rows: addURL dedups on
// (method, path), host-blind, AND its scope check is
// exact-match HostAllowed (target + scope.yaml InScope list).
// A subdomain that is not listed in InScope fails addURL's
// check, and a subdomain root ("/") collides with the
// inventory's existing GET "/" row for the target. On the
// standing scope (hostinger.com, no InScope subdomains
// listed) the merge therefore adds 0 rows in practice - the
// count is what addURL reports, not what was attempted, and
// the names themselves are the value, in theharvester.json /
// recon-ng.json / spiderfoot.json. No path is invented to
// force the merge - a fabricated path would be a fake
// endpoint. (Feeding OSINT names into RunSubdomains' `names`
// map on the next run, so they get httpx/dnsx probing, is a
// follow-up - see REPORT.md.)
func MergeOSINTSubdomains(s *core.Scope, inv *Inventory, hosts []string, source string) int {
	if s == nil || inv == nil {
		return 0
	}
	added := 0
	for _, h := range hosts {
		h = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(h, ".")))
		if h == "" || net.ParseIP(h) != nil || !SubdomainInScope(s, h) {
			continue
		}
		if addURL(inv, s, "GET", s.OriginForHost(h)+"/", source) {
			added++
		}
	}
	return added
}
