package main

// NEXT30 Lane B applicability producers: the generic-only
// re-audit found flows whose defining input is a specific
// observed fact the seed precondition did not name. Each
// new kind below is minted only from that fact, with its
// false-positive control; nothing is asserted from absence
// or from a tool's mere presence.
//
//   - scope.wildcard: the attested scope literally carries
//     a "*.host" entry. hakrawler.f3 subs mode and
//     cariddi.f3 intensive subdomain crawl are titled
//     wildcard-only; on an exact-host scope their subs
//     crawl walks out of the attested surface. FP: "*"
//     alone, "*.com" (single-label suffix), exact hosts
//     and CIDR entries mint nothing.
//   - scope.multi-root: the attested scope carries two or
//     more distinct roots (an entry that is not a
//     subdomain of another entry). List-mode flows
//     (subfinder.f5, chaos.f3, paramspider.f2) take a root
//     LIST as input; on a single-root scope the list shape
//     is wrong and the flow duplicates the single-root
//     pass. FP: apex+wildcard of one root, subdomain
//     entries and duplicates count as one root.
//   - dns.subzone: an in-scope store host sits two or more
//     labels under the hunt root (a.b.root), the same
//     fact the multiflow variant layer already matches
//     for subfinder.f3-recursive-zones (attrs
//     subzones=true). FP: one-label hosts, the root
//     itself and out-of-scope hosts mint nothing.
//   - host.redirect: an in-scope store host answered 3xx
//     or its observed URL is off-host, the same fact the
//     variant layer matches for httpx.f3-redirect-mapping
//     (attrs redirect=true). FP: 200 answers and same-host
//     URLs mint nothing.
//   - host.candidate:permutation: an unresolved in-scope
//     store host whose provenance is a permutation tool
//     (alterx/gotator). puredns.f3 is the permutation-
//     candidate resolve; without permutation candidates
//     it duplicates the union resolve f1. FP: candidates
//     from passive sources and already-resolved hosts
//     mint nothing.
//   - asn.known: an asnmap verdict record naming a public
//     ASN for an in-scope input. asnmap.f2 pulls ranges
//     FOR an ASN; without one it has no input. FP: AS0,
//     private-use ASNs, an asn-shaped field in another
//     tool's output and out-of-scope inputs mint nothing.
//
// Ledger parity note: the flow-routing ledger hooks never
// receive the scope object, so scope.wildcard /
// scope.multi-root / asn.known mint at the multiflow
// layer only and stay signal-absent by name in the
// ledger (same named limit as file.staged:* / oast.ready
// there). dns.subzone / host.redirect /
// host.candidate:permutation derive from the asset store
// and are mirrored in flowRoutingStoreSignals.

import (
	"encoding/json"
	"net/netip"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"shikari/core"
	"shikari/core/multiflow"
	"shikari/discovery"
)

// lane30ScopeHostname normalises one scope entry to a bare
// hostname, reporting whether it was a wildcard entry.
// CIDR/IP/URL-shaped entries are not hostnames here.
func lane30ScopeHostname(entry string) (host string, wildcard bool, ok bool) {
	e := strings.ToLower(strings.TrimSpace(strings.TrimSuffix(entry, ".")))
	if strings.HasPrefix(e, "*.") {
		wildcard = true
		e = strings.TrimPrefix(e, "*.")
	}
	if e == "" || strings.ContainsAny(e, "/*: ") {
		return "", false, false
	}
	if _, err := netip.ParseAddr(e); err == nil {
		return "", false, false
	}
	if !multiflowHostnameRe.MatchString(e) {
		return "", false, false
	}
	return e, wildcard, true
}

// lane30ScopeShapeSignals mints scope.wildcard and
// scope.multi-root from the attested scope entries only.
func lane30ScopeShapeSignals(s *core.Scope) []multiflow.Signal {
	if s == nil {
		return nil
	}
	entries := append([]string{s.Target}, s.InScope...)
	var sigs []multiflow.Signal
	seenWild := map[string]bool{}
	candidates := map[string]bool{}
	for _, entry := range entries {
		host, wildcard, ok := lane30ScopeHostname(entry)
		if !ok {
			continue
		}
		candidates[host] = true
		// Wildcard suffix needs at least two labels:
		// "*.com" attests a TLD, not a hunt surface.
		if wildcard && strings.Count(host, ".") >= 1 && !seenWild[host] {
			seenWild[host] = true
			sigs = append(sigs, multiflow.Signal{
				Kind:        "scope.wildcard",
				Target:      host,
				Fingerprint: multiflow.Fingerprint("wildcard", host),
				Attrs:       map[string]string{"root": host, "entry": "*." + host},
			})
		}
	}
	// Distinct roots: a candidate that is a subdomain of
	// another candidate is the same root, not a second one.
	var roots []string
	for host := range candidates {
		sub := false
		for other := range candidates {
			if other != host && strings.HasSuffix(host, "."+other) {
				sub = true
				break
			}
		}
		if !sub {
			roots = append(roots, host)
		}
	}
	if len(roots) >= 2 {
		sort.Strings(roots)
		csv := strings.Join(roots, ",")
		target := strings.ToLower(strings.TrimSpace(s.Target))
		if target == "" {
			target = roots[0]
		}
		sigs = append(sigs, multiflow.Signal{
			Kind:        "scope.multi-root",
			Target:      target,
			Fingerprint: multiflow.Fingerprint("multi-root", csv),
			Attrs:       map[string]string{"roots": csv, "count": strconv.Itoa(len(roots))},
		})
	}
	return sigs
}

// lane30SubzoneOf returns the sub-zone (one label under
// root) an observed host proves, or "" when the host is
// the root, one label under it, or outside it. This is
// the variant layer's subzones=true fact, named as a
// signal kind for the seed precondition.
func lane30SubzoneOf(host, root string) string {
	host = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(host, ".")))
	root = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(root, ".")))
	if host == "" || root == "" || host == root ||
		!strings.HasSuffix(host, "."+root) {
		return ""
	}
	left := strings.TrimSuffix(host, "."+root)
	labels := strings.Split(left, ".")
	if len(labels) < 2 {
		return ""
	}
	return labels[len(labels)-1] + "." + root
}

// lane30HostRedirect reports the redirect fact the variant
// layer matches (attrs redirect=true): a 3xx answer or an
// observed URL on a different host.
func lane30HostRedirect(h discovery.HostAsset) (string, bool) {
	if h.Status >= 300 && h.Status < 400 {
		return "status:" + strconv.Itoa(h.Status), true
	}
	name := strings.ToLower(strings.TrimSpace(h.Name))
	if u, err := url.Parse(strings.TrimSpace(h.URL)); err == nil &&
		u.Hostname() != "" && !strings.EqualFold(u.Hostname(), name) {
		return "off-host-url:" + strings.ToLower(u.Hostname()), true
	}
	return "", false
}

// lane30PermutationCandidate reports an unresolved host
// whose only job left is permutation-candidate resolution:
// provenance from a permutation tool, not yet resolved.
func lane30PermutationCandidate(h discovery.HostAsset) (string, bool) {
	if h.Live || len(h.IPs) > 0 || len(h.CNAME) > 0 {
		return "", false
	}
	for _, src := range h.Sources {
		switch strings.ToLower(strings.TrimSpace(src)) {
		case "alterx", "gotator":
			return strings.ToLower(strings.TrimSpace(src)), true
		}
	}
	return "", false
}

// lane30StoreSignals derives dns.subzone / host.redirect /
// host.candidate:permutation from in-scope store hosts.
func lane30StoreSignals(f multiflowFacts) []multiflow.Signal {
	if f.Store == nil {
		return nil
	}
	root := strings.ToLower(strings.TrimSpace(f.Inv.Target))
	var sigs []multiflow.Signal
	seen := map[string]bool{}
	add := func(kind, target, fp string, attrs map[string]string) {
		key := kind + "\x00" + target + "\x00" + fp
		if seen[key] || target == "" {
			return
		}
		seen[key] = true
		sigs = append(sigs, multiflow.Signal{
			Kind: kind, Target: target, Fingerprint: fp, Attrs: attrs,
		})
	}
	for _, h := range f.Store.Hosts {
		if !h.InScope {
			continue
		}
		name := strings.ToLower(strings.TrimSpace(h.Name))
		if name == "" {
			continue
		}
		if zone := lane30SubzoneOf(name, root); zone != "" {
			add("dns.subzone", zone,
				multiflow.Fingerprint(zone, "subzone", name),
				map[string]string{"zone": zone, "example": name, "root": root})
		}
		if via, ok := lane30HostRedirect(h); ok {
			add("host.redirect", name,
				multiflow.Fingerprint(name, "redirect", via),
				map[string]string{"host": name, "via": via})
		}
		if via, ok := lane30PermutationCandidate(h); ok {
			add("host.candidate:permutation", name,
				multiflow.Fingerprint(name, "permutation-candidate", via),
				map[string]string{"host": name, "found_by": via})
		}
	}
	return sigs
}

// lane30PublicASN parses an ASN token ("AS15169", "15169")
// and reports it only for public-use numbers. AS0 and the
// private-use ranges (64512-65534, 4200000000-4294967294)
// are not an estate fact.
func lane30PublicASN(raw string) (string, bool) {
	s := strings.ToUpper(strings.TrimSpace(raw))
	s = strings.TrimPrefix(s, "AS")
	n, err := strconv.ParseUint(s, 10, 32)
	if err != nil || n == 0 {
		return "", false
	}
	if (n >= 64512 && n <= 65534) || n >= 4200000000 {
		return "", false
	}
	return "AS" + strconv.FormatUint(n, 10), true
}

// lane30ParseASNOutput mints asn.known from asnmap verdict
// records ({"input":host,"asn":"AS12345","as_range":[...]}).
// Restricted to asnmap's own output: an asn-shaped field in
// another tool's JSON is not evidence. The input must be
// in scope; the ASN is the fact asnmap.f2 consumes.
func lane30ParseASNOutput(job multiflow.Job, out []byte, s *core.Scope) []multiflow.Signal {
	if job.Tool != "asnmap" || s == nil {
		return nil
	}
	var sigs []multiflow.Signal
	seen := map[string]bool{}
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if !strings.HasPrefix(line, "{") {
			continue
		}
		var obj map[string]any
		if json.Unmarshal([]byte(line), &obj) != nil {
			continue
		}
		input := strings.ToLower(jsonField(obj, "input", "host", "domain"))
		if u, err := url.Parse(input); err == nil && u.Hostname() != "" {
			input = strings.ToLower(u.Hostname())
		}
		if input == "" || !s.HostAllowed(input) {
			continue
		}
		asn, ok := lane30PublicASN(jsonField(obj, "asn", "as_number", "as-number"))
		if !ok || seen[asn+"\x00"+input] {
			continue
		}
		seen[asn+"\x00"+input] = true
		attrs := map[string]string{
			"asn": asn, "input": input, "source_tool": job.Tool,
		}
		if name := jsonField(obj, "as_name", "asn_name", "org"); name != "" {
			attrs["as_name"] = capAttr(name)
		}
		sigs = append(sigs, multiflow.Signal{
			Kind:        "asn.known",
			Target:      asn,
			Fingerprint: multiflow.Fingerprint(asn, "via", input),
			Attrs:       attrs,
		})
	}
	return sigs
}
