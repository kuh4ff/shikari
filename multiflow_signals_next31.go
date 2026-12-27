package main

// NEXT31 tools applicability producers: the generic-only 36
// re-audit found two estate-shape facts the seed
// preconditions did not name. Each kind is minted only
// from counted, distinct, in-scope store hosts; nothing
// is asserted from absence, duplicates, or out-of-scope
// rows.
//
//   - host.resolved:multi: at least three distinct
//     resolved in-scope subdomain names under the hunt
//     root (live, or carrying observed IPs/CNAMEs).
//     alterx.f1 (permutation FROM real names),
//     alterx.f2 (enrich with OBSERVED words) and
//     gotator.f1 (depth/number permutation of given
//     names) take a real-name corpus as input; on an
//     apex-only or one/two-name estate the corpus shape
//     is absent and the pattern-targeted fallback
//     (alterx.f3 / gotator.f2, still generic) owns the
//     small-estate pass. FP: the root itself, duplicate
//     rows (case/trailing-dot variants), unresolved
//     candidates, out-of-scope hosts and names outside
//     the hunt root mint nothing.
//   - host.live:multi: at least two distinct live
//     in-scope hosts. gospider.f3 is a concurrent
//     MULTI-base sweep and gowitness.f1 is the file-list
//     screenshot pass; on a single live host both
//     duplicate their single-host flows (gospider.f1,
//     gowitness.f2 single-URL shot). FP: one live host,
//     duplicates, resolved-but-not-live hosts and
//     out-of-scope live hosts mint nothing.
//
// The remaining NEXT31 gates reuse existing producers:
// scope.wildcard (NEXT30) for every DNS-brute flow --
// brute invents subdomain names, and only an attested
// wildcard scope authorises probing invented names;
// approve:bruteforce stays sacred on top --
// endpoint.param:any for wfuzz.fb1 param-value fuzz, and
// ip.resolved for cdncheck.f2 provider identification
// (the naabu/nmap skip logic operates on the IP list,
// same input shape as cdnstrip).
//
// Ledger parity: both kinds derive from the asset store
// and are mirrored in flowRoutingStoreSignals via the
// shared counters below. Hunt-start inventory carries no
// live/resolved estate fact, so nothing mints there.

import (
	"sort"
	"strconv"
	"strings"

	"shikari/core/multiflow"
	"shikari/discovery"
)

// lane31NormHost normalises one store host name for
// distinct counting.
func lane31NormHost(name string) string {
	return strings.ToLower(strings.TrimSpace(strings.TrimSuffix(name, ".")))
}

// lane31ResolvedSubdomains returns the distinct resolved
// in-scope subdomain names strictly under root. Resolved
// means the store observed the name answering: live, or
// with IPs/CNAMEs recorded. A bare candidate row is not
// a real name yet.
func lane31ResolvedSubdomains(hosts []discovery.HostAsset, root string) []string {
	root = lane31NormHost(root)
	if root == "" {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, h := range hosts {
		if !h.InScope {
			continue
		}
		name := lane31NormHost(h.Name)
		if name == "" || name == root ||
			!strings.HasSuffix(name, "."+root) || seen[name] {
			continue
		}
		if !h.Live && len(h.IPs) == 0 && len(h.CNAME) == 0 {
			continue
		}
		seen[name] = true
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

// lane31LiveHosts returns the distinct live in-scope host
// names (the root counts as one base).
func lane31LiveHosts(hosts []discovery.HostAsset) []string {
	seen := map[string]bool{}
	var out []string
	for _, h := range hosts {
		if !h.InScope || !h.Live {
			continue
		}
		name := lane31NormHost(h.Name)
		if name == "" || seen[name] {
			continue
		}
		seen[name] = true
		out = append(out, name)
	}
	sort.Strings(out)
	return out
}

// lane31StoreSignals derives host.resolved:multi and
// host.live:multi from in-scope store hosts.
func lane31StoreSignals(f multiflowFacts) []multiflow.Signal {
	if f.Store == nil {
		return nil
	}
	root := lane31NormHost(f.Inv.Target)
	var sigs []multiflow.Signal
	if names := lane31ResolvedSubdomains(f.Store.Hosts, root); len(names) >= 3 {
		csv := strings.Join(names, ",")
		sigs = append(sigs, multiflow.Signal{
			Kind:        "host.resolved:multi",
			Target:      root,
			Fingerprint: multiflow.Fingerprint(root, "resolved-multi", csv),
			Attrs: map[string]string{
				"root": root, "count": strconv.Itoa(len(names)),
				"hosts": capAttr(csv),
			},
		})
	}
	if live := lane31LiveHosts(f.Store.Hosts); len(live) >= 2 {
		csv := strings.Join(live, ",")
		target := root
		if target == "" {
			target = live[0]
		}
		sigs = append(sigs, multiflow.Signal{
			Kind:        "host.live:multi",
			Target:      target,
			Fingerprint: multiflow.Fingerprint(target, "live-multi", csv),
			Attrs: map[string]string{
				"count": strconv.Itoa(len(live)),
				"hosts": capAttr(csv),
			},
		})
	}
	return sigs
}
