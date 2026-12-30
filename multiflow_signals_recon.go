package main

// Recon signal producers (multiflow batch-1 Lane A): payload
// facts for the subfinder/dnsx/httpx/katana variant table
// (core/multiflow.ReconVariants), derived only from data the
// hunt already holds -- inventory target/endpoints, asset
// store hosts/services, live own-session count. Nothing is
// asserted from absence.
//
// Wire contract (wire lane, not this file): seed these
// signals BEFORE multiflowSignals, or merge attrs by
// fingerprint. host.live here deliberately reuses the pilot
// producer's fingerprint shape (host+live+naabu-state) so the
// same live fact dedups across producers instead of minting
// duplicate naabu/nmap jobs; the recon copy carries the
// richer attrs (session/redirect/pivot/knownfiles/url) the
// recon Match/argv layer reads, so it must be the copy that
// wins the dedup. Approve gate "session:own" only when live
// own sessions exist; approve "approve:bruteforce" only from
// explicit user approval. Runner stdin: dnsx resolve/cname/
// record-sweep argv carries no host -- feed job.Target on
// stdin. Auth argv carries multiflow.SessionHeaderPlaceholder
// -- substitute the own-session header at exec, never ledger
// the substituted argv.

import (
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"

	"shikari/core/multiflow"
	"shikari/discovery"
)

// multiflowReconProducerMissing names recon triggers this
// layer cannot produce from hunt data. Named, counted, never
// faked: the variant stays in the table and fires the day a
// producer lands.
var multiflowReconProducerMissing = []string{
	// Chain lane 2: subfinder.f4 sources now producer hai --
	// user-configured SHIKARI_SUBFINDER_SOURCES csv (validated
	// tokens) stamps scope.root sources; quota/health fact
	// ab bhi nahi hai, isliye bina env ke named rehta hai.
	"signal-producer-missing:source-quota (subfinder.f4-source-targeted; set SHIKARI_SUBFINDER_SOURCES=<csv> to stamp sources)",
	// Chain lane 2: dnsx.f5 wordlist execution par provision
	// cache / SHIKARI_DNS_WORDLIST se stamp hota hai
	// (multiflow_provision_lane.go); bina provision ke named
	// provision-missing argv-gap, guess kabhi nahi.
	"signal-producer-missing:wordlist-choice (dnsx.f5-brute; provision cache ya SHIKARI_DNS_WORDLIST)",
}

// multiflowSubfinderSources validates the user-configured
// source csv: bare tokens only, deduped, sorted, capped.
// Invalid entries drop out; an all-invalid value stamps
// nothing (named producer-missing stands).
func multiflowSubfinderSources(raw string) string {
	seen := map[string]bool{}
	var out []string
	for _, tok := range strings.Split(raw, ",") {
		tok = strings.ToLower(strings.TrimSpace(tok))
		if tok == "" || len(tok) > 40 || seen[tok] {
			continue
		}
		ok := true
		for _, r := range tok {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_') {
				ok = false
				break
			}
		}
		if !ok {
			continue
		}
		seen[tok] = true
		out = append(out, tok)
		if len(out) >= 20 {
			break
		}
	}
	sort.Strings(out)
	return strings.Join(out, ",")
}

// multiflowReconSignals derives recon payload signals from
// observed facts. In-scope rows only. Fingerprints are
// input-shaped (root set, CNAME set, non-standard port set,
// bundle count) so same input dedups and changed input
// re-triggers in the worklist.
func multiflowReconSignals(f multiflowFacts) []multiflow.Signal {
	var sigs []multiflow.Signal
	root := strings.ToLower(strings.TrimSpace(f.Inv.Target))
	session := "missing"
	if f.LiveSessions > 0 {
		session = "own"
	}

	// Store rollup: in-scope hosts + their services.
	type reconHost struct {
		host     discovery.HostAsset
		services []discovery.ServiceAsset
		scanned  bool
	}
	hosts := map[string]*reconHost{}
	var order []string
	get := func(name string) *reconHost {
		name = strings.ToLower(strings.TrimSpace(name))
		if name == "" {
			return nil
		}
		rh, ok := hosts[name]
		if !ok {
			rh = &reconHost{host: discovery.HostAsset{Name: name, InScope: true}}
			hosts[name] = rh
			order = append(order, name)
		}
		return rh
	}
	if f.Store != nil {
		for _, h := range f.Store.Hosts {
			if !h.InScope {
				continue
			}
			rh := get(h.Name)
			rh.host = h
			for _, src := range h.Sources {
				if src == "naabu" || src == "nmap" || src == "naabu-hosts" {
					rh.scanned = true
				}
			}
		}
		for _, sv := range f.Store.Services {
			if !sv.InScope {
				continue
			}
			if rh := get(sv.Host); rh != nil {
				rh.services = append(rh.services, sv)
				rh.scanned = true
			}
		}
	}
	// NEXT118: inventory target with real endpoints is a
	// live host even before the store carries it -- same
	// evidence rule multiflowSignals already applies for
	// host.live. Without this the recon producer never
	// minted host.resolved on a fresh hunt (store is
	// written at hunt-end), so alterx/gotator/httpx
	// live-fingerprint stayed not-triggered while
	// host.live fired. Absence still mints nothing:
	// no endpoints, no row.
	if root != "" {
		if nonStatic, _, _ := f.Inv.EndpointCounts(); nonStatic > 0 {
			rh := get(root)
			rh.host.Live = true
			rh.host.InScope = true
		}
	}
	sort.Strings(order)

	if root != "" {
		// scope.root: the primary root, first-move trigger.
		sigs = append(sigs, multiflow.Signal{
			Kind: "scope.root", Target: root,
			Fingerprint: multiflow.Fingerprint(root, "root"),
			Attrs:       map[string]string{"scope": "root", "roots": root},
		})
		// host.candidate scope=root: once-per-root dnsx jobs
		// (wildcard detection, record sweep, gated brute).
		sigs = append(sigs, multiflow.Signal{
			Kind: "host.candidate", Target: root,
			Fingerprint: multiflow.Fingerprint(root, "candidate-root"),
			Attrs:       map[string]string{"scope": "root"},
		})
		// subfinder.f4-source-targeted: user-configured source
		// set (quota tight / one source down is the user's
		// call, stamped only when they configured it).
		if srcs := multiflowSubfinderSources(os.Getenv("SHIKARI_SUBFINDER_SOURCES")); srcs != "" {
			sigs = append(sigs, multiflow.Signal{
				Kind: "scope.root", Target: root,
				Fingerprint: multiflow.Fingerprint(root, "sources", srcs),
				Attrs: map[string]string{
					"scope": "root", "roots": root, "sources": srcs,
				},
			})
		}
		// Sub-zones suspected: an observed host two or more
		// labels under the root (a.b.root).
		for _, name := range order {
			if strings.HasSuffix(name, "."+root) {
				left := strings.TrimSuffix(name, "."+root)
				if strings.Contains(left, ".") {
					sigs = append(sigs, multiflow.Signal{
						Kind: "scope.root", Target: root,
						Fingerprint: multiflow.Fingerprint(root, "subzones", name),
						Attrs: map[string]string{
							"scope": "root", "subzones": "true", "example": name,
						},
					})
					break
				}
			}
		}
		// Multi-root estate: in-scope hosts that are neither
		// the root nor under it are other estate roots.
		roots := []string{root}
		for _, name := range order {
			if name != root && !strings.HasSuffix(name, "."+root) {
				roots = append(roots, name)
			}
		}
		if len(roots) > 1 {
			sort.Strings(roots)
			csv := strings.Join(roots, ",")
			sigs = append(sigs, multiflow.Signal{
				Kind: "scope.root", Target: root,
				Fingerprint: multiflow.Fingerprint("multi-root", csv),
				Attrs:       map[string]string{"scope": "multi", "roots": csv},
			})
		}
	}

	for _, name := range order {
		rh := hosts[name]
		h := rh.host
		resolved := len(h.IPs) > 0 || len(h.CNAME) > 0 || h.Live
		// host.candidate per discovered host; resolved=true
		// keeps the resolve gate from re-resolving known hosts.
		candAttrs := map[string]string{"scope": "host"}
		if resolved {
			candAttrs["resolved"] = "true"
		}
		if len(h.Sources) > 0 {
			candAttrs["found_by"] = strings.Join(h.Sources, ",")
		}
		sigs = append(sigs, multiflow.Signal{
			Kind: "host.candidate", Target: name,
			Fingerprint: multiflow.Fingerprint(name, "candidate", candAttrs["resolved"]),
			Attrs:       candAttrs,
		})
		if resolved {
			attrs := map[string]string{}
			if len(h.CNAME) > 0 {
				cnames := append([]string(nil), h.CNAME...)
				sort.Strings(cnames)
				attrs["cname"] = strings.Join(cnames, ",")
			}
			if len(h.IPs) > 0 {
				attrs["ips"] = strconv.Itoa(len(h.IPs))
			}
			if h.Live {
				attrs["live"] = "true"
			}
			sigs = append(sigs, multiflow.Signal{
				Kind: "host.resolved", Target: name,
				Fingerprint: multiflow.Fingerprint(name, "resolved", attrs["cname"], attrs["ips"], attrs["live"]),
				Attrs:       attrs,
			})
		}
		// port.open non-standard set: exactly the open ports
		// outside the standard web set, httpx f2's input.
		var nonStd []int
		seenPort := map[int]bool{}
		for _, sv := range rh.services {
			proto := sv.Proto
			if proto == "" {
				proto = "tcp"
			}
			if proto != "tcp" || discovery.WebPortSet[sv.Port] || seenPort[sv.Port] {
				continue
			}
			seenPort[sv.Port] = true
			nonStd = append(nonStd, sv.Port)
		}
		if len(nonStd) > 0 {
			sort.Ints(nonStd)
			parts := make([]string, len(nonStd))
			for i, p := range nonStd {
				parts[i] = strconv.Itoa(p)
			}
			csv := strings.Join(parts, ",")
			sigs = append(sigs, multiflow.Signal{
				Kind: "port.open", Target: name,
				Fingerprint: multiflow.Fingerprint(name, "nonstandard", csv),
				Attrs: map[string]string{
					"scope": "host", "web": "nonstandard", "ports": csv, "proto": "tcp",
				},
			})
		}
		if h.Live {
			naabu := "missing"
			switch {
			case len(rh.services) > 0:
				naabu = "found"
			case rh.scanned:
				naabu = "empty"
			}
			attrs := map[string]string{
				"live": "true", "naabu": naabu, "session": session,
			}
			if len(h.Tech) > 0 {
				attrs["tech"] = strings.ToLower(strings.Join(h.Tech, ","))
				attrs["pivot"] = "true"
			}
			if h.Status >= 300 && h.Status < 400 {
				attrs["redirect"] = "true"
			}
			if h.URL != "" {
				attrs["url"] = h.URL
				if u, err := url.Parse(h.URL); err == nil &&
					u.Hostname() != "" && !strings.EqualFold(u.Hostname(), name) {
					attrs["redirect"] = "true"
				}
			}
			if h.Status == 200 {
				attrs["knownfiles"] = "true"
			}
			sigs = append(sigs, multiflow.Signal{
				Kind: "host.live", Target: name,
				// Same fingerprint shape as multiflowSignals:
				// one live fact, deduped across producers.
				Fingerprint: multiflow.Fingerprint(name, "live", naabu),
				Attrs:       attrs,
			})
		}
	}

	// Inventory corpus facts per host: js.bundle (katana
	// f4-js-deep trigger) and url.corpus (crawl yield fact
	// later lanes consume). Host from endpoint subdomain,
	// else the target root.
	jsByHost := map[string]int{}
	urlByHost := map[string]int{}
	for _, ep := range f.Inv.Endpoints {
		host := strings.ToLower(strings.TrimSpace(ep.Subdomain))
		if host == "" {
			host = root
		}
		if host == "" {
			continue
		}
		urlByHost[host]++
		path := strings.ToLower(ep.Path)
		if i := strings.IndexAny(path, "?#"); i >= 0 {
			path = path[:i]
		}
		if strings.HasSuffix(path, ".js") {
			jsByHost[host]++
		}
	}
	for host, n := range jsByHost {
		sigs = append(sigs, multiflow.Signal{
			Kind: "js.bundle", Target: host,
			Fingerprint: multiflow.Fingerprint(host, "js-bundle", strconv.Itoa(n)),
			Attrs:       map[string]string{"count": strconv.Itoa(n), "session": session},
		})
	}
	for host, n := range urlByHost {
		sigs = append(sigs, multiflow.Signal{
			Kind: "url.corpus", Target: host,
			Fingerprint: multiflow.Fingerprint(host, "url-corpus", strconv.Itoa(n)),
			Attrs:       map[string]string{"count": strconv.Itoa(n)},
		})
	}
	return sigs
}
