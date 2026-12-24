package discovery

// Wildcard-DNS filtering for subdomain enumeration (wave7
// Worker C), the shuffledns/massdns pattern applied to the
// names the enum chain produced: probe random nonexistent
// labels; if a wildcard answers, drop candidate names whose
// addresses are only the wildcard set (false subdomains) and
// keep exceptions (real hosts hiding in a wildcard zone).
// This runs before the httpx probe set is chosen. Dropped
// names stay in the full names map, so they still appear as
// Live:false rows - filtered from probing, never hidden.
// Resolution failure keeps every name and says so: a dead
// resolver is not proof a name is false.

import (
	"context"
	"fmt"
	"net"
	"net/netip"
	"sort"
	"strings"
	"sync"
	"time"

	"shikari/core"
)

// wildcardResolverFactory is the test seam.
var wildcardResolverFactory = func(s *core.Scope) *core.DNSResolver {
	cfg := core.DNSConfigFromScope(s)
	cfg.Timeout = 3 * time.Second
	return core.NewDNSResolver(cfg)
}

const maxWildcardCandidates = 500

func filterWildcardProbeNames(s *core.Scope, probeNames map[string]bool) (map[string]bool, ToolStatus) {
	st := ToolStatus{Tool: "wildcard-dns"}
	if net.ParseIP(s.Target) != nil {
		st.Note = "IP target - wildcard check skipped"
		return probeNames, st
	}
	var candidates []string
	for n := range probeNames {
		if n != s.Target {
			candidates = append(candidates, n)
		}
	}
	if len(candidates) == 0 {
		st.Note = "no candidate subdomains - wildcard check skipped"
		return probeNames, st
	}
	if len(candidates) > maxWildcardCandidates {
		st.Note = fmt.Sprintf("%d candidates over the %d wildcard-check cap - kept all (puredns wildcard filtering still applies)", len(candidates), maxWildcardCandidates)
		return probeNames, st
	}
	sort.Strings(candidates)
	r := wildcardResolverFactory(s)
	ctx := context.Background()
	wild, isWild, err := r.DetectWildcard(ctx, s.Target)
	st.Found = true
	st.Ran = true
	if err != nil {
		st.Note = "wildcard probe failed, kept all candidates: " + err.Error()
		return probeNames, st
	}
	if !isWild {
		st.Note = "no wildcard DNS detected (random-name probes did not share an answer)"
		return probeNames, st
	}
	// Resolve candidates with bounded concurrency; a name
	// that does not resolve is kept (unproven, not false).
	resolved := map[string][]netip.Addr{}
	var mu sync.Mutex
	sem := make(chan struct{}, 16)
	var wg sync.WaitGroup
	for _, name := range candidates {
		wg.Add(1)
		go func(name string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			addrs, _, err := r.Resolve(ctx, name)
			mu.Lock()
			if err == nil {
				resolved[name] = addrs
			} else {
				resolved[name] = nil
			}
			mu.Unlock()
		}(name)
	}
	wg.Wait()
	kept, dropped := core.FilterWildcardHosts(resolved, wild, s.Target)
	out := map[string]bool{s.Target: true}
	for _, n := range kept {
		out[n] = true
	}
	var wildList []string
	for a := range wild {
		wildList = append(wildList, a.String())
	}
	sort.Strings(wildList)
	st.Note = fmt.Sprintf("wildcard DNS %s -> %s: dropped %d false subdomain(s) from probe set, kept %d (incl. real exceptions)",
		s.Target, strings.Join(wildList, ","), len(dropped), len(kept))
	return out, st
}
