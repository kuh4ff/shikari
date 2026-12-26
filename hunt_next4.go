package main

// Hunt-next4: hunt ke external tail ko asal base do.
//
// cmdHunt scope.Bases kabhi inventory se nahi bharta tha, isliye
// CrawlBases() default "https://"+target deta tha -- twin
// http://127.0.0.1:12788 par nikto/cewl https://127.0.0.1:443
// gaye (lab proof), asal target par scan 0. Inventory endpoint
// origin observed fact hai; sirf in-scope host, dedup, cap 4.
// Operator --base-url (s.Bases pehle se set) hamesha jeet-ta hai.

import (
	"net/url"
	"strings"

	"shikari/core"
	"shikari/discovery"
)

func huntBasesFromInventory(inv discovery.Inventory, s *core.Scope) []string {
	if s == nil || len(s.Bases) > 0 || s.SeedOrigin != "" {
		// NEXT21: --base-url (Bases) and the user-typed seed
		// origin both outrank inventory-derived bases.
		return nil
	}
	seen := map[string]bool{}
	var bases []string
	for _, ep := range inv.Endpoints {
		u, err := url.Parse(strings.TrimSpace(ep.URL))
		if err != nil || u.Host == "" ||
			(u.Scheme != "http" && u.Scheme != "https") {
			continue
		}
		if !s.HostAllowed(u.Hostname()) {
			continue
		}
		base := u.Scheme + "://" + u.Host
		if seen[base] {
			continue
		}
		seen[base] = true
		bases = append(bases, base)
		if len(bases) >= 4 {
			break
		}
	}
	return bases
}
