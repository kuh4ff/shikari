package main

// Gaps lane key:* producer (22 Dec 2026): 20 seeded flows
// key presence par gated the, producer koi nahi tha, isliye
// key hone par bhi flow kabhi trigger nahi hota tha. Ye
// producer sirf presence mint karta hai (key:<seed-name>
// signal, fingerprint me naam matra) -- key value kabhi
// signal/ledger/report me nahi jata. Resolution wahi chain
// hai jo baaki SHIKARI use karta hai: store -> env -> tool
// config (keys.ToolConfigResolver). Seed naam -> registry
// identity mapping neeche hai; passive-sources aur
// findomain-sources ka koi single registry identity nahi
// (per-source config files), wo named producer-missing
// rahte hain (2 flows).

import (
	"sort"
	"strings"

	"shikari/core"
	"shikari/core/keys"
	"shikari/core/multiflow"
)

// multiflowSeedKeyPresent maps seed key names to presence via
// the registry resolver. resolve(id) reports usable material
// for one registry identity; value kabhi bahar nahi aata.
func multiflowSeedKeyPresent(resolve func(id string) bool) map[string]bool {
	present := map[string]bool{}
	direct := []string{"pdcp", "github", "gitlab", "shodan", "wpscan"}
	for _, id := range direct {
		if resolve(id) {
			present[id] = true
		}
	}
	// censys seed naam dono identity me se kisi se bhi pura
	// hota hai (legacy pair ya PAT).
	if resolve("censys_pat") || resolve("censys_legacy") {
		present["censys"] = true
	}
	if resolve("cloud") {
		present["cloud-provider"] = true
	}
	// uncover kisi ek engine key se chalta hai.
	for _, id := range []string{"shodan", "censys_legacy", "fofa",
		"zoomeye", "hunter", "netlas", "quake", "criminalip"} {
		if resolve(id) {
			present["uncover"] = true
			break
		}
	}
	return present
}

// multiflowKeySignalsFor mints key:<name> per target (root +
// live hosts), kyunki RequireKinds target-wise check hota
// hai: scope.root flows root par, host.live flows host par.
func multiflowKeySignalsFor(present map[string]bool, targets []string) []multiflow.Signal {
	names := make([]string, 0, len(present))
	for name, ok := range present {
		if ok {
			names = append(names, name)
		}
	}
	sort.Strings(names)
	seenTarget := map[string]bool{}
	var sigs []multiflow.Signal
	for _, target := range targets {
		target = strings.ToLower(strings.TrimSpace(target))
		if target == "" || seenTarget[target] {
			continue
		}
		seenTarget[target] = true
		for _, name := range names {
			sigs = append(sigs, multiflow.Signal{
				Kind:        "key:" + name,
				Target:      target,
				Fingerprint: "key-present:" + name,
				Attrs:       map[string]string{"presence": "configured"},
			})
		}
	}
	return sigs
}

// multiflowKeySignals is the hunt-wire producer: presence
// from the real credential chain, targets root + in-scope
// store hosts. Store load fail ho to env/tool-config leg
// phir bhi chalta hai; kuch mint na ho to flows named
// signal-absent:key:<name> block honge, jhootha trigger nahi.
func multiflowKeySignals(s *core.Scope, facts multiflowFacts) []multiflow.Signal {
	st := keys.NewStore(keys.DefaultPath("."))
	_ = st.Load() // missing file = no stored keys, env leg baki
	resolver := keys.ToolConfigResolver{Store: st}
	present := multiflowSeedKeyPresent(func(id string) bool {
		res, err := resolver.Resolve(id)
		return err == nil && res.Source != "missing"
	})
	if len(present) == 0 {
		return nil
	}
	var targets []string
	if s != nil && s.Target != "" {
		targets = append(targets, s.Target)
	}
	if facts.Inv.Target != "" {
		targets = append(targets, facts.Inv.Target)
	}
	if facts.Store != nil {
		for _, h := range facts.Store.Hosts {
			if h.InScope {
				targets = append(targets, h.Name)
			}
		}
	}
	return multiflowKeySignalsFor(present, targets)
}
