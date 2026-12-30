package main

// Gaps lane key:* producer (22 Dec 2026): 20 seeded flows
// key presence par gated the, producer koi nahi tha, isliye
// key hone par bhi flow kabhi trigger nahi hota tha. Ye
// producer sirf presence mint karta hai (key:<seed-name>
// signal, fingerprint me naam matra) -- key value kabhi
// signal/ledger/report me nahi jata. Resolution wahi chain
// hai jo baaki SHIKARI use karta hai: store -> env -> tool
// config (keys.ToolConfigResolver). Seed naam -> registry
// identity mapping neeche hai; passive-sources ka koi
// single registry identity nahi, wo named producer-
// missing rehta hai. NEXT116: findomain-sources env-
// presence producer ban gaya (--list-keys sabit naam).

import (
	"os"
	"sort"
	"strings"

	"shikari/core"
	"shikari/core/keys"
	"shikari/core/multiflow"
	"shikari/tools"
)

// multiflowSeedKeyPresent maps seed key names to presence via
// the registry resolver. resolve(id) reports usable material
// for one registry identity; value kabhi bahar nahi aata.
// findomainKeyEnvNames: bin/findomain --list-keys capture
// (28 Dec 2026) se sabit env naam, 42 keyed source.
// Presence sirf check hoti hai, value kabhi signal/ledger/
// report me nahi jati. Config-file keys is producer me
// nahi hain -- env hi sabit raasta hai, wo seema named hai.
var findomainKeyEnvNames = []string{
	"FINDOMAIN_AHREFS_API_KEY", "FINDOMAIN_ALIENVAULT_API_KEY",
	"FINDOMAIN_BEVIGIL_API_KEY", "FINDOMAIN_BINARYEDGE_API_KEY",
	"FINDOMAIN_BUFFEROVER_FREE_API_KEY", "FINDOMAIN_BUFFEROVER_PAID_API_KEY",
	"FINDOMAIN_BUILTWITH_API_KEY", "FINDOMAIN_C99_API_KEY",
	"FINDOMAIN_CENSYS_API_KEY", "FINDOMAIN_CERTCENTRAL_API_KEY",
	"FINDOMAIN_CERTSPOTTER_TOKEN", "FINDOMAIN_CHAOS_API_KEY",
	"FINDOMAIN_CIRCL_API_KEY", "FINDOMAIN_DEEPINFO_API_KEY",
	"FINDOMAIN_DETECTIFY_API_KEY", "FINDOMAIN_DNSDB_API_KEY",
	"FINDOMAIN_DNSLYTICS_API_KEY", "FINDOMAIN_DNSREPO_API_KEY",
	"FINDOMAIN_FB_TOKEN", "FINDOMAIN_FOFA_API_KEY",
	"FINDOMAIN_FULLHUNT_API_KEY", "FINDOMAIN_HACKERTARGET_API_KEY",
	"FINDOMAIN_HUNTER_API_KEY", "FINDOMAIN_INTELX_API_KEY",
	"FINDOMAIN_LEAKIX_API_KEY", "FINDOMAIN_NETLAS_API_KEY",
	"FINDOMAIN_ONYPHE_API_KEY", "FINDOMAIN_PASSIVEDNS360_API_KEY",
	"FINDOMAIN_PASSIVETOTAL_API_KEY", "FINDOMAIN_PENTESTTOOLS_API_KEY",
	"FINDOMAIN_PUBLICWWW_API_KEY", "FINDOMAIN_PULSEDIVE_API_KEY",
	"FINDOMAIN_QUAKE_API_KEY", "FINDOMAIN_SECURITYTRAILS_TOKEN",
	"FINDOMAIN_SHODAN_API_KEY", "FINDOMAIN_SOCRADAR_API_KEY",
	"FINDOMAIN_SPAMHAUS_API_KEY", "FINDOMAIN_THREATBOOK_API_KEY",
	"FINDOMAIN_VIRUSTOTAL_TOKEN", "FINDOMAIN_WHOISXMLAPI_API_KEY",
	"FINDOMAIN_ZETALYTICS_API_KEY", "FINDOMAIN_ZOOMEYE_API_KEY",
}

func multiflowSeedKeyPresent(resolve func(id string) bool) map[string]bool {
	return multiflowSeedKeyPresentWithEnv(resolve, os.Getenv)
}

func multiflowSeedKeyPresentWithEnv(resolve func(id string) bool,
	getenv func(string) string) map[string]bool {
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
	// NEXT116: findomain per-source env key presence
	// (--list-keys sabit naam). Ek bhi set ho to token-
	// gated sources sach me chalte hain.
	for _, name := range findomainKeyEnvNames {
		if getenv(name) != "" {
			present["findomain-sources"] = true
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

// flowRoutingKeySignalsFor is the SelectFlows-ledger form of
// the same presence map: key:<seed-name> at confidence 0.9,
// presence only, value kabhi nahi. NEXT34 ledger parity:
// bridge/multiflow layer key:* mint karta tha par hunt-start
// + reselect ledger signals me key:* tha hi nahi, isliye
// producer wale 15 key-gated flow (9 tool) ledger me hamesha
// blocked:key-missing rehte the aur 6 tool (chaos,
// github-subdomains, censys, cloudlist,
// shodan, uncover -- saare flow key-gated) enforce mode me
// key configured hone par bhi all-hard-gated withheld hote
// the. passive-sources ab bhi named producer-missing
// hai; findomain-sources NEXT116 env producer se mint
// hota hai (presence sirf).
func flowRoutingKeySignalsFor(present map[string]bool) tools.FlowSignals {
	signals := tools.FlowSignals{}
	for name, ok := range present {
		if ok {
			signals["key:"+name] = 0.9
		}
	}
	return signals
}

// flowRoutingKeySignals is the hunt-wire ledger producer:
// wahi credential chain jo multiflowKeySignals use karta
// hai (store -> env -> tool config), sirf presence.
func flowRoutingKeySignals() tools.FlowSignals {
	st := keys.NewStore(keys.DefaultPath("."))
	_ = st.Load() // missing file = no stored keys, env leg baki
	resolver := keys.ToolConfigResolver{Store: st}
	present := multiflowSeedKeyPresent(func(id string) bool {
		res, err := resolver.Resolve(id)
		return err == nil && res.Source != "missing"
	})
	return flowRoutingKeySignalsFor(present)
}
