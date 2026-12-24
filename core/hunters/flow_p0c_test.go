package hunters

import (
	"strings"
	"testing"
	"time"
)

// Flow P0.3: bound token fail-closed (host/proof/expiry/account).
func TestFlowP0BoundTokenFailClosed(t *testing.T) {
	now := time.Now().Unix()
	good := PositionToken{Position: "position:internal-net", State: "confirmed",
		Bind:     map[string]string{"host": "a.example.com", "account": "test-a"},
		ProofRef: "chain.ssrf-internal/confirm-ssrf", ExpiresAt: now + 3600}
	if !good.SatisfiesAt("position:internal-net", map[string]string{"host": "a.example.com"}, now) {
		t.Fatal("bound token must satisfy same host")
	}
	if good.SatisfiesAt("position:internal-net", map[string]string{"host": "b.example.com"}, now) {
		t.Fatal("host A token unlocked host B")
	}
	if good.SatisfiesAt("position:internal-net", map[string]string{"host": "a.example.com", "account": "test-b"}, now) {
		t.Fatal("account A token unlocked account B")
	}
	unbound := good
	unbound.Bind = map[string]string{}
	if unbound.SatisfiesAt("position:internal-net", nil, now) {
		t.Fatal("unbound token satisfied (fail-open)")
	}
	noproof := good
	noproof.ProofRef = ""
	if noproof.SatisfiesAt("position:internal-net", map[string]string{"host": "a.example.com"}, now) {
		t.Fatal("proof-less token satisfied")
	}
	expired := good
	expired.ExpiresAt = now - 1
	if expired.SatisfiesAt("position:internal-net", map[string]string{"host": "a.example.com"}, now) {
		t.Fatal("expired token satisfied")
	}
	noexpiry := good
	noexpiry.ExpiresAt = 0
	if noexpiry.SatisfiesAt("position:internal-net", map[string]string{"host": "a.example.com"}, now) {
		t.Fatal("no-expiry token satisfied")
	}
}

// Flow P0.3: every granting chain hop declares host binding;
// bound execution: seed token from host B cannot unlock host A,
// same-host grant chain claims, cross-host does not.
func TestFlowP0ChainBindAndBoundExecute(t *testing.T) {
	for _, ch := range Chains() {
		for _, st := range ch.Steps {
			if len(st.Grants) == 0 {
				continue
			}
			hasHost := false
			for _, b := range st.Bind {
				if b == "host" {
					hasHost = true
				}
			}
			if !hasHost {
				t.Fatalf("%s/%s grants without host bind", ch.ID, st.ID)
			}
		}
	}
	if err := ValidateChains(Chains()); err != nil {
		t.Fatal(err)
	}
	st := labState()
	st.Host = "a.example.com"
	st.Account = "test-a"
	ev := map[string]map[string]HopOutcome{
		"chain.ssrf-cloud": {"confirm-ssrf": HopConfirmed, "metadata-shape": HopConfirmed},
	}
	results, _, _ := ExecuteChains(st, ev, 64)
	for _, r := range results {
		if r.ChainID == "chain.ssrf-cloud" && !r.ImpactClaimed {
			t.Fatalf("same-host bound chain not claimed: %+v", r)
		}
	}
	// Only second hop evidenced, seed token minted on host B:
	// internal-net@B must not unlock metadata hop on A.
	ev2 := map[string]map[string]HopOutcome{
		"chain.ssrf-cloud": {"metadata-shape": HopConfirmed},
	}
	seedB := []PositionToken{{Position: "position:internal-net", State: "confirmed",
		Bind: map[string]string{"host": "b.example.com"}, ProofRef: "x/y",
		ExpiresAt: time.Now().Unix() + 3600}}
	results, _, _ = ExecuteChainsBound(st, ev2, 64, seedB)
	for _, r := range results {
		if r.ChainID == "chain.ssrf-cloud" && r.ImpactClaimed {
			t.Fatal("cross-host token claimed chain impact")
		}
		if r.ChainID == "chain.ssrf-cloud" && r.HopStates["metadata-shape"] != "blocked" {
			t.Fatalf("metadata hop state %q want blocked", r.HopStates["metadata-shape"])
		}
	}
}

// Flow P0.4/P0.5: feedback queues consumers by param class,
// stage-once key includes matcher, empty/unknown queues none,
// producers (validate) not queued for new-endpoint.
func TestFlowP0FeedbackConsumerParamClass(t *testing.T) {
	if q, _, _ := FeedbackQueue("new-endpoint", nil, nil, 1, 256); len(q) != 0 {
		t.Fatalf("empty assets queued %v (spray)", q)
	}
	if q, _, _ := FeedbackQueue("invented-event", []string{"a.example.com/x?url=1"}, nil, 1, 256); len(q) != 0 {
		t.Fatalf("unknown event queued %v", q)
	}
	queued, _, _ := FeedbackQueue("new-param-class", []string{"a.example.com/fetch?url=https://x"}, nil, 1, 256)
	set := map[string]bool{}
	for _, q := range queued {
		set[q] = true
	}
	if !set["H07"] {
		t.Fatalf("url-like param must queue SSRF H07, got %v", queued)
	}
	if set["PSW01"] {
		t.Fatalf("url-like param sprayed SQLi PSW01: %v", queued)
	}
	// candidate-evidenced queues validate consumers only.
	q2, _, _ := FeedbackQueue("candidate-evidenced", []string{"cand-1"}, nil, 1, 256)
	contracts, _ := HunterContracts()
	fam := map[string]string{}
	for _, c := range contracts {
		fam[c.ID] = c.Family
	}
	for _, q := range q2 {
		if fam[q] != FamValidate {
			t.Fatalf("candidate-evidenced queued non-validate %s (%s)", q, fam[q])
		}
	}
	if len(q2) == 0 {
		t.Fatal("candidate-evidenced queued no validate consumer")
	}
	// Matcher in stage-once key: run for new-endpoint does not
	// block new-param-class for same asset+hunter.
	asset := "a.example.com/fetch?url=https://x"
	ran := map[string]bool{asset + "|H07|new-endpoint": true}
	q3, _, _ := FeedbackQueue("new-param-class", []string{asset}, ran, 1, 256)
	found := false
	for _, q := range q3 {
		if q == "H07" {
			found = true
		}
	}
	if !found {
		t.Fatal("matcher-keyed stage-once wrongly blocked different matcher")
	}
	ran[asset+"|H07|new-param-class"] = true
	q4, _, _ := FeedbackQueue("new-param-class", []string{asset}, ran, 1, 256)
	for _, q := range q4 {
		if q == "H07" {
			t.Fatal("same asset+hunter+matcher re-queued")
		}
	}
}

// Flow P0.5: 121 preserved, injection contracts carry distinct
// param-class predicates (not identical family spray).
func TestFlowP0FamilyParamClassRegistry(t *testing.T) {
	all, err := HunterContracts()
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 121 {
		t.Fatalf("contracts %d want 121", len(all))
	}
	if _, err := ValidateHunterContracts(all); err != nil {
		t.Fatal(err)
	}
	byID := map[string]HunterContract{}
	distinct := map[string]bool{}
	for _, c := range all {
		byID[c.ID] = c
		if c.Family == FamInject {
			if len(c.ParamClasses) == 0 {
				t.Fatalf("%s inject without param classes", c.ID)
			}
			distinct[strings.Join(c.Consumes, ",")] = true
		}
	}
	if len(distinct) < 5 {
		t.Fatalf("inject consumes still family-identical: %d distinct", len(distinct))
	}
	if !ParamClassMatches(byID["H07"], "url-like") || ParamClassMatches(byID["H07"], "object-id") {
		t.Fatalf("H07 param classes %v", byID["H07"].ParamClasses)
	}
	if byID["H07"].Family != FamInject || byID["BC09"].Family != FamInject || byID["PSW11"].Family != FamInject {
		t.Fatal("explicit family overrides lost (H07/BC09/PSW11)")
	}
}
