package main

// NEXT132 hunt wiring: profile live enrichment collector +
// ladder journal headline. Collector sirf maujooda probe
// observation jama karta hai (extra request 0), cap ke saath
// taaki body memory bounded rahe; hunt-end par enriched
// superseding profile rows profiles.jsonl me append hoti hain
// (fold latest-wins, distinct gin-ti double-count 0).

import (
	"fmt"
	"strings"
	"sync"

	"shikari/core"
	"shikari/discovery"
)

type profileObsCollector struct {
	mu      sync.Mutex
	obs     []core.ProfileObservation
	dropped int
}

const profileObsCap = 4000

func (c *profileObsCollector) add(obs core.ProfileObservation) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if len(c.obs) >= profileObsCap {
		c.dropped++
		return
	}
	// Body fingerprint ke liye kaafi hai; poora 64KiB har
	// observation par rakhna memory waste hai.
	if len(obs.Body) > 16384 {
		obs.Body = obs.Body[:16384]
	}
	c.obs = append(c.obs, obs)
}

func (c *profileObsCollector) snapshot() ([]core.ProfileObservation, int) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]core.ProfileObservation{}, c.obs...), c.dropped
}

// finishProfileEnrichment hunt-end charan B: observation se
// enriched rows likho, hisaab bolo. Observation na mile to
// offline profile waisa hi -- named, chhupa nahi.
func finishProfileEnrichment(runDir string, profiles []discovery.EndpointProfile, collector *profileObsCollector) {
	if len(profiles) == 0 || collector == nil {
		return
	}
	obs, dropped := collector.snapshot()
	if len(obs) == 0 {
		fmt.Println("hunt: profiles live enrichment: 0 observation (deep/payload runner baseline nahi aaya) -- offline profile hi raha, named")
		return
	}
	enriched := discovery.EnrichProfiles(profiles, obs)
	if len(enriched) == 0 {
		fmt.Printf("hunt: profiles live enrichment: %d observation, 0 endpoint match -- offline profile hi raha, named\n", len(obs))
		return
	}
	n, err := discovery.WriteProfiles(runDir, enriched)
	if err != nil {
		fmt.Println("hunt: profile enrichment journal write failed:", core.Redact(err.Error()))
		return
	}
	all := append(append([]discovery.EndpointProfile{}, profiles...), enriched...)
	sum := discovery.SummarizeProfiles(all)
	fmt.Printf("hunt: profiles live-enriched: %d/%d distinct endpoint (anon-ok %d + auth-required %d + mixed %d + auth-unknown %d, oracle %v) from %d existing-probe observation(s), extra request 0, dropped-over-cap %d -> profiles.jsonl (+%d superseding row)\n",
		sum.LiveEnriched, sum.Profiles, sum.AnonOK, sum.AuthRequired, sum.Mixed, sum.AuthUnknown, sum.OracleCounts, len(obs), dropped, n)
}

// ladderSectionMD report bundle me adaptive ladder hisaab:
// rung gin-ti distinct point ke saath, khaali wajah 0 assert
// style me, chain verify. Absent journal = named gap.
// NEXT139: model (m.Ledgers) se, RunDir dobara nahi padhta
// -- render aur assert ek hi folded hisaab dekhte hain.
func ladderSectionMD(m *bundleModel) string {
	var b strings.Builder
	b.WriteString("## Adaptive ladder -- signal-ranked queue (NEXT132)\n\n")
	d := m.Ledgers.Ladder
	if !d.Present {
		b.WriteString("- ladder: not-recorded -- ladder.jsonl absent or empty (pre-NEXT132 run ya adaptive runner nahi chala); payload kram signal-driven tha ye sabit nahi.\n")
		b.WriteString(ledgerPrevLine(d.ledgerCommon, "rung"))
		b.WriteString("\n")
		return b.String()
	}
	sum := d.Summary
	fmt.Fprintf(&b, "- Ladder rungs: %d on %d distinct point(s) (endpoint x param x class), by-class %v, outcomes %v. Empty-reason: %d. Blocked-stop (challenge/rate-limit/ip-reputation par rukna, bypass 0): %d. Corrupt lines: %d. Hash chain: %s.\n",
		sum.Rungs, sum.Points, sum.ByClass, sum.ByOutcome, sum.EmptyReason, sum.StoppedBlock, d.Corrupt,
		map[bool]string{true: "verified", false: "BROKEN"}[d.ChainOK])
	b.WriteString("- Har rung wajah ke saath journal me hai (signal-in -> variant hash -> wajah -> natija); payload text kabhi nahi. Volume cap purana hi -- kram signal se badla, spray nahi badha. Candidate != confirmed.\n")
	b.WriteString(ledgerPrevLine(d.ledgerCommon, "rung"))
	b.WriteString("\n")
	return b.String()
}
