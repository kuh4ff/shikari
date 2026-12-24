// Package pack implements the Wave 5 hunter pack (H04, H07, H09–H16,
// H18–H22, H25–H28, H31–H35, H40, H42–H43, H46–H47, H53–H54, H56–H58
// plus advisory stubs H20, H29, H49, H50, H52).
// Every hunter is either a real safe probe (GET-only, rate-limited) or
// an explicit advisory surface detector (presence-based, Low/Info).
// Nothing is faked: a hunter that cannot run logs "skipped" with a
// reason. See plan/04-TEST-ENGINE.md and plan/16-WAVE5-PLAN.md.
package pack

import (
	"fmt"
	"strings"

	"shikari/core"
	"shikari/core/events"
)

func cand(id, module, title, url, sev, conf, owasp, cwe, proof string) core.Candidate {
	return core.Candidate{
		ID: id, Module: module, Title: title, URL: url,
		Severity: sev, Confidence: conf, OWASP: owasp, CWE: cwe, Proof: proof,
	}
}

func mkID(prefix string, n int) string {
	return fmt.Sprintf("EV-%s-%03d", prefix, n)
}

// emitHunter records one hunter's verdict in the live stream (plan/84):
// ran=false means the hunter could not run, and reason says why. It is
// a no-op when no emitter is set (events.Emit handles that).
func emitHunter(id string, newCands int, ran bool, ms int64, reason string) {
	events.Emit(events.HunterResult(id, newCands, ran, ms, reason))
}

// emitPackVerdicts emits one HunterResult per hunter in ids (plan/84),
// from the candidates actually produced (matched by module slug) and
// the skip notes (matched by the "hNN:" / "hNN/hMM:" prefix). A hunter
// with candidates is done; a hunter named in a skip is skipped with
// that reason; any other hunter is done with 0 candidates (ran, found
// nothing). ms is 0: the pack pass measures time per module, not per
// hunter - the module-level hunter_done event carries the real ms.
func emitPackVerdicts(ids []string, moduleOf map[string]string, out []core.Candidate, skips []string) {
	counts := map[string]int{}
	for _, cd := range out {
		counts[cd.Module]++
	}
	skipReason := map[string]string{}
	for _, sk := range skips {
		if i := strings.Index(sk, ":"); i > 0 {
			for _, id := range strings.Split(sk[:i], "/") {
				id = strings.TrimSpace(strings.ToUpper(id))
				if id != "" {
					skipReason[id] = sk
				}
			}
		}
	}
	for _, id := range ids {
		mod := moduleOf[id]
		if n := counts[mod]; n > 0 {
			emitHunter(id, n, true, 0, "")
		} else if reason, ok := skipReason[id]; ok {
			emitHunter(id, 0, false, 0, reason)
		} else {
			emitHunter(id, 0, true, 0, "")
		}
	}
}
