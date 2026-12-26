package main

// Lane D report coverage truth (fix-wave 19 Dec 2026): the
// report bundle coverage line folds the journal's Lane D records
// - auth coverage-hole banner, caps ledger, nuclei coverage,
// phase-budget deferrals - so the bundle cover can never imply
// full coverage when caps/auth/budget cut it. Folded from
// events.jsonl (discover+hunt across processes), deduped
// distinct, never from in-process counters alone.

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"shikari/core/events"
)

// coverageTruthSuffix returns " | auth: ... | caps: ... |
// nuclei: ... | budget: ..." for the bundle coverage line, or ""
// when the journal carries no Lane D records (old run dirs).
func coverageTruthSuffix(runDir string) string {
	evs, err := events.ReadAll(runDir)
	if err != nil || len(evs) == 0 {
		return ""
	}
	var parts []string

	// Auth: last auth_coverage verdict wins; bucket folded from
	// every 401/403 in the journal (discover+hunt).
	patterns, raw := events.FoldAuthSurface(evs)
	sessions := -1
	// Lane C: ONE auth count source. The hunt-end
	// auth_coverage event is the record (32/24 in run-2);
	// folding every event at report time added validate's
	// extra 401 and the report said 33/25 with no
	// explanation. Prefer the last auth_coverage event's
	// numbers when present; fold only for old journals.
	authRawRe := regexp.MustCompile(`(\d+) unauthenticated 401/403`)
	authPatRe := regexp.MustCompile(`(\d+) (?:distinct auth-surface pattern|pattern)`)
	for _, ev := range evs {
		if ev.Type == events.TypeAuthCoverage {
			if ev.Verdict == "coverage-hole" {
				sessions = 0
			} else if ev.Verdict == "degraded-single-session" {
				sessions = 1 // NEXT21: swap hole, not authenticated
			} else if sessions == 0 || sessions == -1 {
				sessions = 2 // authenticated verdict: pair live
			}
			if m := authRawRe.FindStringSubmatch(ev.Detail); m != nil {
				if n, err := strconv.Atoi(m[1]); err == nil {
					raw = n
				}
			}
			if m := authPatRe.FindStringSubmatch(ev.Detail); m != nil {
				if n, err := strconv.Atoi(m[1]); err == nil {
					patterns = make([]events.AuthPattern, n)
				}
			}
		}
	}
	if sessions == 0 {
		parts = append(parts, "auth: "+events.AuthCoverageBanner(0, raw, len(patterns)))
	} else if sessions == 1 {
		parts = append(parts, "auth: "+events.AuthCoverageBanner(1, raw, len(patterns)))
	} else if raw > 0 {
		parts = append(parts, fmt.Sprintf("auth: %d unauthenticated 401/403 across %d distinct pattern(s)", raw, len(patterns)))
	}

	// Caps ledger: coverage_cap records, deduped owner+detail.
	seenCap := map[string]bool{}
	var capLines []string
	for _, ev := range evs {
		if ev.Type != events.TypeCoverageCap {
			continue
		}
		key := ev.Item + "|" + ev.Detail
		if seenCap[key] {
			continue
		}
		seenCap[key] = true
		capLines = append(capLines, ev.Item+": "+ev.Detail)
	}
	if len(capLines) > 0 {
		parts = append(parts, fmt.Sprintf("caps ledger (%d distinct): %s",
			len(capLines), strings.Join(capLines, "; ")))
	}

	// Nuclei coverage + phase budget: last record each.
	nuclei, budget := "", ""
	for _, ev := range evs {
		if ev.Type == events.TypeCoverageCap && ev.Item == "nuclei-templates" {
			nuclei = ev.Detail
		}
		if ev.Type == events.TypePhaseBudgetExceeded {
			budget = ev.Detail
		}
	}
	if nuclei != "" {
		parts = append(parts, "nuclei: "+nuclei)
	}
	// next4 final budget truth: the phase_budget_exceeded
	// event fires at the FIRST deferral with a snapshot list
	// (0.155 report said deferred 5, elapsed 17m35; final was
	// 17 deferred, elapsed 20m20). deferred-discover.json is
	// written at discover end with the final list+elapsed and
	// wins over the stale event snapshot when present.
	if final := finalDeferredBudgetLine(runDir); final != "" {
		budget = final
	}
	if budget != "" {
		parts = append(parts, "budget: "+budget)
	}

	if len(parts) == 0 {
		return ""
	}
	return " | " + strings.Join(parts, " | ")
}

// finalDeferredBudgetLine reads deferred-discover.json (run
// dir root, or discovery/ in older layouts) and renders the
// final phase-budget line: final elapsed + final distinct
// deferred list. "" when no deferred file (budget event
// snapshot then stands, old run dirs).
func finalDeferredBudgetLine(runDir string) string {
	for _, cand := range []string{
		filepath.Join(runDir, "deferred-discover.json"),
		filepath.Join(runDir, "discovery", "deferred-discover.json"),
	} {
		data, err := os.ReadFile(cand)
		if err != nil {
			continue
		}
		var rec struct {
			Phase      string   `json:"phase"`
			CapSec     float64  `json:"cap_s"`
			ElapsedSec float64  `json:"elapsed_s"`
			Deferred   []string `json:"deferred"`
		}
		if json.Unmarshal(data, &rec) != nil || len(rec.Deferred) == 0 {
			continue
		}
		phase := rec.Phase
		if phase == "" {
			phase = "discover"
		}
		seen := map[string]bool{}
		var distinct []string
		for _, d := range rec.Deferred {
			d = strings.TrimSpace(d)
			if d == "" || seen[d] {
				continue
			}
			seen[d] = true
			distinct = append(distinct, d)
		}
		if len(distinct) == 0 {
			continue
		}
		cap := (time.Duration(rec.CapSec) * time.Second).Round(time.Second)
		elapsed := (time.Duration(rec.ElapsedSec) * time.Second).Round(time.Second)
		return fmt.Sprintf("phase %s exceeded soft cap %s (final elapsed %s); %d distinct item(s) deferred to deep-discover lane: %s",
			phase, cap, elapsed, len(distinct), strings.Join(distinct, ","))
	}
	return ""
}
