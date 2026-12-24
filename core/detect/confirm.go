package detect

import (
	"fmt"
	"sort"
	"strings"
)

// confirm.go — multi-signal confirmation (DESIGN.md §6.3.4).
// A candidate from any source (deep runner, R1 repeater, R4
// itself) must pass TWO independent signals before it reaches
// the user as a candidate. No single hash, reflection, or timing
// sample ever again promotes a candidate on its own. This is the
// XBOW multi-stage-validator pattern at SHIKARI scale: an
// independent second check, not a second run of the same check.
//
// The API is deliberately small and stable: R7 (the planner)
// invokes this same mechanism across engines (DESIGN §6.3, §9.3),
// so the signal names, the Confirmation record shape, and the
// two-signal rule do not change without a design addendum. Do not
// couple this file to R4 internals — it takes signals and
// evidence refs only.

// Signal is one independent observation behind a candidate.
type Signal string

const (
	// SignalReflection: the payload / marker was reflected in
	// a response.
	SignalReflection Signal = "reflection"
	// SignalTiming: multi-sample timing (n>=5 each side,
	// 3x median + 2s absolute + disjoint IQRs).
	SignalTiming Signal = "timing"
	// SignalBooleanPair: a context-matched true/false pair
	// repeated identically (blind.go).
	SignalBooleanPair Signal = "boolean-pair"
	// SignalErrorOracle: a dialect error signature in the
	// mutant response, absent in the baseline.
	SignalErrorOracle Signal = "error-oracle"
	// SignalBOLA: a second account read the first account's
	// object (R2 cross-check). OPTIONAL until R2 merges —
	// see ConfirmConfig.BOLAAvailable.
	SignalBOLA Signal = "bola"
	// SignalSecondAccountReRead: a second-account re-read
	// confirmed the same object/state (R2 cross-check).
	SignalSecondAccountReRead Signal = "second-account-re-read"
	// SignalOASTCallback: the collaborator observed a callback
	// for the probe's token. Requires a configured OASTURL
	// (D4) — without it the signal cannot be presented at all.
	SignalOASTCallback Signal = "oast-callback"
	// SignalRender: the payload rendered in a live render
	// context (stored XSS, xssctx.go).
	SignalRender Signal = "render"
	// SignalCachePersistence: the payload persisted in the
	// cache and reached a clean follow-up (paramminer.go).
	SignalCachePersistence Signal = "cache-persistence"
)

// signalFamilies: two signals confirm only when they are
// DIFFERENT signal kinds. Reflection and render are different
// kinds, not one family: reflection is "the server echoed my
// input", render is "the browser would parse it as code" —
// independently checkable, and separability is proven by the
// needs-review case itself (a value can reflect without ever
// rendering). Every other signal is likewise its own kind.
// (An earlier draft grouped reflection+render into one "echo"
// family; that made reflected-XSS landing unconfirmable, which
// contradicts the stored-XSS rule that render IS the
// confirmation — corrected here, with the reasoning recorded.)
func signalFamily(s Signal) string {
	return string(s)
}

// ConfirmConfig gates the signals that depend on something
// outside R4. BOLAAvailable is false until R2 merges (the BOLA
// cross-check signal is built as unavailable-without-R2; R4
// never blocks on R2). OASTConfigured is false when
// Scope.OASTURL is empty (D4 — there is no collaborator URL, and
// the OAST arm must report "not configured", never invent one).
type ConfirmConfig struct {
	BOLAAvailable  bool
	OASTConfigured bool
}

// Confirmation is the record of a two-signal check. It names
// both signals and their evidence refs — a candidate that
// reaches the user carries this record, so the user can see
// exactly what confirmed it.
type Confirmation struct {
	Signals      []Signal // distinct signals, sorted, as presented (unavailable ones stripped — see Note)
	EvidenceRefs []string // one ref per signal, same order as Signals ("" when the caller gave none)
	Verdict      string   // "confirmed" | "needs-review" | "refused"
	Reason       string
	Note         string // stripped unavailable signals, if any
}

// Confirm enforces the two-independent-signal rule. It returns
// "confirmed" only when at least two DISTINCT signals from
// DIFFERENT families are present after stripping the signals
// the config makes unavailable. One signal (or two from the same
// family) is "refused" — the candidate is not promoted. A
// presented OAST callback without a configured collaborator is
// refused outright (a callback must never be invented). The
// caller supplies one evidence ref per signal, in the same order;
// refs are carried through verbatim, never interpreted.
func Confirm(cfg ConfirmConfig, signals []Signal, evidenceRefs []string) Confirmation {
	seen := map[Signal]bool{}
	var stripped []string
	var kept []Signal
	var refs []string
	for i, s := range signals {
		if seen[s] {
			continue
		}
		seen[s] = true
		// FP lane 2026-12-17: only the named signal kinds above
		// count. An arbitrary string pair ("foo"+"bar", a typo'd
		// kind from JSON, an AI-invented label) is not two
		// independent signals and must never confirm.
		// Lane C 2026-12-18: the named set is the registry's
		// KnownSignal table (registry.go) - per-class signal kinds
		// count, invented labels still never do. Generic-200 is
		// deliberately absent: a plain re-GET 200 is not a signal.
		if !KnownSignal(s) {
			return Confirmation{
				Verdict: "refused",
				Reason:  fmt.Sprintf("confirmation refused: unknown signal %q - only named signal kinds count toward the two-signal rule", string(s)),
			}
		}
		if s == SignalOASTCallback && !cfg.OASTConfigured {
			return Confirmation{
				Verdict: "refused",
				Reason:  "confirmation refused: oast-callback presented without a configured collaborator (D4 — no OAST URL; a callback must never be invented)",
			}
		}
		if s == SignalBOLA && !cfg.BOLAAvailable {
			stripped = append(stripped, string(s)+" (unavailable until R2 merges)")
			continue
		}
		kept = append(kept, s)
		ref := ""
		if i < len(evidenceRefs) {
			ref = evidenceRefs[i]
		}
		refs = append(refs, ref)
	}
	note := ""
	if len(stripped) > 0 {
		note = "stripped unavailable signals: " + strings.Join(stripped, ", ")
	}
	// P0 2026-12-22: confirmed needs named evidence. Empty
	// refs confirm nothing - a two-signal claim with no
	// evidence ref at all is refused. (One evidence file may
	// legitimately hold both signals' records, so refs need
	// not be distinct files; they must exist.)
	nonEmptyRefs := 0
	for _, r := range refs {
		if strings.TrimSpace(r) != "" {
			nonEmptyRefs++
		}
	}
	if len(kept) >= 2 && nonEmptyRefs == 0 {
		return Confirmation{
			Signals: kept, EvidenceRefs: refs, Verdict: "refused", Note: note,
			Reason: "confirmation refused: no evidence ref presented - confirmed requires named evidence for its signals",
		}
	}
	// Independent families, for a stable record.
	families := map[string]bool{}
	for _, s := range kept {
		families[signalFamily(s)] = true
	}
	if len(families) < 2 {
		return Confirmation{
			Signals: kept, EvidenceRefs: refs, Verdict: "refused", Note: note,
			Reason: fmt.Sprintf("confirmation refused: %d independent signal(s) (%s) — two independent signals are required; a single signal never promotes a candidate", len(families), strings.Join(signalNames(kept), ", ")),
		}
	}
	// Sort the (signal, ref) pairs together so the record is
	// stable and each ref still names its own signal.
	type pair struct {
		sig Signal
		ref string
	}
	pairs := make([]pair, len(kept))
	for i, s := range kept {
		pairs[i] = pair{s, refs[i]}
	}
	sort.Slice(pairs, func(i, j int) bool { return pairs[i].sig < pairs[j].sig })
	sortedSigs := make([]Signal, len(pairs))
	sortedRefs := make([]string, len(pairs))
	for i, p := range pairs {
		sortedSigs[i], sortedRefs[i] = p.sig, p.ref
	}
	return Confirmation{
		Signals: sortedSigs, EvidenceRefs: sortedRefs, Verdict: "confirmed", Note: note,
		Reason: fmt.Sprintf("confirmed by two independent signals: %s", strings.Join(signalNames(sortedSigs), " + ")),
	}
}

func signalNames(signals []Signal) []string {
	out := make([]string, len(signals))
	for i, s := range signals {
		out[i] = string(s)
	}
	return out
}
