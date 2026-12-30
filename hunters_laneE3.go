package main

// Lane E3 hunter-state normalizer + validate gates, wired
// (lane F1, 20 Dec 2026). Run-2 truth: 121 hunters, registry
// "ran 108" on a surface of 84 endpoints / 0 params / 0
// authenticated; pack candidate copied into 21 member rows
// (reason-sum 58 vs 21-ID validate universe); confirmed 3
// patterns (BC20/BC38/BC41) were label errors. Pure functions
// from lanes/laneE3/patch, adapted to package main and wired
// into buildRegistryAccounting (run_journal.go) and
// evaluateReconfirm (validate_registry_wire.go). VM go test
// never ran for lane E3; laptop compile/test is the proof.

import (
	"net/url"
	"strings"

	"shikari/core"
)

// HunterState is the closed set of registry states for hunters.
// "ran" is reserved for a hunter that probed a real surface.
type HunterState string

const (
	StateRan              HunterState = "ran"
	StateStarvedNoSurface HunterState = "starved:no-surface"
	StateBlockedApprove   HunterState = "blocked:approve"
	StateBlockedConfig    HunterState = "blocked:config"
	StateBlockedSession   HunterState = "blocked:session"
	StateBlockedLuna      HunterState = "blocked:luna-off"
	StateDegradedPartial  HunterState = "degraded:partial"
	StateNotCovered       HunterState = "not-covered:other-command"
	StateFailed           HunterState = "failed"
)

// HunterOutcome is what a hunter actually did, before labelling.
type HunterOutcome struct {
	ID              string
	Detail          string
	Probes          int
	Candidates      int
	PackCandidates  int
	ChunksScanned   int
	ChunksTotal     int
	NeedsSession    bool
	NeedsLuna       bool
	OtherCommand    string
	MissingApproval string
	MissingConfig   string
}

// RunBlockers are named blockers threaded to every row.
type RunBlockers struct {
	LiveSessions []string
	LunaEnabled  bool
}

// NormalizeState labels one hunter outcome honestly. Structural
// blockers beat the ran label every time.
func NormalizeState(o HunterOutcome, b RunBlockers) HunterState {
	if o.OtherCommand != "" {
		return StateNotCovered
	}
	if o.MissingApproval != "" {
		return StateBlockedApprove
	}
	if o.MissingConfig != "" {
		return StateBlockedConfig
	}
	d := strings.ToLower(o.Detail)
	if strings.Contains(d, "config") && strings.Contains(d, "missing") {
		return StateBlockedConfig
	}
	if o.NeedsSession && len(b.LiveSessions) == 0 {
		return StateBlockedSession
	}
	if o.NeedsLuna && !b.LunaEnabled && o.Probes == 0 {
		return StateBlockedLuna
	}
	if o.Probes == 0 && (strings.Contains(d, "no-surface") ||
		strings.Contains(d, "no probe") ||
		strings.Contains(d, "no evidence") ||
		strings.Contains(d, "skipped") ||
		strings.Contains(d, "starved")) {
		return StateStarvedNoSurface
	}
	if o.ChunksTotal > 0 && o.ChunksScanned < o.ChunksTotal {
		return StateDegradedPartial
	}
	if o.Probes == 0 && o.Candidates == 0 && o.ChunksTotal == 0 {
		return StateStarvedNoSurface
	}
	return StateRan
}

// OwnedCandidates drops pack-copied candidates: only the hunter
// that emitted a candidate counts it.
func OwnedCandidates(o HunterOutcome) int { return o.Candidates }

// ValidateEvidence is the per-class two-signal + benign-control
// check. A generic differential stamp is not validation.
type ValidateEvidence struct {
	Class              string
	RealParam          bool
	SemanticDiff       bool
	BodyTruncated      bool
	UnknownHostControl bool
	IntendedHostRuled  bool
	ModernBrowserSafe  bool
	BenignControlPass  bool
	Signal1            bool
	Signal2            bool
	SecretClassified   bool
}

// Confirmable reports whether evidence may be labelled confirmed.
func Confirmable(e ValidateEvidence) bool {
	if !e.Signal1 || !e.Signal2 || !e.BenignControlPass {
		return false
	}
	switch e.Class {
	case "BC20":
		return e.RealParam && e.SemanticDiff
	case "BC41":
		return !e.BodyTruncated && e.UnknownHostControl && e.IntendedHostRuled
	case "BC38":
		return !e.ModernBrowserSafe
	case "BC01":
		return e.SecretClassified
	default:
		return true
	}
}

// ChainHopState: hypothesised requires a real probe behind it.
func ChainHopState(probed bool, confirmed bool, blocked bool) string {
	switch {
	case confirmed:
		return "confirmed"
	case blocked || !probed:
		return "blocked"
	default:
		return "hypothesised"
	}
}

// approveGatedReason reports whether a hunter reason names an
// approve gate as the blocker (NEXT122): payload-gated hunters
// journal "payload-gated, needs --payloads --approve payloads
// (no probe sent)" -- purana check sirf "needs --approve" dhoondta
// tha, isliye 9 hunter starved:no-surface padhte the jabki asal
// blocker approve tha aur named_state cannot-run:approve-gated
// bol raha tha. "gated probe" jaisa zikr (BC30 asal ran) match
// nahi hota: gate ka naam + approval ki mang dono chahiye.
func approveGatedReason(d string) bool {
	return strings.Contains(d, "payload-gated") ||
		strings.Contains(d, "approve-gated") ||
		strings.Contains(d, "needs --approve") ||
		strings.Contains(d, "needs --payloads --approve") ||
		(strings.Contains(d, "approve") && (strings.Contains(d, "missing") ||
			strings.Contains(d, "not granted") || strings.Contains(d, "required") ||
			strings.Contains(d, "no approval")))
}

// normalizeHunterRowState re-labels a registry hunter row from
// its recorded status+reason (the journal detail threaded
// verbatim). A "ran"/"failed" row whose own reason says
// no-surface / config-missing / approval-missing / session /
// luna-off / partial-chunks is starved/blocked/degraded, never
// ran-clean and never failed. Other statuses pass through.
func normalizeHunterRowState(status, reason string) string {
	d := strings.ToLower(reason)
	if strings.Contains(d, "degraded:partial alternate-only") {
		// NEXT17: an alternate-only detail is alternate-arm
		// evidence by construction, whatever gate its closing
		// "next: ..." action names (H06 --approve graphql,
		// H03 own HAR, H24 shikari discover). The gate checks
		// below read those words as the row state and erased
		// the alternate work; the gate stays named in the
		// reason and in the partial-cause breakup instead.
		// A primary reason never carries this exact phrase.
		return string(StateDegradedPartial)
	}
	if status == "blocked" {
		// NEXT13: a gated module journals blocked with the
		// exact missing approval/input ("needs --approve
		// graphql", "needs --har <trace.har>"). Name which
		// gate, same states the ran/failed relabel below
		// mints, instead of a bare blocked the report cannot
		// act on. Other blocked reasons pass through.
		switch {
		case approveGatedReason(d):
			return string(StateBlockedApprove)
		case strings.Contains(d, "needs --har") ||
			(strings.Contains(d, "config") && strings.Contains(d, "missing")):
			return string(StateBlockedConfig)
		}
		return status
	}
	if status == "starved:no-surface" && approveGatedReason(d) {
		// NEXT122: pehle se starved-labelled row (purana
		// journal/scorecard) bhi approve blocker par
		// blocked:approve padhe -- headline starved sirf
		// asal no-surface ke liye.
		return string(StateBlockedApprove)
	}
	if status == "skipped" && strings.Contains(d, "other-command") {
		// NEXT14: journal-evidence other-command hunters (H24/
		// H36/H55/H60 in NEXT13 lab) read plain skipped although
		// the no-evidence path mints not-covered:other-command
		// for the identical shape -- one row, two truths.
		return string(StateNotCovered)
	}
	if status != "ran" && status != "failed" && status != "done" {
		return status
	}
	switch {
	case strings.Contains(d, "other-command") || strings.Contains(d, "not covered by this hunt"):
		return string(StateNotCovered)
	case strings.Contains(d, "needs --har") || (strings.Contains(d, "config") && strings.Contains(d, "missing")):
		return string(StateBlockedConfig)
	case approveGatedReason(d):
		return string(StateBlockedApprove)
	case strings.Contains(d, "blocked:session") || strings.Contains(d, "no live session") || strings.Contains(d, "session-pair missing"):
		return string(StateBlockedSession)
	case strings.Contains(d, "blocked:luna") || strings.Contains(d, "luna off") || strings.Contains(d, "ai_enabled=false"):
		return string(StateBlockedLuna)
	case strings.Contains(d, "degraded:partial alternate-only"):
		// Lane J3: alternate ran and consumed real input;
		// a primary no-surface mention inside that detail
		// must not re-label it starved.
		return string(StateDegradedPartial)
	case strings.Contains(d, "no-surface") || strings.Contains(d, "no probe") ||
		strings.Contains(d, "no evidence") || strings.Contains(d, "starved"):
		return string(StateStarvedNoSurface)
	case strings.Contains(d, "degraded:partial") || strings.Contains(d, "partial chunk"):
		return string(StateDegradedPartial)
	case strings.Contains(d, "inconclusive") || strings.Contains(d, "not a clean verdict") ||
		strings.Contains(d, "not clean") || strings.Contains(d, "exposure unmeasured") ||
		strings.Contains(d, "identification skipped") ||
		(strings.Contains(d, "all") && strings.Contains(d, "fetch") && strings.Contains(d, "failed")) ||
		strings.Contains(d, "baseline fetch failed") || strings.Contains(d, "no 2xx endpoint"):
		// Nextwave: reason khud bolta hai verdict nahi mila --
		// ran-clean jhooth hai, degraded-empty sach hai
		// (BC13/18/20/23/24/35/38/41/43, 0.160 bundle).
		return "degraded-empty"
	}
	if status == "done" {
		return "ran"
	}
	return status
}

// laneE3ConfirmBlock returns a named needs-review reason when a
// BC20/BC38/BC41 reconfirm must not confirm on the evidence
// presented, or "" when the per-class gate passes. Fail-closed:
// the missing control is named, never assumed.
func laneE3ConfirmBlock(cd core.Candidate, reconfirmReason string) string {
	mod := strings.ToLower(cd.Module)
	proof := strings.ToLower(cd.Proof)
	reason := strings.ToLower(reconfirmReason)
	both := proof + " " + reason
	switch {
	case strings.Contains(mod, "http-parameter-pollution") || mod == "bc20":
		// BC20: synthetic param on a 0-param inventory is not HPP.
		if strings.Contains(both, "synthetic") {
			return "BC20 synthetic-param differential is not confirmable (real inventory param + semantic diff required)"
		}
		param := proofToken(cd.Proof, "param")
		if param != "" {
			if u, err := url.Parse(cd.URL); err == nil {
				if _, ok := u.Query()[param]; !ok {
					return "BC20 param " + param + " is not a real inventory param on the candidate URL (synthetic-param class)"
				}
			}
		}
		if !strings.Contains(both, "semantic") && !strings.Contains(both, "auth") &&
			!strings.Contains(both, "filter") && !strings.Contains(both, "cache") &&
			!strings.Contains(both, "role") && !strings.Contains(both, "permission") {
			return "BC20 behaviour diff without a named semantic effect (auth/filter/cache/role) stays needs-review"
		}
	case strings.Contains(mod, "virtual-host") || mod == "bc41":
		if strings.Contains(both, "truncat") || strings.Contains(both, "65536") {
			return "BC41 truncated-body differential is not a vhost (full-body + unknown-host control required)"
		}
		if !strings.Contains(both, "unknown") {
			return "BC41 without an unknown-host control (random host must give the default vhost) stays needs-review"
		}
		if !strings.Contains(both, "unintended") && !strings.Contains(both, "not intended") && !strings.Contains(both, "intended-host ruled") {
			return "BC41 intended-host not ruled out stays needs-review"
		}
	case strings.Contains(mod, "tabnabbing") || mod == "bc38":
		// Modern browsers imply noopener for target=_blank; a
		// missing rel alone is info. Confirm only on measured
		// opener access / explicit rel=opener.
		if !strings.Contains(both, "rel=opener") && !strings.Contains(both, "window.opener") && !strings.Contains(both, "opener accessible") {
			return "BC38 legacy-only tabnabbing is info in modern browsers (implicit noopener); measured window.opener access required to confirm"
		}
	}
	return ""
}
