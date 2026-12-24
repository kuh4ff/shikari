package tools

// Manual-flow accounting (Lane E, 19 Dec 2026 NO-SKIP order).
//
// 141 of 594 seeded flows are gate=manual. "Manual" must never
// read as skipped-and-forgotten: every manual flow carries a
// named reason, a class, a next action, and a fixture-proven
// operator-evidence import path. It must also never read as
// auto coverage: a manual flow is a task card, its import
// records are Context evidence, and no approve class unlocks
// terminal-manual classes (credential dumping, exploitation,
// poisoning, internal-network, person-OSINT, cloud-account,
// raw-socket). Converting a diagnostic/offline candidate to an
// auto/approve gate requires its own argv builder, parser
// shape and benign control proof per flow -- named here as
// candidates, never flipped by relabelling.

import (
	"sort"
	"strings"
)

// Manual flow classes (distinct-count buckets, sum = manual total).
const (
	ManualClassTerminal   = "terminal-manual"      // never auto, task card only
	ManualClassGUI        = "gui-interactive"      // human in loop; replay subset is a candidate
	ManualClassDiagnostic = "diagnostic-evidence"  // single-probe diagnostic candidate
	ManualClassOffline    = "offline-artifact"     // staged-artifact analysis candidate
	ManualClassSuperseded = "superseded-alternate" // run the superseding flow instead
	ManualClassMissingBin = "missing-binary-setup" // install/setup action, then reclassify
)

// ManualFlowClass buckets one manual flow by its named reason.
// curl/httpie replay flows are seeded gui-interactive but are
// scripted single-request diagnostics; they class as diagnostic
// candidates so the convertible set is countable honestly.
func ManualFlowClass(tool string, f ToolFlow) string {
	reason := f.ManualReason
	head := reason
	if i := strings.Index(reason, ":"); i > 0 {
		head = reason[:i]
	}
	switch head {
	case "credential-dumping", "exploitation-framework", "poisoning-mitm",
		"internal-network-only", "person-osint-privacy",
		"cloud-account-owner", "raw-socket-admin", "credential-bruteforce":
		// credential-bruteforce: lane E2 seed-reason correction
		// (medusa.f2/thc-pptp were mislabelled offline-artifact).
		return ManualClassTerminal
	case "live-dns-diagnostic", "live-dns-zone-walk":
		// Lane E2: dnstracer/dnswalk are live DNS, not offline
		// artifacts; convert candidate (approve:dns) only after
		// per-flow live benign control, manual until then.
		return ManualClassDiagnostic
	case "superseded":
		return ManualClassSuperseded
	case "missing-binary":
		return ManualClassMissingBin
	case "offline-artifact":
		return ManualClassOffline
	case "evidence-capture":
		return ManualClassDiagnostic
	case "gui-interactive":
		if tool == "curl" || tool == "httpie" {
			return ManualClassDiagnostic
		}
		return ManualClassGUI
	default:
		return "unnamed-manual-class:" + reason
	}
}

// ManualFlowNextAction is the one named next step per class.
// A manual flow with no next action is a silent skip; this
// function exists so that state is unrepresentable.
func ManualFlowNextAction(tool string, f ToolFlow) string {
	switch ManualFlowClass(tool, f) {
	case ManualClassTerminal:
		return "task-card-only: operator runs manually outside hunt automation if scope allows; import evidence via ImportManualFlowOutput"
	case ManualClassGUI:
		return "human-in-loop: operator drives the GUI/proxy; import exported evidence via ImportManualFlowOutput"
	case ManualClassDiagnostic:
		return "candidate: convert to approve:replay diagnostic flow only with scope-guarded argv builder + parser fixture + benign control; until then task card + evidence import"
	case ManualClassOffline:
		return "candidate: convert to offline auto flow only with staged-artifact input contract + argv builder + parser fixture; until then task card + evidence import"
	case ManualClassSuperseded:
		alt := f.SupersededBy
		if alt == "" {
			alt = "UNNAMED-ALTERNATE"
		}
		return "do-not-run: superseded by " + alt + "; that flow is the work path"
	case ManualClassMissingBin:
		return "setup: install/verify binary via tools setup, then reclassify the flow with argv+parser proof"
	default:
		return "unnamed: manual reason has no class; fix the seed before any claim"
	}
}

// FlowParseManualImported is the status for operator evidence
// imported under a manual flow. Distinct from parsed: imported
// Context records are never auto-scan coverage.
const FlowParseManualImported = "manual-imported"

// ImportManualFlowOutput parses operator-staged evidence for a
// gate=manual flow. It is the ONLY entry point that returns
// records for a manual flow, and it cannot execute anything:
//   - non-manual flow: named gap (use ParseFlowOutput).
//   - empty evidence: degraded-empty, never a clean result.
//   - secret-bearing lines: hash-only (parseManualImport rule).
//   - records are KindContext with class manual-import and the
//     flow class stamped, deduped, Source = tool.
func ImportManualFlowOutput(tool string, f ToolFlow, raw string) FlowParseResult {
	if f.Gate != FlowGateManual {
		return FlowParseResult{Status: FlowParseManualGap,
			GapReason: "not-manual:" + f.ID + " gate=" + f.Gate + " (use ParseFlowOutput)"}
	}
	if strings.TrimSpace(raw) == "" {
		return FlowParseResult{Status: FlowParseDegradedEmpty,
			GapReason: "manual:" + f.ManualReason + " (no evidence imported)"}
	}
	recs := parseManualImport(tool, f, raw)
	seen := map[string]bool{}
	out := recs[:0]
	for _, r := range recs {
		if strings.TrimSpace(r.Value) == "" {
			continue
		}
		key := r.Kind + "|" + strings.ToLower(r.Value)
		if seen[key] {
			continue
		}
		seen[key] = true
		if r.Fields == nil {
			r.Fields = map[string]string{}
		}
		r.Fields["manual_class"] = ManualFlowClass(tool, f)
		r.Fields["manual_reason"] = f.ManualReason
		r.Source = tool
		out = append(out, r)
	}
	if len(out) == 0 {
		return FlowParseResult{Status: FlowParseNoRecords,
			GapReason: "manual:" + f.ManualReason}
	}
	return FlowParseResult{Records: out, Status: FlowParseManualImported,
		GapReason: "manual:" + f.ManualReason}
}

// ManualFlowAudit is the distinct-count census of manual flows:
// total, per class, per reason head, superseded alternates
// named vs unnamed, and the sorted flow list with class +
// next action. Counts always sum to the manual total.
type ManualFlowAudit struct {
	Total              int
	Tools              int // distinct tools carrying >=1 manual flow
	ByClass            map[string]int
	ByReasonHead       map[string]int
	SupersededNamed    int
	SupersededUnnamed  int
	ConvertibleCandids int // diagnostic + offline candidates (named, not flipped)
	Flows              []string
}

func AuditManualFlows(reg *FlowRegistry) ManualFlowAudit {
	a := ManualFlowAudit{ByClass: map[string]int{}, ByReasonHead: map[string]int{}}
	if reg == nil {
		return a
	}
	toolsSeen := map[string]bool{}
	for _, set := range reg.Sets {
		for _, f := range set.Flows {
			if f.Gate != FlowGateManual {
				continue
			}
			a.Total++
			toolsSeen[set.Tool] = true
			class := ManualFlowClass(set.Tool, f)
			a.ByClass[class]++
			head := f.ManualReason
			if i := strings.Index(head, ":"); i > 0 {
				head = head[:i]
			}
			a.ByReasonHead[head]++
			if class == ManualClassSuperseded {
				if f.SupersededBy != "" {
					a.SupersededNamed++
				} else {
					a.SupersededUnnamed++
				}
			}
			if class == ManualClassDiagnostic || class == ManualClassOffline {
				a.ConvertibleCandids++
			}
			a.Flows = append(a.Flows, f.ID+"|"+set.Tool+"|"+class+"|"+f.ManualReason+"|"+ManualFlowNextAction(set.Tool, f))
		}
	}
	a.Tools = len(toolsSeen)
	sort.Strings(a.Flows)
	return a
}
