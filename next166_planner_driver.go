package main

// NEXT166 planner driver pul: default hunt me ranked
// hypotheses (NEXT124 + NEXT143 memory re-rank) ab governed
// modules (a01/h05/h06/h08) ka execution order bhi drive
// karti hain — pehle ye sirf --plan file par hota tha
// (PlanModuleOrder, main.go hunt start), default run fixed
// DefaultModules kram me chalta tha chahe top hypothesis
// race/api-surface hi kyun na ho. Deep runners pehle se
// budget-driven the (NEXT146); ye module wala aadha hissa
// band karta hai.
//
// Seema saaf:
//   - explicit --modules / --all-modules / --all-tools:
//     user kram sammanit, reorder 0, wajah named.
//   - --plan file: purana PlanModuleOrder rasta hi, double
//     reorder 0.
//   - slot-preserving (planner.HypothesisModuleOrder):
//     ungoverned modules apni jagah, phase dependency nahi
//     tootti.
//   - order approval nahi hai: gated module (h06/h08
//     --approve, h05 flows) apne gate par named-skip karega
//     jaisa pehle; approve-gate har path par waisa hi.

import (
	"fmt"
	"strings"

	"shikari/core/planner"
)

// applyPlannerModuleOrder166 default-run module order tay
// karta hai aur ek named wajah line deta hai. changed sirf
// tab true jab kram sach me badla.
func applyPlannerModuleOrder166(args, mods []string, hyps []planner.Hypothesis, planFile bool) (ordered []string, note string, changed bool) {
	if planFile {
		return mods, "planner module-order: --plan file ka PlanModuleOrder hi lagu (NEXT166 default driver double nahi lagaya)", false
	}
	if strings.TrimSpace(flagVal(args, "--modules", "")) != "" || allRunRequested(args) {
		return mods, "planner module-order: explicit --modules/all kram sammanit, planner reorder 0 (user kram hi chalega)", false
	}
	if len(hyps) == 0 {
		return mods, "planner module-order: hypothesis 0, fixed module kram byte-for-byte (named, chhupa nahi)", false
	}
	ordered = planner.HypothesisModuleOrder(mods, hyps)
	if strings.Join(ordered, ",") == strings.Join(mods, ",") {
		return mods, fmt.Sprintf("planner module-order: ranked hypotheses se governed kram wahi nikla jo fixed tha (%s) -- badlav 0, wajah named", governedOrder166(mods)), false
	}
	return ordered, fmt.Sprintf("planner module-order: default run ab hypothesis rank se drive -- governed kram %s -> %s (slot-preserving, ungoverned apni jagah; order approval nahi, har module ka apna gate waisa hi; upar wali schedule audit line purana kram dikhati hai, asal kram ye hai)",
		governedOrder166(mods), governedOrder166(ordered)), true
}

// governedOrder166 mods me maujood governed modules ka kram
// naam se deta hai (note/journal ke liye).
func governedOrder166(mods []string) string {
	governed := map[string]bool{}
	for _, list := range planner.EngineModules {
		for _, m := range list {
			governed[m] = true
		}
	}
	var out []string
	for _, m := range mods {
		if governed[strings.TrimSpace(m)] {
			out = append(out, strings.TrimSpace(m))
		}
	}
	if len(out) == 0 {
		return "(koi governed module nahi)"
	}
	return strings.Join(out, " -> ")
}
