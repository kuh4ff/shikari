package main

// Lane B catalog/offline hisaab (22 Dec 2026): har tool ki
// class report me saaf dikhe, wajah ke saath.
//
// Root cause: registryRow me class field hi nahi tha, aur
// next-action reason text par keyword-guess (CannotRunState)
// se banta tha. Manual note me "account / credential / scope /
// approve" jaise shabd aate hi galat state/action chipak jata
// tha (awscli -> test-a/test-b session capture, beef-xss ->
// OAST setup, bandit -> no-surface). 134 non-web tools me sirf
// 4 ko sahi cannot-run:catalog-only state milta tha; offline /
// network / wireless ka named state report me tha hi nahi
// (report.md me "wireless" shabd 0 baar).
//
// Fix: class flow.json/contract se row me aati hai, reason
// "class=<class> (<Hinglish matlab>) -- <exact wajah>" banta
// hai, aur named state + ek user action class se banta hai,
// keyword-guess se nahi. Feeds-hunt non-web tools (approve /
// signal runner wale 32) apni specific blocked/skipped wajah
// aur unblock action rakhte hain -- class sirf label hai,
// unki asli wajah nahi dabti.

import (
	"fmt"
	"sort"
	"strings"

	"shikari/tools"
)

// toolClassMeaningHinglish is the one-line user-facing meaning
// of each flow class. Catalog me hona matlab web hunt me
// chalega, ye galatfehmi hi ye line khatm karti hai.
func toolClassMeaningHinglish(class string) string {
	switch class {
	case tools.FlowWebPipeline:
		return "web hunt ki main pipeline ka tool -- target website par auto/signal/approve se chalne ke liye bana hai"
	case tools.FlowCatalogOnly:
		return "sirf catalog/reference/manual lane ka tool -- web hunt me auto nahi chalta, haath se ya approve lane me chalta hai"
	case tools.FlowOfflineAnalysis:
		return "offline tool -- live target par nahi, diye gaye file/hash/APK/source artefact par chalta hai"
	case tools.FlowNetwork:
		return "network-layer tool -- ports/packets/SMB/SNMP jaisi network surface ke liye hai, website pipeline ke liye nahi"
	case tools.FlowWireless:
		return "wireless/WiFi tool -- own/authorized WiFi aur monitor-mode hardware chahiye, web hunt se sambandh nahi"
	default:
		return "class recorded nahi hai -- ye SHIKARI bug hai, tool ka result nahi"
	}
}

// toolClassOrder is the report census order.
var toolClassOrder = []string{
	tools.FlowWebPipeline, tools.FlowCatalogOnly,
	tools.FlowOfflineAnalysis, tools.FlowNetwork, tools.FlowWireless,
}

// isNonWebClass reports whether the class sits outside the
// web-pipeline denominator.
func isNonWebClass(class string) bool {
	switch class {
	case tools.FlowCatalogOnly, tools.FlowOfflineAnalysis,
		tools.FlowNetwork, tools.FlowWireless:
		return true
	}
	return false
}

// classManualAction is the ONE user action for a manual /
// never-auto non-web row. Action class se banta hai taaki
// galat keyword (session/OAST/api-key) kabhi na chipke.
func classManualAction(class string) string {
	switch class {
	case tools.FlowCatalogOnly:
		return "Kuch install karne se ye web hunt me nahi chalega. Agar iski zarurat hai to reason me likhi manual/approve lane me khud chalao (own/in-scope only); warna iski surface is run me not covered hai."
	case tools.FlowOfflineAnalysis:
		return "Pehle wo artefact do jo reason me named hai (hash/file/APK/source), phir manual offline lane me chalao. Live web target par ye auto nahi chalega; artefact bina iski surface not covered hai."
	case tools.FlowNetwork:
		return "Sirf tab chalao jab program scope me network/CIDR/service surface ho aur reason wali approve/signal shart puri ho. Sirf website scope hai to kuch mat karo -- ye surface is run me not covered hai."
	case tools.FlowWireless:
		return "Sirf own/authorized WiFi par, monitor-mode hardware ke saath, manual chalao. Web hunt ke liye kuch karne ki zarurat nahi -- ye surface is run me not covered hai."
	default:
		return "Reason padho, named cause fix karo, phir sirf ye row dobara chalao."
	}
}

// nextActionForRow is the row-aware named state + one user
// action. Manual non-web rows get their class state; every
// other row keeps the status/reason derivation.
func nextActionForRow(r registryRow) (state, action string) {
	if r.Kind == "tool" && isNonWebClass(r.Class) && r.Status == "not-applicable" {
		return "cannot-run:" + r.Class, classManualAction(r.Class)
	}
	return nextActionFor(r.Status, r.Reason)
}

// stampRegistryRowClass fills Class, the class-prefixed
// reason, NamedState and NextAction for one registry row.
// Called once per row in buildRegistryAccounting so every
// surface (report.md, HTML, session book, registry JSON,
// coverage-holes) reads the same hisaab.
func stampRegistryRowClass(row *registryRow, class string) {
	if row.Kind == "hunter" {
		row.Class = "hunter"
	} else {
		row.Class = class
	}
	if row.Kind == "tool" && isNonWebClass(class) &&
		!strings.HasPrefix(row.Reason, "class="+class+" ") {
		row.Reason = fmt.Sprintf("class=%s (%s) -- %s",
			class, toolClassMeaningHinglish(class), row.Reason)
	}
	row.NamedState, row.NextAction = nextActionForRow(*row)
	// NEXT15: also-missing note reason me hai to action me bhi
	// install lagega -- stamp yahan isliye hai kyunki reconcile
	// pass har row dobara stamp karta hai (run_journal me
	// append kiya suffix wahan ud jata tha, lab proof).
	if strings.Contains(row.Reason, "; also: binary hunt-time snapshot me missing tha") &&
		!strings.Contains(row.NextAction, "Saath me binary bhi hunt-time missing tha") {
		row.NextAction += " Saath me binary bhi hunt-time missing tha: gate/proof ke baad install (shikari tools install " + row.ID + ") bhi lagega."
	}
	if strings.TrimSpace(row.NextAction) == "" {
		row.NextAction = classManualAction(class)
	}
	if strings.TrimSpace(row.NamedState) == "" {
		row.NamedState = "cannot-run:unspecified"
	}
}

// toolClassCensusLines renders the distinct class census from
// the registry rows themselves (dedup by row id, stated), one
// Hinglish definition line per class. Counts derive from the
// rows, never hard-coded, so a catalog delete changes the
// report hisaab automatically.
func toolClassCensusLines(rows []registryRow) []string {
	seen := map[string]bool{}
	byClass := map[string]int{}
	toolsTotal, hunters := 0, 0
	for _, r := range rows {
		key := r.Kind + "\x00" + strings.ToLower(r.ID)
		if seen[key] {
			continue
		}
		seen[key] = true
		if r.Kind == "hunter" {
			hunters++
			continue
		}
		toolsTotal++
		byClass[r.Class]++
	}
	lines := []string{fmt.Sprintf(
		"Catalog hisaab: %d distinct tools + %d hunters = %d registry rows. Catalog me naam hona matlab web hunt me chalega, aisa nahi hai -- class batati hai tool kahan fit hai:",
		toolsTotal, hunters, toolsTotal+hunters)}
	known := map[string]bool{}
	for _, class := range toolClassOrder {
		known[class] = true
		lines = append(lines, fmt.Sprintf("- %s: %d -- %s",
			class, byClass[class], toolClassMeaningHinglish(class)))
	}
	var extra []string
	for class := range byClass {
		if !known[class] {
			extra = append(extra, class)
		}
	}
	sort.Strings(extra)
	for _, class := range extra {
		lines = append(lines, fmt.Sprintf("- %s: %d -- %s",
			class, byClass[class], toolClassMeaningHinglish(class)))
	}
	nonWeb := 0
	for class, n := range byClass {
		if isNonWebClass(class) {
			nonWeb += n
		}
	}
	lines = append(lines, fmt.Sprintf(
		"Web hunt ka asal denominator web-pipeline %d hai; baaki %d non-web by design hain aur har ek ki row neeche class + wajah + ek user action ke saath hai -- ek bhi tool miss nahi.",
		byClass[tools.FlowWebPipeline], nonWeb))
	return lines
}

// rowClassLabel is the display class, honest about fixture /
// pre-Lane-B rows that carry none.
func rowClassLabel(r registryRow) string {
	if strings.TrimSpace(r.Class) != "" {
		return r.Class
	}
	if r.Kind == "hunter" {
		return "hunter"
	}
	return "unclassified"
}

// rowStateAction returns the stamped named state + next
// action, deriving them for rows built outside
// buildRegistryAccounting (fixtures, older bundles).
func rowStateAction(r registryRow) (string, string) {
	if strings.TrimSpace(r.NamedState) != "" && strings.TrimSpace(r.NextAction) != "" {
		return r.NamedState, r.NextAction
	}
	return nextActionForRow(r)
}
