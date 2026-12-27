package main

// Install-consent next6 lane (26 Dec 2026): TUI consent
// card. Next5 me TUI hunt stdin prompt nahi kar sakta tha,
// isliye decision not-asked-tui named skip tha aur download
// 0. Ab hunt start par, live screen se pehle (terminal free
// hai, target/payload/aggressive confirms wali hi jagah),
// ek huh confirm card aata hai: missing installable ginati
// + size estimate + naam sample, default No.
//
// Jawab hunt args me jaata hai: Yes -> --yes (sirf install
// consent, approve gate kabhi nahi -- auto-approve ON ho
// tab bhi card alag puchega, dono consent alag hain),
// No/Esc/error -> --no-install (download 0, named skips
// install-consent.json + report me, next5 wala hi raasta).
// Kuch missing nahi / --yes ya --no-install pehle se /
// SHIKARI_INSTALL_CONSENT=off / non-TTY -> card nahi,
// purana vyavhaar (not-asked-* named) waisa hi.
//
// Detached pipeline child (q-detach) ko jawab
// --install-consent yes|no flag se milta hai, taaki detach
// ke baad dobara na puche aur bina consent download na ho.

import (
	"fmt"
	"os"
	"sort"
	"strings"

	"shikari/tools"
	"shikari/tui"
)

// tuiInstallConsent is this run's card answer: "yes", "no",
// or "" (card not asked / not applicable). Per-run only,
// never saved.
var tuiInstallConsent string

// tuiConsentAsk is the card itself, injectable for tests.
// Default No; Esc/Ctrl+C error -> caller treats as No.
var tuiConsentAsk = func(title string) (bool, error) {
	return tui.ConfirmInstallConsent(title)
}

// tuiConsentAskChoice is the NEXT27-FE three-way card
// (no/core/yes), injectable for tests. Used only when no
// --install-tools subset was already chosen and more than
// the core six are missing; subset/small plans keep the
// yes/no card above.
var tuiConsentAskChoice = func(title string) (string, error) {
	return tui.ConfirmInstallConsentChoice(title)
}

// installConsentCardTitle builds the one card's text from
// the plan (distinct counts, estimate labelled estimate).
func installConsentCardTitle(plan tools.ConsentPlan) string {
	var names []string
	for _, r := range append(append([]tools.ConsentTool{}, plan.Native...), plan.WSL...) {
		names = append(names, r.Name)
	}
	sort.Strings(names)
	shown := names
	more := ""
	if len(shown) > 12 {
		shown, more = shown[:12], fmt.Sprintf(" ... +%d more", len(names)-12)
	}
	return fmt.Sprintf(
		"Install %d missing tool(s) before the hunt? (~%s estimated download+disk for ALL, estimate actual varies; per-user, no admin; checksum-verified, interrupted downloads resume; progress shows per tool as [i/N] with %%)\n%s%s\nPress y = Yes, Enter = No (default) = hunt without them, every skip named in the report. Core six only (--install-tools core) is the smaller first step. Yes = install consent ONLY -- approve gates (payloads/exploit) are separate and this card never grants them.",
		plan.Installable(), tools.HumanBytes(plan.EstBytes),
		strings.Join(shown, ", "), more)
}

// askTUIInstallConsent runs the card when it applies and
// returns "yes"/"no"/"" (not applicable). Fail-closed:
// plan error, card error, Esc -- sab "no" (download 0)
// jab missing installable ho; kuch missing hi nahi to "".
func askTUIInstallConsent(args []string) string {
	if hasFlag(args, "--yes") || hasFlag(args, "--no-install") {
		return "" // jawab args me pehle se hai
	}
	if os.Getenv("SHIKARI_INSTALL_CONSENT") == "off" {
		return ""
	}
	subset := flagVal(args, "--install-tools", "")
	plan, unknown, err := tools.PlanInstallConsent(nil, nil, subset)
	if err != nil || len(unknown) > 0 {
		// Plan/unknown ka named raasta huntInstallConsent
		// ka hai (refuse/named skip); card guess nahi karta.
		return ""
	}
	if plan.Installable() == 0 {
		return ""
	}
	// NEXT21: saved consent covering every missing tool name
	// means the card does not ask again (flow prints the
	// saved-consent line; partial coverage still cards).
	if saved, _ := loadSavedInstallConsent("."); saved != nil {
		var names []string
		for _, r := range append(append([]tools.ConsentTool{}, plan.Native...), plan.WSL...) {
			names = append(names, r.Name)
		}
		if _, remainder := savedCoverage(saved, names); len(remainder) == 0 {
			return ""
		}
	}
	// NEXT27-FE: whole-catalog plan with more than the core
	// six missing gets the three-way card (no/core/all);
	// a chosen subset or small plan keeps yes/no.
	if subset == "" && plan.Installable() > 6 {
		choice, err := tuiConsentAskChoice(installConsentCardTitle(plan))
		if err != nil {
			return "no"
		}
		switch choice {
		case "core", "yes":
			return choice
		default:
			return "no"
		}
	}
	ok, err := tuiConsentAsk(installConsentCardTitle(plan))
	if err != nil || !ok {
		return "no"
	}
	return "yes"
}

// applyTUIInstallConsent appends the card answer to hunt
// args: yes -> --yes, core -> --yes --install-tools core,
// no -> --no-install, "" -> unchanged.
// --yes yahan bhi sirf install consent hai.
func applyTUIInstallConsent(args []string, decision string) []string {
	switch decision {
	case "core":
		if !hasFlag(args, "--yes") && !hasFlag(args, "--no-install") {
			out := append(args, "--yes")
			if flagVal(out, "--install-tools", "") == "" {
				out = append(out, "--install-tools", "core")
			}
			return out
		}
	case "yes":
		if !hasFlag(args, "--yes") && !hasFlag(args, "--no-install") {
			return append(args, "--yes")
		}
	case "no":
		if !hasFlag(args, "--yes") && !hasFlag(args, "--no-install") {
			return append(args, "--no-install")
		}
	}
	return args
}
