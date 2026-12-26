package tui

// NEXT20-TUI (user-as-self journey audit): the pre-hunt consent
// chain was 7 screens in 3 different UI styles with no sense of
// where the user was, how many questions remained, or that Enter
// is always the safe default. Gates stay exactly as sacred —
// each consent is still its own default-No question — but every
// card now carries the same step header, and the first card
// names the whole sequence up front so nobody is ambushed by
// question after question.

import "fmt"

// huntSetupStep is the current pre-hunt consent step context,
// set by the host flow (cmd_tui) before each card and cleared
// when the chain ends. Empty = card used standalone, no header.
var huntSetupStep string

// SetHuntSetupStep records which consent question is about to
// be asked (step is 1-based; total is the count for the path
// the user is on — it shrinks when auto-approve skips cards).
func SetHuntSetupStep(step, total int, label string) {
	if step <= 0 || total <= 0 {
		huntSetupStep = ""
		return
	}
	huntSetupStep = fmt.Sprintf("Hunt setup %d/%d — %s · Enter = safe No · y = Yes", step, total, label)
}

// ClearHuntSetupStep ends the consent-chain context.
func ClearHuntSetupStep() { huntSetupStep = "" }

// HuntSetupHeader is the current step header ("" standalone).
func HuntSetupHeader() string { return huntSetupStep }

// withHuntSetupHeader prefixes a consent card title with the
// step header when the host flow set one.
func withHuntSetupHeader(title string) string {
	if huntSetupStep == "" {
		return title
	}
	return huntSetupStep + "\n" + title
}

// HuntSetupSequenceLine names every pre-hunt question once, on
// the first card, so the chain is expected — not a surprise
// gauntlet. Every question defaults to No; Enter keeps the
// safe default and the hunt still runs.
const HuntSetupSequenceLine = "Next questions: graphql, race, test accounts, payloads, aggressive, tools — all default No, Enter = safe."
