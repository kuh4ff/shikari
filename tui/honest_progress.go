package tui

// Honest progress (3 Dec 2026, user complaint: the TUI showed 57%
// at the start of a hunt). The old phaseProgress() rendered a
// percent — done phases of 7 — and inventory.json alone marked 4
// of 7 phases done, so the bar read "57% · 4/7 phases" before any
// hunting work had happened. A phase-count percent is not work.
// This file is the honest replacement:
//
//   - phaseBarLabel: the bar label is a COUNT ("4/7 phases"), never
//     a percent. phaseProgress() no longer returns a percent at all.
//   - workProgressLines: work-based counts with defined totals —
//     hunters done/total (registry), endpoints, requests, payloads,
//     strategy selections. Every number has its total next to it.
//   - nextStepLine: the next phase + what it does (see flow_plan.go).
//   - exitMeaning: a plain-language meaning for a tool's exit code.
//   - wafSidebarText / wafDetailLead: the WAF signal in plain
//     language, with the "is this proof?" qualifier.
//   - keysVerboseLine: the keys line with the store path + stored
//     count, so a disagreement with `keys list` is visible.
//   - aiPlainLine: what "AI: OFF" changes, in one line.
//
// No percent is rendered anywhere in this file.

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// firstLineOf returns the first line of s, trimmed and cut to at
// most n runes (with an ellipsis when cut). Event details and
// runner notes are multi-line; the rail and the stream show the
// first line only, never a mid-line cut.
func firstLineOf(s string, n int) string {
	if i := strings.Index(s, "\n"); i >= 0 {
		s = s[:i]
	}
	s = strings.TrimSpace(s)
	r := []rune(s)
	if len(r) > n {
		return string(r[:n]) + "…"
	}
	return s
}

// phaseBarLabel is the phase bar's label: a count, never a
// percent. "4/7 phases" says exactly what it is — four of the
// seven pipeline phases have a done record — and cannot be read
// as "57% of the work is done".
func phaseBarLabel(done, total int) string {
	return fmt.Sprintf("%d/%d phases", done, total)
}

// hunterStatusCounts counts the hunters board by status. Shared
// by hunterCountsLine and the honest work line so the two can
// never disagree.
func (m LiveModel) hunterStatusCounts() (done, skipped, running, notrun, withCands int) {
	for _, r := range m.hunterRows() {
		switch r.status {
		case "done":
			done++
			if r.cands > 0 {
				withCands++
			}
		case "skipped":
			skipped++
		case "running", "interrupted":
			running++
		default:
			notrun++
		}
	}
	return done, skipped, running, notrun, withCands
}

// workProgressLines is the honest progress block for the left
// rail, under the phase bar: hunters done of the registry total,
// endpoints found, requests and payloads seen, strategy
// selections so far. Every count carries its total (or is a
// plain count of events seen); there is no percent anywhere.
// Lines are logical lines — the caller wraps them to the rail
// width, so a big number never truncates mid-count.
func (m LiveModel) workProgressLines() []string {
	done, skipped, running, notrun, _ := m.hunterStatusCounts()
	total := done + skipped + running + notrun
	if total == 0 {
		return []string{
			"work: no hunter registry",
			fmt.Sprintf("  %d endpoints · %d reqs", m.sum.Endpoints, m.evReq),
			fmt.Sprintf("  %d payloads", m.evPay),
		}
	}
	return []string{
		fmt.Sprintf("hunters %d/%d done · %d run", done, total, running),
		fmt.Sprintf("  %d endpoints · %d reqs", m.sum.Endpoints, m.evReq),
		fmt.Sprintf("  %d payloads · strat %d", m.evPay, m.evStrategySel),
	}
}

// nextPhaseIdx is the index of the next phase to run: the first
// phase after the running one (or from the start when nothing is
// running) whose status is not "done". -1 when all 7 are done.
func (m LiveModel) nextPhaseIdx() int {
	current := m.currentPhaseIdx()
	if current < 0 {
		// No running phase: next is the first not-done phase
		// AFTER the last done checkpoint (earlier unknown
		// phases are unrecorded, not "next"); with no done
		// checkpoint at all, the first phase.
		for i := len(phaseNames) - 1; i >= 0; i-- {
			if m.phaseStatus(i) == "done" {
				current = i
				break
			}
		}
	}
	for i := current + 1; i < len(phaseNames); i++ {
		if m.phaseStatus(i) != "done" {
			return i
		}
	}
	return -1
}

// nextStepLine is the one-line "what happens next" under the work
// block: the next phase's name + what it does, and where the full
// flow/plan lives (:flow). When every phase is done it says so
// instead of naming a next step that does not exist.
func (m LiveModel) nextStepLine() string {
	if m.sum.RunDead {
		return fmt.Sprintf("interrupted: hunt pid %d died - partial results; resume: shikari resume --safe · :flow", m.sum.RunDeadPID)
	}
	if idx := m.nextPhaseIdx(); idx >= 0 {
		return fmt.Sprintf("next: %s — %s · :flow", phaseNames[idx], flowWhat[idx])
	}
	return "all 7 phases done · :flow for the recap"
}

// exitMeaning is the plain-language meaning of one tool row's
// exit: what happened, whether it matters, and what to do. A
// bare "exit=1" tells the user nothing; this is what the rail
// row and the tool inspector show instead (the "name: exit=N"
// substring is kept on the row itself so existing assertions
// keep matching).
func exitMeaning(it toolRow) string {
	if it.checkpoint {
		if it.status == "failed" {
			if d := firstLineOf(it.detail, 120); d != "" {
				return "failed: " + d + " — open the tool (enter) for its output"
			}
			return "failed (checkpoint record, no detail) — open the tool (enter) for its output"
		}
		return "checkpoint record — no exit code was recorded for this run"
	}
	if it.running {
		return ""
	}
	if it.exit == 0 {
		return "ran OK"
	}
	note := firstLineOf(it.note, 200)
	// s3enum (proven 3 Dec 2026 on the installed build): the
	// tool prints its usage text and exits 1 in ~25 ms when
	// -suffixlist is missing — the runner's argv was rejected,
	// so it never scanned. The usage text always names
	// -suffixlist, so the note naming both the tool and the
	// flag is the signature, not a guess.
	if strings.Contains(note, "s3enum") && strings.Contains(note, "-suffixlist") {
		ms := ""
		if it.ms > 0 && it.ms < 1000 {
			ms = fmt.Sprintf(" in %dms", it.ms)
		}
		return "the tool printed its usage and stopped at once" + ms + " — its arguments were rejected, so it never scanned. What to do: open the tool (enter) for the full output; the runner argv needs the missing -suffixlist flag."
	}
	if note != "" {
		return "failed: " + firstLineOf(note, 120) + " — open the tool (enter) for its output"
	}
	return fmt.Sprintf("failed with no reason recorded — open the tool (enter) for its output; raw log: discovery/raw/%s.out", it.name)
}

// wafSidebarText is the sidebar WAF block in plain language.
// The strong branch (high 403 share among payload probes) keeps
// its exact count headline — existing tests pin it — and gains a
// plain second sentence. The weak branch (any 4xx) keeps its
// headline too, but the old bare "probes blocked" now carries
// the qualifier it was missing: 4xx alone is not proof of a
// WAF, and while no payload has been sent the 4xx came from
// crawling, not from probes.
func (m LiveModel) wafSidebarText() string {
	if blocked, total := m.payload403(); total > 0 && blocked >= 3 && blocked*2 >= total {
		return fmt.Sprintf("WAF?: %dx 403 of %d payload probes (>=50%%) — probes eaten. Most payload probes were refused, likely blocked — bypass attempts run when payloads keep getting 403.", blocked, total)
	}
	if m.ev4xx > 0 {
		head := fmt.Sprintf("WAF?: %dx 4xx — probes blocked", m.ev4xx)
		if m.evPay == 0 {
			return head + " Not proof of a WAF — so far these are crawl replies, not payload probes, and 4xx can also be bad paths or missing auth."
		}
		return head + " Not proof of a WAF — 4xx can also be bad paths or missing auth. If payloads keep getting 403, bypass attempts run."
	}
	return ""
}

// wafDetailLead is the plain-language lead for the WAF detail
// dialog: what the sidebar's 4xx count means when no bypass
// attempt has run yet. "" when there is nothing to explain (no
// 4xx, or bypass attempts already exist — their own detail
// carries the story then).
func (m LiveModel) wafDetailLead() string {
	if m.evWAFBypass == 0 && m.ev4xx > 0 {
		return fmt.Sprintf("%d replies were 4xx (the server refused them). That alone is not proof of a WAF — 4xx can be bad paths or missing auth — and with no payload probes yet there is no payload verdict. If payloads keep getting 403, bypass attempts run during hunt.", m.ev4xx)
	}
	return ""
}

// KeysVerboseLine is the keys summary with the store it was
// loaded from and how many identities are stored there: the
// compact "keys 0/15 ok · 15 missing" reads as "no keys at
// all", while the verbose form shows whether the TUI loaded an
// empty store, a different path than the CLI, or keys that were
// never validated (unknown, not ok). The root cause of any
// CLI/TUI disagreement is diagnosed elsewhere; this line makes
// the disagreement visible instead of silent.
func KeysVerboseLine(rows []KeyRow, storePath string) string {
	stored := 0
	for _, r := range rows {
		if r.Source != "missing" {
			stored++
		}
	}
	return fmt.Sprintf("%s — store: %s (%d stored here)", KeysSummary(rows), storePath, stored)
}

// keysVerboseLine is the run-header verbose keys line for the
// sidebar: the summary plus the store path the TUI actually
// loaded (run dir's config/keys.yaml when it exists, else the
// CLI's ./config/keys.yaml — see keysStorePath). The path is
// shown CWD-relative ("./config/keys.yaml") or home-relative
// ("~/...") when it sits under either: the old absolutised form
// embedded the machine's checkout path, which wrapped unreadably
// in the 28-col inspector AND made the live-discover golden frame
// differ on every machine (D:\\tools\\... on Windows vs
// /home/... on Linux) for identical product behaviour.
func (m *LiveModel) keysVerboseLine() string {
	cwd, _ := os.Getwd()
	home, _ := os.UserHomeDir()
	return KeysVerboseLine(m.keysRows(), displayStorePath(m.keysStorePath(), cwd, home))
}

// displayStorePath renders a store path for the sidebar:
// "./rel" under cwd, "~/rel" under home, otherwise the path as
// given (already absolute, or relative with no anchor). Pure:
// cwd/home are parameters so the verdict is host-independent.
func displayStorePath(p, cwd, home string) string {
	if p == "" {
		return p
	}
	abs := p
	if !filepath.IsAbs(abs) && cwd != "" {
		abs = filepath.Join(cwd, p)
	}
	for _, anchor := range []struct{ dir, prefix string }{{cwd, "."}, {home, "~"}} {
		if anchor.dir == "" {
			continue
		}
		if rel, err := filepath.Rel(anchor.dir, abs); err == nil &&
			rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return anchor.prefix + "/" + filepath.ToSlash(rel)
		}
	}
	return filepath.ToSlash(p)
}

// aiPlainLine is the one-line "what this changes" for an AI OFF
// sidebar line: hunting continues with the deterministic rule
// engine, and the key is one keypress away. "" when AI is not off.
func (m LiveModel) aiPlainLine() string {
	if strings.Contains(m.aiLine, "AI: OFF") {
		return "AI off — hunting continues with the rule engine; press k to add a key"
	}
	return ""
}

// endpointsSidebarLine is the sidebar endpoints line. The
// headline count excludes static assets (plan/82c — the report
// counts the same way); when the inventory holds static rows
// the gap is shown, so "3 endpoints" next to an 11-row
// inventory is not a mystery.
func endpointsSidebarLine(s Summary) string {
	if s.EndpointsTotal > s.Endpoints {
		return fmt.Sprintf("endpoints: %d (+%d static)   candidates: %d", s.Endpoints, s.EndpointsTotal-s.Endpoints, s.Candidates)
	}
	return fmt.Sprintf("endpoints: %d   candidates: %d", s.Endpoints, s.Candidates)
}
