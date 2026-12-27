package tui

// Install-phase live surface (NEXT32 human FAIL 3).
//
// Core-six Yes + Enter started the hunt live immediately with
// no [i/N], named-tool or download sign on screen while the
// download ran in the background (shots/115): the backend
// checkpoints existed (install-consent step: consent clear /
// [i/N] installing NAME / retry / ok / FAIL / done) but the
// only live surface was the last-10 log tail, which hunt
// checkpoints flood, plus the NEXT24 failure footer.
//
// Fix (TUI side only, existing events/state consumed):
//   - the consent decision file the host writes before the
//     live screen (install-consent-decision.json) makes the
//     queued phase visible from the first frame, before any
//     checkpoint exists: named tools (core six), waiting
//     state, elapsed, "hunt starts after install";
//   - checkpoints then drive per-tool states (waiting /
//     downloading / retrying / done / failed+reason) in a
//     persistent panel row above the body, never the log tail;
//   - no percentage is claimed: the backend checkpoint % is a
//     tool-count fraction, not bytes, so the panel shows the
//     honest [i/N] count, named tool and elapsed instead.
// Backend dependency named honestly: per-tool byte progress
// does not exist in checkpoints; if the backend ever emits
// bytes, this panel can show a real % then.

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"shikari/tools"
)

// installToolState is one tool's install state in the panel.
type installToolState struct {
	Name   string
	State  string // waiting | downloading | retrying | done | failed
	Detail string // failure reason + next step, failed only
}

// installPhase is the parsed install phase for one frame.
type installPhase struct {
	Visible  bool
	Queued   bool // consent Yes, no checkpoint yet
	Done     bool // terminal done checkpoint seen
	Total    int  // consented tools, 0 = not known yet
	Index    int  // [i/N] current index, 0 = not started
	Current  string
	Tools    []installToolState // ordered, distinct by name
	Failed   int
	Finished int // done + failed, distinct
	Elapsed  time.Duration
	Decision string // core | yes
	Note     string // terminal summary / failure next step
}

var (
	installStartRe   = regexp.MustCompile(`^\[(\d+)/(\d+)\] \d+% installing (\S+)`)
	installConsentRe = regexp.MustCompile(`installing (\d+) tool\(s\)`)
	installDoneRe    = regexp.MustCompile(`^done - (\d+) installed, (\d+) failed \(distinct, of (\d+) consented\)`)
)

// readInstallDecision reads install-consent-decision.json in
// the session dir (written by the host right after the card).
// Returns ("", zero) when absent/unreadable/not a Yes.
func readInstallDecision(dir string) (string, time.Time) {
	data, err := os.ReadFile(filepath.Join(dir, "install-consent-decision.json"))
	if err != nil {
		return "", time.Time{}
	}
	var rec struct {
		Decision string `json:"decision"`
		At       string `json:"at"`
	}
	if json.Unmarshal(data, &rec) != nil {
		return "", time.Time{}
	}
	if rec.Decision != "core" && rec.Decision != "yes" {
		return "", time.Time{}
	}
	at, _ := time.Parse(time.RFC3339, rec.At)
	return rec.Decision, at
}

// parseInstallPhase folds install-consent checkpoints (plus
// the queued decision) into the panel state at time now.
func parseInstallPhase(evs []CheckpointEvent, decision string, decisionAt, now time.Time) installPhase {
	ph := installPhase{Decision: decision}
	byName := map[string]*installToolState{}
	order := []string{}
	get := func(name string) *installToolState {
		if t, ok := byName[name]; ok {
			return t
		}
		t := &installToolState{Name: name, State: "waiting"}
		byName[name] = t
		order = append(order, name)
		return t
	}
	if decision == "core" {
		// Named waiting tools from the first frame: the core
		// six are a fixed exported set, not a guess.
		names := tools.CorePrebuiltNames()
		ph.Total = len(names)
		for _, n := range names {
			get(n)
		}
	}
	var firstTS, lastTS time.Time
	seenCheckpoint := false
	doneInstalled, doneFailed := -1, -1
	for _, ev := range evs {
		if ev.Step != "install-consent" {
			continue
		}
		seenCheckpoint = true
		if ts, err := time.Parse(time.RFC3339, ev.TS); err == nil {
			if firstTS.IsZero() {
				firstTS = ts
			}
			lastTS = ts
		}
		d := strings.TrimSpace(ev.Detail)
		switch {
		case installConsentRe.MatchString(d) && strings.HasPrefix(d, "consent clear"):
			if m := installConsentRe.FindStringSubmatch(d); m != nil {
				ph.Total, _ = strconv.Atoi(m[1])
			}
		case installStartRe.MatchString(d):
			m := installStartRe.FindStringSubmatch(d)
			ph.Index, _ = strconv.Atoi(m[1])
			ph.Total, _ = strconv.Atoi(m[2])
			ph.Current = m[3]
			get(m[3]).State = "downloading"
		case strings.HasPrefix(d, "retry "):
			name := strings.Fields(strings.TrimPrefix(d, "retry "))[0]
			ph.Current = name
			get(name).State = "retrying"
		case strings.HasPrefix(d, "ok "):
			name := strings.Fields(strings.TrimPrefix(d, "ok "))[0]
			get(name).State = "done"
			if ph.Current == name {
				ph.Current = ""
			}
		case strings.HasPrefix(d, "FAIL ") && strings.Contains(d, " installed, "):
			// Terminal failure summary: FAIL a,b: X installed,
			// Y failed of N consented; hunt starting degraded · next
			ph.Done = true
			ph.Note = d
			ph.Current = ""
		case strings.HasPrefix(d, "FAIL "):
			rest := strings.TrimPrefix(d, "FAIL ")
			name := rest
			detail := ""
			if i := strings.Index(rest, ":"); i >= 0 {
				name = strings.TrimSpace(rest[:i])
				detail = strings.TrimSpace(rest[i+1:])
			}
			t := get(name)
			t.State = "failed"
			t.Detail = detail
			if ph.Current == name {
				ph.Current = ""
			}
		case installDoneRe.MatchString(d):
			m := installDoneRe.FindStringSubmatch(d)
			doneInstalled, _ = strconv.Atoi(m[1])
			doneFailed, _ = strconv.Atoi(m[2])
			ph.Total, _ = strconv.Atoi(m[3])
			ph.Done = true
			ph.Note = d
			ph.Current = ""
		}
	}
	for _, name := range order {
		t := *byName[name]
		ph.Tools = append(ph.Tools, t)
		switch t.State {
		case "done":
			ph.Finished++
		case "failed":
			ph.Finished++
			ph.Failed++
		}
	}
	if doneInstalled >= 0 {
		// Terminal counts are distinct truth even when per-tool
		// ok events were flooded out of the checkpoint tail:
		// Finished comes from the counts, and a clean full
		// install marks every named tool done (merge fix).
		if n := doneInstalled + doneFailed; n > ph.Finished {
			ph.Finished = n
		}
		if doneFailed == 0 && doneInstalled >= ph.Total && ph.Total > 0 {
			for i := range ph.Tools {
				ph.Tools[i].State = "done"
			}
			ph.Finished = ph.Total
		}
	}
	switch {
	case seenCheckpoint:
		ph.Visible = true
		start := firstTS
		if start.IsZero() {
			start = decisionAt
		}
		end := now
		if ph.Done && !lastTS.IsZero() {
			end = lastTS
		}
		if !start.IsZero() && end.After(start) {
			ph.Elapsed = end.Sub(start)
		}
	case decision != "":
		ph.Visible = true
		ph.Queued = true
		if !decisionAt.IsZero() && now.After(decisionAt) {
			ph.Elapsed = now.Sub(decisionAt)
		}
	}
	return ph
}

// installPhaseLines renders the panel rows (1-2 lines) for a
// frame width. Empty when no install phase is visible. The
// first line always carries [i/N] (or queued), the named
// current tool/state and elapsed; the second lists per-tool
// states. Both truncate honestly at narrow widths — the
// current tool and counts sit first so 80 cols keeps them.
func (ph installPhase) lines(width int) []string {
	if !ph.Visible {
		return nil
	}
	if width <= 0 {
		width = defaultWidth
	}
	elapsed := fmt.Sprintf("elapsed %ds", int(ph.Elapsed.Seconds()))
	var head string
	switch {
	case ph.Queued:
		what := "all missing tools"
		if ph.Decision == "core" {
			what = fmt.Sprintf("core six [0/%d]", ph.Total)
		}
		head = fmt.Sprintf("install queued: %s waiting - %s - hunt after install", what, elapsed)
	case ph.Done && ph.Failed > 0:
		head = fmt.Sprintf("install done with failures [%d/%d]: %d failed - hunt starting degraded - %s - %s",
			ph.Finished, ph.Total, ph.Failed, elapsed, ph.Note)
	case ph.Done:
		head = fmt.Sprintf("install done [%d/%d] - %s - hunt starting", ph.Finished, ph.Total, elapsed)
	case ph.Current != "":
		state := "downloading"
		for _, t := range ph.Tools {
			if t.Name == ph.Current {
				state = t.State
			}
		}
		head = fmt.Sprintf("install [%d/%d] %s %s - done %d - %s - hunt after install",
			ph.Index, ph.Total, state, ph.Current, ph.Finished-ph.Failed, elapsed)
	default:
		head = fmt.Sprintf("install [%d/%d] starting - %s - hunt starts after install",
			ph.Finished, ph.Total, elapsed)
	}
	lines := []string{truncate(head, width)}
	if len(ph.Tools) > 0 {
		parts := make([]string, 0, len(ph.Tools))
		for _, t := range ph.Tools {
			p := t.Name + " " + t.State
			if t.State == "failed" && t.Detail != "" {
				p += " (" + t.Detail + ")"
			}
			parts = append(parts, p)
		}
		// Wrap, never truncate away a named tool: at 80 cols
		// the core-six list needs two rows, and a cut-off name
		// reads as a missing tool (merge fix, NEXT32 human).
		row := "tools: "
		for _, part := range parts {
			cand := row + part
			if row != "tools: " {
				cand = row + " · " + part
			}
			if len([]rune(cand)) > width && row != "tools: " {
				lines = append(lines, row)
				row = "tools: " + part
				if len([]rune(row)) > width {
					row = truncate(row, width)
				}
				continue
			}
			row = cand
		}
		lines = append(lines, truncate(row, width))
	} else if ph.Total > ph.Finished {
		lines = append(lines, truncate(fmt.Sprintf("tools: %d waiting (names land as each download starts)", ph.Total-ph.Finished), width))
	}
	return lines
}

// installPhaseNow is the live model's current install phase.
func (m *LiveModel) installPhaseNow() installPhase {
	now := m.now
	if now.IsZero() {
		now = time.Now()
	}
	ph := parseInstallPhase(m.sum.Checkpoints, m.installDecision, m.installDecisionAt, now)
	if ph.Done && ph.Failed == 0 && m.finished {
		// Success summary has done its job once the hunt is
		// finished; failures stay (footer note persists too).
		ph.Visible = false
	}
	return ph
}
