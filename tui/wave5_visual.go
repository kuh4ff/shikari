package tui

// Wave5 TUI visual redesign: semantic tokens (dark/light/
// colorblind/mono), colour never alone (fixed tags + glyphs),
// human event stream (one sentence, dedupe xN, findings never
// deduped, raw only in verbose; JSONL retains everything),
// progress bar only with a real total else spinner+action,
// concise header/stepper. Terminal contract: NO_COLOR /
// TERM=dumb / non-TTY = mono; WT_SESSION/COLORTERM = truecolor.

import (
	"fmt"
	"os"
	"strings"

	"charm.land/lipgloss/v2"

	"shikari/core/events"
)

type semanticPalette struct {
	Name    string
	Text    string
	Muted   string
	Accent  string
	Success string
	Warning string
	Error   string
	Info    string
	Border  string
	Focus   string
}

// Okabe-Ito hues for colorblind; dark/light tuned for contrast
// on dark/light terminal backgrounds respectively.
var palettes = map[string]semanticPalette{
	"dark":       {"dark", "#E6E6E6", "#9A9A9A", "#56B4E9", "#009E73", "#E69F00", "#D55E00", "#0072B2", "#444444", "#56B4E9"},
	"light":      {"light", "#1A1A1A", "#5A5A5A", "#0072B2", "#00755A", "#9A6B00", "#B34700", "#005A8A", "#B0B0B0", "#0072B2"},
	"colorblind": {"colorblind", "#E6E6E6", "#9A9A9A", "#56B4E9", "#009E73", "#E69F00", "#D55E00", "#0072B2", "#444444", "#F0E442"},
	"mono":       {"mono", "", "", "", "", "", "", "", "", ""},
}

func activePalette() semanticPalette {
	if os.Getenv("NO_COLOR") != "" || os.Getenv("TERM") == "dumb" {
		return palettes["mono"]
	}
	switch strings.ToLower(os.Getenv("SHIKARI_THEME")) {
	case "light":
		return palettes["light"]
	case "colorblind":
		return palettes["colorblind"]
	case "mono":
		return palettes["mono"]
	}
	return palettes["dark"]
}

func (p semanticPalette) style(hex string, bold bool) lipgloss.Style {
	s := lipgloss.NewStyle()
	if p.Name == "mono" {
		// Wave8: NO_COLOR/mono means NO ANSI emphasis at all --
		// bold ESC[1m surviving mono was a false claim.
		return s
	}
	if hex != "" {
		s = s.Foreground(lipgloss.Color(hex))
	}
	if bold {
		s = s.Bold(true)
	}
	return s
}

// tag renders a fixed-width semantic tag: glyph + word, colour
// as reinforcement only.
func (p semanticPalette) tag(kind string) string {
	tags := map[string][2]string{
		"pass": {"OK", p.Success}, "warn": {"WARN", p.Warning},
		"fail": {"FAIL", p.Error}, "info": {"INFO", p.Info},
		"candidate": {"CAND", p.Warning}, "confirmed": {"CONFIRMED", p.Success},
		"rejected": {"REJECTED", p.Muted},
	}
	t, ok := tags[kind]
	if !ok {
		t = [2]string{strings.ToUpper(kind), p.Text}
	}
	glyph := map[string]string{"pass": "✓", "warn": "!", "fail": "✗", "info": "·",
		"candidate": "?", "confirmed": "✓", "rejected": "-"}[kind]
	return p.style(t[1], kind == "confirmed" || kind == "fail").Render("[" + glyph + " " + t[0] + "]")
}

func severityTag(p semanticPalette, sev string) string {
	colors := map[string]string{"Critical": p.Error, "High": p.Error, "Medium": p.Warning, "Low": p.Info, "Info": p.Muted}
	labels := map[string]string{"Critical": "CRIT", "High": "HIGH", "Medium": "MED", "Low": "LOW", "Info": "INFO"}
	label, ok := labels[sev]
	if !ok {
		label = strings.ToUpper(sev)
	}
	return p.style(colors[sev], sev == "Critical" || sev == "High").Render("[" + label + "]")
}

// humanEvent: one plain sentence. Raw argv/hashes/seeds never
// appear here (verbose only); JSONL keeps the full record.
func humanEvent(ev events.Event) string {
	ts := ev.Ts.Format("15:04:05")
	switch ev.Type {
	case events.TypeToolStart:
		return fmt.Sprintf("%s %s started", ts, toolBase(ev.Item))
	case events.TypeToolDone:
		exit := -1
		if ev.Exit != nil {
			exit = *ev.Exit
		}
		if exit == 0 {
			return fmt.Sprintf("%s %s finished (%dms)", ts, toolBase(ev.Item), ev.Ms)
		}
		return fmt.Sprintf("%s %s failed (exit %d) - %s", ts, toolBase(ev.Item), exit, firstLineOf(ev.Detail, 80))
	case events.TypeHunterStart:
		return fmt.Sprintf("%s checking %s", ts, ev.Item)
	case events.TypeHunterDone:
		return fmt.Sprintf("%s %s done - %s", ts, ev.Item, firstLineOf(ev.Detail, 90))
	case events.TypeRequestSent:
		return fmt.Sprintf("%s %s %s -> %d", ts, ev.Method, shortURL(ev.URL), ev.Status)
	case events.TypePayloadSent:
		return fmt.Sprintf("%s probe %s param %s -> %d", ts, ev.Generator, ev.Param, ev.Status)
	case events.TypeValidateVerdict:
		return fmt.Sprintf("%s validate %s: %s", ts, ev.Item, ev.Verdict)
	case events.TypeStrategySelected:
		return fmt.Sprintf("%s plan: %s variants chosen", ts, ev.Item)
	case events.TypeStrategyOutcome:
		return fmt.Sprintf("%s plan outcome: %s", ts, ev.Item)
	case events.TypeStepHeartbeat:
		return fmt.Sprintf("%s %s working (%d probes)", ts, ev.Step, ev.Probes)
	case events.TypePhase:
		return fmt.Sprintf("%s phase %s %s", ts, ev.Step, ev.Verdict)
	default:
		return fmt.Sprintf("%s %s %s", ts, strings.ReplaceAll(ev.Type, "_", " "), ev.Item)
	}
}

func shortURL(u string) string {
	if len(u) > 64 {
		return u[:61] + "..."
	}
	return u
}

func isFindingEvent(ev events.Event) bool {
	return ev.Type == events.TypeValidateVerdict ||
		strings.Contains(ev.Type, "candidate") || strings.Contains(ev.Type, "finding")
}

// dedupeHumanLines coalesces consecutive identical human lines
// with xN. Finding events are never deduped away.
func dedupeHumanLines(evs []events.Event) []string {
	var out []string
	var lastKey string
	count := 0
	flush := func() {
		if count > 1 && len(out) > 0 {
			out[len(out)-1] += fmt.Sprintf(" x%d", count)
		}
		count = 0
	}
	for _, ev := range evs {
		line := humanEvent(ev)
		// dedupe key ignores timestamp
		key := line
		if len(line) > 9 {
			key = line[9:]
		}
		if key == lastKey && !isFindingEvent(ev) {
			count++
			continue
		}
		flush()
		out = append(out, "  "+line)
		lastKey = key
		count = 1
	}
	flush()
	return out
}

// progressBar only with a real total; otherwise spinner+action.
func progressBar(done, total, width int, action string) string {
	if total <= 0 {
		return "◐ " + action + " (working, total unknown)"
	}
	if width < 10 {
		width = 10
	}
	if done > total {
		done = total
	}
	filled := width * done / total
	bar := strings.Repeat("█", filled) + strings.Repeat("░", width-filled)
	return fmt.Sprintf("%s %d/%d %s", bar, done, total, action)
}

var wave5PhaseNames = []string{"discover", "hunt", "payloads", "validate", "report"}

// stepperLine: concise, no truncation of the active phase.
func stepperLine(active string, done map[string]bool) string {
	var parts []string
	for _, ph := range wave5PhaseNames {
		switch {
		case done[ph]:
			parts = append(parts, "✓ "+ph)
		case ph == active:
			parts = append(parts, "▸ "+strings.ToUpper(ph))
		default:
			parts = append(parts, "· "+ph)
		}
	}
	return strings.Join(parts, "  ")
}

// headerLineW5: target + phase + counts + AI state ONCE.
func headerLineW5(target, phase string, candidates, confirmed int, aiOn bool, width int) string {
	ai := "AI off (deterministic)"
	if aiOn {
		ai = "AI on (advisory)"
	}
	line := fmt.Sprintf("SHIKARI  %s  %s  candidates %d  confirmed %d  %s",
		target, phase, candidates, confirmed, ai)
	if width > 0 && len(line) > width {
		// shed AI note first, never the target
		line = fmt.Sprintf("SHIKARI  %s  %s  cand %d  conf %d", target, phase, candidates, confirmed)
	}
	if width > 0 && len(line) > width {
		line = line[:width]
	}
	return line
}

// renderFrameW5 is the golden-frame renderer used for proof at
// 80x24 / 120x40 / 160x50 (before/after in report).
func renderFrameW5(width, height int, target, phase string, evs []events.Event, huntersDone, huntersTotal int) string {
	p := activePalette()
	var b strings.Builder
	b.WriteString(headerLineW5(target, phase, 0, 0, false, width) + "\n")
	b.WriteString(stepperLine(phase, map[string]bool{}) + "\n")
	b.WriteString(progressBar(huntersDone, huntersTotal, 24, "hunters") + "\n")
	b.WriteString(p.tag("info") + " events (human, deduped; v = raw verbose)\n")
	lines := dedupeHumanLines(evs)
	maxLines := height - 5
	if maxLines < 1 {
		maxLines = 1
	}
	if len(lines) > maxLines {
		lines = lines[len(lines)-maxLines:]
	}
	for _, l := range lines {
		if len(l) > width && width > 0 {
			l = l[:width]
		}
		b.WriteString(l + "\n")
	}
	b.WriteString("q quit/detach  v verbose  ? help  Ctrl+K palette")
	return b.String()
}
