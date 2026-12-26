package tui

// Wave7-B frontend views: setup-wizard frame, finding detail with
// evidence, hunt timeline, hunter matrix, help overlay, theme
// switcher with live preview, Ctrl+K palette polish, OSC52 copy
// actions and a mouse audit. Pure renderers over the existing
// wave5 semantic palettes/tags (Worker A animation core is not
// rewritten; tick is supplied by the host model). Colour is
// reinforcement only: every state also carries a glyph + word.

import (
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"shikari/core"
	"shikari/core/events"
)

// --- shared helpers ---

// SpinnerFrame delegates to Worker A's animation core
// (SpinnerFrameFor + MotionPrefs reduced-motion contract);
// SHIKARI_NO_ANIM=1 is honoured as an extra freeze switch.
func SpinnerFrame(tick int) string {
	reduced := currentMotionPrefs().Reduced || os.Getenv("SHIKARI_NO_ANIM") == "1"
	return SpinnerFrameFor("wave7b", tick, reduced)
}

func paletteByName(name string) semanticPalette {
	if currentMotionPrefs().NoColor {
		return palettes["mono"]
	}
	if p, ok := palettes[strings.ToLower(strings.TrimSpace(name))]; ok {
		return p
	}
	return activePalette()
}

// ThemeNames is the switcher order (dark default).
var ThemeNames = []string{"dark", "light", "colorblind", "mono"}

// ApplyTheme switches the in-process theme (env-backed, same
// contract activePalette already reads) and returns the name
// actually applied. Unknown names fall back to dark, never panic.
func ApplyTheme(name string) string {
	name = strings.ToLower(strings.TrimSpace(name))
	for _, n := range ThemeNames {
		if n == name {
			_ = os.Setenv("SHIKARI_THEME", name)
			if name == "mono" {
				_ = os.Setenv("NO_COLOR", "1")
			} else if os.Getenv("NO_COLOR") == "1" && os.Getenv("SHIKARI_THEME") != "" {
				_ = os.Unsetenv("NO_COLOR")
			}
			return name
		}
	}
	_ = os.Setenv("SHIKARI_THEME", "dark")
	return "dark"
}

func clampFrame(lines []string, w, h int) string {
	if w < 20 {
		w = 20
	}
	if h < 5 {
		h = 5
	}
	if len(lines) > h {
		lines = lines[:h]
	}
	for i, l := range lines {
		lines[i] = truncateVisible(l, w)
	}
	return strings.Join(lines, "\n")
}

func statusTag(p semanticPalette, status string) string {
	switch strings.ToUpper(status) {
	case "PASS":
		return p.tag("pass")
	case "WARN":
		return p.tag("warn")
	case "FAIL":
		return p.tag("fail")
	case "SKIP":
		return p.style(p.Muted, false).Render("[- SKIP]")
	case "RUNNING":
		return p.style(p.Info, true).Render("[▸ RUN]")
	case "PENDING":
		return p.style(p.Muted, false).Render("[· WAIT]")
	default:
		return "[" + strings.ToUpper(status) + "]"
	}
}

// --- setup wizard frame ---

// SetupStepView is one wizard card. Status: PASS|WARN|FAIL|SKIP|
// RUNNING|PENDING. Detail/Fix/Consequence are plain readable text.
type SetupStepView struct {
	ID, Title, Status, Detail, Fix, Consequence string
}

// SetupFrameState is everything the wizard screen renders.
type SetupFrameState struct {
	Home, Theme string
	Steps       []SetupStepView
	Current     int // index into Steps, -1 = summary
	Running     bool
	Tick        int
	Elapsed     time.Duration
	Log         []string
	Prompt      string // current question, "" while a check runs
	Input       string // typed answer (masked by host for secrets)
	Secret      bool
	Overlay     string // "" | help | theme | palette
	OverlayBody string
	Note        string // transient toast line
	Complete    bool
}

// SetupStepperLine renders the animated stepper: done check,
// active pulsing marker (alternates with tick), pending dot.
func SetupStepperLine(steps []SetupStepView, current, tick, width int) string {
	p := activePalette()
	var parts []string
	for i, s := range steps {
		label := s.ID
		switch {
		case i == current:
			mark := PulseDot(tick, currentMotionPrefs().Reduced || os.Getenv("SHIKARI_NO_ANIM") == "1", true)
			parts = append(parts, p.style(p.Focus, true).Render(mark+" "+strings.ToUpper(label)))
		case s.Status == "PASS":
			parts = append(parts, p.style(p.Success, false).Render("✓ "+label))
		case s.Status == "FAIL":
			parts = append(parts, p.style(p.Error, true).Render("✗ "+label))
		case s.Status == "WARN":
			parts = append(parts, p.style(p.Warning, false).Render("! "+label))
		case s.Status == "SKIP":
			parts = append(parts, p.style(p.Muted, false).Render("- "+label))
		default:
			parts = append(parts, p.style(p.Muted, false).Render("· "+label))
		}
	}
	line := strings.Join(parts, "  ")
	if lipgloss.Width(line) > width && width > 0 {
		// Narrow: keep a window around the active step.
		lo := current - 2
		if lo < 0 {
			lo = 0
		}
		hi := lo + 5
		if hi > len(parts) {
			hi = len(parts)
		}
		line = strings.Join(parts[lo:hi], "  ")
		if lo > 0 {
			line = "… " + line
		}
		if hi < len(parts) {
			line += " …"
		}
	}
	return truncateVisible(line, width)
}

// RenderSetupFrame draws the full wizard screen at w x h.
// Layout: header, stepper, progress, step cards (left, wide
// terminals) + active card/log (right), prompt, footer keys.
// At 80 cols cards collapse to one column above the log.
func RenderSetupFrame(st SetupFrameState, w, h int) string {
	if w < 40 {
		w = 40
	}
	if h < 12 {
		h = 12
	}
	p := paletteByName(st.Theme)
	done := 0
	for _, s := range st.Steps {
		if s.Status == "PASS" || s.Status == "WARN" || s.Status == "FAIL" || s.Status == "SKIP" {
			done++
		}
	}
	spin := ""
	if st.Running {
		spin = " " + SpinnerFrame(st.Tick) + " checking…"
	}
	title := p.style(p.Accent, true).Render("SHIKARI setup") +
		p.style(p.Muted, false).Render(fmt.Sprintf("  step %d/%d  %s%s", minInt(st.Current+1, len(st.Steps)), len(st.Steps), st.Elapsed.Round(time.Second), spin))
	if st.Current < 0 {
		title = p.style(p.Accent, true).Render("SHIKARI setup — summary") +
			p.style(p.Muted, false).Render(fmt.Sprintf("  %d/%d steps decided", done, len(st.Steps)))
	}
	lines := []string{title, SetupStepperLine(st.Steps, st.Current, st.Tick, w),
		progressBar(done, len(st.Steps), minInt(28, w/3), "steps decided")}
	if st.Home != "" {
		lines = append(lines, p.style(p.Muted, false).Render("home: "+truncateMiddle(st.Home, w-6)))
	}

	// Cards column.
	cardW := w
	if w >= 110 {
		cardW = 44
	}
	var cards []string
	for i, s := range st.Steps {
		marker := "  "
		if i == st.Current {
			marker = "▸ "
		}
		cards = append(cards, marker+statusTag(p, s.Status)+" "+truncate(s.Title, cardW-16))
	}
	// Active / summary detail. Lane B: markdown through the
	// one component (heading + bold fields + code spans);
	// the live log below stays raw.
	var detail []string
	detailW := w - cardW - 2
	if w < 110 {
		detailW = w - 2
	}
	if st.Current >= 0 && st.Current < len(st.Steps) {
		s := st.Steps[st.Current]
		var d mdDoc
		d.h2(s.Title)
		// NEXT20-TUI: the detail pane showed only the skip
		// cost — a fresh user could not tell what Enter would
		// actually do, or that skipping is safe and reversible.
		d.field("Enter", setupEnterDoes(s.ID))
		d.field("s (skip)", "skip for now — you can redo this step anytime; the hunt still runs and names what was skipped")
		if s.Consequence != "" {
			d.field("skip costs", s.Consequence)
		}
		if s.Detail != "" {
			d.para(s.Detail)
		}
		if s.Fix != "" && s.Status != "PASS" {
			d.fieldMD("fix", mdCodeSpan(s.Fix))
		}
		detail = append(detail, MarkdownComponentLines(d.String(), detailW, 1)...)
	} else {
		verdict := "INCOMPLETE — fix FAIL/PENDING, re-run `shikari setup`"
		if st.Complete {
			skipped := 0
			for _, s := range st.Steps {
				if s.Status == "SKIP" {
					skipped++
				}
			}
			if skipped > 0 {
				verdict = fmt.Sprintf("Setup finished — %d of %d step(s) skipped by your choice (redo anytime); hunt still runs, skipped pieces are named in the report", skipped, len(st.Steps))
			} else {
				verdict = "Setup finished — every step decided, consequences shown per card"
			}
		}
		var d mdDoc
		d.h2(verdict)
		d.paraMD("next: press Enter for the main menu, then 'new hunt' | or `shikari doctor --probe`")
		detail = append(detail, MarkdownComponentLines(d.String(), detailW, 1)...)
	}
	// Log tail. NEXT24: log entries can embed newlines
	// (renderSetupSignal is multi-line); counting such an
	// entry as one row overflowed 80x24 and shed the
	// prompt/input/footer. Expand to real rows first.
	var logLines []string
	for _, l := range st.Log {
		logLines = append(logLines, strings.Split(l, "\n")...)
	}
	maxLog := 6
	if h >= 40 {
		maxLog = 14
	}
	if len(logLines) > maxLog {
		logLines = logLines[len(logLines)-maxLog:]
	}
	if len(logLines) > 0 {
		detail = append(detail, "", p.style(p.Muted, false).Render("— live log (raw) —"))
	}
	// NEXT21: log lines were truncated at the panel edge, so
	// fix commands read "fix: insta…" and the user could not
	// act on them. Wrap instead (continuation indented), and
	// keep the newest wrapped lines within the log budget.
	var wrapped []string
	for _, l := range logLines {
		for i, wl := range wrapLine(l, detailW-2) {
			if i > 0 {
				wl = "  " + wl
			}
			wrapped = append(wrapped, wl)
		}
	}
	if len(wrapped) > maxLog+6 {
		wrapped = wrapped[len(wrapped)-(maxLog+6):]
	}
	for _, l := range wrapped {
		detail = append(detail, p.style(p.Muted, false).Render(l))
	}

	bodyH := h - len(lines) - 4 // prompt(2) + note/footer(2)
	if st.Overlay != "" && st.OverlayBody != "" {
		// Overlay lines were not reserved, so clampFrame
		// shed the note + footer whole while an overlay
		// was open: palette/theme/help feedback was set
		// but never seen (NEXT19 live).
		bodyH -= 1 + len(strings.Split(st.OverlayBody, "\n"))
	}
	if bodyH < 4 {
		bodyH = 4
	}
	if w >= 110 {
		left := panelBox("STEPS", false, cardW, bodyH, cards)
		right := panelBox("DETAIL / LIVE LOG", true, w-cardW, bodyH, detail)
		lines = append(lines, strings.Split(lipgloss.JoinHorizontal(lipgloss.Top, left, right), "\n")...)
	} else {
		// Compact: stepper already shows state; show cards only
		// for decided+active, then detail/log.
		show := cards
		if len(show) > 5 {
			lo := st.Current - 2
			if lo < 0 {
				lo = 0
			}
			hi := lo + 5
			if hi > len(show) {
				hi = len(show)
			}
			show = show[lo:hi]
		}
		// NEXT22: compact detail+log was unbounded, so at
		// 80x24 clampFrame shed the tail -- the prompt and
		// footer. A yes/no question inside a step (CA trust
		// install, OAST restart) rendered invisibly and the
		// wizard looked hung. Bound detail to the rows left
		// after header/cards/prompt/footer, keeping the
		// detail head and the newest log tail.
		reserve := 5 // prompt(<=3) + note/footer(2)
		avail := h - len(lines) - len(show) - reserve
		if avail < 4 {
			avail = 4
		}
		if len(detail) > avail {
			head := 2
			if avail < head+1 {
				head = avail - 1
			}
			detail = append(append([]string{}, detail[:head]...), detail[len(detail)-(avail-head):]...)
		}
		lines = append(lines, show...)
		lines = append(lines, detail...)
	}
	var tail []string
	if st.Overlay != "" && st.OverlayBody != "" {
		tail = append(tail, p.style(p.Focus, true).Render("— "+st.Overlay+" (esc closes) —"))
		tail = append(tail, strings.Split(st.OverlayBody, "\n")...)
	}
	if st.Prompt != "" {
		shown := st.Input
		if st.Secret {
			shown = strings.Repeat("•", len([]rune(st.Input)))
		}
		for i, pl := range wrapLine(st.Prompt, w-4) {
			if i == 0 {
				tail = append(tail, p.style(p.Focus, true).Render("? ")+pl)
			} else {
				tail = append(tail, "  "+pl)
			}
		}
		tail = append(tail, "  > "+shown+"▌")
	} else if st.Running {
		tail = append(tail, SpinnerFrame(st.Tick)+" live check running — result lands on the card, nothing is faked")
	}
	if st.Note != "" {
		tail = append(tail, p.style(p.Info, false).Render(st.Note))
	}
	tail = append(tail, p.style(p.Muted, false).Render(
		"enter do/confirm  s skip  q save+quit  ↑↓ scroll  ctrl+k palette  ? help  t theme  ctrl+y copy fix/cmd  mouse: click card, wheel scroll"))
	// NEXT24 live 80x24: the frame overflowed and clampFrame
	// shed the tail whole - prompt at the last row, typed
	// input + note + footer off-screen (typing invisible).
	// The tail is the interactive contract: shed body/log
	// lines just above it, keep header + tail always.
	if over := len(lines) + len(tail) - h; over > 0 {
		header := 4
		if header > len(lines) {
			header = len(lines)
		}
		shed := over
		if shed > len(lines)-header {
			shed = len(lines) - header
		}
		lines = append(lines[:len(lines)-shed], tail...)
	} else {
		lines = append(lines, tail...)
	}
	return clampFrame(lines, w, h)
}

func wrapPrefixed(prefix, text string, w int) []string {
	if w < 24 {
		w = 24
	}
	raw := wrapLine(prefix+text, w)
	return raw
}

func minInt(a, b int) int {
	if a < b {
		return a
	}
	return b
}

// SetupCardAtY maps a mouse click row to a step index for the
// wide layout (cards start after header/stepper/progress/home
// + panel border/title). Returns -1 when outside the cards.
// This is the mouse audit contract: clicks only focus/inspect,
// they never skip or run a step by accident.
func SetupCardAtY(y, headerRows, nSteps int) int {
	idx := y - headerRows - 2 // panel top border + title row
	if idx < 0 || idx >= nSteps {
		return -1
	}
	return idx
}

// --- finding detail + evidence ---

// FindingCopyText is the clipboard payload for a finding: id,
// title, severity/status, URL and the (already redacted) proof.
// Secrets never enter Candidate.Proof by construction; the copy
// text says so, so a pasted report cannot overclaim.
func FindingCopyText(c core.Candidate, status string) string {
	return fmt.Sprintf("%s [%s] [%s] %s\nmodule: %s  confidence: %s  owasp: %s  cwe: %s\nurl: %s\nproof (redacted evidence summary):\n%s\n",
		c.ID, status, c.Severity, c.Title, c.Module, c.Confidence, c.OWASP, c.CWE, c.URL, c.Proof)
}

// RenderFindingDetail draws status-first detail: a candidate can
// never read as confirmed. Evidence notes render wrapped below
// proof; scroll offsets the evidence block only.
func RenderFindingDetail(c core.Candidate, status, evidence string, scroll, w, h int) string {
	p := activePalette()
	kind := "candidate"
	if status == "CONFIRMED" {
		kind = "confirmed"
	} else if status == "rejected" {
		kind = "rejected"
	}
	lines := []string{
		p.tag(kind) + " " + severityTag(p, c.Severity) + " " + p.style(p.Text, true).Render(truncate(c.ID+" — "+c.Title, w-24)),
		fmt.Sprintf("module %s   confidence %s   owasp %s   cwe %s", c.Module, c.Confidence, c.OWASP, c.CWE),
		"url: " + truncateMiddle(c.URL, w-5),
	}
	if status != "CONFIRMED" {
		lines = append(lines, p.style(p.Warning, false).Render("not a confirmed finding — proof below is a candidate/rejected record, do not report as confirmed"))
	}
	// Markdown body (Glamour): meta table + proof fenced +
	// evidence notes.md rendered, hostile ANSI sanitized.
	md := FindingMarkdownCtx(c.ID, c.Title, status, c.Severity, c.Module, c.Confidence, c.OWASP, c.CWE, c.URL, c.Proof, evidence, FindingContext{
		Param: c.Param, Context: c.Context, Signals: c.Signals,
		Control: c.Control, Rung: c.Rung,
	})
	ev := MarkdownComponentLines(md, w, SpaceHeadingIndent-1)
	if scroll > len(ev) {
		scroll = len(ev)
	}
	if scroll < 0 {
		scroll = 0
	}
	lines = append(lines, "")
	lines = append(lines, ev[scroll:]...)
	lines = append(lines, "", p.style(p.Muted, false).Render("y copy finding  Y copy URL  ↑↓ scroll evidence  esc back  q quit"))
	return clampFrame(lines, w, h)
}

// --- hunt timeline ---

// RenderTimeline groups events into a time-ordered lane view:
// phase bands with counts + the human one-sentence stream
// (deduped xN, findings never deduped — wave5 contract).
func RenderTimeline(evs []events.Event, w, h int) string {
	p := activePalette()
	lines := []string{p.style(p.Accent, true).Render(fmt.Sprintf("hunt timeline — %d events", len(evs)))}
	if len(evs) == 0 {
		lines = append(lines, "no events yet — timeline fills as discover/hunt/validate run")
		return clampFrame(lines, w, h)
	}
	byType := map[string]int{}
	for _, ev := range evs {
		byType[ev.Type]++
	}
	types := make([]string, 0, len(byType))
	for t := range byType {
		types = append(types, t)
	}
	sort.Slice(types, func(i, j int) bool { return byType[types[i]] > byType[types[j]] })
	max := byType[types[0]]
	for _, t := range types {
		if len(lines) > 8 {
			break
		}
		barW := 18
		filled := barW * byType[t] / max
		lines = append(lines, fmt.Sprintf("%-22s %s %d", truncate(t, 22),
			strings.Repeat("█", filled)+strings.Repeat("░", barW-filled), byType[t]))
	}
	lines = append(lines, "", p.style(p.Muted, false).Render("— stream (human sentences; raw stays in events.jsonl / verbose; M in live log = markdown) —"))
	stream := dedupeHumanLines(evs)
	room := h - len(lines) - 1
	if room < 1 {
		room = 1
	}
	if len(stream) > room {
		stream = stream[len(stream)-room:]
	}
	for _, ln := range stream {
		lines = append(lines, RowMarkdownLine(ln))
	}
	lines = append(lines, "", p.style(p.Muted, false).Render("esc back  q quit"))
	return clampFrame(lines, w, h)
}

// --- hunter matrix ---

// HunterCell is one matrix cell (live hunter state).
type HunterCell struct {
	ID, Name, Status string // done|running|skipped|not run|failed
	Candidates       int
}

// RenderHunterMatrix is the live grid: one cell per hunter,
// glyph+word status, candidate count; columns adapt to width.
func RenderHunterMatrix(cells []HunterCell, tick, w, h int) string {
	p := activePalette()
	// Wave8 distinct counts: dedup by hunter ID (a duplicate row
	// never inflates the total), and extra non-registry modules
	// are labelled as extras, not hunters.
	seen := map[string]int{}
	deduped := cells[:0:0]
	for _, c := range cells {
		if i, ok := seen[c.ID]; ok {
			if c.Candidates > deduped[i].Candidates {
				deduped[i].Candidates = c.Candidates
			}
			continue
		}
		seen[c.ID] = len(deduped)
		deduped = append(deduped, c)
	}
	cells = deduped
	counts := map[string]int{}
	extras := 0
	for _, c := range cells {
		if c.Name == "extra module" {
			extras++
			continue
		}
		counts[c.Status]++
	}
	header := fmt.Sprintf(
		"hunter matrix - %d distinct hunters  done %d  run %d  skip %d  not-run %d  fail %d",
		len(cells)-extras, counts["done"], counts["running"], counts["skipped"], counts["not run"], counts["failed"])
	if extras > 0 {
		header += fmt.Sprintf("  (+%d extra module, not hunters)", extras)
	}
	lines := []string{p.style(p.Accent, true).Render(header)}
	cols := 1
	switch {
	case w >= 150:
		cols = 4
	case w >= 110:
		cols = 3
	case w >= 80:
		cols = 2
	}
	cellW := w / cols
	// Showing-range line: the frame height caps visible rows, so
	// say exactly which slice is on screen (never silent truncate).
	visibleRows := h - 3
	if visibleRows < 1 {
		visibleRows = 1
	}
	shown := visibleRows * cols
	if shown > len(cells) {
		shown = len(cells)
	}
	if len(cells) > 0 {
		lines = append(lines, fmt.Sprintf("showing %d-%d of %d rows (%s..%s) - taller terminal / live view shows more", 1, shown, len(cells), cells[0].ID, cells[shown-1].ID))
	}
	for i := 0; i < len(cells) && i < shown; i += cols {
		var row []string
		for j := i; j < i+cols && j < len(cells); j++ {
			c := cells[j]
			glyph, col := "·", p.Muted
			switch c.Status {
			case "done":
				glyph, col = "✓", p.Success
			case "running":
				glyph, col = SpinnerFrame(tick), p.Info
			case "skipped":
				glyph, col = "-", p.Warning
			case "failed":
				glyph, col = "✗", p.Error
			}
			cell := fmt.Sprintf("%s %-10s %-8s cand %d", glyph, truncate(c.ID, 10), c.Status, c.Candidates)
			row = append(row, p.style(col, c.Status == "running").Render(truncate(cell, cellW-1)))
		}
		lines = append(lines, strings.Join(row, " "))
	}
	if len(cells) == 0 {
		lines = append(lines, "no hunter registry loaded — matrix fills when brains.json resolves")
	}
	lines = append(lines, p.style(p.Muted, false).Render("esc back  q quit  (skipped hunters state their reason in the live log)"))
	return clampFrame(lines, w, h)
}

// HunterCellsFromRows adapts the live hunter rows.
func HunterCellsFromRows(rows []hunterRow) []HunterCell {
	out := make([]HunterCell, 0, len(rows))
	for _, r := range rows {
		out = append(out, HunterCell{ID: r.id, Name: r.name, Status: r.status, Candidates: r.cands})
	}
	return out
}

// --- help overlay / theme switcher / palette ---

// RenderHelpOverlay is context help: only keys that work on the
// named surface, grouped, never a dump of every binding.
func RenderHelpOverlay(surface string, w, h int) string {
	p := activePalette()
	groups := map[string][][2]string{
		"setup": {
			{"enter", "do step / confirm answer"}, {"s", "skip step (consequence on card)"},
			{"q", "save state + quit (re-runnable)"}, {"↑/↓, j/k", "scroll live log"},
			{"ctrl+k", "command palette"}, {"?", "this help"}, {"t", "theme switcher (live preview)"},
			{"ctrl+y", "copy fix / command to clipboard (OSC52)"},
			{"mouse", "click a card to inspect, wheel scrolls; clicks never skip/run"},
			{"sessions", "paste cookie in-TUI (hidden) or proxy capture test-a/b/c/admin"},
		},
		"dashboard": {
			{"enter", "finding detail + evidence"}, {"esc", "back"}, {"/", "filter findings"},
			{"y / Y", "copy finding / copy URL (OSC52, best-effort)"},
			{"ctrl+k", "command palette (ctrl+p also works in live view)"},
			{"?", "help"}, {"T", "theme switcher"}, {"tab, 1/2", "panels"}, {"r", "refresh"}, {"q", "quit"},
		},
		"views": {
			{"tab / 1-5", "findings · timeline · hunters · theme · help"},
			{"↑/↓", "select / scroll"}, {"y", "copy selection"}, {"ctrl+k", "palette"}, {"q/esc", "quit/back"},
		},
	}
	rows := groups[surface]
	if rows == nil {
		rows = groups["views"]
	}
	_ = p
	lines := MarkdownComponentLines(HelpMarkdown(surface, rows), w, SpaceHeadingIndent-1)
	lines = append(lines, "esc/? closes")
	return clampFrame(lines, w, h)
}

// RenderThemeSwitcher previews every theme live: the selected
// row renders its own palette's tags, so preview == applied.
func RenderThemeSwitcher(current string, sel, w, h int) string {
	lines := []string{"theme — ↑/↓ preview, enter apply, esc cancel (applies immediately, env SHIKARI_THEME)"}
	for i, name := range ThemeNames {
		p := palettes[name]
		if currentMotionPrefs().NoColor {
			p = palettes["mono"]
		}
		marker := "  "
		if i == sel {
			marker = "▸ "
		}
		cur := ""
		if name == current {
			cur = " (current)"
		}
		preview := p.tag("pass") + " " + p.tag("warn") + " " + p.tag("fail") + " " +
			severityTag(p, "High") + " " + p.style(p.Accent, true).Render("accent") + " " +
			p.style(p.Muted, false).Render("muted")
		lines = append(lines, marker+fmt.Sprintf("%-12s", name+cur)+" "+preview)
	}
	lines = append(lines, "colorblind = Okabe-Ito hues; mono honours NO_COLOR; tags stay glyph+word in every theme")
	return clampFrame(lines, w, h)
}

// PaletteRow is one Ctrl+K row.
type PaletteRow struct {
	ID, Title, Hint string
	Enabled         bool
}

// IsPaletteKey: Ctrl+K is the universal palette key users expect;
// Ctrl+P stays as the live view's existing alias.
func IsPaletteKey(key string) bool { return key == "ctrl+k" || key == "ctrl+p" }

// FilterPaletteRows fuzzy-filters (subsequence, case-insensitive)
// keeping enabled rows first; disabled rows stay visible with
// their reason in Hint (k9s/lazygit: hints never drift).
func FilterPaletteRows(rows []PaletteRow, query string) []PaletteRow {
	q := strings.ToLower(strings.TrimSpace(query))
	var out []PaletteRow
	for _, r := range rows {
		if q == "" || subsequence(q, strings.ToLower(r.ID+" "+r.Title)) {
			out = append(out, r)
		}
	}
	sort.SliceStable(out, func(i, j int) bool { return out[i].Enabled && !out[j].Enabled })
	return out
}

func subsequence(q, s string) bool {
	i := 0
	for _, r := range s {
		if i < len(q) && byte(r) == q[i] {
			i++
		}
	}
	return i == len(q)
}

// RenderPalette draws the polished palette: query, grouped rows,
// selection marker, disabled reason, footer.
func RenderPalette(rows []PaletteRow, query string, sel, w, h int) string {
	p := activePalette()
	lines := []string{
		p.style(p.Accent, true).Render("command palette") + p.style(p.Muted, false).Render("  ctrl+k / ctrl+p · esc closes"),
		"  > " + query + "▌",
	}
	if len(rows) == 0 {
		lines = append(lines, "  no command matches — backspace to widen")
	}
	for i, r := range rows {
		marker := "  "
		if i == sel {
			marker = "▸ "
		}
		line := marker + fmt.Sprintf("%-34s %s", truncate(r.Title, 34), truncate(r.Hint, w-40))
		if !r.Enabled {
			line = p.style(p.Muted, false).Render(line + "  (unavailable)")
		} else if i == sel {
			line = p.style(p.Focus, true).Render(line)
		}
		lines = append(lines, line)
	}
	lines = append(lines, p.style(p.Muted, false).Render("↑/↓ select  enter run  type to filter"))
	return clampFrame(lines, w, h)
}

// --- clipboard + mouse audit ---

// CopyCmd copies via OSC52 (Bubble Tea v2 native). Best-effort:
// some terminals ignore OSC52 and there is no acknowledgement,
// so callers must word the toast as "copy sent", never "copied"
// as a proven fact.
func CopyCmd(text string) tea.Cmd { return tea.SetClipboard(text) }

const CopyToast = "copy sent via OSC52 (best-effort: terminal may ignore it)"

// MouseAudit is the audited mouse contract per surface.
func MouseAudit() []string {
	return []string{
		"setup: MouseModeCellMotion; click card = inspect only (never skip/run/confirm); wheel = log scroll; prompt input stays keyboard",
		"dashboard: MouseModeCellMotion every frame; click finding row selects, click again opens detail; sidebar/footer/header tabs clickable via hit registry; wheel scrolls list/detail",
		"live: cell-motion + dialog clicks + footer hint segments clickable; sessions screen: sidebar/footer/rows/palette/theme clickable (delete confirm keyboard-only)",
		"views: click tab row switches view, wheel scrolls; no destructive mouse action anywhere",
		"all: mouse never confirms consent (CA trust, scope authorization, session capture stay typed/keyboard)",
	}
}

// setupEnterDoes says, in one plain line, what pressing Enter
// on a setup step actually does (NEXT20-TUI journey audit).
func setupEnterDoes(id string) string {
	switch id {
	case "target":
		return "type your target host and confirm scope — nothing is scanned in setup"
	case "chrome":
		return "look for a Chrome/Chromium browser on this machine (no download)"
	case "ca":
		return "generate the local intercept CA and show the trust step"
	case "oast":
		return "set up the blind-callback (OAST) collaborator"
	case "keys":
		return "add free API keys one by one (values are masked, never shown)"
	case "ai":
		return "pick an optional AI provider — the deterministic engine is the core either way"
	case "wsl":
		return "check WSL for linux-only tools (Windows only; not needed on Linux)"
	case "tools":
		return "show missing recon tools and ask before any download (default No)"
	case "noskip":
		return "review missing-tool / consent defaults so hunts stop re-asking"
	default:
		return "do this step now"
	}
}
