package tui

// Scrollbar + clickable checklist lane (2026-12-17, user add
// 01:38: "everything clickable, every tab scrollbar/slider,
// remember small things").
//
// One shared ScrollPane every tab/pane renders through, so the
// small things cannot drift per screen again: visible scrollbar
// thumb on EVERY pane (even when all content fits), mouse
// wheel, drag-the-thumb, click-track-to-jump, pgup/pgdn/home/
// end, hover highlight, focus ring, tooltip hint, empty state,
// resize redraw (re-clamp + keep selection visible), clipboard
// copy (OSC52, redacted), and search highlight + jump-to-match.
// Every drawn element registers a hit region in the same act
// (hit_regions.go contract): rows, thumb, track, tabs, slider,
// empty-state refresh chip. Keyboard equivalent for every mouse
// action. Additive: existing screens keep working; they migrate
// pane-by-pane onto ScrollPane / RenderTabBar / Slider.

import (
	"fmt"
	"regexp"
	"strconv"
	"strings"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
)

// ScrollPane is one scrollable, clickable pane (a tab body, a
// list, the inspector, the log tail, a dialog body...). Rect is
// where the last frame drew it; Render refreshes it.
type ScrollPane struct {
	ID        string // stable id, prefix for hit actions
	Title     string
	Lines     []string
	Rect      HitRect
	Offset    int // first visible line
	Selected  int // selected line index, -1 = none
	HoverRow  int // line index under mouse, -1 = none
	HoverBar  bool
	Focused   bool
	Query     string // search highlight ("" = off)
	EmptyHint string // shown when Lines is empty

	dragging bool
	dragGrab int // rows from thumb top where the drag grabbed
}

// NewScrollPane builds a pane with nothing selected/hovered.
func NewScrollPane(id, title string, lines []string) *ScrollPane {
	return &ScrollPane{ID: id, Title: title, Lines: lines, Selected: -1, HoverRow: -1}
}

func (p *ScrollPane) visible() int {
	if p.Rect.H < 1 {
		return 1
	}
	return p.Rect.H
}

// MaxOffset is the largest legal Offset (0 when all fits).
func (p *ScrollPane) MaxOffset() int {
	if m := len(p.Lines) - p.visible(); m > 0 {
		return m
	}
	return 0
}

// Scrollable reports whether content overflows the pane.
func (p *ScrollPane) Scrollable() bool { return p.MaxOffset() > 0 }

// Clamp keeps Offset/Selected/HoverRow inside the content.
func (p *ScrollPane) Clamp() {
	if p.Offset > p.MaxOffset() {
		p.Offset = p.MaxOffset()
	}
	if p.Offset < 0 {
		p.Offset = 0
	}
	if p.Selected >= len(p.Lines) {
		p.Selected = len(p.Lines) - 1
	}
	if p.HoverRow >= len(p.Lines) {
		p.HoverRow = -1
	}
}

// SetLines swaps content (live tail, new tab data) keeping the
// scroll position unless the user was pinned to the bottom.
func (p *ScrollPane) SetLines(lines []string) {
	atBottom := p.Offset >= p.MaxOffset()
	p.Lines = lines
	if atBottom {
		p.Offset = p.MaxOffset()
	}
	p.Clamp()
}

// Resize is the resize-redraw contract: new rect, offset
// re-clamped, selection kept visible, drag cancelled (mouse
// coords from the stale frame must not move the thumb).
func (p *ScrollPane) Resize(r HitRect) {
	p.Rect = r
	p.dragging = false
	p.Clamp()
	p.EnsureVisible(p.Selected)
}

// EnsureVisible scrolls the minimum amount to show line i.
func (p *ScrollPane) EnsureVisible(i int) {
	if i < 0 || i >= len(p.Lines) {
		return
	}
	if i < p.Offset {
		p.Offset = i
	}
	if i >= p.Offset+p.visible() {
		p.Offset = i - p.visible() + 1
	}
	p.Clamp()
}

// Thumb geometry: thumb height is the visible fraction of the
// track (min 1 row), thumb top is proportional to Offset. When
// everything fits the thumb fills the track (dimmed) so the
// scrollbar column never disappears and layout never jumps.
func (p *ScrollPane) Thumb() (top, height int) {
	h := p.visible()
	if !p.Scrollable() {
		return 0, h
	}
	height = h * h / len(p.Lines)
	if height < 1 {
		height = 1
	}
	if height > h {
		height = h
	}
	top = (h - height) * p.Offset / p.MaxOffset()
	return top, height
}

// barX is the scrollbar column (rightmost cell of the pane).
func (p *ScrollPane) barX() int { return p.Rect.X + p.Rect.W - 1 }

// offsetForThumbTop maps a thumb-top row (pane-relative) back
// to a scroll offset; inverse of Thumb.
func (p *ScrollPane) offsetForThumbTop(top int) int {
	h := p.visible()
	_, th := p.Thumb()
	span := h - th
	if span <= 0 || !p.Scrollable() {
		return 0
	}
	if top < 0 {
		top = 0
	}
	if top > span {
		top = span
	}
	return top * p.MaxOffset() / span
}

// Wheel scrolls 3 lines per notch (the live/dashboard step).
func (p *ScrollPane) Wheel(down bool) {
	if down {
		p.Offset += 3
	} else {
		p.Offset -= 3
	}
	p.Clamp()
}

// Page scrolls one screenful minus one overlap line.
func (p *ScrollPane) Page(down bool) {
	step := p.visible() - 1
	if step < 1 {
		step = 1
	}
	if down {
		p.Offset += step
	} else {
		p.Offset -= step
	}
	p.Clamp()
}

// HandleKey is the keyboard equivalent of every mouse action:
// pgup/pgdn page, home/end (g/G) jump, up/down/j/k move the
// selection (scrolling to follow), ctrl+d/ctrl+u half page.
// Returns true when the key was consumed.
func (p *ScrollPane) HandleKey(key string) bool {
	switch key {
	case "pgdn", "pgdown", "pagedown":
		p.Page(true)
	case "pgup", "pageup":
		p.Page(false)
	case "ctrl+d":
		p.Offset += p.visible() / 2
		p.Clamp()
	case "ctrl+u":
		p.Offset -= p.visible() / 2
		p.Clamp()
	case "home", "g":
		p.Offset = 0
		if len(p.Lines) > 0 {
			p.Selected = 0
		}
	case "end", "G":
		p.Offset = p.MaxOffset()
		if len(p.Lines) > 0 {
			p.Selected = len(p.Lines) - 1
		}
	case "down", "j":
		if p.Selected < len(p.Lines)-1 {
			p.Selected++
		} else if p.Selected < 0 && len(p.Lines) > 0 {
			p.Selected = 0
		}
		p.EnsureVisible(p.Selected)
	case "up", "k":
		if p.Selected > 0 {
			p.Selected--
		}
		p.EnsureVisible(p.Selected)
	default:
		return false
	}
	return true
}

// HandleMouse resolves one mouse message against the pane's
// last rendered rect. Returns (handled, action): action is
// "<id>.row.<n>" on a row click, "<id>.empty.refresh" on the
// empty-state chip, "" for pure scroll/hover/drag. Drag state
// lives on the pane, so motion outside the pane still drags
// (clamped) until release, like a real scrollbar.
func (p *ScrollPane) HandleMouse(msg tea.Msg) (bool, string) {
	switch msg := msg.(type) {
	case tea.MouseWheelMsg:
		if !p.Rect.Contains(msg.X, msg.Y) {
			return false, ""
		}
		p.Wheel(msg.Button == tea.MouseWheelDown)
		return true, ""
	case tea.MouseClickMsg:
		if msg.Button != tea.MouseLeft || !p.Rect.Contains(msg.X, msg.Y) {
			return false, ""
		}
		relY := msg.Y - p.Rect.Y
		if msg.X == p.barX() && p.Rect.W >= 2 {
			top, th := p.Thumb()
			if relY >= top && relY < top+th {
				p.dragGrab = relY - top // grab thumb: no jump
			} else {
				// Click track: jump so thumb centres on click.
				p.dragGrab = th / 2
				p.Offset = p.offsetForThumbTop(relY - p.dragGrab)
				p.Clamp()
			}
			p.dragging = true
			return true, ""
		}
		if len(p.Lines) == 0 {
			return true, p.ID + ".empty.refresh"
		}
		row := p.Offset + relY
		if row >= 0 && row < len(p.Lines) {
			p.Selected = row
			return true, p.ID + ".row." + strconv.Itoa(row)
		}
		return true, ""
	case tea.MouseMotionMsg:
		if p.dragging {
			p.Offset = p.offsetForThumbTop(msg.Y - p.Rect.Y - p.dragGrab)
			p.Clamp()
			return true, ""
		}
		p.HoverBar = p.Rect.Contains(msg.X, msg.Y) && msg.X == p.barX()
		p.HoverRow = -1
		if p.Rect.Contains(msg.X, msg.Y) && msg.X != p.barX() {
			if row := p.Offset + msg.Y - p.Rect.Y; row < len(p.Lines) {
				p.HoverRow = row
			}
		}
		return p.Rect.Contains(msg.X, msg.Y), ""
	case tea.MouseReleaseMsg:
		if p.dragging {
			p.dragging = false
			return true, ""
		}
	}
	return false, ""
}

// Dragging reports an in-progress thumb drag (tests/footer).
func (p *ScrollPane) Dragging() bool { return p.dragging }

// Hint is the tooltip line for whatever the mouse is over:
// thumb/track explain themselves, a row shows its action, an
// empty pane says how to fill it. "" = nothing to hint.
func (p *ScrollPane) Hint() string {
	switch {
	case p.dragging:
		return fmt.Sprintf("scrolling %s: line %d of %d", p.Title, p.Offset+1, len(p.Lines))
	case p.HoverBar && p.Scrollable():
		return "drag thumb or click track to jump - wheel/pgup/pgdn scroll"
	case p.HoverBar:
		return "all " + strconv.Itoa(len(p.Lines)) + " line(s) fit - nothing to scroll"
	case p.HoverRow >= 0:
		return "click to select - enter opens - y copies"
	case len(p.Lines) == 0:
		return "nothing here yet - click or press r to refresh"
	case p.Scrollable():
		return fmt.Sprintf("lines %d-%d of %d - wheel/pgdn for more",
			p.Offset+1, min(p.Offset+p.visible(), len(p.Lines)), len(p.Lines))
	}
	return ""
}

// RenderTooltip draws the one-line hint bar (exact width).
func RenderTooltip(hint string, width int) string {
	if width < 1 {
		return ""
	}
	if hint == "" {
		return strings.Repeat(" ", width)
	}
	p := activePalette()
	return padVisible(p.style(p.Muted, false).Render("hint: "+hint), width)
}

var scrollSecretRe = regexp.MustCompile(`(?i)(authorization|cookie|api[_-]?key|token|password|secret)(\s*[:=]\s*|\s+)(\S+)`)

// CopyText is the clipboard payload for a line: ANSI stripped,
// credentials redacted (clipboard is outside the tool).
func CopyText(line string) string {
	s := stripANSI(line)
	s = regexp.MustCompile(`(?i)Bearer\s+[A-Za-z0-9._\-]+`).ReplaceAllString(s, "Bearer [redacted]")
	return scrollSecretRe.ReplaceAllString(s, "${1}${2}[redacted]")
}

// CopySelectedCmd copies the selected line via OSC52 (CopyCmd);
// nil when nothing is selected (caller shows "nothing to copy").
func (p *ScrollPane) CopySelectedCmd() tea.Cmd {
	if p.Selected < 0 || p.Selected >= len(p.Lines) {
		return nil
	}
	return CopyCmd(CopyText(p.Lines[p.Selected]))
}

// CopyVisibleCmd copies the visible window, one line per row.
func (p *ScrollPane) CopyVisibleCmd() tea.Cmd {
	if len(p.Lines) == 0 {
		return nil
	}
	end := min(p.Offset+p.visible(), len(p.Lines))
	var parts []string
	for _, ln := range p.Lines[p.Offset:end] {
		parts = append(parts, CopyText(ln))
	}
	return CopyCmd(strings.Join(parts, "\n"))
}

// HighlightQuery reverse-videos every case-insensitive match.
// Operates on the plain text (ANSI stripped first) so a match
// can never split an escape sequence.
func HighlightQuery(line, query string) string {
	plain := stripANSI(line)
	if query == "" {
		return line
	}
	lower, q := strings.ToLower(plain), strings.ToLower(query)
	st := lipgloss.NewStyle().Reverse(true).Bold(true)
	if activePalette().Name == "mono" {
		st = lipgloss.NewStyle().Reverse(true)
	}
	var b strings.Builder
	for {
		i := strings.Index(lower, q)
		if i < 0 {
			b.WriteString(plain)
			break
		}
		b.WriteString(plain[:i])
		b.WriteString(st.Render(plain[i : i+len(q)]))
		plain, lower = plain[i+len(q):], lower[i+len(q):]
	}
	return b.String()
}

// MatchCount counts lines containing the query (case-insensitive).
func (p *ScrollPane) MatchCount() int {
	if p.Query == "" {
		return 0
	}
	n, q := 0, strings.ToLower(p.Query)
	for _, ln := range p.Lines {
		if strings.Contains(strings.ToLower(stripANSI(ln)), q) {
			n++
		}
	}
	return n
}

// NextMatch selects + reveals the next (dir=+1) or previous
// (dir=-1) query match, wrapping. False when no match.
func (p *ScrollPane) NextMatch(dir int) bool {
	if p.Query == "" || len(p.Lines) == 0 {
		return false
	}
	q := strings.ToLower(p.Query)
	start := p.Selected
	for step := 1; step <= len(p.Lines); step++ {
		i := ((start+dir*step)%len(p.Lines) + len(p.Lines)) % len(p.Lines)
		if strings.Contains(strings.ToLower(stripANSI(p.Lines[i])), q) {
			p.Selected = i
			p.EnsureVisible(i)
			return true
		}
	}
	return false
}

// Render draws exactly Rect.H lines of exactly Rect.W cells:
// content (W-2) + space + scrollbar column, and registers row,
// thumb and track hit regions at their drawn rects. Selected
// row carries the marker, hovered row underlines, query matches
// highlight, thumb brightens on hover/drag/focus.
func (p *ScrollPane) Render(reg *HitRegistry) []string {
	p.Clamp()
	w, h := p.Rect.W, p.Rect.H
	if w < 4 {
		w = 4
	}
	if h < 1 {
		h = 1
	}
	pal := activePalette()
	contentW := w - 2
	top, th := p.Thumb()
	lines := make([]string, h)
	if len(p.Lines) == 0 {
		empty := RenderEmptyState(p.Title, p.EmptyHint, contentW, h)
		for i := 0; i < h; i++ {
			lines[i] = padVisible(empty[i], contentW) + " " + p.barCell(i, top, th, pal)
		}
		if reg != nil {
			reg.Add(p.ID+":empty", "refresh", p.ID+".empty.refresh",
				HitRect{X: p.Rect.X, Y: p.Rect.Y, W: contentW, H: h}, true)
			p.registerBar(reg, top, th)
		}
		return lines
	}
	for i := 0; i < h; i++ {
		idx := p.Offset + i
		var cell string
		if idx < len(p.Lines) {
			text := HighlightQuery(p.Lines[idx], p.Query)
			marker := "  "
			switch {
			case idx == p.Selected:
				marker = "> "
				text = pal.style(pal.Focus, true).Render(stripANSI(text))
				if p.Query != "" {
					text = HighlightQuery(p.Lines[idx], p.Query)
				}
			case idx == p.HoverRow:
				text = pal.style(pal.Text, true).Underline(true).Render(stripANSI(text))
				if p.Query != "" {
					text = HighlightQuery(p.Lines[idx], p.Query)
				}
			}
			cell = padVisible(marker+text, contentW)
			if reg != nil {
				reg.Add(fmt.Sprintf("%s:row:%d", p.ID, idx), stripANSI(p.Lines[idx]),
					fmt.Sprintf("%s.row.%d", p.ID, idx),
					HitRect{X: p.Rect.X, Y: p.Rect.Y + i, W: contentW, H: 1}, true)
			}
		} else {
			cell = strings.Repeat(" ", contentW)
		}
		lines[i] = cell + " " + p.barCell(i, top, th, pal)
	}
	if reg != nil {
		p.registerBar(reg, top, th)
	}
	return lines
}

func (p *ScrollPane) registerBar(reg *HitRegistry, top, th int) {
	reg.Add(p.ID+":track", "scroll track (click to jump)", p.ID+".scroll.track",
		HitRect{X: p.barX(), Y: p.Rect.Y, W: 1, H: p.Rect.H}, p.Scrollable())
	reg.Add(p.ID+":thumb", "scroll thumb (drag)", p.ID+".scroll.thumb",
		HitRect{X: p.barX(), Y: p.Rect.Y + top, W: 1, H: th}, p.Scrollable())
}

// barCell is one scrollbar cell: thumb block, track line.
// Colour is reinforcement; glyph + position carry the meaning
// (mono still shows thumb vs track).
func (p *ScrollPane) barCell(row, top, th int, pal semanticPalette) string {
	if row >= top && row < top+th {
		switch {
		case p.dragging || p.HoverBar:
			return pal.style(pal.Focus, true).Render("█")
		case p.Focused && p.Scrollable():
			return pal.style(pal.Accent, true).Render("█")
		case !p.Scrollable():
			return pal.style(pal.Muted, false).Render("░")
		default:
			return pal.style(pal.Text, false).Render("█")
		}
	}
	return pal.style(pal.Muted, false).Render("│")
}

// RenderEmptyState is the shared empty pane: what is empty, why,
// and the one action that fills it. Exact w x h, never blank,
// never fixture data pretending to be real.
func RenderEmptyState(title, hint string, w, h int) []string {
	if w < 4 {
		w = 4
	}
	if h < 1 {
		h = 1
	}
	if hint == "" {
		hint = "run a hunt or press r to refresh"
	}
	pal := activePalette()
	body := []string{
		pal.style(pal.Muted, true).Render("-- " + title + ": nothing here yet --"),
		pal.style(pal.Muted, false).Render(hint),
		pal.style(pal.Accent, true).Render("[ r ] refresh"),
	}
	lines := make([]string, h)
	start := (h - len(body)) / 2
	if start < 0 {
		start = 0
	}
	for i := 0; i < h; i++ {
		if j := i - start; j >= 0 && j < len(body) {
			lines[i] = padVisible("  "+body[j], w)
		} else {
			lines[i] = strings.Repeat(" ", w)
		}
	}
	return lines
}

// RenderFocusRing boxes lines with a title in the top border.
// Focused = heavy border + focus colour, hovered = accent,
// idle = muted light border. Exact width, len(lines)+2 rows;
// inner lines truncated/padded, never overflow.
func RenderFocusRing(title string, lines []string, width int, focused, hovered bool) []string {
	if width < 8 {
		width = 8
	}
	pal := activePalette()
	hc, vc, tl, tr, bl, br := "-", "|", "+", "+", "+", "+"
	hex := pal.Muted
	if focused {
		hc, vc, tl, tr, bl, br = "=", "#", "#", "#", "#", "#"
		hex = pal.Focus
	} else if hovered {
		hex = pal.Accent
	}
	st := pal.style(hex, focused)
	label := " " + title + " "
	if focused {
		label = " > " + title + " "
	}
	top := tl + label + strings.Repeat(hc, max(0, width-2-lipgloss.Width(label))) + tr
	out := []string{st.Render(truncateVisible(top, width))}
	inner := width - 4
	for _, ln := range lines {
		out = append(out, st.Render(vc)+" "+padVisible(ln, inner)+" "+st.Render(vc))
	}
	out = append(out, st.Render(bl+strings.Repeat(hc, width-2)+br))
	return out
}

// RenderTabBar draws clickable tabs "[name]" with the active
// tab marked, hover underlined, each tab a hit region
// ("tab.<i>"). Tabs that do not fit shed from the right and a
// ">" overflow marker registers "tab.next" so hidden tabs stay
// reachable by mouse as well as by </> keys. Exact width.
func RenderTabBar(tabs []string, active, hover int, x, y, width int, reg *HitRegistry) string {
	pal := activePalette()
	var parts []string
	cx, shown := x, 0
	for i, tab := range tabs {
		label := tab
		if i == active {
			label = ">" + tab
		}
		seg := "[" + label + "]"
		segW := lipgloss.Width(seg)
		reserve := 0
		if i < len(tabs)-1 {
			reserve = 3 // room for " >" overflow marker
		}
		if cx+segW+reserve > x+width && shown > 0 {
			break
		}
		if reg != nil {
			reg.Add(fmt.Sprintf("tab:%d", i), tab, fmt.Sprintf("tab.%d", i),
				HitRect{X: cx, Y: y, W: segW, H: 1}, true)
		}
		switch {
		case i == active:
			parts = append(parts, pal.style(pal.Focus, true).Render(seg))
		case i == hover:
			parts = append(parts, pal.style(pal.Text, true).Underline(true).Render(seg))
		default:
			parts = append(parts, pal.style(pal.Muted, false).Render(seg))
		}
		cx += segW + 1
		shown++
	}
	line := strings.Join(parts, " ")
	if shown < len(tabs) {
		if reg != nil {
			reg.Add("tab:next", "more tabs", "tab.next",
				HitRect{X: cx, Y: y, W: 1, H: 1}, true)
		}
		line += " " + pal.style(pal.Accent, true).Render(">")
	}
	return padVisible(line, width)
}

// Slider is a clickable/draggable value control (rate cap,
// budget, verbose level): click or drag the track, left/right
// keys step. Registers "<id>.slider" over the track.
type Slider struct {
	ID       string
	Label    string
	Value    int
	Min, Max int
	Step     int
	Rect     HitRect // track rect from last Render
	Hover    bool
	dragging bool
}

func (s *Slider) clamp() {
	if s.Step < 1 {
		s.Step = 1
	}
	if s.Value < s.Min {
		s.Value = s.Min
	}
	if s.Value > s.Max {
		s.Value = s.Max
	}
}

// SetFromX maps a terminal x on the track to a stepped value.
func (s *Slider) SetFromX(x int) {
	if s.Rect.W < 2 || s.Max <= s.Min {
		return
	}
	rel := x - s.Rect.X
	if rel < 0 {
		rel = 0
	}
	if rel > s.Rect.W-1 {
		rel = s.Rect.W - 1
	}
	v := s.Min + rel*(s.Max-s.Min)/(s.Rect.W-1)
	s.Value = s.Min + ((v-s.Min+s.Step/2)/s.Step)*s.Step
	s.clamp()
}

// HandleKey: left/right (h/l) step, home/end min/max.
func (s *Slider) HandleKey(key string) bool {
	s.clamp()
	switch key {
	case "left", "h":
		s.Value -= s.Step
	case "right", "l":
		s.Value += s.Step
	case "home":
		s.Value = s.Min
	case "end":
		s.Value = s.Max
	default:
		return false
	}
	s.clamp()
	return true
}

// HandleMouse: click jumps + starts drag, motion drags,
// release ends, hover highlights. True when consumed/changed.
func (s *Slider) HandleMouse(msg tea.Msg) bool {
	switch msg := msg.(type) {
	case tea.MouseClickMsg:
		if msg.Button == tea.MouseLeft && s.Rect.Contains(msg.X, msg.Y) {
			s.dragging = true
			s.SetFromX(msg.X)
			return true
		}
	case tea.MouseMotionMsg:
		s.Hover = s.Rect.Contains(msg.X, msg.Y)
		if s.dragging {
			s.SetFromX(msg.X)
			return true
		}
		return s.Hover
	case tea.MouseReleaseMsg:
		if s.dragging {
			s.dragging = false
			return true
		}
	case tea.MouseWheelMsg:
		if s.Rect.Contains(msg.X, msg.Y) {
			if msg.Button == tea.MouseWheelDown {
				s.Value -= s.Step
			} else {
				s.Value += s.Step
			}
			s.clamp()
			return true
		}
	}
	return false
}

// Render draws "label [====o----] value" at (x,y), track width
// trackW, registering the track. Returns exact-width line.
func (s *Slider) Render(x, y, trackW, width int, reg *HitRegistry) string {
	s.clamp()
	if trackW < 5 {
		trackW = 5
	}
	pal := activePalette()
	label := s.Label + " ["
	s.Rect = HitRect{X: x + lipgloss.Width(label), Y: y, W: trackW, H: 1}
	pos := 0
	if s.Max > s.Min {
		pos = (s.Value - s.Min) * (trackW - 1) / (s.Max - s.Min)
	}
	track := strings.Repeat("=", pos) + "o" + strings.Repeat("-", trackW-1-pos)
	if reg != nil {
		reg.Add(s.ID+":slider", s.Label+" slider (drag)", s.ID+".slider", s.Rect, true)
	}
	st := pal.style(pal.Accent, s.Hover || s.dragging)
	if s.Hover || s.dragging {
		st = pal.style(pal.Focus, true)
	}
	line := pal.style(pal.Text, false).Render(label) + st.Render(track) +
		pal.style(pal.Text, false).Render("] "+strconv.Itoa(s.Value))
	return padVisible(line, width)
}

// ClickCheck is one surface's clickable contract.
type ClickCheck struct {
	Surface string
	Must    []string // affordances that must exist + hit-test
}

// ClickableChecklist is the "remember small things" contract:
// every tab/pane surface and the affordances it must ship.
// Screens assert their registry against it (AuditClickCoverage)
// so a drawn-but-dead button fails a test, not a user click.
func ClickableChecklist() []ClickCheck {
	pane := []string{"visible scrollbar thumb", "wheel", "drag thumb",
		"click track jump", "pgup/pgdn", "hover highlight", "focus ring",
		"tooltip hint", "empty state", "resize redraw", "copy (y)",
		"search highlight", "row click", "keyboard equivalent"}
	return []ClickCheck{
		{"sidebar nav", []string{"row click", "hover highlight", "number key", "badge"}},
		{"tab bar (findings/timeline/hunters/theme/help)", []string{"tab click", "hover highlight", "overflow > clickable", "</> keys"}},
		{"main list pane", pane},
		{"inspector / finding detail", pane},
		{"live tail / log pane", pane},
		{"dashboard findings", pane},
		{"sessions list", pane},
		{"keys screen", pane},
		{"tools screen", pane},
		{"dialog body", pane},
		{"command palette", []string{"row click", "hover highlight", "wheel", "esc closes", "empty state"}},
		{"footer actions", []string{"segment click", "hover highlight", "disabled explains why", "generated from registry"}},
		{"buttons/chips", []string{"click", "hover highlight", "pressed state", "disabled reason", "key equivalent"}},
		{"sliders (rate/budget/verbose)", []string{"click jump", "drag", "wheel", "left/right keys", "value shown"}},
		{"header pills", []string{"click opens detail", "hover highlight", "tooltip hint"}},
	}
}

// AuditClickCoverage returns the required actions missing from
// a frame's registry (empty = everything drawn is clickable).
func AuditClickCoverage(reg *HitRegistry, required []string) []string {
	have := map[string]bool{}
	if reg != nil {
		for _, r := range reg.Regions() {
			have[r.Action] = true
		}
	}
	var missing []string
	for _, a := range required {
		if !have[a] {
			missing = append(missing, a)
		}
	}
	return missing
}

// ShellPanes builds the two ScrollPanes matching a RenderShell
// frame's geometry (main rows below tab+button rows, inspector
// markdown below globe+chips), so a shell screen gets wheel /
// drag / click-jump / pgup-pgdn by forwarding mouse+key msgs
// to these panes and re-rendering with OverlayScrollbars.
// Offsets live on the returned panes; keep them across frames.
func ShellPanes(st ShellState, w, h, mainOffset, inspOffset int) (main, insp *ScrollPane) {
	l := SolveShellLayout(w, h)
	display := shellRowLines(st, l.Main.W)
	texts := make([]string, len(display))
	sel := -1
	for i, dl := range display {
		texts[i] = dl.text
		if dl.row == st.SelectedRow && dl.first {
			sel = i
		}
	}
	main = NewScrollPane("main", "Main", texts)
	main.Rect = shellMainViewport(st, l)
	main.Offset, main.Selected, main.Focused = mainOffset, sel, true
	main.EmptyHint = "no rows yet - run a hunt or press r"
	main.Clamp()
	if l.ShowInspector {
		md := shellInspectorLines(st, l)
		insp = NewScrollPane("inspector", "Inspector", md)
		insp.Rect = shellInspViewport(st, l)
		insp.Offset = inspOffset
		insp.EmptyHint = "select a finding to inspect it"
		insp.Clamp()
	}
	return main, insp
}

// OverlayScrollbars draws the main + inspector scrollbar
// columns onto a rendered shell frame (rightmost cell of each
// pane, thumb/track glyphs) and registers thumb/track hit
// regions, without changing frame width/height or any other
// cell. This is how every existing shell screen gains a
// visible scrollbar today; native ScrollPane.Render replaces
// it pane-by-pane during migration.
func OverlayScrollbars(frame string, st ShellState, w, h, mainOffset, inspOffset int, reg *HitRegistry) string {
	l := SolveShellLayout(w, h)
	main, insp := ShellPanes(st, w, h, mainOffset, inspOffset)
	lines := strings.Split(frame, "\n")
	pal := activePalette()
	overlay := func(p *ScrollPane) {
		if p == nil {
			return
		}
		top, th := p.Thumb()
		for i := 0; i < p.Rect.H; i++ {
			y := p.Rect.Y + i
			if y < 0 || y >= len(lines) {
				continue
			}
			cell := p.barCell(i, top, th, pal)
			lines[y] = replaceCell(lines[y], p.barX(), cell, l.W)
		}
		if reg != nil {
			p.registerBar(reg, top, th)
		}
	}
	overlay(main)
	overlay(insp)
	return strings.Join(lines, "\n")
}

// replaceCell swaps the visible cell at column x for cell
// (ANSI-aware via truncateVisible on both sides).
func replaceCell(line string, x int, cell string, width int) string {
	if x < 0 || x >= width {
		return padVisible(line, width)
	}
	left := shellPrefixCells(line, x)
	right := ""
	if x+1 < width {
		plain := stripANSI(padVisible(line, width))
		runes := []rune(plain)
		if x+1 < len(runes) {
			right = string(runes[x+1:])
		}
	}
	return padVisible(left+cell+right, width)
}
