// Layout geometry + panel rendering (plan/86 §1): the 3-column
// all-panels-visible layout — left rail, center MAIN, right
// sidebar — plus the crumbs row, NOW strip, LIVE tail and the
// bottom options line. Narrow-terminal rules live here too:
// width ≤ 84 → the sidebar becomes a drawer; height ≤ 30 →
// unfocused panels collapse to 1-row title bars; below the
// minimum size the layout never garbles — it shows an explicit
// too-small screen instead.
package tui

import (
	"fmt"
	"strings"

	"charm.land/lipgloss/v2"
)

// Geometry constants (brief §1).
const (
	leftRailWidth     = 28 // PHASES/TOOLS rail
	rightSidebarWidth = 30 // SESSION sidebar
	narrowWidth       = 84 // width <= 84: sidebar becomes a drawer
	narrowHeight      = 30 // height <= 30: unfocused panels collapse
	minLayoutWidth    = 60
	minLayoutHeight   = 16
	liveTailHeight    = 6 // border + title + 3 rows + border
	defaultWidth      = 120
	defaultHeight     = 40
)

// layoutGeom is the resolved geometry for one render. topRows are
// the rows above the body (header, crumbs, NOW…), bottomRows the
// rows below it (live tail, footer…). bodyTop is the rendered line
// of the body's top border; in the shell re-skin the panel title
// sits IN that top border, so content line i sits at bodyTop+1+i
// (the classic opt-out panelBox keeps its title row: bodyTop+2+i).
type layoutGeom struct {
	width, height     int
	leftW, centerW    int
	rightW            int
	bodyTop, bodyH    int
	sidebarDrawer     bool // width <= narrowWidth: sidebar hidden unless toggled open
	collapseUnfocused bool // height <= narrowHeight
	tooSmall          bool
}

// newLayout resolves geometry for the given size. A zero width or
// height (no WindowSizeMsg yet — e.g. headless renders) defaults
// to the wide layout so every panel is visible.
func newLayout(width, height int, sidebarOpen bool, topRows, bottomRows int) layoutGeom {
	if width <= 0 {
		width = defaultWidth
	}
	if height <= 0 {
		height = defaultHeight
	}
	g := layoutGeom{width: width, height: height}
	if width < minLayoutWidth || height < minLayoutHeight {
		g.tooSmall = true
		return g
	}
	// Wave4-C breakpoints: 80x24 single working column pair
	// (rail + center, sidebar drawer), 120x40 two columns +
	// status sidebar, 160+ wider rail/sidebar. Extra width
	// buys pane room, never longer crammed lines.
	g.sidebarDrawer = width < 115
	g.collapseUnfocused = height <= narrowHeight
	switch {
	case width >= 140:
		g.leftW, g.rightW = 32, 34
	case width >= 115:
		g.leftW, g.rightW = 30, rightSidebarWidth
	case width >= 95:
		g.leftW, g.rightW = leftRailWidth, rightSidebarWidth
	default:
		g.leftW, g.rightW = 26, rightSidebarWidth
	}
	if g.sidebarDrawer && !sidebarOpen {
		g.rightW = 0
	}
	g.centerW = width - g.leftW - g.rightW
	g.bodyTop = topRows
	g.bodyH = height - topRows - bottomRows
	if g.bodyH < 3 {
		g.bodyH = 3
	}
	return g
}

// liveLayout is the live screen's geometry: header + crumbs + NOW
// + the dashboard strip (4 rows above the body), with the tail +
// footer below. The topRows parameter is the number of rows above
// the body — it must match exactly what View renders there (see
// LiveModel.liveTopRows), or click mapping drifts by a row.
func liveLayout(width, height int, sidebarOpen bool) layoutGeom {
	// Phase 4+5: the footer is two lines — the options line and
	// the buttons line — so the body gives up one row for it.
	return liveLayoutTop(width, height, sidebarOpen, 4)
}

// tailHeightFor: short terminals give rows back to the body
// (80x24 is the minimum working size, wave4-C).
func tailHeightFor(height int) int {
	if height > 0 && height <= 26 {
		return 4
	}
	return liveTailHeight
}

func liveLayoutTop(width, height int, sidebarOpen bool, topRows int) layoutGeom {
	// Classic opt-out geometry: tail + two footer lines (options
	// + buttons). The default shell re-skin uses ONE footer band
	// (liveGeom in redesign.go reserves tail+1 instead).
	return newLayout(width, height, sidebarOpen, topRows, tailHeightFor(height)+2)
}

// staticLayout is the results screen's geometry: header + crumbs
// above the body, footer below it (no NOW strip, no live tail).
func staticLayout(width, height int, sidebarOpen bool) layoutGeom {
	return newLayout(width, height, sidebarOpen, 2, 1)
}

// tooSmallView is the explicit too-small screen (brief §1): never
// a garbled layout, always current vs needed size.
func tooSmallView(width, height int) string {
	if width <= 0 {
		width = defaultWidth
	}
	if height <= 0 {
		height = defaultHeight
	}
	return fmt.Sprintf("too small — need at least %dx%d, have %dx%d",
		minLayoutWidth, minLayoutHeight, width, height)
}

// truncate cuts s to w runes, adding … when cut. Width-1 glyphs
// only (✓ ● ○ ✗ ▸ — …) — no wide-rune accounting needed.
func truncate(s string, w int) string {
	if w <= 0 {
		return ""
	}
	r := []rune(s)
	if len(r) <= w {
		return s
	}
	if w <= 1 {
		return "…"
	}
	return string(r[:w-1]) + "…"
}

// truncateWords cuts s to w runes at a word boundary with …
// (footer feedback notes used to cut mid-word: "nothing to
// valid" for "nothing to validate", NEXT21 live journey).
func truncateWords(s string, w int) string {
	if w <= 0 {
		return ""
	}
	r := []rune(s)
	if len(r) <= w {
		return s
	}
	if w <= 1 {
		return "…"
	}
	cut := string(r[:w-1])
	if i := strings.LastIndex(cut, " "); i > w/2 {
		cut = cut[:i]
	}
	return strings.TrimRight(cut, " ,;—-") + "…"
}

// truncateMiddle cuts s to w runes keeping the head and the tail
// with … in the middle (brief §5: URLs truncate middle, e.g.
// "…/cdn-cgi/…/chl_page/v1?ray=…") — the host and the query tail
// survive, which is what identifies a probe URL.
func truncateMiddle(s string, w int) string {
	if w <= 0 {
		return ""
	}
	r := []rune(s)
	if len(r) <= w {
		return s
	}
	if w <= 4 {
		return truncate(s, w)
	}
	head := (w - 1) / 2
	tail := w - 1 - head
	return string(r[:head]) + "…" + string(r[len(r)-tail:])
}

// stripANSI removes SGR escape sequences so a styled line can be
// measured and cut without corrupting the escapes.
func stripANSI(s string) string {
	var b strings.Builder
	inEsc := false
	for _, r := range s {
		switch {
		case r == '\x1b':
			inEsc = true
		case inEsc && ((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')):
			inEsc = false
		case inEsc:
			// inside the escape: drop
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// truncateVisible cuts a possibly-styled line to w visible cells.
// Over-wide styled lines lose their styling on the cut (callers
// fit plain text before styling, so this is only a guard).
func truncateVisible(s string, w int) string {
	if lipgloss.Width(s) <= w {
		return s
	}
	return truncate(stripANSI(s), w)
}

// wrapLine word-wraps s to at most w runes per line. A long
// word (a path/URL with no spaces) is hard-broken at w so
// nothing is ever silently cut. Returns at least one line.
func wrapLine(s string, w int) []string {
	if w <= 0 {
		return []string{""}
	}
	r := []rune(s)
	if len(r) <= w {
		return []string{s}
	}
	var lines []string
	for len(r) > w {
		cut := -1
		for i := w; i > 0; i-- {
			if r[i] == ' ' {
				cut = i
				break
			}
		}
		if cut <= 0 {
			lines = append(lines, string(r[:w]))
			r = r[w:]
			continue
		}
		lines = append(lines, string(r[:cut]))
		r = r[cut+1:]
	}
	if len(r) > 0 {
		lines = append(lines, string(r))
	}
	return lines
}

// fitLines wraps every line in lines to at most w visible runes,
// so a long informational line is never silently truncated by
// the panel border — it flows to the next row instead. Short
// lines pass through unchanged (and keep any styling).
func fitLines(lines []string, w int) []string {
	if w <= 0 {
		return lines
	}
	out := make([]string, 0, len(lines))
	for _, ln := range lines {
		// NEXT19 human: an embedded newline in one content
		// line rendered as two panel rows, pushing the live
		// footer band (feedback note included) off the bottom
		// on the finished/results screens. Split first so a
		// panel is always exactly its declared height.
		for _, part := range strings.Split(ln, "\n") {
			if lipgloss.Width(part) <= w {
				out = append(out, part)
				continue
			}
			out = append(out, wrapLine(stripANSI(part), w)...)
		}
	}
	return out
}

// panelBox renders one bordered panel (classic opt-out + the
// post-hunt dashboard): the title is the first content line
// (bold shell Focus when focused, muted otherwise), then the
// given lines. Lines are fitted to the inner width; the box is
// exactly width × height including its border. The default live
// hunt uses panelBoxShell (title in the top border) instead.
func panelBox(title string, focused bool, width, height int, lines []string) string {
	if width < 4 {
		width = 4
	}
	if height < 3 {
		height = 3
	}
	innerW := width - 2
	innerH := height - 2
	var titleLine string
	if focused {
		titleLine = panelTitleFocused.Render(truncate(title, innerW))
	} else {
		titleLine = panelTitlePlain.Render(truncate(title, innerW))
	}
	rows := make([]string, 0, innerH)
	rows = append(rows, titleLine)
	// Wave4-C: wrap, never truncate mid-word. A cut verdict or
	// count is wrong data; a wrapped line is readable data.
	for _, ln := range fitLines(lines, innerW) {
		if len(rows) >= innerH {
			break
		}
		rows = append(rows, truncateVisible(ln, innerW))
	}
	body := lipgloss.NewStyle().Width(innerW).Height(innerH).Render(strings.Join(rows, "\n"))
	if focused {
		return panelBorderFocused.Render(body)
	}
	return panelBorderPlain.Render(body)
}

// panelBoxShell is the exact-design shell panel (live-hunt
// re-skin, 17 Dec 2026): the title sits IN the top border
// (┌─ ▸ NAV · PHASES/TOOLS ───┐, shellBorderTop style), so
// every content row is usable — no title row is spent inside.
// Focus is word+glyph (▸) plus the shell Focus border colour,
// never colour alone. When totalRows exceeds the visible inner
// rows a scrollbar thumb (█, shell Accent) is drawn on the
// right border so overflow is visible, never a silent cut;
// the caller also renders a "…and N more" line. The box is
// exactly width × height.
func panelBoxShell(title string, focused bool, width, height int, lines []string, totalRows int) string {
	if width < 4 {
		width = 4
	}
	if height < 3 {
		height = 3
	}
	innerW := width - 2
	innerH := height - 2
	tok := MutedProductionTokens()
	if activePalette().Name == "mono" {
		tok = MonoShellTokens()
	}
	borderHex := tok.Border
	if focused {
		borderHex = tok.Focus
	}
	// Title in the top border, upper-cased like shellBorderTop;
	// a leading ▸/space marker from sectionHeader is normalised
	// to the focus marker so titles read professionally.
	t := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(title), "▸"))
	t = strings.TrimSuffix(t, ":")
	mark := ""
	if focused {
		mark = "▸ "
	}
	head := "┌─ " + mark + truncate(strings.ToUpper(t), width-6) + " "
	if lipgloss.Width(head) > width-1 {
		head = truncate(head, width-1)
	}
	top := tok.style(borderHex, focused).Render(head + strings.Repeat("─", width-lipgloss.Width(head)-1) + "┐")
	bottom := tok.style(borderHex, false).Render("└" + strings.Repeat("─", width-2) + "┘")
	rows := make([]string, 0, innerH)
	for _, ln := range fitLines(lines, innerW) {
		if len(rows) >= innerH {
			break
		}
		rows = append(rows, truncateVisible(ln, innerW))
	}
	// Scrollbar thumb geometry: proportional to the visible
	// fraction, at least one cell, only when content overflows.
	thumbStart, thumbLen := -1, 0
	if totalRows > innerH && innerH > 0 {
		thumbLen = innerH * innerH / totalRows
		if thumbLen < 1 {
			thumbLen = 1
		}
		if thumbLen > innerH {
			thumbLen = innerH
		}
		thumbStart = 0 // content is windowed on the selection; thumb anchors top
	}
	out := make([]string, 0, height)
	out = append(out, top)
	for i := 0; i < innerH; i++ {
		content := ""
		if i < len(rows) {
			content = rows[i]
		}
		right := tok.style(borderHex, false).Render("│")
		if thumbStart >= 0 && i >= thumbStart && i < thumbStart+thumbLen {
			right = tok.style(tok.Accent, true).Render("█")
		}
		out = append(out, tok.style(borderHex, false).Render("│")+padVisible(content, innerW)+right)
	}
	out = append(out, bottom)
	return strings.Join(out, "\n")
}

// crumbsRow renders the breadcrumb stack (k9s style) as one
// styled span — e.g. "hunt > H13 > EV-H13-001" — so the path
// stays one contiguous string (two spans would split it with
// escape codes). Always one row.
func crumbsRow(crumbs []string, width int) string {
	if len(crumbs) == 0 {
		crumbs = []string{"live"}
	}
	joined := strings.Join(crumbs, " > ")
	if lipgloss.Width(joined) > width {
		return dimStyle.Render(truncate(joined, width))
	}
	// Shell Accent, not the old green focus chrome.
	return titleStyle.Render(joined)
}

// windowAround returns the start index of a max-row window over n
// rows that keeps sel visible (sel centered when possible).
func windowAround(sel, n, max int) int {
	if max <= 0 || n <= max {
		return 0
	}
	start := sel - max/2
	if start < 0 {
		start = 0
	}
	if start > n-max {
		start = n - max
	}
	return start
}

// clampSel keeps a selection inside [0, n-1] (0 when empty).
func clampSel(sel, n int) int {
	if n <= 0 {
		return 0
	}
	if sel < 0 {
		return 0
	}
	if sel > n-1 {
		return n - 1
	}
	return sel
}

// fitSegments joins priority-ordered segments with sep,
// shedding from the right until the line fits width. A segment
// is never cut mid-token; the first segment is middle-elided
// only when it alone exceeds the width.
func fitSegments(width int, sep string, segments []string) string {
	var kept []string
	for _, seg := range segments {
		if seg == "" {
			continue
		}
		trial := append(append([]string{}, kept...), seg)
		if lipgloss.Width(strings.Join(trial, sep)) > width {
			break // prefix shed: spans/clicks tile the render
		}
		kept = trial
	}
	if len(kept) == 0 && len(segments) > 0 {
		return truncateMiddle(segments[0], width)
	}
	return strings.Join(kept, sep)
}

// wrapWithMap wraps lines to innerW and reports, per input
// line, its start row and row count in the wrapped output —
// click mapping stays exact when panelBox wraps (wave4-C).
func wrapWithMap(lines []string, innerW int) (out []string, start []int, count []int) {
	for _, ln := range lines {
		start = append(start, len(out))
		wrapped := fitLines([]string{ln}, innerW)
		count = append(count, len(wrapped))
		out = append(out, wrapped...)
	}
	return out, start, count
}
