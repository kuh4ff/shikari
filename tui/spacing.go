package tui

// Spacing scale (lane D, 18 Dec 2026): the single source for
// inner rhythm. Outer geometry (26/84/40, borders) was fixed
// in 0.130; what still read chipka was inner spacing decided
// per screen: chips with no internal padding, 1-col gaps,
// content touching borders, double/zero blank rows between
// sections. Shell/live/markdown/flow renderers derive indents
// and gaps from these constants (tui_laneD_test.go pins them
// golden); older screens (keys/sessions/dashboard) still carry
// local padding tuned to the same values - migrating them is
// open P2 work, not done. Do not claim full coverage.
//
//	SpaceChipPad       1  inside a chip: "[ label ]"
//	SpaceChipGap       2  between chips/buttons/tabs
//	SpaceFieldGap      2  between header/footer fields
//	SpaceCrumbIndent   2  breadcrumb left edge (pane x=2)
//	SpaceHeadingIndent 4  heading/table/button left edge
//	SpaceBodyIndent    6  nested body left edge
//	SpaceRightGutter   2  content ends this far before border
//	SpaceSectionBlank  1  exactly one blank row between blocks
//
// Indents are pane-relative (border = x0). Content lines handed
// to a panel box start at x=1, so a heading line carries
// SpaceHeadingIndent-1 leading spaces.

import "strings"

const (
	SpaceChipPad       = 1
	SpaceChipGap       = 2
	SpaceFieldGap      = 2
	SpaceCrumbIndent   = 2
	SpaceHeadingIndent = 4
	SpaceBodyIndent    = 6
	SpaceRightGutter   = 2
	SpaceSectionBlank  = 1
)

// chipText is one chip with scale internal padding. Tabs used
// to render "[label]" (no pad) next to buttons "[ label ]" on
// the same screen: two chip shapes read as misalignment.
func chipText(label string) string {
	return "[" + strings.Repeat(" ", SpaceChipPad) + label +
		strings.Repeat(" ", SpaceChipPad) + "]"
}

// joinChips joins chip segments with the scale gap, never 1 col
// and never adjacency ("][").
func joinChips(parts []string) string {
	return strings.Join(parts, strings.Repeat(" ", SpaceChipGap))
}

// indentLines prefixes every non-blank line with n spaces.
// Blank lines stay blank: a blank row carrying spaces breaks
// golden width checks and reads as a dirty gutter.
func indentLines(lines []string, n int) []string {
	if n <= 0 {
		return lines
	}
	pad := strings.Repeat(" ", n)
	out := make([]string, len(lines))
	for i, ln := range lines {
		if strings.TrimSpace(stripANSI(ln)) == "" {
			out[i] = ""
			continue
		}
		out[i] = pad + ln
	}
	return out
}

// sectionRhythm normalises vertical rhythm: leading/trailing
// blanks trimmed, 2+ consecutive blanks collapsed to exactly
// SpaceSectionBlank. Zero blanks between blocks is chipka;
// two is dead space. Both were present across surfaces.
func sectionRhythm(lines []string) []string {
	var out []string
	blank := true // trim leading
	for _, ln := range lines {
		if strings.TrimSpace(stripANSI(ln)) == "" {
			if blank {
				continue
			}
			blank = true
			out = append(out, "")
			continue
		}
		blank = false
		out = append(out, ln)
	}
	for len(out) > 0 && out[len(out)-1] == "" {
		out = out[:len(out)-1]
	}
	return out
}

// footerHintText generates the main-pane border hint from the
// same FooterAction registry the footer bar and the key
// handler dispatch through (nav single system): a hint shown
// is a key that works, with the label the registry carries
// (q = quit only where q quits). The border hint used to be a
// hand-written second copy that could drift from the footer.
// Segments shed whole from the right to fit width; disabled
// actions are omitted (the footer still shows them muted and
// explains on click; a border hint must not advertise a key
// that only explains itself).
func footerHintText(actions []FooterAction, width int) string {
	var parts []string
	used := 0
	for _, a := range actions {
		if !a.Enabled || a.Key == "" {
			continue
		}
		seg := a.Key + " " + a.Label
		add := len([]rune(seg))
		if len(parts) > 0 {
			add += SpaceFieldGap
		}
		if width > 0 && used+add > width && len(parts) > 0 {
			break
		}
		parts = append(parts, seg)
		used += add
	}
	return strings.Join(parts, strings.Repeat(" ", SpaceFieldGap))
}
