package tui

// Markdown surfaces (TUI redesign D3): Glamour rendering with a
// SHIKARI stylesheet per theme. Finding detail, help, AI plan
// output and report preview render real markdown — headings,
// tables, code blocks, task lists — instead of raw plain text.
//
// Hostile evidence rule: input is sanitized BEFORE Glamour —
// raw ANSI/control sequences are stripped so a proof string can
// never inject terminal escapes, and links render as text
// (never auto-opened). Rendered docs are cached by
// (theme,width,hash) so a frame never re-renders markdown.

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"strings"
	"sync"

	"charm.land/glamour/v2"
	"charm.land/glamour/v2/ansi"
	"charm.land/glamour/v2/styles"
)

// sanitizeMarkdown strips terminal escape/control sequences
// from untrusted markdown (evidence, AI output, notes). Tabs
// and newlines survive; ESC, CSI/OSC payloads and other C0/C1
// controls do not.
func sanitizeMarkdown(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	runes := []rune(s)
	for i := 0; i < len(runes); i++ {
		r := runes[i]
		switch {
		case r == 0x1b: // ESC: drop the whole sequence
			if i+1 < len(runes) {
				switch runes[i+1] {
				case '[': // CSI ... final byte 0x40-0x7e
					j := i + 2
					for j < len(runes) && !(runes[j] >= 0x40 && runes[j] <= 0x7e) {
						j++
					}
					i = j
					continue
				case ']': // OSC ... BEL or ST
					j := i + 2
					for j < len(runes) && runes[j] != 0x07 && !(runes[j] == 0x1b && j+1 < len(runes) && runes[j+1] == '\\') {
						j++
					}
					if j < len(runes) && runes[j] == 0x1b {
						j++
					}
					i = j
					continue
				default:
					i++ // two-byte escape
					continue
				}
			}
		case r == '\n' || r == '\t':
			b.WriteRune(r)
		case r < 0x20 || (r >= 0x7f && r <= 0x9f):
			// drop other controls
		default:
			b.WriteRune(r)
		}
	}
	return b.String()
}

// shikariMarkdownStyle builds the Glamour stylesheet for the
// active theme: dark/light base with SHIKARI accent headings,
// mono = ASCII (NO_COLOR honoured, no ANSI at all).
func compactStyle(cfg ansi.StyleConfig) ansi.StyleConfig {
	zero := uint(0)
	cfg.Document.Margin = &zero
	// Chipka fix: glamour's default block suffix/prefix on
	// list/code/quote/hr blocks stacked extra blank rows
	// against the next heading (double-blank rhythm). Zero
	// every block's vertical padding; compactMarkdown keeps
	// exactly one blank between blocks.
	cfg.Document.BlockSuffix = ""
	// Exactly one blank after heading/paragraph: zero here
	// chipka'd body text against the heading; glamour's
	// default two read as misalignment. compactMarkdown
	// collapses any excess to one.
	cfg.Paragraph.BlockSuffix = "\n"
	cfg.Heading.BlockSuffix = "\n"
	cfg.Table.BlockSuffix = ""
	cfg.BlockQuote.BlockPrefix = ""
	cfg.BlockQuote.BlockSuffix = ""
	cfg.Code.BlockPrefix = ""
	cfg.Code.BlockSuffix = ""
	cfg.DefinitionList.BlockPrefix = ""
	cfg.DefinitionList.BlockSuffix = ""
	cfg.HTMLBlock.BlockPrefix = ""
	cfg.HTMLBlock.BlockSuffix = ""
	for _, h := range []*ansi.StyleBlock{&cfg.H1, &cfg.H2, &cfg.H3, &cfg.H4, &cfg.H5, &cfg.H6} {
		h.BlockPrefix = ""
		h.BlockSuffix = "\n"
		h.Prefix = ""
	}
	cfg.Heading.BlockPrefix = ""
	cfg.Heading.Prefix = ""
	return cfg
}

func shikariMarkdownStyle(theme string) ansi.StyleConfig {
	switch theme {
	case "mono":
		return compactStyle(styles.ASCIIStyleConfig)
	case "light":
		cfg := styles.LightStyleConfig
		accent := "#0072B2"
		cfg.H1.Color = &accent
		cfg.H2.Color = &accent
		cfg.Link.Color = &accent
		return compactStyle(cfg)
	default: // dark + colorblind share the dark base
		cfg := styles.DarkStyleConfig
		accent := "#56B4E9"
		cfg.H1.Color = &accent
		cfg.H2.Color = &accent
		cfg.Link.Color = &accent
		return compactStyle(cfg)
	}
}

var mdCache = struct {
	sync.Mutex
	m map[string]string
}{m: map[string]string{}}

// RenderMarkdown renders sanitized markdown at width for the
// active theme. Width < 20 clamps to 20. On any Glamour error
// it falls back to the sanitized plain text — a finding detail
// must never blank because markdown failed.
func RenderMarkdown(md string, width int) string {
	if width < 20 {
		width = 20
	}
	if width > 100 {
		width = 100 // design cap: markdown lines stay readable at 200 cols
	}
	clean := sanitizeMarkdown(md)
	theme := activePalette().Name
	if os.Getenv("NO_COLOR") != "" || os.Getenv("TERM") == "dumb" {
		theme = "mono"
	}
	sum := sha256.Sum256([]byte(clean))
	key := theme + "|" + hitItoa(width) + "|" + hex.EncodeToString(sum[:8])
	mdCache.Lock()
	if hit, ok := mdCache.m[key]; ok {
		mdCache.Unlock()
		return hit
	}
	mdCache.Unlock()

	out := clean
	r, err := glamour.NewTermRenderer(
		glamour.WithStyles(shikariMarkdownStyle(theme)),
		glamour.WithWordWrap(width),
	)
	if err == nil {
		if rendered, rerr := r.Render(clean); rerr == nil {
			out = compactMarkdown(rendered, width)
		}
	}
	mdCache.Lock()
	if len(mdCache.m) > 64 {
		mdCache.m = map[string]string{}
	}
	mdCache.m[key] = out
	mdCache.Unlock()
	return out
}

// RenderMarkdownLines is RenderMarkdown split for panel lines.
func RenderMarkdownLines(md string, width int) []string {
	return strings.Split(RenderMarkdown(md, width), "\n")
}

// MarkdownComponentLines is the one markdown component every
// narrative surface renders through (lane D): inspector, live
// centre finding detail, help. Before this the live centre -
// the screen watched during a hunt - used a plain renderer, so
// markdown read as missing even though Glamour was in tree.
// Width rule: pane inner width minus indent minus the scale
// right gutter, so prose lands on the pane left edge and never
// touches the border or the scrollbar. Vertical rhythm is
// normalised (one blank between blocks, none leading/trailing)
// and blank rows carry no indent spaces.
func MarkdownComponentLines(md string, paneInnerW, indent int) []string {
	w := paneInnerW - indent - SpaceRightGutter
	if w < 20 {
		w = 20
	}
	return indentLines(sectionRhythm(RenderMarkdownLines(md, w)), indent)
}

// FindingMarkdown builds the markdown document for a finding
// detail: status-first heading (a candidate can never read as
// confirmed), meta table, proof in a fenced block, evidence
// notes as-is (they are notes.md already).
// mdOneLine flattens a value that must stay on one markdown
// line: a newline in a hostile title/url must not inject a
// new heading or list item into the finding document.
func mdOneLine(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

// FindingContext is the scenario/signal/control record behind
// a candidate (core.Candidate P1-7 fields). Empty = not
// recorded; the section renders that verbatim, never invented.
type FindingContext struct {
	Param   string
	Context string
	Signals []string
	Control string
	Rung    string
}

func FindingMarkdown(id, title, status, severity, module, confidence, owasp, cwe, url, proof, evidence string) string {
	return FindingMarkdownCtx(id, title, status, severity, module, confidence, owasp, cwe, url, proof, evidence, FindingContext{})
}

// FindingMarkdownCtx is FindingMarkdown plus the scenario /
// signals / control section.
func FindingMarkdownCtx(id, title, status, severity, module, confidence, owasp, cwe, url, proof, evidence string, ctx FindingContext) string {
	var b strings.Builder
	b.WriteString("# " + mdOneLine(id) + " — " + mdOneLine(title) + "\n\n")
	b.WriteString("- **status:** " + mdOneLine(status) + " · **severity:** " + mdOneLine(severity) + "\n")
	b.WriteString("- **module:** " + mdOneLine(module) + " · **confidence:** " + mdOneLine(confidence) + "\n")
	b.WriteString("- **owasp:** " + mdOneLine(owasp) + " · **cwe:** " + mdOneLine(cwe) + "\n")
	b.WriteString("- **url:** `" + strings.ReplaceAll(mdOneLine(url), "`", "'") + "`\n")
	// Proof hash stays visible in the markdown detail (the old
	// plain live-centre renderer showed it; dropping it in the
	// markdown move would lose evidence identity).
	if hash := proofHash(proof); hash != "" {
		b.WriteString("- **proof sha256:** `" + hash + "`\n") // hash is the full sha256:<hex> ref
	} else {
		b.WriteString("- **proof sha256:** — (no sha256 ref in proof)\n")
	}
	notRec := func(v string) string {
		if strings.TrimSpace(v) == "" {
			return "not recorded"
		}
		return mdOneLine(v)
	}
	signals := "not recorded"
	if len(ctx.Signals) > 0 {
		clean := make([]string, 0, len(ctx.Signals))
		for _, s := range ctx.Signals {
			if strings.TrimSpace(s) != "" {
				clean = append(clean, mdOneLine(s))
			}
		}
		if len(clean) > 0 {
			signals = strings.Join(clean, ", ")
		}
	}
	b.WriteString("\n## scenario / signals / control\n\n")
	b.WriteString("- **param:** " + notRec(ctx.Param) + " \u00b7 **context:** " + notRec(ctx.Context) + "\n")
	b.WriteString("- **signals:** " + signals + "\n")
	b.WriteString("- **benign control:** " + notRec(ctx.Control) + " \u00b7 **rung:** " + notRec(ctx.Rung) + "\n")
	b.WriteString("\n")
	if status != "CONFIRMED" {
		b.WriteString("> not a confirmed finding — proof below is a candidate/rejected record, do not report as confirmed\n\n")
	}
	// Fence longer than any backtick run inside the proof, so
	// proof text containing ``` cannot break out of the block
	// and reformat the rest of the document.
	fence := "```"
	for strings.Contains(proof, fence) {
		fence += "`"
	}
	b.WriteString("## proof (redacted)\n\n" + fence + "\n" + proof + "\n" + fence + "\n")
	if strings.TrimSpace(evidence) != "" {
		b.WriteString("\n## evidence/notes.md\n\n" + evidence + "\n")
	}
	return b.String()
}

// HelpMarkdown builds the in-tool help document for a surface
// from the same key rows the overlay shows.
func HelpMarkdown(surface string, rows [][2]string) string {
	var b strings.Builder
	b.WriteString("# help — " + surface + "\n\n")
	b.WriteString("| key | action |\n|---|---|\n")
	for _, r := range rows {
		cell := func(s string) string {
			return strings.ReplaceAll(mdOneLine(s), "|", "\\|")
		}
		b.WriteString("| `" + strings.ReplaceAll(cell(r[0]), "`", "'") + "` | " + cell(r[1]) + " |\n")
	}
	b.WriteString("\n- status is glyph+word, never colour alone\n")
	b.WriteString("- mouse: click sidebar/footer/buttons, wheel scrolls, `m` in live view restores text selection\n")
	b.WriteString("- `NO_COLOR` / `TERM=dumb` = mono theme\n")
	return b.String()
}

// wrapVisibleHard hard-wraps one styled line to width visible
// cells, ANSI sequences ride along (SGR state carries over the
// newline, so colour survives). Glamour does not wrap code
// blocks, tables or long URLs: without this they overflow the
// pane and get chipka-cut at the border, losing the tail.
func wrapVisibleHard(line string, width int) []string {
	if width < 1 {
		width = 1
	}
	var out []string
	var b strings.Builder
	visible := 0
	inEsc := false
	for _, r := range line {
		if !inEsc && r != 0x1b && visible >= width {
			out = append(out, b.String())
			b.Reset()
			visible = 0
		}
		b.WriteRune(r)
		switch {
		case r == 0x1b:
			inEsc = true
		case inEsc && ((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')):
			inEsc = false
		case !inEsc:
			visible++
		}
	}
	out = append(out, b.String())
	return out
}

// compactMarkdown strips OSC hyperlink sequences Glamour emits
// for autolinks (they break width accounting and stripANSI in
// panels; links are shown as text, never clickable escapes),
// collapses 2+ blank lines to one, trims leading/trailing
// blanks (they read as misalignment against the pane title on
// every surface, not just the inspector) and hard-wraps any
// line still wider than width.
func compactMarkdown(s string, width int) string {
	var b strings.Builder
	runes := []rune(s)
	for i := 0; i < len(runes); i++ {
		if runes[i] == 0x1b && i+1 < len(runes) && runes[i+1] == ']' {
			j := i + 2
			for j < len(runes) && runes[j] != 0x07 && !(runes[j] == 0x1b && j+1 < len(runes) && runes[j+1] == '\\') {
				j++
			}
			if j < len(runes) && runes[j] == 0x1b {
				j++
			}
			i = j
			continue
		}
		b.WriteRune(runes[i])
	}
	lines := strings.Split(strings.TrimRight(b.String(), "\n"), "\n")
	var out []string
	blank := true // leading blanks trimmed
	for _, ln := range lines {
		if strings.Trim(strings.TrimSpace(stripANSI(ln)), "│ ") == "" {
			if blank {
				continue
			}
			blank = true
			out = append(out, "")
			continue
		}
		blank = false
		out = append(out, wrapVisibleHard(ln, width)...)
	}
	for len(out) > 0 && out[len(out)-1] == "" {
		out = out[:len(out)-1]
	}
	return strings.Join(out, "\n")
}

// --- Lane B (19 Dec 2026): one markdown component everywhere ---
//
// Before this lane Glamour reached only the shell inspector,
// the finding detail and the help overlay; the hunter/tool
// inspectors, brain, flow+plan, coverage/chain/accounting,
// every detail dialog, the live help dialog and the shell
// main rows rendered raw plain lines, so markdown read as
// missing on most of the TUI. The helpers below are the one
// component every surface now renders through:
//
//   - mdDoc builds a markdown document (headings, fields,
//     lists, fenced raw blocks) with hostile values escaped;
//   - PlainLinesMarkdown converts the existing plain detail
//     lines (key: value, section:, indented rows, [LABEL]
//     rows) into that document shape, so producers keep their
//     honest wording and only the rendering changes;
//   - MarkdownComponentLines (above) renders block markdown
//     for narrative panes; MarkdownDialogLines is its dialog
//     form; InlineMarkdownLine renders **bold** / `code` for
//     one-row clickable rows, where Glamour's block padding
//     and wrapping would break the 1-row click mapping and
//     the column alignment (visible width is preserved
//     exactly, markers stripped);
//   - ScrollWindowLines is the shared centre-pane scroll
//     window (finding/hunter/tool/brain/flow/log-markdown),
//     replacing per-surface truncation that silently cut
//     detail below the fold;
//   - LogLinesMarkdown is the log centre's markdown form;
//     the raw stream stays the default (M toggles), because
//     a log line is evidence text, not prose.
//
// Row/list surfaces (nav, phase/tool/hunter/finding rows,
// dashboard strips, chips, form fields) stay plain rows with
// inline markdown emphasis only: block markdown there would
// reflow rows and break hit regions, selection and columns.

// mdEscape escapes markdown metacharacters in a value that is
// data, not document structure (titles, URLs, tool output
// summaries, registry text). A hostile value can never inject
// a heading, list, link or emphasis into the rendered doc.
func mdEscape(s string) string {
	r := strings.NewReplacer(
		`\`, `\\`, "`", "\\`", "*", `\*`, "_", `\_`,
		"[", `\[`, "]", `\]`, "#", `\#`, "|", `\|`,
		"<", `\<`, ">", `\>`, "~", `\~`,
	)
	return r.Replace(s)
}

// mdCodeSpan renders s as an inline code span, widening the
// fence past any backtick run inside s.
func mdCodeSpan(s string) string {
	s = mdOneLine(s)
	fence := "`"
	for strings.Contains(s, fence) {
		fence += "`"
	}
	if strings.HasPrefix(s, "`") || strings.HasSuffix(s, "`") {
		return fence + " " + s + " " + fence
	}
	return fence + s + fence
}

// mdDoc builds one markdown document. Every value is escaped
// unless the caller passes already-markdown via raw/paraMD.
type mdDoc struct{ b strings.Builder }

func (d *mdDoc) blank() *mdDoc {
	s := d.b.String()
	if s != "" && !strings.HasSuffix(s, "\n\n") {
		if strings.HasSuffix(s, "\n") {
			d.b.WriteString("\n")
		} else {
			d.b.WriteString("\n\n")
		}
	}
	return d
}

func (d *mdDoc) h1(s string) *mdDoc {
	d.blank()
	d.b.WriteString("# " + mdEscape(mdOneLine(s)) + "\n")
	return d
}

func (d *mdDoc) h2(s string) *mdDoc {
	d.blank()
	d.b.WriteString("## " + mdEscape(mdOneLine(s)) + "\n")
	return d
}

// para is escaped prose (wraps as a paragraph).
func (d *mdDoc) para(s string) *mdDoc {
	if strings.TrimSpace(s) == "" {
		return d
	}
	d.blank()
	d.b.WriteString(mdEscape(strings.TrimSpace(s)) + "\n")
	return d
}

// paraMD is prose that is already markdown (internal text
// with **bold** / `code`); callers escape data inside it.
func (d *mdDoc) paraMD(s string) *mdDoc {
	if strings.TrimSpace(s) == "" {
		return d
	}
	d.blank()
	d.b.WriteString(strings.TrimSpace(s) + "\n")
	return d
}

// field is one "- **label:** value" list item; consecutive
// fields form one list (no blank between them).
func (d *mdDoc) field(label, value string) *mdDoc {
	if strings.TrimSpace(value) == "" {
		value = "—"
	}
	d.b.WriteString("- **" + mdEscape(mdOneLine(label)) + ":** " +
		mdEscape(mdOneLine(value)) + "\n")
	return d
}

// fieldMD is field with a markdown value (code spans etc).
func (d *mdDoc) fieldMD(label, valueMD string) *mdDoc {
	d.b.WriteString("- **" + mdEscape(mdOneLine(label)) + ":** " + valueMD + "\n")
	return d
}

// item is one escaped list item.
func (d *mdDoc) item(s string) *mdDoc {
	d.b.WriteString("- " + mdEscape(mdOneLine(s)) + "\n")
	return d
}

// itemMD is one list item that is already markdown.
func (d *mdDoc) itemMD(s string) *mdDoc {
	d.b.WriteString("- " + s + "\n")
	return d
}

// code is a fenced raw block (command argv, tool output tail,
// crash log): content is verbatim, the fence widens past any
// backtick run inside it so raw text cannot break out.
func (d *mdDoc) code(s string) *mdDoc {
	d.blank()
	fence := "```"
	for strings.Contains(s, fence) {
		fence += "`"
	}
	d.b.WriteString(fence + "\n" + strings.TrimRight(s, "\n") + "\n" + fence + "\n")
	return d
}

// quote is a blockquote note (candidate warning, esc hint).
func (d *mdDoc) quote(s string) *mdDoc {
	d.blank()
	d.b.WriteString("> " + mdEscape(mdOneLine(s)) + "\n")
	return d
}

func (d *mdDoc) String() string { return d.b.String() }

// PlainLinesMarkdown converts existing plain detail lines to
// a markdown document: "section:" / ALL-CAPS headers become
// headings, "key: value" becomes a bold-field list item,
// indented rows become list items, "[LABEL] rest" bolds the
// label, numbered rows stay numbered, everything else is a
// paragraph. Wording is preserved verbatim (escaped); only
// structure is added. The trailing "esc — back" hint becomes
// a quote so it reads as chrome, not content.
func PlainLinesMarkdown(lines []string) string {
	var d mdDoc
	for _, ln := range lines {
		trim := strings.TrimSpace(ln)
		if trim == "" {
			d.blank()
			continue
		}
		if trim == "esc — back" {
			d.quote(trim)
			continue
		}
		indented := strings.HasPrefix(ln, "  ") || strings.HasPrefix(ln, "\t")
		// Section header: short, ends with ':', no value.
		if !indented && strings.HasSuffix(trim, ":") && len([]rune(trim)) <= 48 &&
			!strings.Contains(trim, "·") && !strings.Contains(trim, "://") {
			d.h2(trim)
			continue
		}
		// ALL-CAPS banner line (FLOW — ..., HUNT FINISHED — ...).
		if !indented && isCapsBanner(trim) {
			d.h2(trim)
			continue
		}
		if strings.HasPrefix(trim, "✓ ") || strings.HasPrefix(trim, "○ ") ||
			strings.HasPrefix(trim, "● ") || strings.HasPrefix(trim, "✗ ") {
			d.item(trim)
			continue
		}
		if item, ok := mdListItem(trim); ok {
			d.b.WriteString(item + "\n")
			continue
		}
		if strings.HasPrefix(trim, "[") {
			d.b.WriteString("- " + mdFieldOrText(trim) + "\n")
			continue
		}
		if indented {
			d.b.WriteString("- " + mdFieldOrText(trim) + "\n")
			continue
		}
		if key, val, ok := splitField(trim); ok {
			d.field(key, val)
			continue
		}
		d.para(trim)
	}
	return d.String()
}

// isCapsBanner reports a banner line whose first word is
// ALL-CAPS (FLOW, PLAN, HUNT, MAIN...) and which carries a
// dash separator — a heading, not a sentence.
func isCapsBanner(s string) bool {
	head, _, ok := strings.Cut(s, " — ")
	if !ok || len([]rune(head)) > 32 {
		return false
	}
	letters := 0
	for _, r := range head {
		if r >= 'a' && r <= 'z' {
			return false
		}
		if r >= 'A' && r <= 'Z' {
			letters++
		}
	}
	return letters >= 3
}

// splitField splits "key: value" where key is a short label
// (no sentence punctuation, no URL scheme).
func splitField(s string) (string, string, bool) {
	i := strings.Index(s, ": ")
	if i <= 0 || i > 42 {
		return "", "", false
	}
	key := s[:i]
	if strings.ContainsAny(key, ".!?") || strings.Contains(key, "://") ||
		strings.HasPrefix(key, "http") {
		return "", "", false
	}
	return key, s[i+2:], true
}

// mdFieldOrText renders "key: value" with a bold key, a
// "[LABEL] rest" with a bold label, else escaped text.
func mdFieldOrText(s string) string {
	if strings.HasPrefix(s, "[") {
		if j := strings.Index(s, "] "); j > 0 && j <= 24 {
			return "**" + mdEscape(s[:j+1]) + "** " + mdFieldOrText(s[j+2:])
		}
	}
	if key, val, ok := splitField(s); ok {
		return "**" + mdEscape(key) + ":** " + mdEscape(val)
	}
	return mdEscape(s)
}

// mdListItem passes through an already-numbered/bulleted row
// (escaped), reporting whether s was one.
func mdListItem(s string) (string, bool) {
	// "1. text" / "12. text"
	i := 0
	for i < len(s) && s[i] >= '0' && s[i] <= '9' {
		i++
	}
	if i > 0 && i <= 3 && i+1 < len(s) && s[i] == '.' && s[i+1] == ' ' {
		return s[:i+1] + " " + mdFieldOrText(s[i+2:]), true
	}
	return "", false
}

// MarkdownDialogLines renders markdown for a DialogLayout
// body at the dialog's outer width. DialogLayout fits body
// lines to width-4 and prefixes two spaces, so the component
// pane is width-4 with no extra indent: text lands at the
// same left edge as every other dialog body, with the scale
// right gutter before the border.
func MarkdownDialogLines(md string, dialogWidth int) []string {
	return MarkdownComponentLines(md, dialogWidth-4, 0)
}

// PlainDialogLines is MarkdownDialogLines over plain detail
// lines (the info-dialog family).
func PlainDialogLines(lines []string, dialogWidth int) []string {
	return MarkdownDialogLines(PlainLinesMarkdown(lines), dialogWidth)
}

// InlineMarkdownLine renders **bold** and `code` spans in one
// row, preserving visible width exactly (markers stripped,
// no wrapping, no padding). Mono/NO_COLOR renders plain.
// Backslash-escaped markers (\*, \`) stay literal, so data
// escaped by mdEscape can never inject emphasis. Unmatched
// markers stay literal. This is the row form of the markdown
// component: nav/phase/tool/finding/shell rows keep their
// 1-row click mapping and column alignment.
func InlineMarkdownLine(s string) string {
	mono := os.Getenv("NO_COLOR") != "" || os.Getenv("TERM") == "dumb" ||
		activePalette().Name == "mono"
	var b strings.Builder
	i := 0
	for i < len(s) {
		if s[i] == '\\' && i+1 < len(s) && strings.ContainsRune(`\`+"`"+`*_[]#|<>~`, rune(s[i+1])) {
			b.WriteByte(s[i+1])
			i += 2
			continue
		}
		if strings.HasPrefix(s[i:], "**") {
			if end := strings.Index(s[i+2:], "**"); end >= 0 {
				inner := InlineMarkdownLine(s[i+2 : i+2+end])
				if mono {
					b.WriteString(inner)
				} else {
					b.WriteString(titleStyle.Render(inner))
				}
				i += 2 + end + 2
				continue
			}
		}
		if s[i] == '`' {
			if end := strings.Index(s[i+1:], "`"); end >= 0 {
				inner := s[i+1 : i+1+end]
				if mono {
					b.WriteString(inner)
				} else {
					b.WriteString(dimStyle.Render(inner))
				}
				i += 1 + end + 1
				continue
			}
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}

// RowMarkdownLine renders one plain row with markdown
// emphasis: a leading [LABEL] or "key:" is bolded, `code`
// spans already in the text render as code. The plain text
// is escaped first, so row data cannot inject emphasis.
// Visible width equals the plain row width.
func RowMarkdownLine(plain string) string {
	trim := strings.TrimLeft(plain, " ")
	indent := plain[:len(plain)-len(trim)]
	if trim == "" {
		return plain
	}
	// Preserve intentional `code` spans in internal row text:
	// split on backticks, escape the prose parts only.
	parts := strings.Split(trim, "`")
	for i := range parts {
		if i%2 == 0 {
			parts[i] = mdEscape(parts[i])
		}
	}
	md := strings.Join(parts, "`")
	if strings.HasPrefix(md, `\[`) {
		if j := strings.Index(md, `\] `); j > 0 && j <= 28 {
			md = "**" + md[:j+2] + "** " + md[j+3:]
			return indent + InlineMarkdownLine(md)
		}
	}
	if key, val, ok := splitField(trim); ok && !strings.Contains(key, "`") {
		md = "**" + mdEscape(key) + ":** " + mdEscape(val)
		return indent + InlineMarkdownLine(md)
	}
	return indent + InlineMarkdownLine(md)
}

// ScrollWindowLines windows lines to maxContent rows at
// offset (clamped), replacing the last row with the scroll
// hint when more sits below. It is the one centre-pane
// scroll behaviour; the returned offset is the clamped one
// the caller stores back.
func ScrollWindowLines(lines []string, maxContent, offset int) ([]string, int) {
	if maxContent <= 0 {
		return nil, 0
	}
	if len(lines) <= maxContent {
		return lines, 0
	}
	maxOff := len(lines) - maxContent
	if offset < 0 {
		offset = 0
	}
	if offset > maxOff {
		offset = maxOff
	}
	window := append([]string{}, lines[offset:offset+maxContent]...)
	if offset < maxOff && maxContent > 1 {
		window[maxContent-1] = strings.Repeat(" ", SpaceHeadingIndent-1) +
			"…more below — pgdn / wheel to scroll"
	}
	return window, offset
}

// LogLinesMarkdown is the log centre's markdown form: the
// raw lines as a list under a heading, escaped so event
// text (URLs, payload refs) can never inject structure.
// The raw stream remains the default; this is the M toggle.
func LogLinesMarkdown(lines []string, verbose string) string {
	var d mdDoc
	d.h2("log — markdown view (M for raw)")
	d.paraMD("Raw stream is the evidence form; this view only " +
		"re-renders the same lines. Verbose **" + mdEscape(verbose) + "**.")
	for _, ln := range lines {
		if strings.TrimSpace(ln) == "" {
			continue
		}
		d.item(strings.TrimSpace(ln))
	}
	return d.String()
}

// markdownIntroSplice replaces the first n plain intro lines
// of a dialog body with their markdown rendering at dialog
// width, returning the new body and the rendered intro
// length so click row offsets recompute from reality instead
// of a hardcoded constant (lane B form screens).
func markdownIntroSplice(body []string, n int, md string, dialogWidth int) ([]string, int) {
	if n > len(body) {
		n = len(body)
	}
	intro := MarkdownDialogLines(md, dialogWidth)
	out := append(append([]string{}, intro...), body[n:]...)
	return out, len(intro)
}

// boldTableHeader renders a padded table header row with
// markdown bold column labels; visible column widths are
// preserved exactly (padding rides inside the bold span).
type tableCol struct {
	Label string
	Width int
}

func boldTableHeader(cols ...tableCol) string {
	var b strings.Builder
	b.WriteString("  ")
	for _, c := range cols {
		if c.Width > 0 {
			b.WriteString("**" + padTo(c.Label, c.Width) + "**")
		} else {
			b.WriteString("**" + c.Label + "**")
		}
	}
	return InlineMarkdownLine(b.String())
}
