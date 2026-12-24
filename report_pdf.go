package main

// Wave5 report bundle: PDF rendering.
//
// Research (wave5-report-research.md) recommends maroto v2 behind
// a Renderer interface. That dependency cannot be fetched or
// licence-audited in this offline build (GOPROXY=off, go.mod has
// no maroto), so the justified fallback is a clean stdlib PDF
// writer behind the same interface. Swapping in maroto later only
// replaces stdlibPDFRenderer; the bundle model does not change.

import (
	"bytes"
	"fmt"
	"sort"
	"strings"
)

// reportRenderer renders one bundle document to PDF bytes.
type reportRenderer interface {
	Render(doc *pdfDoc) ([]byte, error)
}

type stdlibPDFRenderer struct{}

func (stdlibPDFRenderer) Render(doc *pdfDoc) ([]byte, error) { return doc.bytes() }

// pdfLine is one laid-out text line.
type pdfLine struct {
	text        string
	size        float64
	bold        bool
	mono        bool
	color       [3]float64
	indent      float64
	spaceBefore float64
	rule        bool   // horizontal rule instead of text
	pill        string // severity pill label drawn before text
}

type pdfDoc struct {
	title    string
	subtitle string
	runID    string
	lines    []pdfLine
}

var (
	pdfInk    = [3]float64{0.09, 0.13, 0.17}
	pdfMuted  = [3]float64{0.25, 0.31, 0.39}
	pdfAccent = [3]float64{0.04, 0.31, 0.61}
	pdfRule   = [3]float64{0.76, 0.81, 0.86}
)

func severityColor(sev string) [3]float64 {
	switch strings.ToLower(sev) {
	case "critical":
		return [3]float64{0.71, 0.14, 0.09}
	case "high":
		return [3]float64{0.76, 0.35, 0.04}
	case "medium":
		return [3]float64{0.60, 0.48, 0.00}
	case "low":
		return [3]float64{0.18, 0.40, 0.70}
	default:
		return [3]float64{0.36, 0.45, 0.53}
	}
}

func severityShape(sev string) string {
	switch strings.ToLower(sev) {
	case "critical":
		return "▲"
	case "high":
		return "◆"
	case "medium":
		return "●"
	case "low":
		return "■"
	default:
		return "ℹ"
	}
}

const pdfWrapCols = 108

func wrapText(s string, cols int) []string {
	s = strings.ReplaceAll(s, "\t", "  ")
	var out []string
	for _, para := range strings.Split(s, "\n") {
		if strings.TrimSpace(para) == "" {
			out = append(out, "")
			continue
		}
		words := strings.Fields(para)
		line := ""
		for _, w := range words {
			for len([]rune(w)) > cols {
				if line != "" {
					out = append(out, line)
					line = ""
				}
				r := []rune(w)
				out = append(out, string(r[:cols]))
				w = string(r[cols:])
			}
			if line == "" {
				line = w
			} else if len([]rune(line))+1+len([]rune(w)) <= cols {
				line += " " + w
			} else {
				out = append(out, line)
				line = w
			}
		}
		if line != "" {
			out = append(out, line)
		}
	}
	if len(out) == 0 {
		out = append(out, "")
	}
	return out
}

func (d *pdfDoc) h1(s string) {
	d.lines = append(d.lines, pdfLine{text: s, size: 17, bold: true, color: pdfInk, spaceBefore: 14})
	d.lines = append(d.lines, pdfLine{rule: true, size: 4})
}
func (d *pdfDoc) h2(s string) {
	d.lines = append(d.lines, pdfLine{text: s, size: 12.5, bold: true, color: pdfAccent, spaceBefore: 11})
}
func (d *pdfDoc) h3(s string) {
	d.lines = append(d.lines, pdfLine{text: s, size: 10.5, bold: true, color: pdfInk, spaceBefore: 8})
}
func (d *pdfDoc) para(s string) {
	for _, l := range wrapText(s, pdfWrapCols) {
		d.lines = append(d.lines, pdfLine{text: l, size: 9.5, color: pdfInk})
	}
}
func (d *pdfDoc) muted(s string) {
	for _, l := range wrapText(s, pdfWrapCols) {
		d.lines = append(d.lines, pdfLine{text: l, size: 8.5, color: pdfMuted})
	}
}
func (d *pdfDoc) bullet(s string) {
	ls := wrapText(s, pdfWrapCols-4)
	for i, l := range ls {
		prefix := "  - "
		if i > 0 {
			prefix = "    "
		}
		d.lines = append(d.lines, pdfLine{text: prefix + l, size: 9.5, color: pdfInk})
	}
}
func (d *pdfDoc) mono(s string) {
	for _, l := range strings.Split(strings.ReplaceAll(s, "\t", "  "), "\n") {
		for _, w := range wrapText(l, 118) {
			d.lines = append(d.lines, pdfLine{text: w, size: 7.8, mono: true, color: pdfInk})
		}
	}
}
func (d *pdfDoc) severityLine(sev, text string) {
	ls := wrapText(text, pdfWrapCols-16)
	for i, l := range ls {
		ln := pdfLine{text: l, size: 9.5, color: pdfInk, indent: 86}
		if i == 0 {
			ln.pill = sev
		}
		d.lines = append(d.lines, ln)
	}
}

// table renders a simple ruled table; colWidths are fractions.
func (d *pdfDoc) table(headers []string, rows [][]string, colWidths []float64) {
	if len(headers) == 0 {
		return
	}
	total := 0.0
	for _, w := range colWidths {
		total += w
	}
	if total == 0 {
		colWidths = make([]float64, len(headers))
		for i := range colWidths {
			colWidths[i] = 1
		}
		total = float64(len(headers))
	}
	cols := make([]int, len(headers))
	for i, w := range colWidths {
		cols[i] = int(w / total * float64(pdfWrapCols))
		if cols[i] < 6 {
			cols[i] = 6
		}
	}
	renderRow := func(cells []string, bold bool) {
		wrapped := make([][]string, len(headers))
		maxLines := 1
		for i := range headers {
			cell := ""
			if i < len(cells) {
				cell = cells[i]
			}
			wrapped[i] = wrapText(cell, cols[i]-1)
			if len(wrapped[i]) > maxLines {
				maxLines = len(wrapped[i])
			}
		}
		for li := 0; li < maxLines; li++ {
			var b strings.Builder
			for i := range headers {
				cell := ""
				if li < len(wrapped[i]) {
					cell = wrapped[i][li]
				}
				b.WriteString(cell)
				pad := cols[i] - len([]rune(cell))
				if pad < 1 {
					pad = 1
				}
				b.WriteString(strings.Repeat(" ", pad))
			}
			d.lines = append(d.lines, pdfLine{text: strings.TrimRight(b.String(), " "), size: 8.2, mono: true, bold: bold, color: pdfInk})
		}
	}
	renderRow(headers, true)
	d.lines = append(d.lines, pdfLine{rule: true, size: 3})
	for _, r := range rows {
		renderRow(r, false)
	}
	d.lines = append(d.lines, pdfLine{rule: true, size: 3})
}

func pdfEscape(s string) string {
	var b strings.Builder
	for _, r := range s {
		switch {
		case r == '\\':
			b.WriteString(`\\`)
		case r == '(':
			b.WriteString(`\(`)
		case r == ')':
			b.WriteString(`\)`)
		case r >= 32 && r < 127:
			b.WriteRune(r)
		case r == '—' || r == '–':
			b.WriteString("-")
		case r == '▲':
			b.WriteString("^")
		case r == '◆':
			b.WriteString("<>")
		case r == '●':
			b.WriteString("o")
		case r == '■':
			b.WriteString("#")
		case r == 'ℹ':
			b.WriteString("i")
		case r == '✓':
			b.WriteString("OK")
		case r == '→':
			b.WriteString("->")
		default:
			b.WriteString("?")
		}
	}
	return b.String()
}

// bytes lays out A4 pages with header/footer and page numbers.
func (d *pdfDoc) bytes() ([]byte, error) {
	const (
		pageW, pageH = 595.0, 842.0
		margin       = 46.0
		topY         = 788.0
		bottomY      = 58.0
	)
	type placed struct {
		ln pdfLine
		y  float64
	}
	var pages [][]placed
	var cur []placed
	y := topY
	// Cover block on page 1.
	cover := []pdfLine{
		{text: "SHIKARI", size: 11, bold: true, color: pdfAccent},
		{text: d.title, size: 22, bold: true, color: pdfInk, spaceBefore: 6},
	}
	for _, l := range wrapText(d.subtitle, 92) {
		cover = append(cover, pdfLine{text: l, size: 10.5, color: pdfMuted})
	}
	cover = append(cover, pdfLine{rule: true, size: 6, spaceBefore: 6})
	all := append(cover, d.lines...)
	for _, ln := range all {
		h := ln.size * 1.38
		if ln.rule {
			h = 8
		}
		y -= ln.spaceBefore
		if y-h < bottomY {
			pages = append(pages, cur)
			cur = nil
			y = topY
		}
		y -= h
		cur = append(cur, placed{ln: ln, y: y})
	}
	pages = append(pages, cur)
	if len(pages) == 0 {
		pages = [][]placed{{}}
	}

	// Object numbering: 1 catalog, 2 pages, 3-5 fonts, then per page
	// page obj + content obj.
	var buf bytes.Buffer
	offsets := map[int]int{}
	writeObj := func(num int, body string) {
		offsets[num] = buf.Len()
		fmt.Fprintf(&buf, "%d 0 obj\n%s\nendobj\n", num, body)
	}
	buf.WriteString("%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
	fontReg, fontBold, fontMono := 3, 4, 5
	pageObj := func(i int) int { return 6 + i*2 }
	contentObj := func(i int) int { return 7 + i*2 }
	kids := make([]string, len(pages))
	for i := range pages {
		kids[i] = fmt.Sprintf("%d 0 R", pageObj(i))
	}
	writeObj(1, "<< /Type /Catalog /Pages 2 0 R >>")
	writeObj(2, fmt.Sprintf("<< /Type /Pages /Kids [%s] /Count %d >>", strings.Join(kids, " "), len(pages)))
	writeObj(fontReg, "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>")
	writeObj(fontBold, "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>")
	writeObj(fontMono, "<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>")
	for i, page := range pages {
		var c strings.Builder
		// Header + footer.
		fmt.Fprintf(&c, "BT /F2 7.5 Tf %.3f %.3f %.3f rg %.1f %.1f Td (SHIKARI report bundle) Tj ET\n",
			pdfMuted[0], pdfMuted[1], pdfMuted[2], margin, pageH-30)
		hdr := d.runID
		if hdr != "" {
			fmt.Fprintf(&c, "BT /F1 7.5 Tf %.3f %.3f %.3f rg %.1f %.1f Td (%s) Tj ET\n",
				pdfMuted[0], pdfMuted[1], pdfMuted[2], pageW-margin-float64(len(hdr))*4.2, pageH-30, pdfEscape(hdr))
		}
		fmt.Fprintf(&c, "%.3f %.3f %.3f RG 0.6 w %.1f %.1f m %.1f %.1f l S\n",
			pdfRule[0], pdfRule[1], pdfRule[2], margin, pageH-36, pageW-margin, pageH-36)
		foot := fmt.Sprintf("Page %d of %d  |  Authorised scope only  |  Verify hashes in manifest.json / SHA256SUMS", i+1, len(pages))
		fmt.Fprintf(&c, "BT /F1 7.5 Tf %.3f %.3f %.3f rg %.1f %.1f Td (%s) Tj ET\n",
			pdfMuted[0], pdfMuted[1], pdfMuted[2], margin, 34.0, pdfEscape(foot))
		for _, p := range page {
			ln := p.ln
			if ln.rule {
				fmt.Fprintf(&c, "%.3f %.3f %.3f RG 0.6 w %.1f %.1f m %.1f %.1f l S\n",
					pdfRule[0], pdfRule[1], pdfRule[2], margin, p.y+6, pageW-margin, p.y+6)
				continue
			}
			if ln.pill != "" {
				col := severityColor(ln.pill)
				fmt.Fprintf(&c, "%.3f %.3f %.3f rg %.1f %.1f 78 13 re f\n", col[0], col[1], col[2], margin, p.y-2)
				label := strings.ToUpper(ln.pill)
				fmt.Fprintf(&c, "BT /F2 7.5 Tf 1 1 1 rg %.1f %.1f Td (%s) Tj ET\n", margin+5, p.y+1.5, pdfEscape(label))
			}
			if ln.text == "" {
				continue
			}
			font := "F1"
			if ln.mono {
				font = "F3"
			} else if ln.bold {
				font = "F2"
			}
			fmt.Fprintf(&c, "BT /%s %.1f Tf %.3f %.3f %.3f rg %.1f %.1f Td (%s) Tj ET\n",
				font, ln.size, ln.color[0], ln.color[1], ln.color[2], margin+ln.indent, p.y, pdfEscape(ln.text))
		}
		content := c.String()
		writeObj(pageObj(i), fmt.Sprintf("<< /Type /Page /Parent 2 0 R /MediaBox [0 0 %.0f %.0f] /Resources << /Font << /F1 %d 0 R /F2 %d 0 R /F3 %d 0 R >> >> /Contents %d 0 R >>",
			pageW, pageH, fontReg, fontBold, fontMono, contentObj(i)))
		writeObj(contentObj(i), fmt.Sprintf("<< /Length %d >>\nstream\n%s\nendstream", len(content), content))
	}
	xrefPos := buf.Len()
	maxObj := contentObj(len(pages)-1) + 1
	fmt.Fprintf(&buf, "xref\n0 %d\n0000000000 65535 f \n", maxObj)
	nums := make([]int, 0, len(offsets))
	for n := range offsets {
		nums = append(nums, n)
	}
	sort.Ints(nums)
	for n := 1; n < maxObj; n++ {
		fmt.Fprintf(&buf, "%010d 00000 n \n", offsets[n])
	}
	fmt.Fprintf(&buf, "trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n", maxObj, xrefPos)
	return buf.Bytes(), nil
}

// text joins every laid-out line (parity assertions read the
// exact strings the PDF renderer prints).
func (d *pdfDoc) text() string {
	var parts []string
	parts = append(parts, d.title, d.subtitle)
	for _, l := range d.lines {
		if l.text != "" {
			parts = append(parts, l.text)
		}
	}
	return strings.Join(parts, " ")
}
