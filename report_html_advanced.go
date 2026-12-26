package main

// Advanced HTML report (19 Dec 2026, lane A): index.html is the
// full-data book, not a count shell. Every registry tool (253)
// and hunter (121) row, every confirmed/candidate/needs-review/
// rejected row, every inventoried endpoint (server-rendered up
// to a named cap, shard search beyond it), phase/checkpoint
// records and exchange stats render with drill-down detail:
// argv, exit, duration, output excerpt + full-artifact link,
// parsed/assets/findings counts, proof, signals, request and
// response. Tabs + search + status/severity filters + sort +
// expand/collapse are progressive enhancement over <details>
// rows, so the book is fully readable with JS disabled and
// file:// safe (no fetch, no external refs). Lane C (19 Dec):
// verbose-logs tab (full log lines in data shards, raw/markdown
// field inspector), global nav search + keyboard tab jumps,
// cross-tab jump buttons + copy deep-links on every inspector
// (finding/tool/hunter/endpoint/phase), markdown on every
// narrative surface, root-cause group filter buttons. Counts reconcile
// against the journal in one table; a count that cannot be
// derived from the same records is labelled with its source
// instead of being silently mixed in.

import (
	"fmt"
	"html"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"shikari/core"
)

// ---------- safe markdown subset ----------
// Escape first, then transform. Target/AI text can never inject
// markup: the only tags emitted are generated here, links are
// rendered as code text (never hrefs built from target data).

var (
	mdCodeRe   = regexp.MustCompile("`([^`]+)`")
	mdBoldRe   = regexp.MustCompile(`\*\*([^*]+)\*\*`)
	mdItalicRe = regexp.MustCompile(`(^|[^*])\*([^*\n]+)\*`)
	mdLinkRe   = regexp.MustCompile(`\[([^\]]+)\]\(([^)\s]+)\)`)
	mdHeadRe   = regexp.MustCompile(`^(#{1,6})\s+(.*)$`)
	mdULRe     = regexp.MustCompile(`^\s*[-*+]\s+(.*)$`)
	mdOLRe     = regexp.MustCompile(`^\s*\d+[.)]\s+(.*)$`)
)

func mdInline(s string) string {
	s = html.EscapeString(s)
	// Code spans first, protected from bold/italic/link passes.
	var codes []string
	s = mdCodeRe.ReplaceAllStringFunc(s, func(m string) string {
		inner := mdCodeRe.FindStringSubmatch(m)[1]
		codes = append(codes, "<code>"+inner+"</code>")
		return fmt.Sprintf("\x00%d\x00", len(codes)-1)
	})
	s = mdLinkRe.ReplaceAllString(s, "$1 (<code>$2</code>)")
	s = mdBoldRe.ReplaceAllString(s, "<strong>$1</strong>")
	s = mdItalicRe.ReplaceAllString(s, "$1<em>$2</em>")
	for i, c := range codes {
		s = strings.ReplaceAll(s, fmt.Sprintf("\x00%d\x00", i), c)
	}
	return s
}

// mdHTML renders headings, paragraphs, lists, tables, fenced
// code, blockquotes and rules. Plain proof text (no markdown)
// renders as paragraphs with line breaks preserved.
func mdHTML(s string) string {
	s = redactBookText(strings.TrimSpace(s))
	if s == "" {
		return "<p class=\"muted\">(empty -- no text recorded)</p>"
	}
	lines := strings.Split(s, "\n")
	var b strings.Builder
	inCode, inUL, inOL, inQuote := false, false, false, false
	closeLists := func() {
		if inUL {
			b.WriteString("</ul>")
			inUL = false
		}
		if inOL {
			b.WriteString("</ol>")
			inOL = false
		}
		if inQuote {
			b.WriteString("</blockquote>")
			inQuote = false
		}
	}
	for i := 0; i < len(lines); i++ {
		line := strings.TrimRight(lines[i], " \t\r")
		trim := strings.TrimSpace(line)
		if strings.HasPrefix(trim, "```") {
			closeLists()
			if inCode {
				b.WriteString("</pre>")
				inCode = false
			} else {
				b.WriteString("<pre>")
				inCode = true
			}
			continue
		}
		if inCode {
			b.WriteString(html.EscapeString(line) + "\n")
			continue
		}
		if trim == "" {
			closeLists()
			continue
		}
		if trim == "---" || trim == "***" || trim == "___" {
			closeLists()
			b.WriteString("<hr>")
			continue
		}
		if m := mdHeadRe.FindStringSubmatch(trim); m != nil {
			closeLists()
			lvl := len(m[1]) + 2 // page h1/h2 already used
			if lvl > 6 {
				lvl = 6
			}
			fmt.Fprintf(&b, "<h%d>%s</h%d>", lvl, mdInline(m[2]), lvl)
			continue
		}
		// Table: header row + separator row of dashes.
		if strings.HasPrefix(trim, "|") && i+1 < len(lines) &&
			regexp.MustCompile(`^\|?[\s:|-]+\|?$`).MatchString(strings.TrimSpace(lines[i+1])) &&
			strings.Contains(lines[i+1], "-") {
			closeLists()
			cells := func(row string) []string {
				row = strings.Trim(strings.TrimSpace(row), "|")
				parts := strings.Split(row, "|")
				for j := range parts {
					parts[j] = mdInline(strings.TrimSpace(parts[j]))
				}
				return parts
			}
			b.WriteString("<div class=\"tw\"><table><thead><tr>")
			for _, c := range cells(trim) {
				b.WriteString("<th>" + c + "</th>")
			}
			b.WriteString("</tr></thead><tbody>")
			i += 2
			for ; i < len(lines) && strings.HasPrefix(strings.TrimSpace(lines[i]), "|"); i++ {
				b.WriteString("<tr>")
				for _, c := range cells(lines[i]) {
					b.WriteString("<td>" + c + "</td>")
				}
				b.WriteString("</tr>")
			}
			i--
			b.WriteString("</tbody></table></div>")
			continue
		}
		if m := mdULRe.FindStringSubmatch(line); m != nil {
			if inOL || inQuote {
				closeLists()
			}
			if !inUL {
				b.WriteString("<ul>")
				inUL = true
			}
			b.WriteString("<li>" + mdInline(m[1]) + "</li>")
			continue
		}
		if m := mdOLRe.FindStringSubmatch(line); m != nil {
			if inUL || inQuote {
				closeLists()
			}
			if !inOL {
				b.WriteString("<ol>")
				inOL = true
			}
			b.WriteString("<li>" + mdInline(m[1]) + "</li>")
			continue
		}
		if strings.HasPrefix(trim, "> ") || trim == ">" {
			if inUL || inOL {
				closeLists()
			}
			if !inQuote {
				b.WriteString("<blockquote>")
				inQuote = true
			}
			b.WriteString("<p>" + mdInline(strings.TrimSpace(strings.TrimPrefix(trim, ">"))) + "</p>")
			continue
		}
		closeLists()
		// Paragraph: join following plain lines.
		para := []string{trim}
		for i+1 < len(lines) {
			nx := strings.TrimSpace(lines[i+1])
			if nx == "" || mdHeadRe.MatchString(nx) || mdULRe.MatchString(lines[i+1]) ||
				mdOLRe.MatchString(lines[i+1]) || strings.HasPrefix(nx, "```") ||
				strings.HasPrefix(nx, "|") || strings.HasPrefix(nx, ">") {
				break
			}
			i++
			para = append(para, nx)
		}
		b.WriteString("<p>" + mdInline(strings.Join(para, " ")) + "</p>")
	}
	closeLists()
	if inCode {
		b.WriteString("</pre>")
	}
	return b.String()
}

// ---------- shared helpers ----------

func normKey(s string) string {
	s = strings.ToLower(strings.TrimSpace(s))
	if i := strings.LastIndexAny(s, `/\`); i >= 0 {
		s = s[i+1:]
	}
	s = strings.TrimSuffix(s, ".exe")
	s = strings.ReplaceAll(s, "-", "_")
	s = strings.TrimPrefix(s, "tools_")
	return s
}

func capText(s string, n int) (string, bool) {
	if len(s) <= n {
		return s, false
	}
	return s[:n], true
}

func fmtMS(ms int64) string {
	if ms <= 0 {
		return "0 ms"
	}
	if ms < 1000 {
		return fmt.Sprintf("%d ms", ms)
	}
	return fmt.Sprintf("%.1f s (%d ms)", float64(ms)/1000, ms)
}

func fmtBytes(n int64) string {
	switch {
	case n >= 1<<20:
		return fmt.Sprintf("%.1f MiB (%d B)", float64(n)/(1<<20), n)
	case n >= 1<<10:
		return fmt.Sprintf("%.1f KiB (%d B)", float64(n)/(1<<10), n)
	default:
		return fmt.Sprintf("%d B", n)
	}
}

func pill(status string) string {
	return fmt.Sprintf("<span class=\"pill st-%s\">%s</span>", esc(slugify(status)), esc(status))
}

func sevPill(sev string) string {
	return fmt.Sprintf("<span class=\"pill sev-%s\">%s</span>", esc(slugify(sev)), esc(sev))
}

// kvTable renders a definition table; empty values are shown as
// "not recorded" so absence is visible, never a blank cell.
func kvTable(rows [][2]string) string {
	var b strings.Builder
	b.WriteString("<div class=\"tw\"><table class=\"kv\">")
	for _, r := range rows {
		v := r[1]
		if strings.TrimSpace(v) == "" {
			v = "not recorded"
		}
		fmt.Fprintf(&b, "<tr><th>%s</th><td>%s</td></tr>", esc(r[0]), v)
	}
	b.WriteString("</table></div>")
	return b.String()
}

func codeBlock(s string, capN int, fullNote string) string {
	if strings.TrimSpace(s) == "" {
		return "<p class=\"muted\">No output text recorded. " + esc(fullNote) + "</p>"
	}
	ex, truncated := capText(s, capN)
	var b strings.Builder
	fmt.Fprintf(&b, "<pre>%s</pre>", esc(ex))
	if truncated {
		fmt.Fprintf(&b, "<p class=\"muted\">Excerpt: first %d of %d bytes shown. %s</p>", capN, len(s), esc(fullNote))
	}
	return b.String()
}

type advCtx struct {
	m              *bundleModel
	d              *bookData
	toolRunByID    map[string]*core.ToolRun
	toolRunsByKey  map[string][]*core.ToolRun
	journalByKey   map[string][]journalRecord
	findingsByMod  map[string][]bundleFinding // all partitions
	scoreByMod     map[string]*hunterScore
	registryByKey  map[string]*registryRow
	exchByLabel    map[string][]*core.Exchange
	exchByURL      map[string][]*core.Exchange
	chapterOfTool  map[string]string // norm tool -> chapter relpath
	chapterOfScore map[string]string
}

func newAdvCtx(m *bundleModel, d *bookData) *advCtx {
	c := &advCtx{m: m, d: d,
		toolRunByID: map[string]*core.ToolRun{}, toolRunsByKey: map[string][]*core.ToolRun{},
		journalByKey: map[string][]journalRecord{}, findingsByMod: map[string][]bundleFinding{},
		scoreByMod: map[string]*hunterScore{}, registryByKey: map[string]*registryRow{},
		exchByLabel: map[string][]*core.Exchange{}, exchByURL: map[string][]*core.Exchange{},
		chapterOfTool: map[string]string{}, chapterOfScore: map[string]string{}}
	for i := range d.ToolRuns {
		tr := &d.ToolRuns[i]
		c.toolRunByID[tr.ID] = tr
		for _, k := range []string{normKey(tr.Tool), normKey(tr.Module)} {
			if k != "" {
				c.toolRunsByKey[k] = append(c.toolRunsByKey[k], tr)
			}
		}
	}
	if m.Journal != nil {
		for _, r := range m.Journal.Records {
			seen := map[string]bool{}
			for _, k := range []string{normKey(r.Name), normKey(r.Module)} {
				if k != "" && !seen[k] {
					seen[k] = true
					c.journalByKey[k] = append(c.journalByKey[k], r)
				}
			}
		}
	}
	for _, rows := range [][]bundleFinding{m.Findings, m.Candidates, m.NeedsReview, m.Rejected} {
		for _, f := range rows {
			c.findingsByMod[normKey(f.Module)] = append(c.findingsByMod[normKey(f.Module)], f)
		}
	}
	for i := range m.Scorecard {
		c.scoreByMod[normKey(m.Scorecard[i].Module)] = &m.Scorecard[i]
	}
	for i := range m.Registry {
		r := &m.Registry[i]
		for _, k := range []string{normKey(r.ID), normKey(r.Module), normKey(r.Name)} {
			if k != "" {
				if _, ok := c.registryByKey[k]; !ok {
					c.registryByKey[k] = r
				}
			}
		}
	}
	for i := range d.Exchanges {
		ex := &d.Exchanges[i]
		lab := ex.Label
		if lab == "" {
			lab = ex.Module
		}
		if lab != "" {
			c.exchByLabel[normKey(lab)] = append(c.exchByLabel[normKey(lab)], ex)
		}
		c.exchByURL[ex.URL] = append(c.exchByURL[ex.URL], ex)
	}
	return c
}

func (c *advCtx) journalFor(keys ...string) []journalRecord {
	seen := map[string]bool{}
	var out []journalRecord
	for _, k := range keys {
		for _, r := range c.journalByKey[normKey(k)] {
			id := r.ID + "|" + r.Kind + "|" + r.Name + "|" + r.TS
			if !seen[id] {
				seen[id] = true
				out = append(out, r)
			}
		}
	}
	return out
}

func (c *advCtx) toolRunsFor(keys ...string) []*core.ToolRun {
	seen := map[string]bool{}
	var out []*core.ToolRun
	for _, k := range keys {
		for _, tr := range c.toolRunsByKey[normKey(k)] {
			if !seen[tr.ID] {
				seen[tr.ID] = true
				out = append(out, tr)
			}
		}
	}
	return out
}

func (c *advCtx) findingsFor(keys ...string) []bundleFinding {
	seen := map[string]bool{}
	var out []bundleFinding
	for _, k := range keys {
		for _, f := range c.findingsByMod[normKey(k)] {
			id := f.Status + "|" + f.ID + "|" + f.Fingerprint
			if !seen[id] {
				seen[id] = true
				out = append(out, f)
			}
		}
	}
	return out
}

func (c *advCtx) exchangesFor(keys ...string) []*core.Exchange {
	seen := map[string]bool{}
	var out []*core.Exchange
	for _, k := range keys {
		for _, ex := range c.exchByLabel[normKey(k)] {
			if !seen[ex.ID] {
				seen[ex.ID] = true
				out = append(out, ex)
			}
		}
	}
	return out
}

// artifactText returns full-output text for a journal record
// from the bundle artifact files, when present.
func (c *advCtx) artifactText(r journalRecord) (string, string) {
	if c.m.Journal == nil {
		return "", ""
	}
	if r.Artifact != "" {
		if data, ok := c.m.Journal.ArtifactFiles[r.Artifact]; ok {
			return string(data), r.Artifact
		}
	}
	for _, cand := range []string{
		"journal/artifacts/" + r.ID + ".stdout.txt",
		"journal/artifacts/" + normKey(r.Name) + ".out",
	} {
		if data, ok := c.m.Journal.ArtifactFiles[cand]; ok {
			return string(data), cand
		}
	}
	return "", r.Artifact
}

func sortedStatusCounts[T any](rows []T, status func(T) string) [][2]string {
	counts := map[string]int{}
	for _, r := range rows {
		counts[status(r)]++
	}
	keys := make([]string, 0, len(counts))
	for k := range counts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := make([][2]string, 0, len(keys))
	for _, k := range keys {
		out = append(out, [2]string{k, strconv.Itoa(counts[k])})
	}
	return out
}

func statusOptions[T any](rows []T, status func(T) string) []string {
	seen := map[string]bool{}
	var out []string
	for _, r := range rows {
		if s := status(r); s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	sort.Strings(out)
	return out
}

// advControls is the per-tab search/filter/sort/expand bar.
func advControls(statuses []string, sev bool) string {
	var b strings.Builder
	b.WriteString("<div class=\"controls\" role=\"search\">")
	b.WriteString("<input type=\"search\" data-f-search placeholder=\"Search this tab (name, URL, reason, proof...)\" aria-label=\"Search this tab\">")
	if len(statuses) > 0 {
		b.WriteString("<label>Status <select data-f-status><option value=\"\">all</option>")
		for _, s := range statuses {
			fmt.Fprintf(&b, "<option value=\"%s\">%s</option>", esc(s), esc(s))
		}
		b.WriteString("</select></label>")
	}
	if sev {
		b.WriteString("<label>Severity <select data-f-sev><option value=\"\">all</option>")
		for _, s := range []string{"Critical", "High", "Medium", "Low", "Info", "Informational"} {
			fmt.Fprintf(&b, "<option value=\"%s\">%s</option>", s, s)
		}
		b.WriteString("</select></label>")
	}
	b.WriteString("<label>Sort <select data-f-sort>" +
		"<option value=\"default\">report order</option><option value=\"name\">name A-Z</option>" +
		"<option value=\"sevrank\">severity</option><option value=\"status\">status</option>" +
		"<option value=\"bytes\">output bytes (big first)</option><option value=\"ms\">duration (long first)</option>" +
		"<option value=\"runs\">runs (most first)</option><option value=\"count\">count (most first)</option></select></label>")
	b.WriteString("<button type=\"button\" data-expand>Expand all shown</button><button type=\"button\" data-collapse>Collapse</button><button type=\"button\" data-clear>Clear filters</button>")
	b.WriteString("<span class=\"muted\" data-shown aria-live=\"polite\"></span></div>")
	return b.String()
}

// advRow wraps one drill-down row. search is plain text matched
// by the tab search box; attrs carry sort/filter keys.
func advRow(search, status, sev, name string, bytesN, ms int64, runs, count int, head, detail string) string {
	if len(search) > 900 {
		search = search[:900]
	}
	return fmt.Sprintf("<details class=\"row\" data-search=\"%s\" data-status=\"%s\" data-sev=\"%s\" data-name=\"%s\" data-bytes=\"%d\" data-ms=\"%d\" data-runs=\"%d\" data-count=\"%d\" data-sevrank=\"%d\"><summary>%s</summary><div class=\"detail\">%s</div></details>",
		esc(strings.ToLower(search)), esc(status), esc(sev), esc(strings.ToLower(name)),
		bytesN, ms, runs, count, sevRank(sev), head, detail)
}

// ---------- cross-tab navigation (lane C) ----------

type jumpBtn struct{ tab, q, label string }

// partitionTab maps a finding status to its index tab id.
func partitionTab(status string) string {
	switch status {
	case "candidate":
		return "candidates"
	case "needs-review":
		return "needs-review"
	case "rejected":
		return "rejected"
	default:
		return "confirmed"
	}
}

// jumpBar renders deep-drill buttons to the related tab with the
// search pre-filled. On the index (prefix "") these are JS tab
// jumps; in a chapter they are plain deep links back to the
// index, so navigation works with JS off too.
func jumpBar(prefix string, btns []jumpBtn) string {
	var b strings.Builder
	b.WriteString("<p class=\"jumpbar\"><strong>Deep drill:</strong> ")
	for _, j := range btns {
		if j.q == "" {
			continue
		}
		if prefix == "" {
			fmt.Fprintf(&b, "<button type=\"button\" data-goto-tab=\"%s\" data-goto-q=\"%s\">%s</button> ",
				esc(j.tab), esc(j.q), esc(j.label))
		} else {
			fmt.Fprintf(&b, "<a href=\"%sindex.html#tab=%s&amp;q=%s\">%s</a> ",
				prefix, esc(j.tab), url.QueryEscape(j.q), esc(j.label))
		}
	}
	b.WriteString("</p>")
	return b.String()
}

// copyLinkBtn copies a #tab=&q= deep link to this row (index
// only; chapters already have a URL of their own).
func copyLinkBtn(prefix, tab, q string) string {
	if prefix != "" || q == "" {
		return ""
	}
	return fmt.Sprintf("<p><button type=\"button\" data-copy-link=\"tab=%s&amp;q=%s\">Copy deep link to this row</button></p>",
		esc(tab), url.QueryEscape(q))
}

// mdToggleBlock renders raw evidence text with a markdown-view
// toggle: raw stays the evidence of record, the rendered form
// is the same text through the safe mdHTML subset.
func mdToggleBlock(s string, capN int, fullNote string) string {
	if strings.TrimSpace(s) == "" {
		return codeBlock(s, capN, fullNote)
	}
	ex, _ := capText(s, capN)
	return "<div class=\"mdwrap\"><p><button type=\"button\" data-md-toggle>Markdown view</button></p>" +
		"<div data-md-raw>" + codeBlock(s, capN, fullNote) + "</div>" +
		"<div data-md-rendered hidden>" + mdHTML(ex) + "</div></div>"
}

// ---------- exchange / finding detail ----------

// exchangeDetail renders one captured request/response pair.
// prefix is "" from index.html, "../" from chapters/.
func exchangeDetail(ex *core.Exchange, prefix string) string {
	return exchangeDetailCap(ex, prefix, 4000)
}

func exchangeDetailCap(ex *core.Exchange, prefix string, bodyCap int) string {
	var b strings.Builder
	head := fmt.Sprintf("<strong>%s</strong> <code>%s</code> -&gt; <strong>%d</strong> <span class=\"muted\">%s | %s | %s</span>",
		esc(ex.Method), esc(ex.URL), ex.Status, esc(ex.ID), esc(ex.TS), fmtMS(ex.DurationMS))
	detail := kvTable([][2]string{
		{"label / module", esc(firstNonEmpty(ex.Label, ex.Module))},
		{"final URL", "<code>" + esc(ex.FinalURL) + "</code>"},
		{"principal / pair", esc(strings.TrimSpace(ex.PrincipalID + " " + ex.PairID + " " + ex.PairRole))},
		{"verdict", esc(ex.Verdict)},
		{"retained evidence", strconv.FormatBool(ex.Retained)},
		{"body bytes / truncated", fmt.Sprintf("%d / %v", ex.BodyBytes, ex.Truncated)},
		{"error", esc(ex.Error)},
	})
	hdrTable := func(title string, h map[string]string) string {
		if len(h) == 0 {
			return "<h5>" + title + "</h5><p class=\"muted\">No headers recorded.</p>"
		}
		var hb strings.Builder
		hb.WriteString("<h5>" + title + "</h5><div class=\"tw\"><table class=\"kv\">")
		for _, k := range sortedKeys(h) {
			fmt.Fprintf(&hb, "<tr><th>%s</th><td><code>%s</code></td></tr>", esc(k), esc(h[k]))
		}
		hb.WriteString("</table></div>")
		return hb.String()
	}
	detail += hdrTable("Request headers (redacted)", ex.ReqHeaders)
	detail += "<h5>Request body</h5>" + codeBlock(ex.ReqBody, bodyCap, "Full retained pair in evidence/ when retained; every exchange is in journal/exchanges.jsonl.")
	detail += hdrTable("Response headers (redacted)", ex.RespHeaders)
	detail += "<h5>Response body excerpt</h5>" + codeBlock(ex.RespBody, bodyCap, "Full retained pair in evidence/ when retained; every exchange is in journal/exchanges.jsonl.")
	if ex.Retained {
		detail += fmt.Sprintf("<p>Evidence files: <a href=\"%sevidence/%s.req.txt\">%s.req.txt</a> <a href=\"%sevidence/%s.resp.txt\">%s.resp.txt</a></p>",
			prefix, esc(ex.ID), esc(ex.ID), prefix, esc(ex.ID), esc(ex.ID))
	}
	b.WriteString(advRow(ex.ID+" "+ex.Method+" "+ex.URL+" "+strconv.Itoa(ex.Status)+" "+ex.Label,
		strconv.Itoa(ex.Status), "", ex.URL, int64(ex.BodyBytes), ex.DurationMS, 0, 0, head, detail))
	return b.String()
}

func exchangeSamples(c *advCtx, exs []*core.Exchange, prefix string, capN int, emptyNote string) string {
	return exchangeSamplesCap(c, exs, prefix, capN, 1200, emptyNote)
}

func exchangeSamplesCap(c *advCtx, exs []*core.Exchange, prefix string, capN, bodyCap int, emptyNote string) string {
	if len(exs) == 0 {
		return "<p class=\"muted\">" + esc(emptyNote) + "</p>"
	}
	var b strings.Builder
	fmt.Fprintf(&b, "<p>%d captured exchange(s) labelled for this row; showing %d. All of them: Exchanges tab / journal/exchanges.jsonl.</p>",
		len(exs), minInt(capN, len(exs)))
	for i, ex := range exs {
		if i >= capN {
			break
		}
		b.WriteString(exchangeDetailCap(ex, prefix, bodyCap))
	}
	return b.String()
}

// findingDetail is the full drill-down for one partition row.
func (c *advCtx) findingDetail(f bundleFinding, prefix string) string {
	var b strings.Builder
	b.WriteString(kvTable([][2]string{
		{"status", pill(f.Status)},
		{"severity / confidence", sevPill(f.Severity) + " " + esc(f.Confidence)},
		{"module", "<code>" + esc(f.Module) + "</code>"},
		{"location", "<code>" + esc(f.URL) + "</code>"},
		{"CWE / OWASP", esc(strings.TrimSpace(f.CWE + " " + f.OWASP))},
		{"fingerprint (module+CWE+URL+param+title)", "<code>" + esc(f.Fingerprint) + "</code>"},
		{"param / sink context", esc(strings.TrimSpace(f.Param + " " + f.Context))},
		{"confirmation rung", esc(f.Rung)},
		{"benign control", esc(f.Control)},
		{"strategy", esc(strings.TrimSpace(f.StrategyTool + " " + strings.Join(f.StrategyVariants, ", ")))},
	}))
	b.WriteString("<h4>Signals</h4>")
	if len(f.Signals) == 0 {
		b.WriteString("<p class=\"muted\">No structured signal refs recorded on this candidate row (older capture); the proof text below is the evidence of record. A confirmed row still needed validation -- signals here would name the independent checks that fired.</p>")
	} else {
		b.WriteString("<ul>")
		for _, s := range f.Signals {
			b.WriteString("<li><code>" + esc(s) + "</code></li>")
		}
		b.WriteString("</ul>")
	}
	if f.Reason != "" {
		b.WriteString("<h4>Verdict reason</h4>" + mdHTML(f.Reason))
	}
	b.WriteString("<h4>Proof (redacted, markdown rendered)</h4>")
	if strings.TrimSpace(f.Proof) == "" {
		b.WriteString("<p class=\"muted\">No proof text recorded on this row -- treat as unproven until validate re-probes it.</p>")
	} else {
		ex, truncated := capText(f.Proof, 6000)
		b.WriteString(mdHTML(ex))
		if truncated {
			fmt.Fprintf(&b, "<p class=\"muted\">Proof excerpt: first 6000 of %d bytes; full text in findings.json.</p>", len(f.Proof))
		}
	}
	// Matching captured exchanges at the same URL.
	matches := c.exchByURL[f.URL]
	b.WriteString("<h4>Captured request/response at this URL</h4>")
	b.WriteString(exchangeSamplesCap(c, matches, prefix, 5, 4000,
		"No captured exchange with this exact URL (subprocess-tool finding, URL variant, or capture gap) -- proof above + journal/exchanges.jsonl search by path are the evidence route."))
	b.WriteString("<h4>Remediation / next step</h4>" + mdHTML(remediationFor(f)))
	b.WriteString(jumpBar(prefix, []jumpBtn{
		{"endpoints", f.URL, "Endpoint inspector"},
		{"exchanges", f.URL, "Exchanges at this URL"},
		{"tools", f.Module, "Tool inspector"},
		{"hunters", f.Module, "Hunter inspector"},
		{"logs", f.Module, "Verbose logs"},
		{"phases", f.Module, "Phases & coverage"},
	}))
	b.WriteString(copyLinkBtn(prefix, partitionTab(f.Status), f.ID))
	switch f.Status {
	case "candidate":
		b.WriteString("<p><strong>Not a finding.</strong> Run <code>shikari validate</code>; file nothing from this row alone.</p>")
	case "needs-review":
		b.WriteString("<p><strong>Parked by validation.</strong> The verdict reason above names the missing signal/control; re-probe that exact gap.</p>")
	case "rejected":
		b.WriteString("<p><strong>Rejected by validation.</strong> Kept so the filter itself can be audited; do not file.</p>")
	case "confirmed":
		b.WriteString("<p>Re-run <code>shikari validate</code> to re-confirm before filing through the program channel.</p>")
	}
	return b.String()
}

func (c *advCtx) findingRow(f bundleFinding, prefix string, anchor bool) string {
	head := fmt.Sprintf("%s %s <strong>%s</strong> <span class=\"muted\">%s | %s | %s</span><br><code>%s</code>",
		sevPill(f.Severity), pill(f.Status), esc(f.Title), esc(f.ID), esc(f.Module), esc(f.Confidence), esc(f.URL))
	row := advRow(f.ID+" "+f.Title+" "+f.Module+" "+f.URL+" "+f.CWE+" "+f.Proof,
		f.Status, f.Severity, f.Title, int64(len(f.Proof)), 0, 0, 0, head, c.findingDetail(f, prefix))
	// Count assertion anchor: exactly one data-status="confirmed"
	// per confirmed finding in index.html. Duplicate drill rows
	// (hunter inspector) carry confirmed-ref so they never
	// inflate the card count (lab proof 19 Dec: 67 != 31).
	if f.Status == "confirmed" && !anchor {
		row = strings.Replace(row, "data-status=\"confirmed\"", "data-status=\"confirmed-ref\"", 1)
	}
	if f.Status == "confirmed" && anchor {
		row = strings.Replace(row, "<details class=\"row\"", "<details class=\"row\" data-status=\"confirmed\"", 1)
		// data-status attr already present later in the tag; the
		// assertion counts the substring, duplicates would break
		// it, so drop the generic one for confirmed index rows.
		row = strings.Replace(row, " data-status=\"confirmed\" data-sev=", " data-sev=", 1)
	}
	return row
}

// findingRowRef is the compact drill row used inside tool and
// endpoint inspectors: full identity/signals/proof excerpt plus
// jump to the partition tab, without repeating the captured
// exchange samples on every referencing row (index blow-up).
func (c *advCtx) findingRowRef(f bundleFinding, prefix string) string {
	head := fmt.Sprintf("%s %s <strong>%s</strong> <span class=\"muted\">%s | %s | %s</span><br><code>%s</code>",
		sevPill(f.Severity), pill(f.Status), esc(f.Title), esc(f.ID), esc(f.Module), esc(f.Confidence), esc(f.URL))
	var b strings.Builder
	b.WriteString(kvTable([][2]string{
		{"status", pill(f.Status)},
		{"severity / confidence", sevPill(f.Severity) + " " + esc(f.Confidence)},
		{"module", "<code>" + esc(f.Module) + "</code>"},
		{"location", "<code>" + esc(f.URL) + "</code>"},
		{"param / sink context", esc(strings.TrimSpace(f.Param + " " + f.Context))},
		{"signals", esc(strings.Join(f.Signals, ", "))},
		{"benign control", esc(f.Control)},
	}))
	if strings.TrimSpace(f.Proof) != "" {
		ex, truncated := capText(f.Proof, 2000)
		b.WriteString("<h5>Proof excerpt (markdown rendered)</h5>" + mdHTML(ex))
		if truncated {
			fmt.Fprintf(&b, "<p class=\"muted\">Proof excerpt: first 2000 of %d bytes; full proof in the %s tab.</p>", len(f.Proof), esc(partitionTab(f.Status)))
		}
	}
	b.WriteString(jumpBar(prefix, []jumpBtn{
		{partitionTab(f.Status), f.ID, "Full row in " + partitionTab(f.Status) + " tab"},
		{"exchanges", f.URL, "Exchanges at this URL"},
		{"logs", f.Module, "Verbose logs"},
	}))
	status := f.Status
	if status == "confirmed" {
		status = "confirmed-ref"
	}
	return advRow(f.ID+" "+f.Title+" "+f.Module+" "+f.URL, status, f.Severity, f.Title,
		int64(len(f.Proof)), 0, 0, 0, head, b.String())
}

func (c *advCtx) findingsTab(rows []bundleFinding, emptyNote string) string {
	if len(rows) == 0 {
		return "<p>" + esc(emptyNote) + "</p>"
	}
	// Root-cause grouping first: rows are not bugs.
	type grp struct {
		key string
		n   int
	}
	groups := map[string]int{}
	for _, f := range rows {
		groups[f.Module+" | "+f.Title]++
	}
	var gs []grp
	for k, n := range groups {
		gs = append(gs, grp{k, n})
	}
	sort.Slice(gs, func(i, j int) bool {
		if gs[i].n != gs[j].n {
			return gs[i].n > gs[j].n
		}
		return gs[i].key < gs[j].key
	})
	var b strings.Builder
	fmt.Fprintf(&b, "<p><strong>%d distinct row(s) in %d root-cause group(s)</strong> (module+title; param/URL variants of one root cause collapse). Rows are not separate bugs -- groups are the honest count next to the row count. Click a group to filter to it.</p><p class=\"jumpbar\">", len(rows), len(gs))
	for _, g := range gs {
		title := g.key
		if i := strings.Index(g.key, " | "); i >= 0 {
			title = g.key[i+3:]
		}
		fmt.Fprintf(&b, "<button type=\"button\" data-filter-q=\"%s\">%d x %s</button> ", esc(title), g.n, esc(g.key))
	}
	b.WriteString("</p>")
	b.WriteString(advControls(statusOptions(rows, func(f bundleFinding) string { return f.Status }), true))
	b.WriteString("<div class=\"rows\">")
	for _, f := range rows {
		b.WriteString(c.findingRow(f, "", true))
	}
	b.WriteString("</div>")
	return b.String()
}

// ---------- tool / hunter detail ----------

func (c *advCtx) invocationDetail(r journalRecord, prefix string) string {
	var b strings.Builder
	exit := "not recorded"
	if r.ExitCode != nil {
		exit = strconv.Itoa(*r.ExitCode)
	}
	parsed := "not reported by runner"
	if r.ParsedCount != nil {
		parsed = strconv.Itoa(*r.ParsedCount)
	}
	argv := strings.Join(r.Argv, " ")
	rows := [][2]string{
		{"record", "<code>" + esc(r.ID) + "</code> (" + esc(r.Kind) + ", source " + esc(r.Source) + ")"},
		{"status", pill(r.Status)},
		{"started", esc(r.TS)},
		{"exit code", esc(exit)},
		{"duration", fmtMS(r.DurationMS)},
		{"argv", "<code>" + esc(argv) + "</code>"},
		{"stdout bytes / sha256", fmt.Sprintf("%s / <code>%s</code>", fmtBytes(int64(r.StdoutBytes)), esc(r.StdoutSHA256))},
		{"parsed records", esc(parsed)},
		{"assets / findings produced", fmt.Sprintf("%d / %d", r.Assets, r.Findings)},
		{"flow / decision", esc(strings.TrimSpace(r.FlowID + " " + r.DecisionReason))},
		{"reason", esc(r.Reason)},
		{"evidence gap", esc(r.EvidenceGap)},
		{"output suppressed", strconv.FormatBool(r.Suppressed)},
	}
	b.WriteString(kvTable(rows))
	if argv != "" {
		fmt.Fprintf(&b, "<p><button type=\"button\" data-copy=\"%s\">Copy argv</button></p>", esc(argv))
	}
	// Output: capture excerpt first, else artifact excerpt.
	excerpt, stderr := "", ""
	if tr := c.toolRunByID[r.ID]; tr != nil {
		excerpt, stderr = tr.StdoutExcerpt, tr.StderrExcerpt
		if tr.StderrBytes > 0 {
			fmt.Fprintf(&b, "<p class=\"muted\">stderr: %s</p>", fmtBytes(int64(tr.StderrBytes)))
		}
	}
	artText, artPath := c.artifactText(r)
	if excerpt == "" && artText != "" {
		excerpt = artText
	}
	fullNote := "Full output: journal/artifacts/ in this bundle when the runner wrote one; journal/toolruns.jsonl carries the capture record."
	if artPath != "" {
		fullNote = "Full output artifact: " + artPath + " in this bundle."
	}
	b.WriteString("<h5>Output excerpt (raw evidence; markdown view is the same text rendered)</h5>" + mdToggleBlock(excerpt, 6000, fullNote))
	if stderr != "" {
		b.WriteString("<h5>Stderr excerpt</h5>" + mdToggleBlock(stderr, 3000, fullNote))
	}
	if artPath != "" {
		fmt.Fprintf(&b, "<p>Full artifact: <a href=\"%s%s\">%s</a></p>", prefix, esc(artPath), esc(artPath))
	}
	return b.String()
}

func registryHead(r registryRow, extra string) string {
	return fmt.Sprintf("<strong>%s</strong> %s <span class=\"muted\">%s | class %s | %s | runs %d | cand %d conf %d rej %d%s</span>",
		esc(r.ID), pill(r.Status), esc(r.Name), esc(rowClassLabel(r)), esc(r.Module), r.Runs, r.Candidates, r.Confirmed, r.Rejected, esc(extra))
}

func (c *advCtx) toolRow(r registryRow) string {
	recs := c.journalFor(r.ID, r.Module, r.Name)
	var toolRecs []journalRecord
	var totalBytes, totalMS int64
	for _, rec := range recs {
		if rec.Kind == "tool" {
			toolRecs = append(toolRecs, rec)
			totalBytes += int64(rec.StdoutBytes)
			totalMS += rec.DurationMS
		}
	}
	head := registryHead(r, fmt.Sprintf(" | invocations %d | output %s | time %s", len(toolRecs), fmtBytes(totalBytes), fmtMS(totalMS)))
	var b strings.Builder
	b.WriteString("<h4>Tool inspector -- " + esc(r.ID) + "</h4>")
	b.WriteString(jumpBar("", []jumpBtn{
		{"logs", r.ID, "Verbose logs for this tool"},
		{"exchanges", r.ID, "Exchanges labelled this tool"},
		{"candidates", r.Module, "Candidates from this module"},
		{"confirmed", r.Module, "Confirmed from this module"},
		{"phases", r.ID, "Phases & coverage"},
		{"endpoints", r.ID, "Endpoints from this source"},
	}))
	b.WriteString(copyLinkBtn("", "tools", r.ID))
	toolState, toolAction := rowStateAction(r)
	b.WriteString(kvTable([][2]string{
		{"registry status", pill(r.Status)},
		{"class", esc(rowClassLabel(r) + " -- " + toolClassMeaningHinglish(rowClassLabel(r)))},
		{"named state", esc(toolState)},
		{"reason (exact)", esc(r.Reason)},
		{"next action (one)", esc(toolAction)},
		{"journal invocations", strconv.Itoa(len(toolRecs))},
		{"total stdout", fmtBytes(totalBytes)},
		{"total duration", fmtMS(totalMS)},
	}))
	if len(toolRecs) == 0 {
		b.WriteString(mdHTML("**Did not run in this run.** Reason above is the named cause; consequence: this tool's surface is **not covered** by this bundle.\n\nFix: " + toolAction))
	} else {
		for _, rec := range toolRecs {
			fmt.Fprintf(&b, "<h4>Invocation %s -- %s</h4>", esc(rec.ID), esc(rec.Status))
			b.WriteString(c.invocationDetail(rec, ""))
		}
	}
	if ch := c.chapterOfTool[normKey(r.ID)]; ch != "" {
		fmt.Fprintf(&b, "<p>Chapter: <a href=\"%s\">%s</a> | Raw: <a href=\"raw/%s/argv.txt\">argv.txt</a> <a href=\"raw/%s/stdout.txt\">stdout.txt</a></p>",
			esc(ch), esc(ch), esc(slugify(r.ID)), esc(slugify(r.ID)))
	}
	// Findings produced under this tool module, full drill-down
	// (same rows as the partition tabs, not one-line refs).
	if fs := c.findingsFor(r.Module, r.ID); len(fs) > 0 {
		b.WriteString("<h4>Rows produced (full drill-down)</h4>")
		for _, f := range fs {
			b.WriteString(c.findingRowRef(f, ""))
		}
	} else {
		b.WriteString("<h4>Rows produced</h4><p class=\"muted\">No candidate/confirmed/rejected row carries this tool ID/module name in this run.</p>")
	}
	search := r.ID + " " + r.Name + " " + rowClassLabel(r) + " " + r.Module + " " + r.Status + " " + r.Reason
	for _, rec := range toolRecs {
		search += " " + strings.Join(rec.Argv, " ")
	}
	return advRow(search, r.Status, "", r.ID, totalBytes, totalMS, len(toolRecs), r.Candidates, head, b.String())
}

func (c *advCtx) hunterRow(r registryRow) string {
	recs := c.journalFor(r.ID, r.Module)
	fs := c.findingsFor(r.Module, r.ID)
	exs := c.exchangesFor(r.ID, r.Module)
	sc := c.scoreByMod[normKey(r.ID)]
	if sc == nil {
		sc = c.scoreByMod[normKey(r.Module)]
	}
	head := registryHead(r, fmt.Sprintf(" | journal %d | rows matched %d | exchanges %d", len(recs), len(fs), len(exs)))
	var b strings.Builder
	b.WriteString("<h4>Hunter inspector -- " + esc(r.ID) + "</h4>")
	b.WriteString(jumpBar("", []jumpBtn{
		{"logs", r.ID, "Verbose logs for this hunter"},
		{"exchanges", r.ID, "Exchanges labelled this hunter"},
		{"candidates", r.Module, "Candidates from this module"},
		{"confirmed", r.Module, "Confirmed from this module"},
		{"phases", r.ID, "Phases & coverage"},
	}))
	b.WriteString(copyLinkBtn("", "hunters", r.ID))
	hunterState, hunterAction := rowStateAction(r)
	b.WriteString(kvTable([][2]string{
		{"registry status", pill(r.Status)},
		{"named state", esc(hunterState)},
		{"reason / detail (exact)", esc(r.Reason)},
		{"next action (one)", esc(hunterAction)},
		{"journal records matched", strconv.Itoa(len(recs))},
		{"candidate/confirmed/rejected (registry)", fmt.Sprintf("%d / %d / %d", r.Candidates, r.Confirmed, r.Rejected)},
		{"exchanges labelled", strconv.Itoa(len(exs))},
	}))
	if sc != nil {
		b.WriteString("<h4>Scorecard</h4>" + kvTable([][2]string{
			{"module", "<code>" + esc(sc.Module) + "</code>"},
			{"status", pill(sc.Status)},
			{"candidates/confirmed/rejected", fmt.Sprintf("%d / %d / %d", sc.Candidates, sc.Confirmed, sc.Rejected)},
			{"evaluation", mdInline(redactBookText(sc.Evaluation))},
			{"reason", mdInline(redactBookText(sc.Reason))},
			{"fix", mdInline(redactBookText(sc.Fix))},
		}))
		if ch := c.chapterOfScore[normKey(sc.Module)]; ch != "" {
			fmt.Fprintf(&b, "<p>Chapter: <a href=\"%s\">%s</a></p>", esc(ch), esc(ch))
		}
	} else {
		b.WriteString("<p class=\"muted\">No scorecard row matched this hunter ID/module (scorecard is keyed by runner module names, registry by hunter ID -- see reconciliation). Registry reason above is the record of record.</p>")
	}
	if r.Status != "ran" {
		b.WriteString(mdHTML("**Not covered by this run.**\n\nFix: " + hunterAction))
	}
	if len(recs) > 0 {
		b.WriteString("<h4>Journal records</h4><div class=\"tw\"><table><thead><tr><th>Kind</th><th>Name</th><th>Status</th><th>ms</th><th>Source</th><th>Reason</th></tr></thead><tbody>")
		for _, rec := range recs {
			fmt.Fprintf(&b, "<tr><td>%s</td><td>%s</td><td>%s</td><td>%d</td><td>%s</td><td>%s</td></tr>",
				esc(rec.Kind), esc(rec.Name), pill(rec.Status), rec.DurationMS, esc(rec.Source), esc(rec.Reason))
		}
		b.WriteString("</tbody></table></div>")
	}
	b.WriteString("<h4>Finding rows from this module</h4>")
	if len(fs) == 0 {
		if r.Candidates+r.Confirmed+r.Rejected > 0 {
			b.WriteString("<p class=\"muted\">Registry counts rows for this hunter but no finding row carries its ID/module name (runner module naming differs). Find them in the Candidates/Confirmed tabs by search; counts above are registry truth, the row list here is name-matched only.</p>")
		} else {
			b.WriteString("<p class=\"muted\">No candidate/confirmed/rejected rows from this hunter in this run. Ran-clean is not proof of absence -- only that nothing fired on the tested surface.</p>")
		}
	} else {
		for _, f := range fs {
			b.WriteString(c.findingRow(f, "", false))
		}
	}
	b.WriteString("<h4>Captured exchanges</h4>")
	b.WriteString(exchangeSamples(c, exs, "", 5,
		"No exchanges labelled with this hunter ID/module (subprocess work, unattributed capture, or it sent none via the core client). Unattributed exchanges are in the Exchanges tab."))
	search := r.ID + " " + r.Name + " " + rowClassLabel(r) + " " + r.Module + " " + r.Status + " " + r.Reason
	return advRow(search, r.Status, "", r.ID, 0, 0, r.Runs, r.Candidates+r.Confirmed, head, b.String())
}

// ---------- endpoints / phases ----------

const advEndpointRenderCap = 5000

func (c *advCtx) endpointsTab() string {
	eps := c.d.Endpoints
	if len(eps) == 0 {
		return "<p>No inventoried endpoints in this run dir (inventory.json missing or empty) -- endpoint surface is <strong>not proven</strong>. URLs shard count: " +
			strconv.Itoa(len(c.d.URLs)) + ".</p>"
	}
	bySource := sortedStatusCounts(eps, func(e bookEndpoint) string {
		if e.Source == "" {
			return "(no source recorded)"
		}
		return e.Source
	})
	byMethod := sortedStatusCounts(eps, func(e bookEndpoint) string { return e.Method })
	var b strings.Builder
	fmt.Fprintf(&b, "<p><strong>%d inventoried endpoint row(s)</strong>, %d distinct method+URL in the URL shards. Inventory rows can repeat a URL from several sources; distinct is the honest denominator.</p>",
		len(eps), len(c.d.URLs))
	b.WriteString("<p>By method: ")
	for _, kv := range byMethod {
		fmt.Fprintf(&b, "%s %s &nbsp;", esc(kv[0]), esc(kv[1]))
	}
	b.WriteString("<br>By source: ")
	for _, kv := range bySource {
		fmt.Fprintf(&b, "%s %s &nbsp;", esc(kv[0]), esc(kv[1]))
	}
	b.WriteString("</p>")
	shown := eps
	if len(eps) > advEndpointRenderCap {
		shown = eps[:advEndpointRenderCap]
		fmt.Fprintf(&b, "<p class=\"muted\">Server-rendered first %d of %d endpoint rows in this tab (index size cap, named not silent). Every endpoint is in data/urls-*.js shards and the URLs chapter search; exchanges for any URL are in the Exchanges tab.</p>",
			advEndpointRenderCap, len(eps))
	}
	b.WriteString(advControls(statusOptions(eps, func(e bookEndpoint) string { return e.Method }), false))
	b.WriteString("<div class=\"rows\">")
	for _, e := range shown {
		matches := c.exchByURL[e.URL]
		statuses := map[int]int{}
		for _, ex := range matches {
			statuses[ex.Status]++
		}
		var stParts []string
		for s, n := range statuses {
			stParts = append(stParts, fmt.Sprintf("%d x%d", s, n))
		}
		sort.Strings(stParts)
		var findingRefs []bundleFinding
		for _, rows := range [][]bundleFinding{c.m.Findings, c.m.Candidates, c.m.NeedsReview, c.m.Rejected} {
			for _, f := range rows {
				if f.URL == e.URL {
					findingRefs = append(findingRefs, f)
				}
			}
		}
		head := fmt.Sprintf("<strong>%s</strong> <code>%s</code> <span class=\"muted\">source %s | exchanges %d%s | rows %d</span>",
			esc(e.Method), esc(e.URL), esc(firstNonEmpty(e.Source, "not recorded")), len(matches),
			esc(func() string {
				if len(stParts) > 0 {
					return " (" + strings.Join(stParts, ", ") + ")"
				}
				return ""
			}()), len(findingRefs))
		detail := kvTable([][2]string{
			{"method", esc(e.Method)},
			{"URL", "<code>" + esc(e.URL) + "</code>"},
			{"discovery source", esc(e.Source)},
			{"extra inventory fields", esc(e.Extra)},
			{"captured exchanges (exact URL)", strconv.Itoa(len(matches))},
			{"statuses seen", esc(strings.Join(stParts, ", "))},
		})
		detail += "<h4>Endpoint inspector</h4>" + jumpBar("", []jumpBtn{
			{"exchanges", e.URL, "Exchanges at this URL"},
			{"confirmed", e.URL, "Confirmed at this URL"},
			{"candidates", e.URL, "Candidates at this URL"},
			{"logs", e.URL, "Verbose logs mentioning this URL"},
			{"tools", e.Source, "Discovery tool inspector"},
		}) + copyLinkBtn("", "endpoints", e.URL)
		if len(findingRefs) > 0 {
			detail += "<h4>Finding rows at this URL (drill-down; full row in its partition tab)</h4>"
			for _, f := range findingRefs {
				detail += c.findingRowRef(f, "")
			}
		} else {
			detail += "<p class=\"muted\">No finding/candidate row at this exact URL.</p>"
		}
		if len(matches) == 0 {
			detail += "<p class=\"muted\">No captured exchange with this exact URL (discovered but not fetched via core client, or fetched by a subprocess tool).</p>"
		} else {
			detail += "<h4>Captured exchanges (summary; full request/response in Exchanges tab)</h4><ul>"
			for i, ex := range matches {
				if i >= 5 {
					detail += fmt.Sprintf("<li>... +%d more</li>", len(matches)-5)
					break
				}
				detail += fmt.Sprintf("<li>%s %s -&gt; %d | %s | %s | label %s</li>", esc(ex.Method), esc(ex.ID), ex.Status, esc(ex.TS), fmtMS(ex.DurationMS), esc(firstNonEmpty(ex.Label, ex.Module)))
			}
			detail += "</ul>"
		}
		b.WriteString(advRow(e.Method+" "+e.URL+" "+e.Source+" "+e.Extra, e.Method, "", e.URL,
			0, 0, len(matches), len(findingRefs), head, detail))
	}
	b.WriteString("</div>")
	return b.String()
}

func (c *advCtx) phasesTab() string {
	var b strings.Builder
	b.WriteString("<h3>Coverage ledger lines</h3>")
	if len(c.d.CoverageLines) == 0 {
		b.WriteString("<p class=\"muted\">No coverage ledger lines (coverage.jsonl missing/unreadable) -- stage coverage is not proven.</p>")
	} else {
		var md strings.Builder
		for _, l := range c.d.CoverageLines {
			md.WriteString("- " + l + "\n")
		}
		b.WriteString(mdHTML(md.String()))
	}
	b.WriteString(surfaceChainsHTML(c.m))
	// Phase + checkpoint journal records grouped.
	groups := map[string][]journalRecord{}
	var order []string
	if c.m.Journal != nil {
		for _, r := range c.m.Journal.Records {
			if r.Kind != "phase" && r.Kind != "checkpoint" && r.Kind != "verdict" {
				continue
			}
			k := r.Kind + " | " + r.Name
			if _, ok := groups[k]; !ok {
				order = append(order, k)
			}
			groups[k] = append(groups[k], r)
		}
	}
	sort.Strings(order)
	fmt.Fprintf(&b, "<h3>Phase / checkpoint / verdict records (%d groups)</h3>", len(order))
	if len(order) == 0 {
		b.WriteString("<p class=\"muted\">No phase/checkpoint/verdict journal records in this run.</p>")
		return b.String()
	}
	b.WriteString(advControls([]string{"phase", "checkpoint", "verdict"}, false))
	b.WriteString("<div class=\"rows\">")
	for _, k := range order {
		recs := groups[k]
		kind := strings.SplitN(k, " | ", 2)[0]
		bySt := sortedStatusCounts(recs, func(r journalRecord) string { return r.Status })
		var parts []string
		for _, kv := range bySt {
			parts = append(parts, kv[0]+" "+kv[1])
		}
		head := fmt.Sprintf("<strong>%s</strong> <span class=\"muted\">%d record(s): %s</span>", esc(k), len(recs), esc(strings.Join(parts, ", ")))
		var detail strings.Builder
		name := strings.SplitN(k, " | ", 2)[1]
		detail.WriteString("<h4>Phase inspector -- " + esc(k) + "</h4>")
		detail.WriteString(jumpBar("", []jumpBtn{
			{"logs", name, "Verbose logs for this phase"},
			{"tools", name, "Tool inspector"},
			{"hunters", name, "Hunter inspector"},
			{"candidates", name, "Candidates from this module"},
			{"confirmed", name, "Confirmed from this module"},
			{"exchanges", name, "Exchanges labelled this phase"},
		}))
		detail.WriteString(copyLinkBtn("", "phases", name))
		// Every record drills down on its own (reason in full,
		// markdown rendered), not a truncated table cell.
		for _, r := range recs {
			rhead := fmt.Sprintf("<strong>%s</strong> %s <span class=\"muted\">%s | %s | %s | source %s</span>",
				esc(r.Name), pill(r.Status), esc(r.Kind), esc(r.ID), fmtMS(r.DurationMS), esc(r.Source))
			rdetail := kvTable([][2]string{
				{"record", "<code>" + esc(r.ID) + "</code> (" + esc(r.Kind) + ")"},
				{"status", pill(r.Status)},
				{"time", esc(r.TS)},
				{"duration", fmtMS(r.DurationMS)},
				{"source", esc(r.Source)},
				{"argv", "<code>" + esc(strings.Join(r.Argv, " ")) + "</code>"},
				{"evidence gap", esc(r.EvidenceGap)},
			})
			if strings.TrimSpace(r.Reason) != "" {
				rdetail += "<h5>Reason / detail (markdown rendered)</h5>" + mdHTML(r.Reason)
			}
			if r.Status == "running" {
				rdetail += "<p><strong>Still 'running' at report time:</strong> never recorded completion -- partial, not done.</p>"
			}
			// Verdict records carry status "confirmed"; the row
			// attr must not inflate the confirmed-card count
			// assertion (lab proof: 62 cards != 31 findings).
			rowStatus := r.Status
			if rowStatus == "confirmed" {
				rowStatus = "confirmed-ref"
			}
			detail.WriteString(advRow(r.Kind+" "+r.Name+" "+r.Status+" "+r.Reason, rowStatus, "", r.Name, 0, r.DurationMS, 0, 0, rhead, rdetail))
		}
		if kind == "phase" {
			for _, r := range recs {
				if r.Status == "running" {
					detail.WriteString("<p><strong>Still 'running' at report time:</strong> this phase never recorded completion in the journal -- treat its surface as partial, not done.</p>")
					break
				}
			}
		}
		b.WriteString(advRow(k+" "+strings.Join(parts, " "), kind, "", k, 0, 0, len(recs), len(recs), head, detail.String()))
	}
	b.WriteString("</div>")
	return b.String()
}

// ---------- reconciliation ----------

func (c *advCtx) reconcileHTML() string {
	m, d := c.m, c.d
	tools, hunters := 0, 0
	regStatus := map[string]int{}
	for _, r := range m.Registry {
		if r.Kind == "tool" {
			tools++
		} else {
			hunters++
		}
		regStatus[r.Status]++
	}
	regSum := 0
	for _, n := range regStatus {
		regSum += n
	}
	jKind, jStatus := map[string]int{}, map[string]int{}
	jTool := 0
	if m.Journal != nil {
		for _, r := range m.Journal.Records {
			jKind[r.Kind]++
			jStatus[r.Status]++
			if r.Kind == "tool" {
				jTool++
			}
		}
	}
	jTotal := 0
	if m.Journal != nil {
		jTotal = len(m.Journal.Records)
	}
	universe := map[string]bool{}
	for _, rows := range [][]bundleFinding{m.Findings, m.Candidates, m.Rejected, m.NeedsReview} {
		for _, f := range rows {
			universe[f.Fingerprint] = true
		}
	}
	partSum := len(m.Findings) + len(m.Candidates) + len(m.Rejected) + len(m.NeedsReview)
	exStatus := map[int]int{}
	exMethod := map[string]int{}
	for _, ex := range d.Exchanges {
		exStatus[ex.Status]++
		exMethod[ex.Method]++
	}
	var exSt []string
	for s, n := range exStatus {
		exSt = append(exSt, fmt.Sprintf("%d:%d", s, n))
	}
	sort.Strings(exSt)
	var exMeth []string
	for s, n := range exMethod {
		exMeth = append(exMeth, fmt.Sprintf("%s:%d", s, n))
	}
	sort.Strings(exMeth)
	joinCounts := func(mm map[string]int) string {
		var parts []string
		for k, n := range mm {
			parts = append(parts, fmt.Sprintf("%s %d", k, n))
		}
		sort.Strings(parts)
		return strings.Join(parts, ", ")
	}
	check := func(ok bool) string {
		if ok {
			return "<strong>reconciles</strong>"
		}
		return "<strong>DOES NOT reconcile -- see derivation</strong>"
	}
	rows := [][4]string{
		{"Registry rows", strconv.Itoa(len(m.Registry)),
			fmt.Sprintf("%d tools + %d hunters; status sum %d (%s)", tools, hunters, regSum, joinCounts(regStatus)),
			check(len(m.Registry) == tools+hunters && regSum == len(m.Registry))},
		{"Journal records", strconv.Itoa(jTotal),
			fmt.Sprintf("by kind: %s | by status: %s", joinCounts(jKind), joinCounts(jStatus)),
			check(jTotal == func() int {
				s := 0
				for _, n := range jKind {
					s += n
				}
				return s
			}())},
		{"Tool invocations", strconv.Itoa(jTool),
			fmt.Sprintf("journal kind=tool records; capture toolruns parsed %d (+%d unparseable lines named, not dropped silently). Difference = runners that bypassed capture (events.jsonl) or deduped tool_done events -- each such record names its evidence gap.",
				len(d.ToolRuns), d.BadToolRunLines),
			"explained, sources differ"},
		{"Finding partitions", strconv.Itoa(partSum),
			fmt.Sprintf("confirmed %d + candidates %d + needs-review %d + rejected %d; distinct fingerprints %d; raw rows findings.json %d, candidates.json %d (dedup module+CWE+URL+param+title)",
				len(m.Findings), len(m.Candidates), len(m.NeedsReview), len(m.Rejected), len(universe), m.RawFindings, m.RawCands),
			check(partSum == len(universe))},
		{"Endpoints", strconv.Itoa(len(d.Endpoints)),
			fmt.Sprintf("inventory rows %d; distinct method+URL shards %d; model endpoints %d. Rows repeat across sources -- distinct is the denominator.",
				len(d.Endpoints), len(d.URLs), m.Endpoints),
			"explained, rows vs distinct"},
		{"Exchanges", strconv.Itoa(len(d.Exchanges)),
			fmt.Sprintf("parsed %d + unparseable lines %d; retained evidence %d; methods %s; statuses %s",
				len(d.Exchanges), d.BadExchangeLines, d.Stats.Retained, strings.Join(exMeth, ", "), strings.Join(exSt, ", ")),
			"parsed + bad lines = file lines"},
		{"Scorecard rows", strconv.Itoa(len(m.Scorecard)),
			"scorecard is keyed by runner module (hunters + tool modules + checkpoint modules with signal), registry by hunter/tool ID -- the two denominators differ by design and must not be compared as hunter counts.",
			"explained, different keys"},
	}
	if m.SurfaceChains != nil && m.SurfaceChains.Surface != nil {
		s := m.SurfaceChains.Surface
		rows = append(rows, [4]string{"Surface ledger candidates", strconv.Itoa(s.Candidates),
			fmt.Sprintf("surface-coverage.json candidate rows in %d root-cause groups, counted at hunt/validate ledger time; finding partitions above are post-validation distinct fingerprints -- different stage, different denominator.", s.RootCauseGroups),
			"explained, different stage"})
	}
	var b strings.Builder
	b.WriteString("<h3>Count reconciliation (journal is truth)</h3><div class=\"tw\"><table><thead><tr><th>Count</th><th>Value</th><th>Derivation</th><th>Check</th></tr></thead><tbody>")
	for _, r := range rows {
		fmt.Fprintf(&b, "<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>", esc(r[0]), esc(r[1]), esc(r[2]), r[3])
	}
	b.WriteString("</tbody></table></div>")
	return b.String()
}

// ---------- index ----------

func (c *advCtx) exchangesTab(urlShards, exShards int) string {
	d := c.d
	var b strings.Builder
	fmt.Fprintf(&b, "<p><strong>%d parsed exchange(s)</strong> (+%d unparseable line(s) in exchanges.jsonl, named here not silently dropped), %d retained as evidence files, %d shard(s) of 1000. Search/filter/sort/page below runs over the shards (file:// safe, no fetch); drill-down shows request/response. Full file: <a href=\"journal/exchanges.jsonl\">journal/exchanges.jsonl</a>.</p>",
		len(d.Exchanges), d.BadExchangeLines, d.Stats.Retained, exShards)
	if len(d.Exchanges) == 0 {
		b.WriteString("<p class=\"muted\">No exchanges captured (capture missing or core client sent none) -- request/response evidence does not exist for this run and is not invented.</p>")
		return b.String()
	}
	// Status/method/label tallies, server-rendered.
	tally := func(name string, key func(*core.Exchange) string) {
		counts := map[string]int{}
		for i := range d.Exchanges {
			counts[key(&d.Exchanges[i])]++
		}
		type kv struct {
			k string
			n int
		}
		var rows []kv
		for k, n := range counts {
			rows = append(rows, kv{k, n})
		}
		sort.Slice(rows, func(i, j int) bool { return rows[i].n > rows[j].n })
		fmt.Fprintf(&b, "<p>%s: ", esc(name))
		for i, r := range rows {
			if i >= 15 {
				fmt.Fprintf(&b, "... +%d more", len(rows)-15)
				break
			}
			fmt.Fprintf(&b, "%s %d &nbsp;", esc(r.k), r.n)
		}
		b.WriteString("</p>")
	}
	tally("Methods", func(ex *core.Exchange) string { return ex.Method })
	tally("Statuses", func(ex *core.Exchange) string { return strconv.Itoa(ex.Status) })
	tally("Labels", func(ex *core.Exchange) string { return firstNonEmpty(ex.Label, ex.Module) })
	b.WriteString("<div class=\"controls\"><input type=\"search\" id=\"exq\" placeholder=\"Search exchanges (URL, label, status, body...)\" aria-label=\"Search exchanges\">" +
		"<label>Status <select id=\"exstatus\"><option value=\"\">all</option></select></label>" +
		"<label>Method <select id=\"exmethod\"><option value=\"\">all</option></select></label>" +
		"<label>Sort <select id=\"exsort\"><option value=\"seq\">capture order</option><option value=\"status\">status</option><option value=\"ms\">duration (long first)</option><option value=\"url\">URL A-Z</option></select></label>" +
		"<button type=\"button\" id=\"exprev\">Prev page</button><button type=\"button\" id=\"exnext\">Next page</button>" +
		"<span class=\"muted\" id=\"exmeta\" aria-live=\"polite\">loading shards...</span></div>" +
		"<div class=\"rows\" id=\"exrows\"></div>")
	fmt.Fprintf(&b, "<script>window.__BOOK_URL_SHARDS__=%d;window.__BOOK_EX_SHARDS__=%d;</script>", urlShards, exShards)
	return b.String()
}

// logsTab is the verbose-logs inspector: EVERY log line from
// checkpoints/events/toolruns ships in data/logs-*.js shards
// (redacted, per-line cap named when hit) with search, source /
// kind / status filters, sort, pagination and a raw vs
// markdown-field view. The journal/*.jsonl files remain the
// byte-level record; logs.pdf is only a labelled excerpt.
func (c *advCtx) logsTab(logShards int) string {
	d := c.d
	var b strings.Builder
	if len(d.LogLines) == 0 {
		b.WriteString("<p>No verbose log lines in this run dir (checkpoints.jsonl / events.jsonl / toolruns.jsonl missing or empty) -- the run's step-by-step record does not exist here and is not invented. Journal records, if any, are in the Phases tab and chapters/run-journal.html.</p>")
		return b.String()
	}
	tally := func(name string, key func(bookLogLine) string) {
		counts := map[string]int{}
		for _, l := range d.LogLines {
			k := key(l)
			if k == "" {
				k = "(not recorded)"
			}
			counts[k]++
		}
		var parts []string
		for k, n := range counts {
			parts = append(parts, fmt.Sprintf("%s %d", k, n))
		}
		sort.Strings(parts)
		fmt.Fprintf(&b, "<p>%s: %s</p>", esc(name), esc(strings.Join(parts, " | ")))
	}
	fmt.Fprintf(&b, "<p><strong>%d verbose log line(s), full set</strong> in %d shard(s) of 1000 (data/logs-*.js, file:// safe, no fetch). Search/filter/sort/page below; drill into any line for the full redacted text, raw or as markdown fields. Byte-level originals: journal/checkpoints.jsonl, journal/events.jsonl, journal/toolruns.jsonl. logs.pdf renders only a labelled excerpt of these lines.</p>",
		len(d.LogLines), logShards)
	tally("By source", func(l bookLogLine) string { return l.Source })
	tally("By kind/step", func(l bookLogLine) string { return l.Kind })
	tally("By status", func(l bookLogLine) string { return l.Status })
	b.WriteString("<div class=\"controls\"><input type=\"search\" id=\"logq\" placeholder=\"Search verbose logs (tool, phase, status, text...)\" aria-label=\"Search verbose logs\">" +
		"<label>Source <select id=\"logsource\"><option value=\"\">all</option></select></label>" +
		"<label>Kind/step <select id=\"logkind\"><option value=\"\">all</option></select></label>" +
		"<label>Status <select id=\"logstatus\"><option value=\"\">all</option></select></label>" +
		"<label>Sort <select id=\"logsort\"><option value=\"seq\">log order</option><option value=\"rev\">newest first</option><option value=\"name\">name A-Z</option></select></label>" +
		"<label>View <select id=\"logview\"><option value=\"raw\">raw line</option><option value=\"md\">markdown fields</option></select></label>" +
		"<button type=\"button\" id=\"logprev\">Prev page</button><button type=\"button\" id=\"lognext\">Next page</button>" +
		"<button type=\"button\" id=\"logclear\">Clear filters</button>" +
		"<span class=\"muted\" id=\"logmeta\" aria-live=\"polite\">loading shards...</span></div>" +
		"<div class=\"rows\" id=\"logrows\"></div>")
	fmt.Fprintf(&b, "<script>window.__BOOK_LOG_SHARDS__=%d;</script>", logShards)
	return b.String()
}

func (c *advCtx) chaptersTab(toc []string, files map[string][]byte) string {
	groups := map[string][]string{}
	for _, ch := range toc {
		kind := "core"
		base := ch[strings.LastIndex(ch, "/")+1:]
		switch {
		case strings.HasPrefix(base, "tool-"):
			kind = "tool chapters"
		case strings.HasPrefix(base, "hunter-"):
			kind = "hunter chapters"
		}
		groups[kind] = append(groups[kind], ch)
	}
	var b strings.Builder
	fmt.Fprintf(&b, "<p><strong>%d chapter(s)</strong>: %d tool, %d hunter, %d core. A chapter exists only where data exists; rows that did not run live in the Tools/Hunters tabs + appendix with named reasons, never as empty shell chapters. Size is shown so a shell chapter cannot hide.</p>",
		len(toc), len(groups["tool chapters"]), len(groups["hunter chapters"]), len(groups["core"]))
	b.WriteString(advControls([]string{"core", "tool chapters", "hunter chapters"}, false))
	b.WriteString("<div class=\"rows\">")
	for _, kind := range []string{"core", "tool chapters", "hunter chapters"} {
		for _, ch := range groups[kind] {
			size := len(files[ch])
			head := fmt.Sprintf("<a href=\"%s\">%s</a> <span class=\"muted\">%s | %s</span>", esc(ch), esc(ch), esc(kind), fmtBytes(int64(size)))
			detail := fmt.Sprintf("<p>Open <a href=\"%s\">%s</a> (%s). The same data is drillable in this index: tools/hunters tabs carry argv, output, proof and exchanges without leaving the page.</p>", esc(ch), esc(ch), fmtBytes(int64(size)))
			b.WriteString(advRow(ch+" "+kind, kind, "", ch, int64(size), 0, 0, 0, head, detail))
		}
	}
	b.WriteString("</div>")
	return b.String()
}

func (c *advCtx) overviewTab(archiveNote string, toc []string) string {
	m, d := c.m, c.d
	var b strings.Builder
	sev := sevCounts(m.Findings)
	b.WriteString("<div class=\"tiles\">")
	tile := func(tab, n, label string) {
		fmt.Fprintf(&b, "<button type=\"button\" class=\"tile\" data-goto-tab=\"%s\"><span class=\"n\">%s</span><span>%s</span></button>", tab, esc(n), esc(label))
	}
	tile("confirmed", strconv.Itoa(len(m.Findings)), fmt.Sprintf("confirmed (C%d H%d M%d L%d I%d)", sev["Critical"], sev["High"], sev["Medium"], sev["Low"], sev["Info"]))
	tile("candidates", strconv.Itoa(len(m.Candidates)), "candidates (not findings)")
	tile("needs-review", strconv.Itoa(len(m.NeedsReview)), "needs review")
	tile("rejected", strconv.Itoa(len(m.Rejected)), "rejected")
	tile("endpoints", strconv.Itoa(len(d.Endpoints)), "endpoint rows")
	tools, hunters := 0, 0
	for _, r := range m.Registry {
		if r.Kind == "tool" {
			tools++
		} else {
			hunters++
		}
	}
	tile("tools", strconv.Itoa(tools), "registry tools (all rows)")
	tile("hunters", strconv.Itoa(hunters), "registry hunters (all rows)")
	tile("exchanges", strconv.Itoa(len(d.Exchanges)), "exchanges parsed")
	tile("logs", strconv.Itoa(len(d.LogLines)), "verbose log lines (full, sharded)")
	tile("phases", strconv.Itoa(len(d.CoverageLines)), "coverage ledger lines")
	tile("chapters", strconv.Itoa(len(toc)), "chapters")
	tile("modes", "0", "payable claimed (confirmed != payable)")
	b.WriteString("</div>")
	// Lane G: the auth coverage hole is a big banner at the
	// top of the overview, not a clause in the coverage line.
	if banner := authHoleBanner(m); banner != "" {
		b.WriteString("<div class=\"coverage-hole-banner\" style=\"border:3px solid #b00020;padding:12px;margin:12px 0\"><strong>COVERAGE HOLE -- AUTHENTICATED SURFACE NOT TESTED</strong><p>" + esc(banner) + "</p><p>IDOR / access-control coverage is 0 until test-a AND test-b sessions are live+distinct and the hunt re-runs.</p></div>")
	}
	b.WriteString("<h3>What happened</h3>" + mdHTML(m.Narrative))
	if m.AINarrative != "" {
		b.WriteString("<h3>AI-assisted summary (verify against findings)</h3><p class=\"muted\">" + esc(m.AINote) + "</p>" + mdHTML(m.AINarrative))
	} else {
		b.WriteString("<p class=\"muted\">" + esc(m.AINote) + "</p>")
	}
	b.WriteString("<h3>Coverage</h3>" + mdHTML(m.Coverage) + mdHTML(archiveNote))
	b.WriteString(c.reconcileHTML())
	b.WriteString("<h3>Limitations (named, not hidden)</h3>" + mdHTML(
		"- Clean/ran-clean rows mean nothing fired on the tested surface, not proof of absence everywhere.\n"+
			"- Authenticated coverage depends on the operator's own test-account sessions; guest-only surface cannot prove or disprove IDOR/BOLA.\n"+
			"- Subprocess tools' internal HTTP is not archived by the core client; their output records are the evidence (Tools tab).\n"+
			"- Candidates are not findings. Only validate-confirmed distinct rows are claimed.\n"+
			"- Verbose logs are redacted before rendering; a log line is a record of what ran, not proof a surface is safe."))
	b.WriteString("<h3>Bundle files</h3><ul>" +
		"<li><a href=\"findings.json\">findings.json</a> / <a href=\"findings.sarif\">findings.sarif</a> -- machine-readable rows incl. registry</li>" +
		"<li><a href=\"journal/run-journal.jsonl\">journal/run-journal.jsonl</a> / <a href=\"journal/registry-accounting.json\">journal/registry-accounting.json</a> -- journal truth</li>" +
		"<li>journal/checkpoints.jsonl / journal/events.jsonl / journal/toolruns.jsonl -- full verbose logs (Logs tab is the searchable view of the same lines)</li>" +
		"<li><a href=\"report.md\">report.md</a> -- professional markdown report, every row with state/reason/evidence/next action</li>" +
		"<li>main-report.pdf / how-it-worked.pdf / logs.pdf -- print views of the same model (logs.pdf is a labelled excerpt)</li>" +
		"<li>manifest.json / SHA256SUMS -- hash verification</li></ul>")
	return b.String()
}

// modesTab is HTML parity for the report.md mode sections
// (23 Dec bundle audit: index.html had zero multiflow /
// auto-approve / AI / payable text while report.md had all
// four -- a reader of the book alone could not tell OFF from
// absent). Every mode renders even when OFF/not-recorded,
// and candidate / confirmed / payable stay three separate
// counts. Same source text as report.md (reportSectionsMD),
// so the formats cannot drift.
func (c *advCtx) modesTab() string {
	m := c.m
	var b strings.Builder
	b.WriteString("<p>Har flow/mode ka hisaab, OFF par bhi: multiflow, auto-approve, AI pipeline, manual tasks. Section ka hona matlab mode ON nahi hai -- OFF / not-recorded saaf likha hai.</p>")
	b.WriteString(mdHTML(reportSectionsMD(m)))
	b.WriteString("<h3>Payable</h3>")
	fmt.Fprintf(&b, "<p>Payable: 0 claimed in this report. Candidate (%d unconfirmed distinct, %d needs-review) != confirmed (%d distinct pattern(s), %d confirmed row(s)) != payable (0): a confirmed pattern is a validated bug, bounty exists only when the program triages/resolves it and states an amount; no amount is claimed here.</p>",
		len(m.Candidates), len(m.NeedsReview), len(m.Patterns), len(m.Findings))
	b.WriteString("<p class=\"muted\">Full ledgers: journal/multiflow-jobs.jsonl, journal/manual-tasks.jsonl, findings.json (multiflow_*/manual_*/auto_approve/ai_* fields), manifest.json. One scroll page hai ye book: tabs isi page ke sections hain, print me sab khul jata hai, data shards offline bundle ke andar hain (koi external request nahi).</p>")
	return b.String()
}

// buildAdvancedIndex renders the full-data index shell.
func buildAdvancedIndex(c *advCtx, toc []string, files map[string][]byte, archiveNote string, urlShards, exShards, logShards int) string {
	m := c.m
	var tools, hunters []registryRow
	for _, r := range m.Registry {
		if r.Kind == "tool" {
			tools = append(tools, r)
		} else {
			hunters = append(hunters, r)
		}
	}
	type tab struct{ id, label, body string }
	var toolBody, hunterBody strings.Builder
	toolBody.WriteString(fmt.Sprintf("<p><strong>All %d registry tools</strong> -- ran, degraded, blocked, skipped, failed, timeout and not-applicable alike. Drill into any row for every invocation: argv, exit, duration, output excerpt and full-artifact link. A tool with no invocation names why and what surface is therefore not covered.</p>", len(tools)))
	toolBody.WriteString(advControls(statusOptions(tools, func(r registryRow) string { return r.Status }), false))
	toolBody.WriteString("<div class=\"rows\">")
	for _, r := range tools {
		toolBody.WriteString(c.toolRow(r))
	}
	toolBody.WriteString("</div>")
	hunterBody.WriteString(fmt.Sprintf("<p><strong>All %d registry hunters</strong> -- drill into any row for journal records, scorecard, finding rows and captured exchanges. Not-ran hunters name the cause and the fix.</p>", len(hunters)))
	hunterBody.WriteString(advControls(statusOptions(hunters, func(r registryRow) string { return r.Status }), false))
	hunterBody.WriteString("<div class=\"rows\">")
	for _, r := range hunters {
		hunterBody.WriteString(c.hunterRow(r))
	}
	hunterBody.WriteString("</div>")

	tabs := []tab{
		{"overview", "Overview", c.overviewTab(archiveNote, toc)},
		{"modes", "Modes & payable", c.modesTab()},
		{"confirmed", fmt.Sprintf("Confirmed (%d)", len(m.Findings)), c.findingsTab(m.Findings, "No confirmed findings in this run -- nothing survived validation, so this report claims no vulnerability. Candidates/needs-review tabs show what is still unproven.")},
		{"candidates", fmt.Sprintf("Candidates (%d)", len(m.Candidates)), c.findingsTab(m.Candidates, "No unconfirmed candidates remain.")},
		{"needs-review", fmt.Sprintf("Needs review (%d)", len(m.NeedsReview)), c.findingsTab(m.NeedsReview, "No needs-review rows: validation parked nothing in this run.")},
		{"rejected", fmt.Sprintf("Rejected (%d)", len(m.Rejected)), c.findingsTab(m.Rejected, "No rejected rows recorded.")},
		{"endpoints", fmt.Sprintf("Endpoints (%d)", len(c.d.Endpoints)), c.endpointsTab()},
		{"tools", fmt.Sprintf("Tools (%d)", len(tools)), toolBody.String()},
		{"hunters", fmt.Sprintf("Hunters (%d)", len(hunters)), hunterBody.String()},
		{"phases", "Phases & coverage", c.phasesTab()},
		{"exchanges", fmt.Sprintf("Exchanges (%d)", len(c.d.Exchanges)), c.exchangesTab(urlShards, exShards)},
		{"logs", fmt.Sprintf("Verbose logs (%d)", len(c.d.LogLines)), c.logsTab(logShards)},
		{"chapters", fmt.Sprintf("Chapters (%d)", len(toc)), c.chaptersTab(toc, files)},
	}
	var b strings.Builder
	b.WriteString("<h1>SHIKARI Session Book</h1>")
	fmt.Fprintf(&b, "<p>Target: <code>%s</code> | Run: %s | Generated: %s | Version: %s | book_version: %d</p>",
		esc(m.Target), esc(m.RunID), esc(m.GeneratedAt.Format("2 Jan 2006 15:04 MST")), esc(m.Version), bookVersion)
	b.WriteString("<p class=\"muted\">Full data, not just numbers: every tool, hunter, candidate, confirmed row, endpoint, phase and verbose log line below drills down to argv / output / proof / request / response / log text. Tabs, search, filters and sort need JS; all data is readable without it (open any row). Authorised scope only; evidence redacted before rendering.</p>")
	// Global nav: one search across every tab's rows, plus the
	// keyboard map. Deep links are #tab=<id>&q=<search>.
	b.WriteString("<nav class=\"booknav\" aria-label=\"Report navigation\">" +
		"<input type=\"search\" id=\"globalq\" placeholder=\"Search everywhere (tool, hunter, finding, endpoint, phase...)\" aria-label=\"Search everywhere\">" +
		"<button type=\"button\" id=\"globalsearch\">Search all tabs</button>" +
		"<button type=\"button\" id=\"backtop\">Back to top</button>" +
		"<span class=\"muted\" id=\"globalmeta\" aria-live=\"polite\"></span>" +
		"<span class=\"muted\">Keys: <kbd>/</kbd> search, <kbd>1</kbd>-<kbd>9</kbd>/<kbd>0</kbd> tabs in order, <kbd>Esc</kbd> clear. Deep link format: <code>#tab=tools&amp;q=nmap</code></span></nav>")
	b.WriteString("<div class=\"tabbar\" role=\"tablist\">")
	for i, t := range tabs {
		sel := "false"
		if i == 0 {
			sel = "true"
		}
		fmt.Fprintf(&b, "<button type=\"button\" role=\"tab\" data-tab=\"%s\" aria-selected=\"%s\">%s</button>", t.id, sel, esc(t.label))
	}
	b.WriteString("</div>")
	for _, t := range tabs {
		fmt.Fprintf(&b, "<section class=\"tabpane\" id=\"tab-%s\" data-tabpane=\"%s\"><h2>%s</h2>%s</section>", t.id, t.id, esc(t.label), t.body)
	}
	b.WriteString("<footer class=\"muted\"><p>SHIKARI " + esc(m.Version) + " | run " + esc(m.RunID) +
		" | counts reconcile against journal/run-journal.jsonl (Overview) | hashes in SHA256SUMS verify byte identity, not authorship.</p></footer>")
	return b.String()
}

const advCSS = `
.tabbar{display:flex;flex-wrap:wrap;gap:.4rem;margin:1rem 0;position:sticky;top:0;background:inherit;padding:.4rem 0;z-index:5}
.tabbar button,.controls button,.controls select,.controls input{min-height:40px;padding:.35rem .7rem;border:1px solid #888;border-radius:.4rem;background:transparent;color:inherit;font:inherit}
.tabbar button[aria-selected="true"]{background:#0b4f9c;color:#fff;border-color:#0b4f9c}
.controls{display:flex;flex-wrap:wrap;gap:.5rem;align-items:center;margin:.8rem 0}
.controls input[type="search"]{flex:1 1 260px}
.tabpane{margin-bottom:2rem}
details.row{border:1px solid #999;border-radius:.5rem;padding:.5rem .8rem;margin:.45rem 0}
details.row>summary{cursor:pointer;min-height:36px}
details.row .detail{margin-top:.6rem;border-top:1px dashed #999;padding-top:.6rem}
.pill{display:inline-block;border:1px solid #555;border-radius:1em;padding:.05em .55em;font-size:.85em;font-weight:600;white-space:nowrap}
.sev-critical{background:#fde8e8}.sev-high{background:#ffefe0}.sev-medium{background:#fff6c9}.sev-low{background:#e3edff}.sev-info,.sev-informational{background:#e8edf2}
.st-ran,.st-done,.st-confirmed{background:#e2f2e4}.st-blocked,.st-failed,.st-timeout{background:#fde8e8}.st-degraded-empty,.st-needs-review,.st-candidate{background:#fff6c9}.st-skipped,.st-not-applicable,.st-rejected{background:#e8edf2}
.tiles{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:.7rem;margin:1rem 0}
.tile{border:1px solid #999;border-radius:.5rem;padding:.8rem;text-align:left;background:transparent;color:inherit;font:inherit;cursor:pointer}
.tile .n{display:block;font-size:1.7rem;font-weight:800}
.tw{overflow-x:auto}table.kv th{width:240px}
.muted{opacity:.75}.jumpbar{display:flex;flex-wrap:wrap;gap:.4rem;align-items:center;margin:.6rem 0}
.jumpbar button,.booknav button{min-height:36px;padding:.3rem .6rem;border:1px solid #888;border-radius:.4rem;background:transparent;color:inherit;font:inherit;cursor:pointer}
.booknav{display:flex;flex-wrap:wrap;gap:.5rem;align-items:center;margin:.8rem 0}
.booknav input[type="search"]{flex:1 1 280px;min-height:40px;padding:.35rem .7rem;border:1px solid #888;border-radius:.4rem;background:transparent;color:inherit;font:inherit}
kbd{border:1px solid #888;border-radius:.25rem;padding:0 .3rem}blockquote{border-left:4px solid #888;margin:.6rem 0;padding:.2rem .8rem}
@media print{.tabbar,.controls,.booknav,.jumpbar{display:none!important}.tabpane{display:block!important}details.row{break-inside:avoid}}
@media (prefers-color-scheme:dark){details.row,.tile{border-color:#666}.sev-critical,.st-blocked,.st-failed,.st-timeout{background:#4a1414}.sev-high{background:#4a2a0a}.sev-medium,.st-degraded-empty,.st-needs-review,.st-candidate{background:#4a3f08}.sev-low{background:#16345e}.sev-info,.sev-informational,.st-skipped,.st-not-applicable,.st-rejected{background:#2a3442}.st-ran,.st-done,.st-confirmed{background:#14401c}}
`

// advJS: tabs, per-tab search/filter/sort/expand, copy buttons,
// hash deep-links (#tab=tools&q=nmap), exchange shard viewer
// with filter/sort/pagination/drill-down. textContent only for
// target data; no fetch (file:// safe).
const advJS = `
function advPanes(){return Array.from(document.querySelectorAll('[data-tabpane]'));}
function advShowTab(id){const panes=advPanes();if(!panes.length)return;
 let found=false;for(const p of panes){const on=p.getAttribute('data-tabpane')===id;p.style.display=on?'':'none';if(on)found=true;}
 if(!found){for(const p of panes)p.style.display=p.getAttribute('data-tabpane')==='overview'?'':'none';id='overview';}
 for(const btn of document.querySelectorAll('[data-tab]'))btn.setAttribute('aria-selected',String(btn.getAttribute('data-tab')===id));
 if(id==='exchanges')advLoadExchanges();
 if(id==='logs')advLoadLogs();}
function advApply(pane){
 const q=(pane.querySelector('[data-f-search]')||{}).value||'';
 const st=(pane.querySelector('[data-f-status]')||{}).value||'';
 const sev=(pane.querySelector('[data-f-sev]')||{}).value||'';
 const rows=Array.from(pane.querySelectorAll(':scope .rows > details.row'));
 let shown=0;const needle=q.toLowerCase();
 for(const r of rows){const ok=(!needle||(r.getAttribute('data-search')||'').includes(needle))&&
   (!st||r.getAttribute('data-status')===st)&&(!sev||r.getAttribute('data-sev')===sev);
  r.style.display=ok?'':'none';if(ok)shown++;}
 const sort=(pane.querySelector('[data-f-sort]')||{}).value||'default';
 if(sort!=='default'&&rows.length){const box=rows[0].parentNode;
  const key=r=>sort==='name'||sort==='status'?(r.getAttribute('data-'+sort)||''):(parseFloat(r.getAttribute('data-'+sort))||0);
  rows.slice().sort((a,b2)=>{const ka=key(a),kb=key(b2);
   if(sort==='sevrank')return ka-kb;
   return typeof ka==='string'?ka.localeCompare(kb):kb-ka;}).forEach(r=>box.appendChild(r));}
 const meta=pane.querySelector('[data-shown]');
 if(meta)meta.textContent=shown+' of '+rows.length+' shown';}
let advExData=null,advExPage=0;const ADV_PAGE=50;
async function advLoadExchanges(){const meta=document.getElementById('exmeta');if(!meta)return;
 if(advExData){advRenderExchanges();return;}
 try{const n=window.__BOOK_EX_SHARDS__||0;advExData=await loadKind('exchanges',n);
  const st=document.getElementById('exstatus'),me=document.getElementById('exmethod');
  const sts=[...new Set(advExData.map(e=>String(e.status)))].sort();
  const mes=[...new Set(advExData.map(e=>e.method))].sort();
  for(const s of sts){const o=document.createElement('option');o.value=s;o.textContent=s;st.appendChild(o);}
  for(const s of mes){const o=document.createElement('option');o.value=s;o.textContent=s;me.appendChild(o);}
  advRenderExchanges();}
 catch(err){meta.textContent='exchange shards failed to load: '+err.message+' (full file: journal/exchanges.jsonl)';}}
function advExFiltered(){const q=(document.getElementById('exq').value||'').toLowerCase();
 const st=document.getElementById('exstatus').value,me=document.getElementById('exmethod').value;
 let rows=advExData.filter(e=>(!st||String(e.status)===st)&&(!me||e.method===me)&&
  (!q||JSON.stringify(e).toLowerCase().includes(q)));
 const sort=document.getElementById('exsort').value;
 if(sort==='status')rows.sort((a,b2)=>a.status-b2.status);
 if(sort==='ms')rows.sort((a,b2)=>(b2.duration_ms||0)-(a.duration_ms||0));
 if(sort==='url')rows.sort((a,b2)=>String(a.url).localeCompare(String(b2.url)));
 return rows;}
function advRenderExchanges(){const box=document.getElementById('exrows'),meta=document.getElementById('exmeta');
 if(!box||!advExData)return;const rows=advExFiltered();
 const pages=Math.max(1,Math.ceil(rows.length/ADV_PAGE));
 if(advExPage>=pages)advExPage=pages-1;if(advExPage<0)advExPage=0;
 box.textContent='';
 for(const e of rows.slice(advExPage*ADV_PAGE,(advExPage+1)*ADV_PAGE)){
  const det=document.createElement('details');det.className='row';
  const sum=document.createElement('summary');
  sum.textContent=e.method+' '+e.url+' -> '+e.status+' | '+e.id+' | '+(e.label||e.module||'')+' | '+(e.duration_ms||0)+' ms';
  det.appendChild(sum);const div=document.createElement('div');div.className='detail';
  const pre=document.createElement('pre');
  pre.textContent=JSON.stringify(e,null,2).slice(0,12000);
  div.appendChild(pre);det.appendChild(div);box.appendChild(det);}
 meta.textContent=rows.length+' exchanges, page '+(advExPage+1)+' of '+pages+' ('+ADV_PAGE+'/page)';}
let advLogData=null,advLogPage=0;
async function advLoadLogs(){const meta=document.getElementById('logmeta');if(!meta)return;
 if(advLogData){advRenderLogs();return;}
 try{const n=window.__BOOK_LOG_SHARDS__||0;advLogData=await loadKind('logs',n);
  const fill=(id,key)=>{const sel=document.getElementById(id);
   const vals=[...new Set(advLogData.map(e=>String(e[key]||'')))].filter(v=>v!=='').sort();
   for(const v of vals){const o=document.createElement('option');o.value=v;o.textContent=v;sel.appendChild(o);}};
  fill('logsource','source');fill('logkind','kind');fill('logstatus','status');
  advRenderLogs();}
 catch(err){meta.textContent='log shards failed to load: '+err.message+' (full files: journal/*.jsonl)';}}
function advLogFiltered(){const q=(document.getElementById('logq').value||'').toLowerCase();
 const so=document.getElementById('logsource').value,ki=document.getElementById('logkind').value,st=document.getElementById('logstatus').value;
 let rows=advLogData.filter(e=>(!so||e.source===so)&&(!ki||e.kind===ki)&&(!st||e.status===st)&&
  (!q||JSON.stringify(e).toLowerCase().includes(q)));
 const sort=document.getElementById('logsort').value;
 if(sort==='rev')rows.sort((a,b2)=>b2.seq-a.seq);
 if(sort==='name')rows.sort((a,b2)=>String(a.name||'').localeCompare(String(b2.name||'')));
 return rows;}
function advRenderLogs(){const box=document.getElementById('logrows'),meta=document.getElementById('logmeta');
 if(!box||!advLogData)return;const rows=advLogFiltered();
 const pages=Math.max(1,Math.ceil(rows.length/ADV_PAGE));
 if(advLogPage>=pages)advLogPage=pages-1;if(advLogPage<0)advLogPage=0;
 const view=document.getElementById('logview').value;
 box.textContent='';
 for(const e of rows.slice(advLogPage*ADV_PAGE,(advLogPage+1)*ADV_PAGE)){
  const det=document.createElement('details');det.className='row';
  const sum=document.createElement('summary');
  sum.textContent='#'+e.seq+' ['+e.source+'] '+(e.kind||'')+' '+(e.name||'')+' '+(e.status||'')+' '+(e.ts||'');
  det.appendChild(sum);const div=document.createElement('div');div.className='detail';
  if(view==='md'){
   let obj=null;try{obj=JSON.parse(e.text);}catch(err){obj=null;}
   if(obj&&typeof obj==='object'){
    const tbl=document.createElement('table');tbl.className='kv';
    for(const k of Object.keys(obj).sort()){
     const tr=document.createElement('tr'),th=document.createElement('th'),td=document.createElement('td');
     th.textContent=k;const v=obj[k];
     td.textContent=(v!==null&&typeof v==='object')?JSON.stringify(v):String(v);
     tr.appendChild(th);tr.appendChild(td);tbl.appendChild(tr);}
    div.appendChild(tbl);
   }else{const para=document.createElement('p');para.textContent=e.text;div.appendChild(para);}
  }else{
   const pre=document.createElement('pre');pre.textContent=e.text;div.appendChild(pre);}
  if(e.truncated){const note=document.createElement('p');note.className='muted';
   note.textContent='Line capped at render ('+e.bytes+' bytes original); full line in journal/'+e.source;div.appendChild(note);}
  const cp=document.createElement('button');cp.type='button';cp.textContent='Copy log line';
  cp.setAttribute('data-copy',e.text);div.appendChild(cp);
  det.appendChild(div);box.appendChild(det);}
 meta.textContent=rows.length+' log lines, page '+(advLogPage+1)+' of '+pages+' ('+ADV_PAGE+'/page)';}
function advGoto(tab,q){advShowTab(tab);
 history.replaceState(null,'','#tab='+tab+(q?'&q='+encodeURIComponent(q):''));
 if(!q)return;
 if(tab==='exchanges'){const el=document.getElementById('exq');if(el){el.value=q;advExPage=0;advLoadExchanges();}return;}
 if(tab==='logs'){const el=document.getElementById('logq');if(el){el.value=q;advLogPage=0;advLoadLogs();}return;}
 const pane=document.querySelector('[data-tabpane="'+tab+'"]');
 if(pane){const inp=pane.querySelector('[data-f-search]');
  if(inp){inp.value=q;advApply(pane);}
  const needle=q.toLowerCase();
  for(const r of pane.querySelectorAll(':scope .rows > details.row')){
   if((r.getAttribute('data-search')||'').includes(needle)){r.open=true;r.scrollIntoView({block:'start'});break;}}}}
function advGlobalSearch(){const inp=document.getElementById('globalq'),meta=document.getElementById('globalmeta');
 if(!inp)return;const q=inp.value.trim().toLowerCase();
 if(!q){if(meta)meta.textContent='type a tool, hunter, finding, endpoint or phase name';return;}
 let hits=0,firstTab='',firstRow=null;
 for(const pane of advPanes()){
  for(const r of pane.querySelectorAll(':scope .rows > details.row')){
   if((r.getAttribute('data-search')||'').includes(q)){hits++;
    if(!firstRow){firstRow=r;firstTab=pane.getAttribute('data-tabpane');}}}}
 if(!firstRow){if(meta)meta.textContent='no row match in tabs -- try the Exchanges or Verbose logs tab search (shard-backed)';
  return;}
 advGoto(firstTab,inp.value.trim());
 if(meta)meta.textContent=hits+' row match(es) across tabs; showing '+firstTab;}
document.addEventListener('DOMContentLoaded',()=>{
 for(const btn of document.querySelectorAll('[data-tab]'))
  btn.addEventListener('click',()=>{advShowTab(btn.getAttribute('data-tab'));
   history.replaceState(null,'','#tab='+btn.getAttribute('data-tab'));});
 for(const tile of document.querySelectorAll('[data-goto-tab]'))
  tile.addEventListener('click',()=>advGoto(tile.getAttribute('data-goto-tab'),tile.getAttribute('data-goto-q')||''));
 for(const btn of document.querySelectorAll('[data-filter-q]'))
  btn.addEventListener('click',()=>{const pane=btn.closest('[data-tabpane]');
   const inp=pane?pane.querySelector('[data-f-search]'):null;
   if(inp){inp.value=btn.getAttribute('data-filter-q');advApply(pane);}});
 for(const pane of advPanes()){
  for(const el of pane.querySelectorAll('[data-f-search],[data-f-status],[data-f-sev],[data-f-sort]'))
   el.addEventListener('input',()=>advApply(pane));
  const ex=pane.querySelector('[data-expand]'),co=pane.querySelector('[data-collapse]');
  if(ex)ex.addEventListener('click',()=>pane.querySelectorAll('details.row').forEach(d=>{if(d.style.display!=='none')d.open=true;}));
  if(co)co.addEventListener('click',()=>pane.querySelectorAll('details.row').forEach(d=>d.open=false));
  const cl=pane.querySelector('[data-clear]');
  if(cl)cl.addEventListener('click',()=>{
   for(const el of pane.querySelectorAll('[data-f-search],[data-f-status],[data-f-sev]'))el.value='';
   const so=pane.querySelector('[data-f-sort]');if(so)so.value='default';
   advApply(pane);});
  advApply(pane);}
 document.addEventListener('click',async(ev)=>{
  const cp=ev.target.closest('[data-copy]');
  if(cp){try{await navigator.clipboard.writeText(cp.getAttribute('data-copy'));
    cp.textContent='Copied';}catch(e){cp.textContent='Copy failed -- select the text';}return;}
  const lk=ev.target.closest('[data-copy-link]');
  if(lk){try{await navigator.clipboard.writeText(location.href.split('#')[0]+'#'+lk.getAttribute('data-copy-link'));
    lk.textContent='Deep link copied';}catch(e){lk.textContent='Copy failed -- use #'+lk.getAttribute('data-copy-link');}return;}
  const mt=ev.target.closest('[data-md-toggle]');
  if(mt){const wrap=mt.closest('.mdwrap');
   const raw=wrap.querySelector('[data-md-raw]'),ren=wrap.querySelector('[data-md-rendered]');
   const showMd=ren.hidden;ren.hidden=!showMd;raw.hidden=showMd;
   mt.textContent=showMd?'Raw view':'Markdown view';}});
 const exq=document.getElementById('exq');
 if(exq){for(const id of ['exq','exstatus','exmethod','exsort'])
   document.getElementById(id).addEventListener('input',()=>{advExPage=0;advRenderExchanges();});
  document.getElementById('exprev').addEventListener('click',()=>{advExPage--;advRenderExchanges();});
  document.getElementById('exnext').addEventListener('click',()=>{advExPage++;advRenderExchanges();});}
 const logq=document.getElementById('logq');
 if(logq){for(const id of ['logq','logsource','logkind','logstatus','logsort','logview'])
   document.getElementById(id).addEventListener('input',()=>{advLogPage=0;advRenderLogs();});
  document.getElementById('logprev').addEventListener('click',()=>{advLogPage--;advRenderLogs();});
  document.getElementById('lognext').addEventListener('click',()=>{advLogPage++;advRenderLogs();});
  document.getElementById('logclear').addEventListener('click',()=>{
   for(const id of ['logq','logsource','logkind','logstatus'])document.getElementById(id).value='';
   advLogPage=0;advRenderLogs();});}
 const gq=document.getElementById('globalq');
 if(gq){document.getElementById('globalsearch').addEventListener('click',advGlobalSearch);
  gq.addEventListener('keydown',e=>{if(e.key==='Enter'){e.preventDefault();advGlobalSearch();}});
  document.getElementById('backtop').addEventListener('click',()=>window.scrollTo({top:0,behavior:'smooth'}));}
 document.addEventListener('keydown',e=>{
  const tag=(e.target&&e.target.tagName)||'';
  const typing=tag==='INPUT'||tag==='SELECT'||tag==='TEXTAREA';
  if(e.key==='Escape'&&typing){e.target.blur();return;}
  if(typing||e.ctrlKey||e.metaKey||e.altKey)return;
  if(e.key==='/'){const el=document.getElementById('globalq');
   if(el){e.preventDefault();el.focus();el.select();}return;}
  if(/^[0-9]$/.test(e.key)){const btns=Array.from(document.querySelectorAll('[data-tab]'));
   const i=e.key==='0'?9:parseInt(e.key,10)-1;
   if(btns[i])advGoto(btns[i].getAttribute('data-tab'),'',);}});
 const hash=new URLSearchParams(location.hash.replace(/^#/,''));
 // Only the index has a tab bar; chapter panes stay visible.
 if(document.querySelector('[data-tab]')){
  if(hash.get('tab'))advShowTab(hash.get('tab'));else advShowTab('overview');}
 const q=hash.get('q');
 if(q&&hash.get('tab'))advGoto(hash.get('tab'),q);
 else if(q){const pane=document.querySelector('[data-tabpane]:not([style*="none"]) [data-f-search]');
  if(pane){pane.value=q;advApply(pane.closest('[data-tabpane]'));}}});
window.addEventListener('beforeprint',()=>{for(const p of advPanes())p.style.display='';
 document.querySelectorAll('details.row').forEach(d=>d.open=true);});
`
