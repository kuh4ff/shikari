package main

// Session book (16 Dec 2026 design, build after new127): the
// full-verbose book inside every report bundle. Hybrid static
// book -- index.html shell (TOC, exec summary, search), static
// chapters per tool/hunter, JS data shards for huge datasets
// (URLs 5,000/shard, exchanges 1,000/shard, file:// safe via
// dynamic <script>, never fetch), raw/ + evidence/ files.
// Existing bundle files (3 PDFs, findings.json/sarif) stay as a
// subset; book_version: 1 marks the extension.
//
// Honesty rules from the design: a tool/hunter that did not run
// gets NO chapter (appendix row with reason + consequence);
// subprocess tools' internal HTTP is NOT claimed archived;
// archive policy + counts print on the cover; capture missing =
// book says so, never invents exchanges.

import (
	"encoding/json"
	"fmt"
	"html"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"

	"shikari/core"
)

const bookVersion = 1

type bookStats struct {
	URLs              int    `json:"urls"`
	Exchanges         int    `json:"exchanges"`
	Retained          int    `json:"retained_evidence"`
	ToolRuns          int    `json:"tool_runs"`
	Chapters          int    `json:"chapters"`
	CaptureFound      bool   `json:"capture_found"`
	URLShards         int    `json:"url_shards"`
	ExchShards        int    `json:"exchange_shards"`
	LogLines          int    `json:"log_lines"`
	LogShards         int    `json:"log_shards"`
	SingleFileBytes   int    `json:"single_file_bytes,omitempty"`
	SingleFileSkipped string `json:"single_file_skipped,omitempty"`
}

type bookEndpoint struct {
	Method string
	URL    string
	Source string
	Extra  string // other scalar inventory fields, k=v
}

// bookLogLine is one verbose log line (checkpoints/events/
// toolruns) for the Logs tab shards. Text is the full redacted
// line, capped per line with the cap named (Truncated/Bytes);
// Kind/Name/Status/TS are parsed out for filtering when the
// line is JSON, empty when it is not.
type bookLogLine struct {
	Seq       int    `json:"seq"`
	Source    string `json:"source"`
	TS        string `json:"ts,omitempty"`
	Kind      string `json:"kind,omitempty"`
	Name      string `json:"name,omitempty"`
	Status    string `json:"status,omitempty"`
	Text      string `json:"text"`
	Bytes     int    `json:"bytes"`
	Truncated bool   `json:"truncated,omitempty"`
}

type bookData struct {
	URLs      []string
	Endpoints []bookEndpoint
	Exchanges []core.Exchange
	ToolRuns  []core.ToolRun
	Stats     bookStats
	// Unparseable JSONL lines, counted and named in the report
	// instead of silently dropped (audit: 49 exchange lines).
	BadExchangeLines int
	BadToolRunLines  int
	// CoverageLines: stage ledger + asset-store gaps folded from
	// coverage.jsonl + discovery/assets.json (next-wave A), the
	// same lines report and TUI render.
	CoverageLines []string
	// LogLines: full verbose logs for the Logs tab (lane C).
	LogLines []bookLogLine
}

func redactBookText(s string) string {
	return core.RedactCaptureText(redactBundleText(s))
}

// redactBookHeader mirrors capture-time header redaction at
// render: sensitive names lose their value entirely.
func redactBookHeader(name, value string) string {
	lk := strings.ToLower(name)
	if lk == "authorization" || lk == "cookie" || lk == "set-cookie" ||
		lk == "x-api-key" || lk == "proxy-authorization" ||
		strings.Contains(lk, "token") || strings.Contains(lk, "secret") ||
		strings.Contains(lk, "session") {
		return "[REDACTED]"
	}
	return redactBookText(value)
}

func loadBookData(runDir string) *bookData {
	d := &bookData{}
	d.CoverageLines = coverageReportLines(runDir)
	// URLs from inventory endpoints (method + url rows).
	var inv struct {
		Endpoints []map[string]any `json:"endpoints"`
	}
	if readJSONFile(filepath.Join(runDir, "inventory.json"), &inv) {
		for _, ep := range inv.Endpoints {
			url, _ := ep["url"].(string)
			if url == "" {
				continue
			}
			method, _ := ep["method"].(string)
			if method == "" {
				method = "GET"
			}
			source, _ := ep["source"].(string)
			var extra []string
			for k, v := range ep {
				if k == "method" || k == "url" || k == "source" {
					continue
				}
				switch v.(type) {
				case string, float64, bool:
					extra = append(extra, fmt.Sprintf("%s=%v", k, v))
				}
			}
			sort.Strings(extra)
			redURL := redactBookText(core.RedactURLQuery(url))
			d.Endpoints = append(d.Endpoints, bookEndpoint{
				Method: method, URL: redURL,
				Source: redactBookText(source),
				Extra:  redactBookText(strings.Join(extra, " ")),
			})
			d.URLs = append(d.URLs, method+" "+redURL)
		}
	}
	sort.Strings(d.URLs)
	d.URLs = dedupStrings(d.URLs)
	// Captured exchanges + tool runs (already redacted at capture;
	// redact again at render as defence in depth).
	if data, err := os.ReadFile(filepath.Join(runDir, "exchanges.jsonl")); err == nil {
		d.Stats.CaptureFound = true
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			var ex core.Exchange
			if json.Unmarshal([]byte(line), &ex) != nil {
				d.BadExchangeLines++
			} else {
				ex.URL = redactBookText(ex.URL)
				ex.FinalURL = redactBookText(ex.FinalURL)
				ex.Label = redactBookText(ex.Label)
				// Headers too: capture redacts them, but the
				// builder is defence-in-depth -- a hand-edited or
				// pre-capture exchanges.jsonl must not leak a
				// cookie into shards/evidence (lane F canary).
				for k, v := range ex.ReqHeaders {
					ex.ReqHeaders[k] = redactBookHeader(k, v)
				}
				for k, v := range ex.RespHeaders {
					ex.RespHeaders[k] = redactBookHeader(k, v)
				}
				ex.ReqBody = redactBookText(ex.ReqBody)
				ex.RespBody = redactBookText(ex.RespBody)
				ex.Error = redactBookText(ex.Error)
				d.Exchanges = append(d.Exchanges, ex)
				if ex.Retained {
					d.Stats.Retained++
				}
			}
		}
	}
	if data, err := os.ReadFile(filepath.Join(runDir, "toolruns.jsonl")); err == nil {
		d.Stats.CaptureFound = true
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			var tr core.ToolRun
			if json.Unmarshal([]byte(line), &tr) != nil {
				d.BadToolRunLines++
			} else {
				for i := range tr.Argv {
					tr.Argv[i] = redactBookText(tr.Argv[i])
				}
				tr.StdoutExcerpt = redactBookText(tr.StdoutExcerpt)
				tr.StderrExcerpt = redactBookText(tr.StderrExcerpt)
				tr.Error = redactBookText(tr.Error)
				d.ToolRuns = append(d.ToolRuns, tr)
			}
		}
	}
	// Verbose logs: every line of checkpoints/events/toolruns,
	// redacted, for the Logs tab shards. This is the full set,
	// not the 2,000-line logs.pdf excerpt.
	seq := 0
	for _, name := range []string{"checkpoints.jsonl", "events.jsonl", "toolruns.jsonl"} {
		data, err := os.ReadFile(filepath.Join(runDir, name))
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			seq++
			red := redactBookText(line)
			ll := bookLogLine{Seq: seq, Source: name, Bytes: len(line)}
			var obj map[string]any
			if json.Unmarshal([]byte(line), &obj) == nil {
				get := func(keys ...string) string {
					for _, k := range keys {
						if v, ok := obj[k].(string); ok && v != "" {
							return redactBookText(v)
						}
					}
					return ""
				}
				ll.TS = get("ts", "time", "timestamp", "started_at")
				ll.Kind = get("kind", "step", "type", "event", "phase")
				ll.Name = get("name", "item", "tool", "module", "label", "id")
				ll.Status = get("status", "state", "verdict")
			}
			if len(red) > 8000 {
				ll.Text = red[:8000]
				ll.Truncated = true
			} else {
				ll.Text = red
			}
			d.LogLines = append(d.LogLines, ll)
		}
	}
	d.Stats.URLs = len(d.URLs)
	d.Stats.Exchanges = len(d.Exchanges)
	d.Stats.ToolRuns = len(d.ToolRuns)
	d.Stats.LogLines = len(d.LogLines)
	return d
}

func dedupStrings(in []string) []string {
	out := in[:0]
	var prev string
	for i, s := range in {
		if i == 0 || s != prev {
			out = append(out, s)
		}
		prev = s
	}
	return out
}

// shardJS renders one JS data shard. JSON-in-JS escaping:
// </script> breakout and U+2028/U+2029 are neutralised; this is
// a separate attack surface from HTML escaping and is tested.
func shardJS(name string, payload any) []byte {
	data, _ := json.Marshal(payload)
	s := string(data)
	s = strings.ReplaceAll(s, "</", `<\/`)
	s = strings.ReplaceAll(s, "\u2028", `\u2028`)
	s = strings.ReplaceAll(s, "\u2029", `\u2029`)
	return []byte(fmt.Sprintf("window.__SHIKARI_SHARD__(%s,%s);\n", strconv.Quote(name), s))
}

const bookCSP = `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline' 'self'; script-src 'unsafe-inline' 'self'; img-src data:; base-uri 'none'; form-action 'none'">`

func bookPage(title, body string, depth int) []byte {
	p := strings.Repeat("../", depth)
	nav := "<nav class=\"booknav\" aria-label=\"Report navigation\">"
	for _, l := range [][2]string{
		{"index.html", "Overview"}, {"index.html#tab=confirmed", "Confirmed"},
		{"index.html#tab=candidates", "Candidates"}, {"index.html#tab=needs-review", "Needs review"},
		{"index.html#tab=endpoints", "Endpoints"}, {"index.html#tab=tools", "Tools"},
		{"index.html#tab=hunters", "Hunters"}, {"index.html#tab=phases", "Phases"},
		{"index.html#tab=exchanges", "Exchanges"}, {"index.html#tab=logs", "Verbose logs"},
		{"index.html#tab=modes", "Modes & payable"}, {"index.html#tab=chapters", "Chapters"},
		{"chapters/findings.html", "Findings chapter"},
		{"chapters/run-journal.html", "Run journal"},
		{"chapters/next-steps.html", "Next steps"},
		{"chapters/appendix-inventory.html", "Appendix"},
	} {
		nav += fmt.Sprintf("<a href=\"%s%s\">%s</a> ", p, l[0], l[1])
	}
	nav += "</nav>"
	return []byte(fmt.Sprintf(`<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">%s<meta name="viewport" content="width=device-width,initial-scale=1"><title>%s</title><link rel="stylesheet" href="%sassets/book.css"></head><body>%s%s<script src="%sassets/book.js"></script></body></html>`+"\n",
		bookCSP, html.EscapeString(title), p, nav, body, p))
}

func esc(s string) string { return html.EscapeString(redactBookText(s)) }

// toolChapterPill: "ran xN" only when every run completed;
// otherwise the distinct status mix with counts.
func toolChapterPill(runs []core.ToolRun) string {
	byStatus := map[string]int{}
	for _, tr := range runs {
		st := tr.Status
		if st == "" {
			st = "done"
		}
		byStatus[st]++
	}
	if len(byStatus) == 1 && byStatus["done"] == len(runs) {
		return fmt.Sprintf("ran x%d", len(runs))
	}
	var parts []string
	for st, n := range byStatus {
		parts = append(parts, fmt.Sprintf("%s x%d", st, n))
	}
	sort.Strings(parts)
	return strings.Join(parts, ", ")
}

func funnelTable(rows [][2]string) string {
	var b strings.Builder
	b.WriteString("<table><tr><th>Stage</th><th>Count / note</th></tr>")
	for _, r := range rows {
		fmt.Fprintf(&b, "<tr><td>%s</td><td>%s</td></tr>", esc(r[0]), esc(r[1]))
	}
	b.WriteString("</table>")
	return b.String()
}

// buildSessionBookFiles returns relpath -> bytes for every book
// file except index.html (returned separately as shell) and the
// existing bundle files. All text is redacted before render.
func buildSessionBookFiles(m *bundleModel, runDir string) (map[string][]byte, []byte, bookStats, error) {
	d := loadBookData(runDir)
	files := map[string][]byte{}
	files["assets/book.css"] = []byte(bookCSS + advCSS)
	files["assets/book.js"] = []byte(bookJS + advJS)
	ctx := newAdvCtx(m, d)

	// --- data shards ---
	urlShards := 0
	for i := 0; i < len(d.URLs); i += 5000 {
		end := minInt(i+5000, len(d.URLs))
		urlShards++
		name := fmt.Sprintf("urls-%04d", urlShards)
		files["data/"+name+".js"] = shardJS(name, d.URLs[i:end])
	}
	exShards := 0
	for i := 0; i < len(d.Exchanges); i += 1000 {
		end := minInt(i+1000, len(d.Exchanges))
		exShards++
		name := fmt.Sprintf("exchanges-%04d", exShards)
		files["data/"+name+".js"] = shardJS(name, d.Exchanges[i:end])
	}
	logShards := 0
	for i := 0; i < len(d.LogLines); i += 1000 {
		end := minInt(i+1000, len(d.LogLines))
		logShards++
		name := fmt.Sprintf("logs-%04d", logShards)
		files["data/"+name+".js"] = shardJS(name, d.LogLines[i:end])
	}
	d.Stats.URLShards = urlShards
	d.Stats.ExchShards = exShards
	d.Stats.LogShards = logShards

	// --- tool chapters (only tools that actually ran) ---
	toolRunsByTool := map[string][]core.ToolRun{}
	var toolOrder []string
	for _, tr := range d.ToolRuns {
		tool := canonicalToolName(tr.Tool)
		if _, ok := toolRunsByTool[tool]; !ok {
			toolOrder = append(toolOrder, tool)
		}
		toolRunsByTool[tool] = append(toolRunsByTool[tool], tr)
	}
	sort.Strings(toolOrder)
	var toc []string
	searchIndex := map[string][]string{}
	addSearch := func(term, chapter string) {
		term = strings.ToLower(term)
		searchIndex[term] = append(searchIndex[term], chapter)
	}
	for _, tool := range toolOrder {
		runs := toolRunsByTool[tool]
		slug := slugify(tool)
		chapter := "chapters/tool-" + slug + ".html"
		toc = append(toc, chapter)
		addSearch(tool, chapter)
		ctx.chapterOfTool[normKey(tool)] = chapter
		var b strings.Builder
		// Lane A audit: pill said "ran" for 56/56 chapters
		// while 20 registry statuses were not ran. Pill now
		// carries the actual status mix.
		fmt.Fprintf(&b, "<h1>%s <span class=\"pill\">%s</span></h1>", esc(tool), esc(toolChapterPill(runs)))
		b.WriteString("<h2>Kya kiya, kyun</h2><p>External tool run captured by the runner tee: exact argv, exit code, duration, output excerpt and full-artifact link below. Requests this tool made internally are NOT archived by SHIKARI (subprocess HTTP is invisible to the core client) -- its own output records are in raw/ and journal/artifacts/.</p>")
		if reg := ctx.registryByKey[normKey(tool)]; reg != nil && reg.Kind == "tool" {
			_, regAction := rowStateAction(*reg)
			b.WriteString("<h2>Registry row</h2>" + kvTable([][2]string{
				{"status", pill(reg.Status)},
				{"class", esc(rowClassLabel(*reg) + " -- " + toolClassMeaningHinglish(rowClassLabel(*reg)))},
				{"reason (exact)", esc(reg.Reason)},
				{"next action (one)", esc(regAction)},
				{"runs / cand / conf / rej", fmt.Sprintf("%d / %d / %d / %d", reg.Runs, reg.Candidates, reg.Confirmed, reg.Rejected)},
			}))
		}
		// Journal invocations (argv/exit/output/artifact drill-down).
		seenRec := map[string]bool{}
		for _, rec := range ctx.journalFor(tool) {
			if rec.Kind != "tool" || seenRec[rec.ID] {
				continue
			}
			seenRec[rec.ID] = true
			fmt.Fprintf(&b, "<h2>Invocation %s -- %s</h2>", esc(rec.ID), esc(rec.Status))
			b.WriteString(ctx.invocationDetail(rec, "../"))
		}
		if len(seenRec) == 0 {
			for _, tr := range runs {
				fmt.Fprintf(&b, "<h2>Run %s</h2><p>%s | exit %d | %s</p><p><code>%s</code></p>",
					esc(tr.ID), esc(tr.TS), tr.ExitCode, fmtMS(tr.DurationMS), esc(strings.Join(tr.Argv, " ")))
				b.WriteString(codeBlock(tr.StdoutExcerpt, 6000, "Full output in raw/ + journal/artifacts/ when written."))
				if tr.StderrExcerpt != "" {
					b.WriteString("<h3>Stderr excerpt</h3>" + codeBlock(tr.StderrExcerpt, 3000, ""))
				}
			}
		}
		if fs := ctx.findingsFor("tools_"+tool, tool); len(fs) > 0 {
			b.WriteString("<h2>Rows produced</h2>")
			for _, f := range fs {
				b.WriteString(ctx.findingRow(f, "../", false))
			}
		}
		fmt.Fprintf(&b, "<p>Raw: <a href=\"../raw/%s/argv.txt\">argv.txt</a> <a href=\"../raw/%s/stdout.txt\">stdout.txt</a> | Index: <a href=\"../index.html#tab=tools\">Tools tab (all registry tools)</a></p>", slug, slug)
		files[chapter] = bookPage(tool, b.String(), 1)
		// Raw files: full artifact text when present, else the
		// capture excerpt, else a NAMED reason -- never a
		// 21-byte placeholder shell (audit raw placeholder).
		var argvTxt, outTxt strings.Builder
		for _, tr := range runs {
			fmt.Fprintf(&argvTxt, "%s status=%s exit=%d ms=%d ts=%s argv: %s\n", tr.ID, tr.Status, tr.ExitCode, tr.DurationMS, tr.TS, strings.Join(tr.Argv, " "))
			if tr.Reason != "" {
				fmt.Fprintf(&argvTxt, "  reason: %s\n", tr.Reason)
			}
			fmt.Fprintf(&outTxt, "=== %s status=%s exit=%d stdout_bytes=%d ===\n", tr.ID, tr.Status, tr.ExitCode, tr.StdoutBytes)
			full := ""
			if m.Journal != nil {
				for _, cand := range []string{"journal/artifacts/" + tr.ID + ".stdout.txt", "journal/artifacts/" + normKey(tool) + ".out"} {
					if data, ok := m.Journal.ArtifactFiles[cand]; ok && len(data) > 0 {
						full = string(data)
						break
					}
				}
			}
			switch {
			case full != "":
				outTxt.WriteString(full + "\n[full output artifact also in journal/artifacts/]\n")
			case tr.StdoutExcerpt != "":
				outTxt.WriteString(tr.StdoutExcerpt + "\n")
				if tr.Truncated {
					outTxt.WriteString("[excerpt truncated at capture cap; stdout_bytes above is the true size; full artifact in journal/artifacts/ when the runner wrote one]\n")
				}
			case tr.OutputSuppressed:
				outTxt.WriteString("[output suppressed at capture: secret-bearing tool, byte counts only by design]\n")
			case tr.StdoutBytes == 0:
				fmt.Fprintf(&outTxt, "[no stdout: tool produced 0 bytes, status=%s exit=%d reason=%s -- degraded-empty is not proof of a clean scan]\n", tr.Status, tr.ExitCode, firstNonEmpty(tr.Reason, tr.Error))
			default:
				fmt.Fprintf(&outTxt, "[stdout excerpt missing although stdout_bytes=%d: capture gap, status=%s reason=%s; check journal/artifacts/ and journal/toolruns.jsonl]\n", tr.StdoutBytes, tr.Status, firstNonEmpty(tr.Reason, tr.Error))
			}
			if tr.StderrExcerpt != "" {
				outTxt.WriteString("--- stderr excerpt ---\n" + tr.StderrExcerpt + "\n")
			}
		}
		files["raw/"+slug+"/argv.txt"] = []byte(redactBookText(argvTxt.String()))
		files["raw/"+slug+"/stdout.txt"] = []byte(redactBookText(outTxt.String()))
	}

	// --- hunter chapters from scorecard (ran only) ---
	exByLabel := map[string]int{}
	for _, ex := range d.Exchanges {
		exByLabel[ex.Label]++
	}
	var appendixRows []hunterScore
	for _, sc := range m.Scorecard {
		if sc.Status != "done" && sc.Status != "ran" {
			appendixRows = append(appendixRows, sc)
			// Chapter phir bhi banta hai: report.md har hunter
			// row se chapter link karta hai, 404 nahi chalega.
		}
		slug := slugify(sc.Module)
		chapter := "chapters/hunter-" + slug + ".html"
		toc = append(toc, chapter)
		addSearch(sc.Module, chapter)
		ctx.chapterOfScore[normKey(sc.Module)] = chapter
		var b strings.Builder
		fmt.Fprintf(&b, "<h1>%s <span class=\"pill\">%s</span></h1>", esc(sc.Module), esc(sc.Status))
		fmt.Fprintf(&b, "<h2>Kya kiya, kyun</h2>%s", mdHTML(sc.Evaluation))
		b.WriteString("<h2>Output funnel</h2>")
		b.WriteString(funnelTable([][2]string{
			{"candidates", strconv.Itoa(sc.Candidates)},
			{"confirmed", strconv.Itoa(sc.Confirmed)},
			{"rejected", strconv.Itoa(sc.Rejected)},
			{"exchanges captured (labelled)", strconv.Itoa(exByLabel[sc.Module])},
		}))
		if reg := ctx.registryByKey[normKey(sc.Module)]; reg != nil {
			b.WriteString("<h2>Registry row</h2>" + kvTable([][2]string{
				{"id / name", esc(reg.ID + " " + reg.Name)},
				{"status", pill(reg.Status)}, {"reason (exact)", esc(reg.Reason)},
				{"runs / cand / conf / rej", fmt.Sprintf("%d / %d / %d / %d", reg.Runs, reg.Candidates, reg.Confirmed, reg.Rejected)},
			}))
		}
		if sc.Reason != "" {
			fmt.Fprintf(&b, "<h2>Galtiyaan / skips / detail</h2>%s", mdHTML(sc.Reason))
		}
		if sc.Fix != "" {
			b.WriteString("<h2>Fix</h2>" + mdHTML(sc.Fix))
		}
		// Journal records for this module.
		if recs := ctx.journalFor(sc.Module); len(recs) > 0 {
			b.WriteString("<h2>Journal records</h2><div class=\"tw\"><table><thead><tr><th>Kind</th><th>Name</th><th>Status</th><th>ms</th><th>Source</th><th>Reason</th></tr></thead><tbody>")
			for _, rec := range recs {
				fmt.Fprintf(&b, "<tr><td>%s</td><td>%s</td><td>%s</td><td>%d</td><td>%s</td><td>%s</td></tr>",
					esc(rec.Kind), esc(rec.Name), pill(rec.Status), rec.DurationMS, esc(rec.Source), esc(rec.Reason))
			}
			b.WriteString("</tbody></table></div>")
		}
		// Finding rows: full proof/signals drill-down, or named empty.
		fs := ctx.findingsFor(sc.Module)
		b.WriteString("<h2>Finding rows from this module</h2>")
		if len(fs) == 0 {
			b.WriteString("<p>No candidate/confirmed/rejected row carries this module name in this run. Ran-clean means nothing fired on the tested surface -- not proof of absence. Detail/reason above is what this hunter actually did.</p>")
		} else {
			for _, f := range fs {
				b.WriteString(ctx.findingRow(f, "../", false))
			}
		}
		b.WriteString("<h2>Captured exchanges</h2>")
		b.WriteString(exchangeSamples(ctx, ctx.exchangesFor(sc.Module), "../", 5,
			"No exchanges labelled with this module (subprocess work, unattributed capture, or none sent via core client). All exchanges: index Exchanges tab / journal/exchanges.jsonl."))
		b.WriteString("<p>Index: <a href=\"../index.html#tab=hunters\">Hunters tab (all 121)</a></p>")
		files[chapter] = bookPage(sc.Module, b.String(), 1)
	}

	// --- har registry row ka raw/status/chapter (TOOL-OUTPUT) ---
	// Bina-toolrun tools/hunters ka bhi ek hi jagah hisaab:
	// raw/<slug>/status.txt (status+wajah+next action, output
	// nahi hai saaf likha) + stdout.txt named no-output +
	// chapter. Report.md ke direct links kabhi 404 nahi.
	for _, r := range m.Registry {
		slug := slugify(canonicalToolName(r.ID))
		state, action := rowStateAction(r)
		excerpt, hasRun := toolOutputExcerpt(m, r)
		statusTxt := fmt.Sprintf("tool/hunter: %s (%s)\nkind: %s class: %s module: %s\nstatus: %s (%s)\nruns: %d candidates/confirmed/rejected: %d/%d/%d\nreason: %s\noutput excerpt: %s\nnext action: %s\n",
			r.ID, r.Name, r.Kind, rowClassLabel(r), r.Module, r.Status, state,
			r.Runs, r.Candidates, r.Confirmed, r.Rejected, r.Reason, excerpt, action)
		if !hasRun {
			statusTxt += "no run record: is tool ka toolrun nahi bana, isliye output nahi hai -- wajah upar reason me hai, ye file usi ka status record hai.\n"
		}
		files["raw/"+slug+"/status.txt"] = []byte(redactBookText(statusTxt))
		if _, ok := files["raw/"+slug+"/stdout.txt"]; !ok {
			files["raw/"+slug+"/stdout.txt"] = []byte(redactBookText("[no output: " + excerpt + "]\nstatus: " + r.Status + "\nreason: " + r.Reason + "\n"))
		}
		if _, ok := files["raw/"+slug+"/argv.txt"]; !ok {
			files["raw/"+slug+"/argv.txt"] = []byte(redactBookText("[no argv: no run record for " + r.ID + "; status=" + r.Status + " reason=" + r.Reason + "]\n"))
		}
		chapter := "chapters/tool-" + slug + ".html"
		if r.Kind == "hunter" {
			chapter = "chapters/hunter-" + slug + ".html"
		}
		if _, ok := files[chapter]; !ok {
			var b strings.Builder
			fmt.Fprintf(&b, "<h1>%s <span class=\"pill\">%s</span></h1>", esc(r.ID+" "+r.Name), esc(r.Status))
			b.WriteString("<h2>Registry row</h2>" + kvTable([][2]string{
				{"kind / class", esc(r.Kind + " / " + rowClassLabel(r))},
				{"status", pill(r.Status)},
				{"reason (exact)", esc(r.Reason)},
				{"output excerpt", esc(excerpt)},
				{"next action (one)", esc(action)},
			}))
			if !hasRun {
				b.WriteString("<p>No run record: is row ka toolrun nahi bana, output nahi hai -- wajah reason me named hai. Status file: <a href=\"../raw/" + slug + "/status.txt\">raw/" + slug + "/status.txt</a></p>")
			}
			fmt.Fprintf(&b, "<p>Raw: <a href=\"../raw/%s/stdout.txt\">stdout.txt</a> <a href=\"../raw/%s/status.txt\">status.txt</a> <a href=\"../raw/%s/argv.txt\">argv.txt</a></p>", slug, slug, slug)
			files[chapter] = bookPage(r.ID, b.String(), 1)
			toc = append(toc, chapter)
			addSearch(r.ID, chapter)
		}
	}

	// --- run journal chapter: every record, drill-down ---
	{
		var jb strings.Builder
		jb.WriteString("<h1>Run journal -- jo bhi hua, yahan hai</h1>")
		jb.WriteString("<p>One record per tool/hunter/phase/verdict invocation, generated from the run journal (<a href=\"../journal/run-journal.jsonl\">journal/run-journal.jsonl</a>). Ran-clean with zero findings is a done row. Skipped/blocked/failed/timeout carry the exact reason. Drill into any row for argv, exit, duration, output excerpt and full-artifact link.</p>")
		jb.WriteString("<section data-tabpane=\"journal\">")
		if m.Journal != nil && len(m.Journal.Records) > 0 {
			jb.WriteString(advControls(statusOptions(m.Journal.Records, func(r journalRecord) string { return r.Status }), false))
			jb.WriteString("<div class=\"rows\">")
			for _, r := range m.Journal.Records {
				exit := "not recorded"
				if r.ExitCode != nil {
					exit = strconv.Itoa(*r.ExitCode)
				}
				head := fmt.Sprintf("<strong>%s</strong> %s <span class=\"muted\">%s | %s | exit %s | %s | stdout %s | %s</span>",
					esc(r.Name), pill(r.Status), esc(r.Kind), esc(r.ID), esc(exit), fmtMS(r.DurationMS), fmtBytes(int64(r.StdoutBytes)), esc(r.Source))
				var detail string
				if r.Kind == "tool" {
					detail = ctx.invocationDetail(r, "../")
				} else {
					detail = kvTable([][2]string{
						{"record", "<code>" + esc(r.ID) + "</code> (" + esc(r.Kind) + ", source " + esc(r.Source) + ")"},
						{"status", pill(r.Status)}, {"time", esc(r.TS)},
						{"duration", fmtMS(r.DurationMS)},
						{"argv", "<code>" + esc(strings.Join(r.Argv, " ")) + "</code>"},
						{"reason / detail", esc(r.Reason)}, {"evidence gap", esc(r.EvidenceGap)},
					})
					if r.Status == "running" {
						detail += "<p><strong>Still 'running' at report time:</strong> never recorded completion -- partial, not done.</p>"
					}
				}
				jb.WriteString(advRow(r.Kind+" "+r.Name+" "+r.Status+" "+r.Reason+" "+strings.Join(r.Argv, " "),
					r.Status, "", r.Name, int64(r.StdoutBytes), r.DurationMS, 0, 0, head, detail))
			}
			jb.WriteString("</div>")
		} else {
			jb.WriteString("<p>No journal records in this run dir -- no invocation was recorded. That is a coverage gap, not proof nothing ran.</p>")
		}
		jb.WriteString("</section>")
		rc := registryCounts(m.Registry)
		fmt.Fprintf(&jb, "<h2>Registry accounting (%d rows)</h2><p>%d rows: %s. Per-row class, reasons and next action: <a href=\"../journal/registry-accounting.json\">journal/registry-accounting.json</a> and the index Tools/Hunters tabs.</p>",
			rc["registry_rows"], rc["registry_rows"], registryStatusHeadline(m.Registry))
		jb.WriteString("<h3>Tool classes -- catalog ka hisaab</h3>")
		for _, line := range toolClassCensusLines(m.Registry) {
			jb.WriteString("<p>" + esc(line) + "</p>")
		}
		jb.WriteString(ctx.reconcileHTML())
		files["chapters/run-journal.html"] = bookPage("Run journal", jb.String(), 1)
		addSearch("journal", "chapters/run-journal.html")
	}

	// --- cover / timeline / findings / next-steps / appendix ---
	toc = append([]string{"chapters/00-cover-scope.html", "chapters/01-timeline.html", "chapters/run-journal.html"}, toc...)
	toc = append(toc, "chapters/findings.html", "chapters/coverage.html", "chapters/next-steps.html", "chapters/appendix-inventory.html")
	archiveNote := fmt.Sprintf("Archive policy: metadata for every exchange; full evidence retained for errors, status>=400 and every 100th exchange (sampled). Exchanges total %d, retained %d, URLs %d, tool runs %d. Capture found: %v.",
		d.Stats.Exchanges, d.Stats.Retained, d.Stats.URLs, d.Stats.ToolRuns, d.Stats.CaptureFound)
	if !d.Stats.CaptureFound {
		archiveNote += " No capture files in this run dir (hunt ran before capture layer or capture off) -- chapters are built from inventory/scorecard only, exchanges are NOT invented."
	}
	files["chapters/00-cover-scope.html"] = bookPage("Cover",
		fmt.Sprintf("<h1>SHIKARI Session Book</h1><p>Target: <code>%s</code> | Run: %s | Generated: %s | Version: %s | book_version: %d</p><p>%s</p><p>%s</p><p>Authorised scope only. Redaction at capture; hashes in SHA256SUMS verify byte identity, not authorship.</p><p>Full data: <a href=\"../index.html\">index.html</a> tabs (tools / hunters / candidates / confirmed / endpoints / exchanges, all drill-down).</p>",
			esc(m.Target), esc(m.RunID), esc(m.GeneratedAt.Format("2 Jan 2006 15:04 MST")), esc(m.Version), bookVersion, esc(m.Coverage), esc(archiveNote))+
			mdHTML(m.Narrative)+ctx.reconcileHTML(), 1)

	var tl strings.Builder
	fmt.Fprintf(&tl, "<h1>Timeline</h1><p>Display excerpt: first %d of %d log line(s). The <strong>full</strong> verbose logs (%d line(s)) are searchable in the <a href=\"../index.html#tab=logs\">index Verbose logs tab</a> (data/logs-*.js shards) and ship untruncated in journal/*.jsonl (manifest-hashed).</p><pre>", len(m.LogLines), m.LogTotal, len(d.LogLines))
	for _, l := range m.LogLines {
		tl.WriteString(esc(l) + "\n")
	}
	tl.WriteString("</pre>")
	files["chapters/01-timeline.html"] = bookPage("Timeline", tl.String(), 1)

	var fb strings.Builder
	fb.WriteString("<h1>Findings -- all partitions, full proof</h1>")
	fb.WriteString("<section data-tabpane=\"findings\">")
	writePartition := func(title string, rows []bundleFinding, empty string) {
		fmt.Fprintf(&fb, "<h2>%s (%d)</h2>", esc(title), len(rows))
		if len(rows) == 0 {
			fb.WriteString("<p>" + esc(empty) + "</p>")
			return
		}
		for _, f := range rows {
			fb.WriteString(ctx.findingRow(f, "../", false))
		}
	}
	writePartition("Confirmed", m.Findings, "No confirmed findings in this run.")
	writePartition("Candidates (not findings)", m.Candidates, "No unconfirmed candidates remain.")
	writePartition("Needs review", m.NeedsReview, "No needs-review rows.")
	writePartition("Rejected", m.Rejected, "No rejected rows recorded.")
	fb.WriteString("</section>")
	files["chapters/findings.html"] = bookPage("Findings", fb.String(), 1)
	addSearch("findings", "chapters/findings.html")

	{
		var cb strings.Builder
		cb.WriteString("<h1>Coverage ledger -- kya test hua, kya bacha, kyun</h1>")
		cb.WriteString("<p>Folded from coverage.jsonl (recon/crawl/hunt/validate/report stage records, hash-chained) and the typed asset store (discovery/assets.json). A stage or cell not tested is named with its reason; absence of records is a gap, never tested. Phase drill-down: <a href=\"../index.html#tab=phases\">index Phases tab</a>.</p>")
		if len(d.CoverageLines) == 0 {
			cb.WriteString("<p>No coverage ledger lines recorded -- stage coverage is not proven.</p>")
		} else {
			var md strings.Builder
			for _, l := range d.CoverageLines {
				md.WriteString("- " + l + "\n")
			}
			cb.WriteString(mdHTML(md.String()))
		}
		cb.WriteString(surfaceChainsHTML(m))
		files["chapters/coverage.html"] = bookPage("Coverage", cb.String(), 1)
		addSearch("coverage", "chapters/coverage.html")
	}
	files["chapters/next-steps.html"] = bookPage("Next steps", nextStepsHTML(m, d, appendixRows), 1)
	addSearch("next-steps", "chapters/next-steps.html")
	addSearch("logs", "index.html#tab=logs")
	addSearch("phases", "index.html#tab=phases")
	addSearch("tools", "index.html#tab=tools")
	addSearch("hunters", "index.html#tab=hunters")
	addSearch("candidates", "index.html#tab=candidates")
	addSearch("confirmed", "index.html#tab=confirmed")
	addSearch("endpoints", "index.html#tab=endpoints")

	var ab strings.Builder
	ab.WriteString("<h1>Appendix -- jo nahi chala, kyun</h1><table><tr><th>Module</th><th>Status</th><th>Wajah</th><th>Consequence / fix</th></tr>")
	for _, sc := range appendixRows {
		fmt.Fprintf(&ab, "<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>", esc(sc.Module), pill(sc.Status), mdInline(redactBookText(sc.Reason)), mdInline(redactBookText(sc.Fix)))
	}
	ab.WriteString("</table><h2>Registry rows that did not run (all, with reason)</h2>")
	ab.WriteString("<section data-tabpane=\"appendix\">")
	var notRan []registryRow
	for _, r := range m.Registry {
		if r.Status != "ran" {
			notRan = append(notRan, r)
		}
	}
	ab.WriteString(advControls(statusOptions(notRan, func(r registryRow) string { return r.Status }), false))
	ab.WriteString("<div class=\"rows\">")
	for _, r := range notRan {
		head := registryHead(r, "")
		rowState, rowAction := rowStateAction(r)
		detail := kvTable([][2]string{
			{"kind", esc(r.Kind)}, {"class", esc(rowClassLabel(r) + " -- " + toolClassMeaningHinglish(rowClassLabel(r)))},
			{"status", pill(r.Status)}, {"named state", esc(rowState)},
			{"reason (exact)", esc(r.Reason)},
			{"consequence", "this surface is <strong>not covered</strong> by this run"},
			{"next action (one)", esc(rowAction)},
		})
		ab.WriteString(advRow(r.ID+" "+r.Name+" "+rowClassLabel(r)+" "+r.Module+" "+r.Status+" "+r.Reason, r.Status, "", r.ID, 0, 0, r.Runs, 0, head, detail))
	}
	ab.WriteString("</div></section>")
	ab.WriteString("<p>Registry rows with no journal record are named in journal/registry-accounting.json (no-record, with reason) -- absence is never silent. The book does not claim they ran.</p>")
	files["chapters/appendix-inventory.html"] = bookPage("Appendix", ab.String(), 1)

	// --- URL viewer chapter when URLs exist ---
	if len(d.URLs) > 0 {
		chapter := "chapters/urls.html"
		toc = append(toc, chapter)
		addSearch("urls", chapter)
		var ub strings.Builder
		fmt.Fprintf(&ub, "<h1>URLs (%d distinct method+URL, %d inventory rows)</h1><p>Server-rendered below (search/filter/sort with JS, readable without). Shards: ../data/urls-*.js (%d shard(s)). Drill-down per endpoint: <a href=\"../index.html#tab=endpoints\">index Endpoints tab</a>.</p>",
			len(d.URLs), len(d.Endpoints), urlShards)
		ub.WriteString("<section data-tabpane=\"urls\">")
		shownURLs := d.URLs
		if len(shownURLs) > advEndpointRenderCap {
			fmt.Fprintf(&ub, "<p class=\"muted\">Showing first %d of %d URLs here (named cap); every URL is in the shards and shard search.</p>", advEndpointRenderCap, len(d.URLs))
			shownURLs = shownURLs[:advEndpointRenderCap]
		}
		ub.WriteString(advControls(nil, false))
		ub.WriteString("<div class=\"rows\">")
		for _, u := range shownURLs {
			method, url, _ := strings.Cut(u, " ")
			head := fmt.Sprintf("<strong>%s</strong> <code>%s</code>", esc(method), esc(url))
			detail := fmt.Sprintf("<p>Exchanges at this URL: %d. Finding rows and request/response drill-down: index Endpoints/Exchanges tabs.</p>", len(ctx.exchByURL[url]))
			ub.WriteString(advRow(u, method, "", url, 0, 0, len(ctx.exchByURL[url]), 0, head, detail))
		}
		ub.WriteString("</div></section>")
		ub.WriteString(urlViewerHTML(urlShards))
		body := ub.String()
		files[chapter] = bookPage("URLs", body, 1)
	}

	// --- evidence files for retained exchanges (capped) ---
	evCount := 0
	for _, ex := range d.Exchanges {
		if !ex.Retained || evCount >= 2000 {
			continue
		}
		evCount++
		var req strings.Builder
		fmt.Fprintf(&req, "%s %s\n", ex.Method, ex.URL)
		for _, k := range sortedKeys(ex.ReqHeaders) {
			fmt.Fprintf(&req, "%s: %s\n", k, ex.ReqHeaders[k])
		}
		req.WriteString("\n" + ex.ReqBody + "\n")
		var resp strings.Builder
		fmt.Fprintf(&resp, "HTTP %d (%d ms)\n", ex.Status, ex.DurationMS)
		for _, k := range sortedKeys(ex.RespHeaders) {
			fmt.Fprintf(&resp, "%s: %s\n", k, ex.RespHeaders[k])
		}
		resp.WriteString("\n" + ex.RespBody + "\n")
		if ex.Error != "" {
			resp.WriteString("error: " + ex.Error + "\n")
		}
		files["evidence/"+ex.ID+".req.txt"] = []byte(redactBookText(req.String()))
		files["evidence/"+ex.ID+".resp.txt"] = []byte(redactBookText(resp.String()))
	}

	// --- search index + funnel shards ---
	files["data/search-index.js"] = shardJS("search-index", searchIndex)
	funnel := map[string]any{"urls": d.Stats.URLs, "exchanges": d.Stats.Exchanges,
		"tool_runs": d.Stats.ToolRuns, "retained": d.Stats.Retained,
		"confirmed": len(m.Findings), "candidates": len(m.Candidates), "needs_review": len(m.NeedsReview), "rejected": len(m.Rejected),
		"registry_rows": len(m.Registry), "endpoints": len(d.Endpoints),
		"log_lines": len(d.LogLines), "log_shards": logShards}
	files["data/funnel.js"] = shardJS("funnel", funnel)

	d.Stats.Chapters = len(toc)

	// --- index: full-data advanced book (tabs + drill-down;
	// data-status="confirmed" once per confirmed finding,
	// asserted against findings.json) ---
	shell := bookPage("SHIKARI Session Book", buildAdvancedIndex(ctx, toc, files, archiveNote, urlShards, exShards, logShards), 0)
	return files, shell, d.Stats, nil
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func urlViewerHTML(shards int) string {
	return fmt.Sprintf("<input id=\"q\" placeholder=\"search URLs\"><button id=\"qbtn\">Search</button>"+
		"<p id=\"meta\" aria-live=\"polite\"></p><table><tbody id=\"rows\"></tbody></table>"+
		"<script>window.__BOOK_URL_SHARDS__=%d;</script>", shards)
}

func exchangeViewerHTML(shards int) string {
	if shards == 0 {
		return "<h2>Exchanges</h2><p>No exchanges captured for this session (capture missing or hunter sent none via core client).</p>"
	}
	return fmt.Sprintf("<h2>Exchanges (shard-backed)</h2><input id=\"q\" placeholder=\"search exchanges\">"+
		"<button id=\"qbtn\">Search exchanges</button><p id=\"meta\" aria-live=\"polite\"></p>"+
		"<table><tbody id=\"rows\"></tbody></table><script>window.__BOOK_EX_SHARDS__=%d;</script>", shards)
}

func nextStepsHTML(m *bundleModel, d *bookData, appendix []hunterScore) string {
	var b strings.Builder
	b.WriteString("<h1>Next steps -- ab kahan jana hai</h1>")
	b.WriteString("<h2>Candidates jo confirm nahi hue</h2><ul>")
	if len(m.Candidates) == 0 {
		b.WriteString("<li>None.</li>")
	}
	for _, c := range m.Candidates {
		fmt.Fprintf(&b, "<li>%s %s (%s) <code>%s</code> -- proof baaki hai, validate chalao; evidence: <a href=\"findings.html\">findings chapter</a></li>",
			esc(c.ID), esc(c.Title), esc(c.Module), esc(c.URL))
	}
	b.WriteString("</ul><h2>Needs review (validate ne park kiya)</h2><ul>")
	if len(m.NeedsReview) == 0 {
		b.WriteString("<li>None.</li>")
	}
	for _, c := range m.NeedsReview {
		fmt.Fprintf(&b, "<li>%s %s (%s) <code>%s</code> -- %s</li>",
			esc(c.ID), esc(c.Title), esc(c.Module), esc(c.URL), mdInline(redactBookText(c.Reason)))
	}
	b.WriteString("</ul><h2>Blocked / skipped</h2><ul>")
	if len(appendix) == 0 {
		b.WriteString("<li>None recorded.</li>")
	}
	for _, sc := range appendix {
		fmt.Fprintf(&b, "<li>%s (%s): %s -- %s</li>", esc(sc.Module), esc(sc.Status), mdInline(redactBookText(sc.Reason)), mdInline(redactBookText(sc.Fix)))
	}
	b.WriteString("</ul><h2>Coverage</h2>")
	b.WriteString(mdHTML(m.Coverage))
	fmt.Fprintf(&b, "<p>URLs in book: %d | exchanges captured: %d | tool runs: %d | verbose log lines: %d. Stage x host x family khaali cells coverage chapter me wajah ke saath dikhte hain; jo test nahi hua wo yahan claim nahi hota.</p>",
		d.Stats.URLs, d.Stats.Exchanges, d.Stats.ToolRuns, len(d.LogLines))
	if len(d.CoverageLines) > 0 {
		var md strings.Builder
		for _, l := range d.CoverageLines {
			md.WriteString("- " + l + "\n")
		}
		b.WriteString(mdHTML(md.String()))
	}
	if !d.Stats.CaptureFound {
		b.WriteString("<p>Capture missing: agli hunt capture layer ke saath chalegi to har payload/request/response yahan milega.</p>")
	}
	return b.String()
}

const bookCSS = `*{box-sizing:border-box}body{font-family:system-ui,sans-serif;margin:2rem auto;max-width:1240px;padding:0 1rem;line-height:1.55;overflow-wrap:anywhere}
nav a{margin-right:1rem}table{border-collapse:collapse;width:100%}td,th{border:1px solid #888;padding:.35rem;text-align:left}
.pill{border:1px solid #555;border-radius:1em;padding:.1em .6em}code{background:#eee;padding:.1em .3em;word-break:break-all}
pre{white-space:pre-wrap;word-break:break-word;background:#f6f6f6;padding:.6rem;overflow-x:auto}
@media print{nav,button,input{display:none}}
@media (max-width:480px){body{margin:1rem auto;padding:0 .6rem}table{display:block;overflow-x:auto}input{max-width:100%}button{max-width:100%;overflow-wrap:anywhere}}`

// bookJS: shard callback registry + dynamic script load (file://
// safe, no fetch), paginated rendering via textContent only
// (target data never goes through innerHTML).
const bookJS = `window.__SHARDS={};window.__SHIKARI_SHARD__=(n,d)=>{window.__SHARDS[n]=d;};
function bookBase(){return location.pathname.includes('/chapters/')?'../':'./';}
function loadShard(src){return new Promise((res,rej)=>{const s=document.createElement('script');s.src=src;s.onload=res;s.onerror=rej;document.head.appendChild(s);});}
async function loadKind(kind,count){const rows=[];
 for(let i=1;i<=count;i++){const n=kind+'-'+String(i).padStart(4,'0');
  if(!window.__SHARDS[n])await loadShard(bookBase()+'data/'+n+'.js');
  for(const r of window.__SHARDS[n])rows.push(r);}
 return rows;}
function renderRows(rows){const el=document.getElementById('rows');if(!el)return;el.textContent='';
 for(const r of rows.slice(0,100)){const tr=document.createElement('tr');const td=document.createElement('td');
  td.textContent=typeof r==='string'?r:JSON.stringify(r);tr.appendChild(td);el.appendChild(tr);}}
async function bookSearch(){const q=(document.getElementById('q').value||'').toLowerCase();const t0=performance.now();
 let hits=[],total=0;
 const uc=window.__BOOK_URL_SHARDS__||0, ec=window.__BOOK_EX_SHARDS__||0;
 if(uc){const urls=await loadKind('urls',uc);for(const u of urls)if(u.toLowerCase().includes(q)){total++;if(hits.length<100)hits.push(u);}}
 if(ec&&!uc){const ex=await loadKind('exchanges',ec);for(const e of ex){const s=JSON.stringify(e);
  if(s.toLowerCase().includes(q)){total++;if(hits.length<100)hits.push(e.id+' '+e.method+' '+e.url+' -> '+e.status);}}}
 const meta=document.getElementById('meta');
 if(meta)meta.textContent=total+' hits in '+Math.round(performance.now()-t0)+'ms (showing '+hits.length+')';
 renderRows(hits);}
document.addEventListener('DOMContentLoaded',()=>{const b=document.getElementById('qbtn');
 if(b)b.addEventListener('click',bookSearch);
 const want=new URLSearchParams(location.search).get('q');
 if(want!==null&&document.getElementById('q')){document.getElementById('q').value=want;bookSearch();}});
`
