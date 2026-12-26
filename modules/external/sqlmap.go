// sqlmap confirmer (tools lane, 2026-11-27).
//
// sqlmap runs BEHIND the SQLi deep runner (modules/pack, RunSQLIDeep),
// never as a discoverer: it re-tests the deep runner's own
// inj_sqli candidates with an independent engine and annotates the
// proof. It strengthens, never vetoes — a "no injection detected"
// note stays on the candidate and validate still replays the
// scenario, because sqlmap has false negatives (WAFs, custom error
// pages, level-1 coverage) and the deep runner's own evidence
// stands on its own.
//
// Safety: read-only detection only. --batch (non-interactive),
// --technique=BEUSTQ (the validate-phase pin from
// tools/pipelines.json), --timeout=10 / --retries=1 (bounded),
// --flush-session (a stale session must never confirm), --no-cast,
// --output-dir into a temp dir (no session files in ~/.sqlmap),
// -p <param> (only the deep runner's param is tested). No --dump,
// no --os-shell, no --sql-shell, no --file-read, no --crawl, no
// --level/--risk above 2 without --approve sqlmap-deep (Phase C
// C2, DESIGN §9 Q1: level 3/5 + risk 3 are Read/write). Runs only
// when payloads are
// armed (sqlmap sends injection probes, same gate as dalfox) and
// only for query + post-form/post-json points: header/cookie points
// have no sqlmap CLI mapping, and post points without a fields=
// list in the proof cannot be rebuilt (the deep runner records
// fields= only for login-bypass proofs — see the plan follow-up).
package external

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"strings"
	"time"

	"shikari/core"
	"shikari/core/events"
	"shikari/core/strategy"
	"shikari/tools"
)

// sqlmapTimeout bounds one sqlmap run (time-based techniques sleep,
// so a single URL can legitimately take a minute; the cap keeps a
// hunt from stalling on one candidate).
const sqlmapTimeout = 120 * time.Second

// maxSQLMapConfirm caps the sqlmap confirmations per hunt (each run
// is slow; the deep runner's first three candidates are the ones
// that matter — the rest keep their own evidence).
const maxSQLMapConfirm = 3

// sqlmapTarget is one deep-runner candidate rebuilt as a sqlmap
// invocation: the URL with the param set to a benign value, the
// param name, the point kind, and (post kinds) the full --data body.
type sqlmapTarget struct {
	url    string
	param  string
	kind   string // "query" | "post-form" | "post-json"
	data   string // post kinds only: --data body, benign values
	isJSON bool   // post-json only: --data is JSON, needs the header
}

// proofToken returns the value of a "key=value" token in a proof
// string, or "" when absent (the same first-field rule as
// pack.proofField, which is package-private there). The key must
// start the proof or follow a space, so a longer token such as
// "xparam=" can never shadow "param=".
func proofToken(proof, key string) string {
	from := 0
	for {
		idx := strings.Index(proof[from:], key)
		if idx < 0 {
			return ""
		}
		idx += from
		if idx == 0 || proof[idx-1] == ' ' {
			rest := proof[idx+len(key):]
			if f := strings.Fields(rest); len(f) > 0 {
				return strings.Trim(f[0], " |")
			}
			return ""
		}
		from = idx + len(key)
	}
}

// stripQueryURL drops the query string from a URL (post points
// carry the bare action URL; defensive — the deep runner already
// strips it).
func stripQueryURL(raw string) string {
	if i := strings.Index(raw, "?"); i >= 0 {
		return raw[:i]
	}
	return raw
}

// sqlmapTargetFromCandidate rebuilds a sqlmap target from an
// inj_sqli candidate's proof tokens (param=, kind=, fields=). The
// second return is non-empty when the candidate cannot be rebuilt
// (header/cookie point, post point without a field list, query URL
// without the [PAYLOAD] placeholder) — the candidate keeps its own
// evidence and the reason is recorded as a skip note.
func sqlmapTargetFromCandidate(cd core.Candidate) (sqlmapTarget, string) {
	param := proofToken(cd.Proof, "param=")
	kind := proofToken(cd.Proof, "kind=")
	if param == "" || kind == "" {
		return sqlmapTarget{}, "no param/kind in proof"
	}
	switch kind {
	case "query":
		// Hunt-next4 NOTE: percent-encoded placeholder
		// (%5BPAYLOAD%5D) yahan jaan-boojh kar NAHI pehchana
		// gaya -- pehchanne se sqlmap/ghauri/nosqli confirmer
		// sirf --approve payloads par chal pada (lab proof);
		// exploit-class gate sacred hai, woh faisla parent ka.
		if !strings.Contains(cd.URL, "[PAYLOAD]") {
			// NEXT15: reason sach karo -- twin EV-NOSQL-001 URL
			// me %5BPAYLOAD%5D hai, "no placeholder" jhooth tha
			// aur user ko placeholder rakhne ka galat action
			// milta tha. Rebuild ab bhi held hai (upar NOTE:
			// exploit-class gate sacred, faisla parent ka);
			// sirf wajah ka naam sahi hai.
			if strings.Contains(strings.ToUpper(cd.URL), "%5BPAYLOAD%5D") {
				return sqlmapTarget{}, "query URL has only percent-encoded [PAYLOAD] placeholder (%5BPAYLOAD%5D), no literal [PAYLOAD] -- confirmer rebuild held (exploit-class gate decision pending)"
			}
			return sqlmapTarget{}, "query URL has no [PAYLOAD] placeholder"
		}
		return sqlmapTarget{
			url:   strings.Replace(cd.URL, "[PAYLOAD]", "1", 1),
			param: param, kind: kind,
		}, ""
	case "post-form", "post-json":
		fields := proofToken(cd.Proof, "fields=")
		if fields == "" {
			return sqlmapTarget{}, kind + " point without field list — sqlmap needs the full form"
		}
		var names []string
		for _, f := range strings.Split(fields, ",") {
			f = strings.TrimSpace(f)
			if f != "" {
				names = append(names, f)
			}
		}
		if len(names) == 0 {
			return sqlmapTarget{}, kind + " point with an empty field list"
		}
		t := sqlmapTarget{url: stripQueryURL(cd.URL), param: param, kind: kind}
		if kind == "post-json" {
			m := map[string]string{}
			for _, f := range names {
				m[f] = "1"
			}
			b, _ := json.Marshal(m)
			t.data = string(b)
			t.isJSON = true
		} else {
			vals := url.Values{}
			for _, f := range names {
				vals.Set(f, "1")
			}
			t.data = vals.Encode()
		}
		return t, ""
	default:
		return sqlmapTarget{}, "kind " + kind + " is not sqlmap-testable via CLI"
	}
}

// parseSQLMap parses sqlmap stdout for the injectable techniques of
// one parameter. sqlmap prints one block per tested parameter:
//
//	Parameter: q (GET)
//	    Type: boolean-based blind
//	    Title: ...
//
// A parameter with no Type line was tested but is not injectable
// (the run summary says "all tested parameters do not appear to be
// injectable"). Only Type lines under the matching Parameter block
// count — a Type line for another parameter must not confirm this
// one. Techniques are deduplicated, first-seen order kept.
func parseSQLMap(out []byte, param string) []string {
	var techniques []string
	seen := map[string]bool{}
	cur := ""
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "Parameter:") {
			cur = ""
			rest := strings.TrimSpace(strings.TrimPrefix(line, "Parameter:"))
			// "q (GET)" / "username (POST)" — the name is the
			// first field, the place is in parens after it.
			if f := strings.Fields(rest); len(f) > 0 {
				cur = f[0]
			}
			continue
		}
		if strings.HasPrefix(line, "Type:") && cur == param {
			tech := strings.TrimSpace(strings.TrimPrefix(line, "Type:"))
			if tech != "" && !seen[tech] {
				seen[tech] = true
				techniques = append(techniques, tech)
			}
		}
	}
	return techniques
}

// sqlmapLevel is the --level passed to sqlmap, and sqlmapRisk the
// --risk (DESIGN.md §5 S2, Batch 6): the defaults 1/1 are not
// passed at all (sqlmap's own defaults); aggressive mode passes
// --level 2 --risk 2, which stays Read-class per
// opclass.ClassifySQLMapLevel. Level/risk >= 3 would be
// Read/write (heavy time-based probes that load the database)
// and is never passed — runSQLMapOpts refuses it.
func runSQLMap(t sqlmapTarget, header string) (techniques []string, note string, err error) {
	return runSQLMapOpts(t, header, 1, 1, false, nil)
}

// runSQLMapOpts is runSQLMap with an explicit level/risk. Level
// and risk are capped at 2 UNLESS deepApproved (Phase C C2,
// DESIGN §9 Q1: --approve sqlmap-deep): level/risk >= 3 is
// Read/write per the taxonomy and needs that approval, never the
// aggressive depth dial. The profile gates level 3/5 (S120/S121)
// and risk 3 (S124) on sqlmap-deep, so the engine only selects
// them when it is granted; the cap here is the second line of
// defence. strat (nil = baseline) maps the strategy's Picks to
// the argv: technique replaces the fixed --technique=BEUSTQ and
// a tamper pick appends --tamper (S07 hex has no stock tamper
// script, so it contributes no flag — the runner applies the
// encoding payload-side, as the profile notes).
func runSQLMapOpts(t sqlmapTarget, header string, level, risk int, deepApproved bool, strat *strategy.Strategy) (techniques []string, note string, err error) {
	maxLevel, maxRisk := 2, 2
	if deepApproved {
		maxLevel, maxRisk = 5, 3
	}
	if level < 1 || level > maxLevel || risk < 1 || risk > maxRisk {
		return nil, "", fmt.Errorf("sqlmap: level/risk %d/%d refused — level or risk >= 3 is read/write per the opclass taxonomy (DESIGN.md §5 S2) and needs --approve sqlmap-deep, not aggressive mode", level, risk)
	}
	path, _, ok := tools.Resolve("sqlmap")
	if !ok {
		return nil, "", fmt.Errorf("sqlmap not installed - run `shikari tools install sqlmap`")
	}
	tmp, err := os.MkdirTemp("", "shikari-sqlmap-*")
	if err != nil {
		return nil, "", fmt.Errorf("sqlmap: cannot make temp dir: %w", err)
	}
	defer os.RemoveAll(tmp)
	// BEUTQ, not vendor BEUSTQ (batch03): S stacked queries is
	// the write-capable technique (filesystem/OS access path);
	// a detection confirmer never needs it. Exploit ops that
	// need stacked queries are separate --approve gates.
	technique := "BEUTQ"
	if strat != nil {
		if single, ok := map[string]string{"S114": "B", "S115": "E", "S116": "U", "S117": "S", "S118": "T"}[strat.Picks["technique"]]; ok {
			technique = single
		}
	}
	argv := []string{path, "-u", t.url, "--batch", "--technique=" + technique,
		"--timeout=10", "--retries=1", "--flush-session",
		"--threads=1", "--delay=0.2",
		"--output-dir", tmp, "--no-cast", "-p", t.param}
	if strat != nil {
		if tamper, ok := map[string]string{"S02": "charencode", "S03": "chardoubleencode", "S06": "charunicodeencode"}[strat.Picks["encoding"]]; ok {
			argv = append(argv, "--tamper="+tamper)
		}
	}
	// Level/risk always explicit in argv (batch03): the audit
	// trail must show the pin, not rely on vendor defaults a
	// sqlmap.conf could change. Level/risk 2 stays Read-class
	// (DESIGN.md §5 S2); >=3 needs --approve sqlmap-deep above.
	argv = append(argv, "--level", fmt.Sprint(level), "--risk", fmt.Sprint(risk))
	if t.data != "" {
		argv = append(argv, "--data", t.data)
	}
	var headers []string
	if t.isJSON {
		headers = append(headers, "Content-Type: application/json")
	}
	if strings.TrimSpace(header) != "" {
		headers = append(headers, strings.TrimSpace(header))
	}
	if len(headers) > 0 {
		argv = append(argv, "--headers", strings.Join(headers, "\n"))
	}
	// Lane C toolwatch: soft=sqlmapTimeout, output-dir
	// growth + stdout + CPU progress, extension on
	// evidence (time-based probes sleep by design, hence
	// the 90s normal-silent profile). Approve gates for
	// level/risk are above and untouched.
	ctx, cancel := context.WithCancel(core.HuntContext())
	// Event argv redacts --headers (batch03): the header may
	// carry an auth credential and must never reach the log.
	eventArgv := append([]string{}, argv...)
	for i, a := range eventArgv {
		if a == "--headers" && i+1 < len(eventArgv) {
			eventArgv[i+1] = "<redacted>"
		}
	}
	events.Emit(events.ToolStart(eventArgv))
	start := time.Now()
	cmd := boundToolCmd(exec.CommandContext(ctx, argv[0], argv[1:]...))
	watched := runWatchedCmd(ctx, cancel, cmd, "sqlmap", argv, sqlmapTimeout, 0, []string{tmp})
	out, runErr := watched.Out, watched.Err
	timedOut := watched.TimedOut() || ctx.Err() != nil
	cancel()
	ms := time.Since(start).Milliseconds()
	exit := -1
	if cmd.ProcessState != nil {
		exit = cmd.ProcessState.ExitCode()
	}
	if timedOut {
		// Partial harvest: techniques already printed before
		// the kill are evidence, never discarded (audit:
		// sqlmap timeout used to throw them away). The note
		// still names the kill, so a partial negative is
		// never read as a clean scan.
		techniques = parseSQLMap(out, t.param)
		note := watchNote("sqlmap", sqlmapTimeout, watched.Verdict)
		events.Emit(events.ToolDone(eventArgv, -1, ms, note+" on "+t.url))
		if len(techniques) > 0 {
			return techniques, note + " (partial harvest: techniques kept)", nil
		}
		return nil, note, nil
	}
	techniques = parseSQLMap(out, t.param)
	if runErr != nil && len(techniques) == 0 {
		note := fmt.Sprintf("sqlmap failed (exit %d): %s", exit, tailString(string(out), 200))
		events.Emit(events.ToolDone(eventArgv, exit, ms, note))
		return nil, "", fmt.Errorf("%s", note)
	}
	events.Emit(events.ToolDone(eventArgv, exit, ms, fmt.Sprintf("sqlmap: %d technique(s) on param %s", len(techniques), t.param)))
	return techniques, "", nil
}

// ConfirmSQLIWithSQLMap re-tests the deep runner's inj_sqli
// candidates with sqlmap and annotates each candidate's proof in
// place. A confirmation appends " | sqlmap: confirmed <techs>" and
// raises Confidence to High (a second independent engine agreeing
// is stronger evidence); a negative appends " | sqlmap: no
// injection detected" and changes nothing else; a timeout or error
// appends " | sqlmap: <note>" and changes nothing else. The
// returned skip string names candidates that could not be rebuilt
// (wrong kind, no field list) and the cap — it is informational,
// never a veto. payloads must be true (sqlmap sends injection
// probes, same gate as dalfox). The candidates slice is modified in
// place and returned.
func ConfirmSQLIWithSQLMap(cands []core.Candidate, payloads bool, header string) ([]core.Candidate, string) {
	return ConfirmSQLIWithSQLMapOpts(cands, payloads, header, core.RunOptions{}, nil, false)
}

// ConfirmSQLIWithSQLMapOpts is ConfirmSQLIWithSQLMap with a
// plumbed-through run-options value (cred-lane Batch 6):
// aggressive mode runs sqlmap at --level 2 --risk 2 (still
// Read-class per DESIGN.md §5 S2) and confirms up to 6
// candidates instead of 3. It never enables --dump, --os-shell,
// --sql-shell, --file-read, or any other Read/write capability —
// those stay behind the Batch 7 confirmation gate (Batch 8).
// Brain v2 strategy (Phase C C2): strat selects the sqlmap
// strategy (technique/level/risk/encoding/method); deepApproved
// is --approve sqlmap-deep (DESIGN §9 Q1). A deep level/risk
// pick without the approval is clamped to 2 (the engine gate
// should already exclude it — the clamp is defence in depth, so
// the runner can never exceed the cap on a stale strategy).
func ConfirmSQLIWithSQLMapOpts(cands []core.Candidate, payloads bool, header string, opts core.RunOptions, strat *strategy.Strategy, deepApproved bool) ([]core.Candidate, string) {
	if !payloads {
		return cands, "sqlmap needs --payloads (it sends injection probes)"
	}
	type job struct {
		idx int
		t   sqlmapTarget
	}
	var jobs []job
	var skipped []string
	for i, cd := range cands {
		if cd.Module != "inj_sqli" {
			continue
		}
		t, why := sqlmapTargetFromCandidate(cd)
		if why != "" {
			skipped = append(skipped, cd.ID+": "+why)
			continue
		}
		jobs = append(jobs, job{idx: i, t: t})
	}
	if len(jobs) == 0 {
		if len(skipped) > 0 {
			return cands, "sqlmap: " + strings.Join(skipped, "; ")
		}
		return cands, "sqlmap: no inj_sqli candidates to confirm"
	}
	if _, _, ok := tools.Resolve("sqlmap"); !ok {
		return cands, "sqlmap not installed - run `shikari tools install sqlmap`"
	}
	level, risk := opts.SQLMapLevel(), opts.SQLMapRisk()
	if strat != nil {
		if lv, ok := map[string]int{"S119": 1, "S120": 3, "S121": 5}[strat.Picks["level"]]; ok {
			level = lv
		}
		if rk, ok := map[string]int{"S122": 1, "S123": 2, "S124": 3}[strat.Picks["risk"]]; ok {
			risk = rk
		}
		if !deepApproved {
			if level > 2 {
				level = 2
			}
			if risk > 2 {
				risk = 2
			}
		}
	}
	n := 0
	for _, jb := range jobs {
		if n >= opts.MaxSQLMapConfirm() {
			skipped = append(skipped, fmt.Sprintf("cap reached (%d) — remaining candidates not confirmed with sqlmap", opts.MaxSQLMapConfirm()))
			break
		}
		n++
		cd := &cands[jb.idx]
		techniques, note, err := runSQLMapOpts(jb.t, header, level, risk, deepApproved, strat)
		if err != nil {
			cd.Proof += " | sqlmap: error: " + tailString(err.Error(), 120)
			continue
		}
		if note != "" {
			cd.Proof += " | sqlmap: " + note
			continue
		}
		if len(techniques) > 0 {
			cd.Proof += " | sqlmap: confirmed " + strings.Join(techniques, ", ")
			if cd.Confidence == "Low" || cd.Confidence == "Medium" {
				cd.Confidence = "High"
			}
		} else {
			cd.Proof += " | sqlmap: no injection detected"
		}
	}
	if len(skipped) > 0 {
		return cands, "sqlmap: " + strings.Join(skipped, "; ")
	}
	return cands, ""
}
