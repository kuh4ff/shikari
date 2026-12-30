package discovery

import (
	"bytes"
	"context"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"shikari/core"
	"shikari/core/events"
	"shikari/core/procguard"
	"shikari/tools"
)

// ResolveToolPath finds an external tool binary: the bundled dir
// FIRST (shikari/tools — the fresh-dir fix: a binary sitting in
// the bundled dir resolves with no PATH setup), then
// $SHIKARI_TOOLS_DIR, ~/workspace/bin, ~/bin, the exe dir, then
// PATH. The second return is false when the binary is nowhere
// to be found.
func ResolveToolPath(name string) (string, bool) {
	p, _, ok := tools.Resolve(name)
	return p, ok
}

// DiscoveryTools are the external binaries discovery can call, in
// the order the preflight reports them.
var DiscoveryTools = []string{"katana", "gospider", "hakrawler", "cariddi", "subjs", "getJS", "page-fetch", "sourcemapper", "urlfinder", "uro", "shodan", "s3enum", "s3scanner", "subfinder", "dnsx", "httpx", "naabu", "nmap"}

// ToolPreflight resolves each discovery tool without running it:
// found (with its resolved path) or missing. Callers print this
// LOUDLY at the start of a run — a missing tool used to surface
// only as a buried line in discovery/*.json (plan/50).
func ToolPreflight() []ToolStatus {
	var out []ToolStatus
	for _, name := range DiscoveryTools {
		if p, ok := ResolveToolPath(name); ok {
			out = append(out, ToolStatus{Tool: name, Found: true, Ran: false, Note: "found at " + p})
		} else {
			out = append(out, ToolStatus{Tool: name, Found: false, Ran: false, Note: "MISSING — " + tools.MissingNote()})
		}
	}
	return out
}

// PreflightLine renders ToolPreflight as one loud start-of-run
// line: what was found (with paths) and what is missing (with the
// consequence), so a real user sees the weaker run up front.
func PreflightLine(sts []ToolStatus) string {
	var found, missing []string
	for _, st := range sts {
		if st.Found {
			found = append(found, st.Tool+" ("+strings.TrimPrefix(st.Note, "found at ")+")")
		} else {
			missing = append(missing, st.Tool)
		}
	}
	line := "tools preflight: "
	if len(found) > 0 {
		line += "found " + strings.Join(found, ", ")
	} else {
		line += "no recon tools found"
	}
	if len(missing) > 0 {
		line += "; MISSING " + strings.Join(missing, ", ") + " — those steps will be skipped (port scan needs naabu/nmap, subdomain resolution needs dnsx)"
	}
	return line
}

// PortResult is one open port row in discovery/ports.json.
type PortResult struct {
	Host    string   `json:"host"`
	Port    int      `json:"port"`
	Service string   `json:"service"`
	Product string   `json:"product,omitempty"`
	Version string   `json:"version,omitempty"`
	CPE     string   `json:"cpe,omitempty"`
	Sources []string `json:"sources,omitempty"`
}

// WebPortSet is the set of ports that go forward to the crawl —
// the same set ports.json forwards as web_ports_forwarded
// (80, 443, 8080, 8443, 3000).
var WebPortSet = map[int]bool{80: true, 443: true, 8080: true, 8443: true, 3000: true}

// CrawlBases builds one crawl base per open web port: 443 ->
// https://<target>, 80 -> http://<target>, any other web port ->
// http://<target>:<port> (the scheme is resolved later by
// ResolveCrawlBases, which tries the other scheme when the
// first one does not answer). Sorted by port, deduped. With no
// open web ports it returns the default single base — today's
// behaviour when the scan cannot run (no scanner, or nothing
// open on the web ports).
func CrawlBases(target string, ports []PortResult) []string {
	seen := map[int]bool{}
	var nums []int
	for _, p := range ports {
		if !WebPortSet[p.Port] || seen[p.Port] {
			continue
		}
		seen[p.Port] = true
		nums = append(nums, p.Port)
	}
	sort.Ints(nums)
	var bases []string
	for _, port := range nums {
		switch port {
		case 443:
			bases = append(bases, "https://"+target)
		case 80:
			bases = append(bases, "http://"+target)
		default:
			bases = append(bases, fmt.Sprintf("http://%s:%d", target, port))
		}
	}
	if len(bases) == 0 {
		return []string{"https://" + target}
	}
	return bases
}

// ResolveCrawlBases probes each base once and keeps the scheme
// that answers: HTTP first on non-443 ports, HTTPS on 443; on
// failure it tries the other scheme on the same host:port. Any
// HTTP response counts as alive, including a 403 (a Cloudflare
// challenge still proves the port serves). A base that answers
// on neither scheme (closed port) is dropped — it produces no
// rows, not an error. Resolution narrows, never empties: when
// every base fails, the input is returned unchanged and the
// callers handle the dead base with their normal fetch-failure
// path instead of silently crawling a different target.
func ResolveCrawlBases(c *core.Client, bases []string) []string {
	return ResolveCrawlBasesPinned(c, bases, nil)
}

// ResolveCrawlBasesPinned is ResolveCrawlBases with explicit-
// scheme bases pinned (NEXT32-human): a user-typed scheme
// (seed_origin / --base-url) is never flipped to the other
// scheme, alive or dead — a dead pinned base returns as typed
// (resolution narrows, never empties, and never rewrites the
// user's scheme). Unpinned bases keep the flip behaviour.
func ResolveCrawlBasesPinned(c *core.Client, bases, pinned []string) []string {
	if c == nil || len(bases) == 0 {
		return bases
	}
	pin := map[string]bool{}
	for _, p := range pinned {
		if p = strings.TrimSuffix(strings.TrimSpace(p), "/"); p != "" {
			pin[strings.ToLower(p)] = true
		}
	}
	var out []string
	for _, b := range bases {
		if alive(c, b) {
			out = append(out, b)
			continue
		}
		if pin[strings.ToLower(strings.TrimSuffix(b, "/"))] {
			continue // explicit scheme: no flip, dead stays named by caller
		}
		if flipped, ok := flipScheme(b); ok && alive(c, flipped) {
			out = append(out, flipped)
			continue
		}
	}
	if len(out) == 0 {
		return CanonicalCrawlBases(bases)
	}
	return CanonicalCrawlBases(out)
}

// CanonicalCrawlBases dedups crawl bases that are the same site
// on both default schemes (tools-run lane D, 19 Dec 2026): a
// target with 80+443 open produced http://host AND https://host
// bases, so katana/gospider/cariddi/hakrawler each crawled the
// same site twice (katana 526KB+525KB, gospider/cariddi
// 2x180s timeouts, findings minted on http:// URLs of an https
// target). When both default-scheme bases for one host exist,
// https wins and http is dropped. Explicit non-default ports
// (8080/8443/3000) are distinct services and always kept.
func CanonicalCrawlBases(bases []string) []string {
	httpsHosts := map[string]bool{}
	for _, b := range bases {
		if u, err := url.Parse(b); err == nil && u.Scheme == "https" && (u.Port() == "" || u.Port() == "443") {
			httpsHosts[strings.ToLower(u.Hostname())] = true
		}
	}
	seen := map[string]bool{}
	var out []string
	for _, b := range bases {
		key := strings.TrimSuffix(strings.ToLower(b), "/")
		if seen[key] {
			continue
		}
		seen[key] = true
		if u, err := url.Parse(b); err == nil && u.Scheme == "http" &&
			(u.Port() == "" || u.Port() == "80") && httpsHosts[strings.ToLower(u.Hostname())] {
			continue // same site already crawled over https
		}
		out = append(out, b)
	}
	return out
}

// baseHost is the lowercase hostname of a crawl base ("" when
// unparseable), for timeout fail-fast grouping.
func baseHost(b string) string {
	if u, err := url.Parse(b); err == nil {
		return strings.ToLower(u.Hostname())
	}
	return ""
}

func alive(c *core.Client, base string) bool {
	res, err := c.Get(base + "/")
	return err == nil && res != nil
}

func flipScheme(base string) (string, bool) {
	u, err := url.Parse(base)
	if err != nil || u.Hostname() == "" {
		return "", false
	}
	switch u.Scheme {
	case "http":
		u.Scheme = "https"
	case "https":
		u.Scheme = "http"
	default:
		return "", false
	}
	return strings.TrimSuffix(u.String(), "/"), true
}

// RunPorts runs naabu (fast SYN scan, top 1000, -json) when present, then
// nmap -oG when present, and parses their real output. Missing tools are
// logged, not faked. Only web ports (80, 443, 8080, 8443, 3000) go forward
// to later phases; other open ports are recorded and not web-tested.
// PortStrats carries the H3 strategies for the port-scan
// tools (Brain v2 Phase C, C2). A nil field means the §4.5
// baseline for that tool.
type PortStrats struct {
	Naabu []string
	Nmap  []string
}

// NaabuArgs builds the naabu argv (batch07): -c 5 workers
// (vendor default 25), -duc, -Pn skip host discovery (a dead
// ping must not skip the port scan), -verify TCP re-validation,
// -retries 1 (default 3), -timeout 2s. -rate is the global
// per-host budget; strategy fragments must never raise it
// (gen_strategy_profiles rate values pinned to 5, batch07).
// CONNECT scan (vendor default "c"), never SYN/UDP by default.
func NaabuArgs(target string, budget int) []string {
	if budget <= 0 {
		budget = 5
	}
	return []string{"-host", target, "-top-ports", "100",
		"-rate", fmt.Sprint(budget), "-c", "5", "-silent", "-json",
		"-duc", "-Pn", "-verify", "-retries", "1", "-timeout", "2s"}
}

// NaabuListArgs builds the multi-host naabu argv (batch08):
// one invocation over every live in-scope subdomain host, so
// the -rate budget is global, not per-host. Same pins as
// NaabuArgs. Live lab 16 Dec: -list JSON carries {host,ip,port,
// protocol} for hostnames, {ip,port,protocol} for IP literals.
func NaabuListArgs(listFile string, budget int) []string {
	if budget <= 0 {
		budget = 5
	}
	return []string{"-list", listFile, "-top-ports", "100",
		"-rate", fmt.Sprint(budget), "-c", "5", "-silent", "-json",
		"-duc", "-Pn", "-verify", "-retries", "1", "-timeout", "2s"}
}

// LiveInScopeHosts returns every live in-scope subdomain host
// (distinct, sorted), excluding the apex target RunPorts
// already scanned. OOS hosts are listed by callers, never
// scanned: they are dropped here before any binary sees them.
func LiveInScopeHosts(results []SubdomainResult, s *core.Scope) []string {
	seen := map[string]bool{}
	var hosts []string
	for _, r := range results {
		name := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(r.Name), "."))
		if !r.Live || name == "" || seen[name] {
			continue
		}
		if s != nil {
			if name == strings.ToLower(s.Target) || !s.HostAllowed(name) {
				continue
			}
		}
		seen[name] = true
		hosts = append(hosts, name)
	}
	sort.Strings(hosts)
	return hosts
}

// RunNaabuHosts is the batch08 every-live-subdomain port pass:
// RunPorts runs before subdomain enumeration and only ever
// scanned the apex target, so a live subdomain's non-web ports
// were never hunt surface. This runs ONE naabu invocation over
// all live in-scope hosts (global rate budget), scope-rechecks
// every result host, and returns the merged port rows. No cap:
// every live in-scope subdomain is full hunt surface; the
// funnel names the host count so a huge surface is visible.
func RunNaabuHosts(s *core.Scope, bus *core.Bus, outDir string, hosts []string, frags []string) ([]PortResult, ToolStatus) {
	// Re-filter defensively: callers pass LiveInScopeHosts, but
	// a host must never reach the binary on trust alone.
	var clean []string
	seen := map[string]bool{}
	for _, h := range hosts {
		h = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(h), "."))
		if h == "" || seen[h] || (!s.HostAllowed(h)) {
			continue
		}
		seen[h] = true
		clean = append(clean, h)
	}
	sort.Strings(clean)
	if len(clean) == 0 {
		return nil, ToolStatus{Tool: "naabu-hosts", Found: false, Ran: false,
			Note: "naabu-hosts: no live in-scope subdomain hosts beyond the apex (apex already scanned by RunPorts)"}
	}
	listFile, err := writeTempLines("shikari-naabu-hosts-*.txt", clean)
	if err != nil {
		return nil, ToolStatus{Tool: "naabu-hosts", Found: true, Ran: false,
			Note: "naabu-hosts: cannot make hosts file: " + err.Error()}
	}
	defer os.Remove(listFile)
	out, st := runToolStrat(outDir, "naabu", 300, frags, NaabuListArgs(listFile, SubprocessRate(s))...)
	st.Tool = "naabu-hosts"
	if !st.Found {
		return nil, st
	}
	st.Ran = true
	parsed, perr := ParseNaabuJSON(out)
	if perr != nil {
		st.Note = "naabu-hosts: parse failed, raw output streamed to discovery/raw/naabu.out: " + perr.Error()
		return nil, st
	}
	// Scope-recheck: a result for a host we did not ask about
	// (or an OOS host) never enters ports.json.
	var kept []PortResult
	for _, pr := range parsed {
		h := strings.ToLower(pr.Host)
		if seen[h] {
			pr.Host = h
			kept = append(kept, pr)
		}
	}
	kept = dedupePorts(kept)
	st.Funnel = Funnel{In: len(clean), Parsed: len(parsed), Deduped: len(kept), InScope: len(kept), Routed: len(kept)}
	st.Feed = ToolFeedLabel("naabu")
	st.Note = fmt.Sprintf("naabu-hosts: %d live in-scope subdomain host(s) scanned (top-100, rate %d/s global), %d open port(s) recorded", len(clean), SubprocessRate(s), len(kept))
	if bus != nil {
		bus.Publish(core.Event{Kind: "discovery.ports.hosts", Summary: st.Note})
	}
	return kept, st
}

func writeTempLines(pattern string, lines []string) (string, error) {
	f, err := os.CreateTemp("", pattern)
	if err != nil {
		return "", err
	}
	defer f.Close()
	for _, l := range lines {
		if _, err := f.WriteString(l + "\n"); err != nil {
			return "", err
		}
	}
	return f.Name(), nil
}

func RunPorts(s *core.Scope, bus *core.Bus, outDir string, strats PortStrats) ([]PortResult, []ToolStatus) {
	var results []PortResult
	var statuses []ToolStatus

	if out, st := runToolStrat(outDir, "naabu", 120, strats.Naabu, NaabuArgs(s.Target, SubprocessRate(s))...); st.Found {
		st.Ran = true
		if parsed, err := ParseNaabuJSON(out); err == nil {
			results = append(results, parsed...)
			st.Funnel = Funnel{In: 1, Parsed: len(parsed), Deduped: len(parsed), InScope: len(parsed), Routed: len(parsed)}
			st.Feed = ToolFeedLabel("naabu")
		} else {
			// The raw output was already streamed line by
			// line to discovery/raw/naabu.out while the tool
			// ran — no second write (it would clobber the
			// streamed stderr lines).
			st.Note = "parse failed, raw output streamed to discovery/raw/naabu.out: " + err.Error()
		}
		statuses = append(statuses, st)
	} else {
		statuses = append(statuses, st)
	}
	// Wave9: nmap -sV -oX (XML is the machine contract;
	// product/version/CPE drive service routing). Falls back
	// to grepable parse if XML parse yields nothing.
	// Root-cause lane B (lab proof 2026-12-18): without -Pn nmap
	// host discovery reported "0 hosts up" on a live lab target
	// and exited success with zero ports - "ran OK", no data.
	// naabu already passes -Pn; nmap now matches.
	if out, st := runToolStrat(outDir, "nmap", 300, strats.Nmap, "--unprivileged", "-Pn", "-sV", "--version-light", "-oX", "-", "--top-ports", "20", "--max-rate", fmt.Sprint(SubprocessRate(s)), s.Target); st.Found {
		st.Ran = true
		parsed, err := ParseNmapXML(out)
		if err != nil || len(parsed) == 0 {
			parsed, err = ParseNmapGrepable(out)
		}
		if err == nil {
			results = append(results, parsed...)
			st.Funnel = Funnel{In: 1, Parsed: len(parsed), Deduped: len(parsed), InScope: len(parsed), Routed: len(parsed)}
			if len(parsed) == 0 && st.Status == "ok" {
				// Lane A: parsed 0 with real XML on stdout is a
				// truthful empty (0 open ports answered), not
				// degraded; degraded needs every channel at 0.
				st = RefineParsed(st, 0, 0)
				if st.Status == "degraded-empty" {
					st.Note = "ran OK but parsed 0 open ports (DEGRADED-EMPTY: not proof of no open ports; raw streamed to raw/nmap.out)"
				}
			}
		} else {
			st.Note = "parse failed, raw output streamed to discovery/raw/nmap.out: " + err.Error()
		}
		st.Feed = ToolFeedLabel("nmap")
		statuses = append(statuses, st)
	} else {
		statuses = append(statuses, st)
	}
	results = dedupePorts(results)
	bus.Publish(core.Event{Kind: "discovery.ports",
		Summary: fmt.Sprintf("port scan: %d tool(s) found, %d open ports recorded",
			countFound(statuses), len(results))})
	_ = WriteJSON(outDir, "ports.json", portsDoc(s.Target, results, statuses))
	return results, statuses
}

// portsDoc is the discovery/ports.json payload. It says explicitly
// whether a real scan happened (plan/29 §3): when no scanner tool
// is present, `scanned` is false and the forwarded web ports are
// labelled ASSUMED, not scanned — the old file listed
// web_ports_forwarded with no such qualifier, which read as if
// the ports had been verified open.
//
// Deliberately NOT implemented: a built-in TCP-connect fallback
// probe. Tested 2026-11-22 in this VM: a raw TCP dial reports
// 80/443/8080/3000 ALL open on kuashal.tech (the egress proxy
// accepts the TCP connect), while HTTPS to :8080/:3000/:8443
// returns 000 — so a fallback probe would emit false "open"
// rows here. Real port data still needs naabu/nmap.
func portsDoc(target string, results []PortResult, statuses []ToolStatus) map[string]any {
	scanned := false
	for _, st := range statuses {
		if st.Found && st.Ran {
			scanned = true
		}
	}
	note := ""
	if !scanned {
		note = "no port scanner available (naabu/nmap missing) — web ports 80/443/8080/8443/3000 forwarded as ASSUMED, not scanned; install naabu/nmap for real port data"
	}
	return map[string]any{
		"target": target, "ports": results, "tools": statuses,
		"scanned": scanned, "note": note,
		"web_ports_forwarded": []int{80, 443, 8080, 8443, 3000},
	}
}

func dedupePorts(in []PortResult) []PortResult {
	idx := map[string]int{}
	var out []PortResult
	for _, p := range in {
		key := strings.ToLower(p.Host) + ":" + fmt.Sprint(p.Port)
		if i, ok := idx[key]; ok {
			e := &out[i]
			if e.Service == "" {
				e.Service = p.Service
			}
			if e.Product == "" {
				e.Product = p.Product
			}
			if e.Version == "" {
				e.Version = p.Version
			}
			if e.CPE == "" {
				e.CPE = p.CPE
			}
			e.Sources = mergeStrs(e.Sources, p.Sources...)
			continue
		}
		idx[key] = len(out)
		out = append(out, p)
	}
	return out
}

func countFound(st []ToolStatus) int {
	n := 0
	for _, s := range st {
		if s.Found {
			n++
		}
	}
	return n
}

// MaxRawOutputBytes caps one tool's raw output file
// (<outDir>/raw/<name>.out). Fix 2: on 2026-11-28 one katana run
// wrote 887,519,710 bytes / 164,109 lines (~5.4 KB/line — each
// JSONL line embeds the full raw HTTP request) because the
// raw-output path had no cap. Past the cap, further lines are
// dropped and a visible truncation marker is appended (never a
// silent cut). The in-memory stdout buffer — and therefore what
// the parsers see — is NOT capped: only the raw file is.
const MaxRawOutputBytes = 50 * 1024 * 1024

// MaxStderrTailBytes caps the stderr tail carried in a tool_done
// event's Detail. A chatty stderr must not bloat events.jsonl;
// the full stderr stays in the raw file.
const MaxStderrTailBytes = 2048

// rawCapState tracks how much has been written to one raw output
// file across the stdout+stderr writers sharing it. All fields
// are guarded by the shared streamWriter mutex.
type rawCapState struct {
	written   int64 // bytes actually written to the raw file
	truncated bool  // cap reached; later lines were dropped
	marked    bool  // truncation marker already appended
}

// rawTruncationMarker is appended to a raw file when its cap was
// hit, so the cut is visible instead of silent. %d is
// MaxRawOutputBytes.
const rawTruncationMarker = "… truncated at %d bytes (raw output cap; further output discarded)\n"

// openRawStream opens <outDir>/raw/<name>.out for incremental
// writes (created even when the tool prints nothing, so the TUI
// can tell "streaming, no output yet" from "never streamed").
// Nil when the file cannot be created — the run still proceeds
// on the in-memory buffer alone.
func openRawStream(outDir, name string) *os.File {
	if outDir == "" {
		return nil
	}
	if err := os.MkdirAll(filepath.Join(outDir, "raw"), 0o755); err != nil {
		return nil
	}
	f, err := os.Create(filepath.Join(outDir, "raw", name+".out"))
	if err != nil {
		return nil
	}
	return f
}

// streamWriter tees a tool's stdout/stderr to the in-memory
// capture buffer and, line by line, to the raw file the TUI
// tails — so the tool inspector shows output WHILE the tool
// runs instead of only an exit code after it finishes
// (plan/86 Phase 2). buf is nil for stderr (stderr is never
// returned to the parsers, only streamed). One shared mutex
// serializes stdout/stderr writes so lines never interleave
// mid-line in the raw file.
type streamWriter struct {
	mu   *sync.Mutex
	buf  *bytes.Buffer
	raw  *os.File
	rest []byte // partial line not yet terminated by '\n'

	// capState is the shared cap accounting for the raw file
	// (nil when no raw file: no cap accounting needed).
	capState *rawCapState
	// keepTail, when true, keeps the last MaxStderrTailBytes
	// bytes seen on this writer (stderr only — see runToolCmd).
	keepTail bool
	tail     []byte // last MaxStderrTailBytes bytes, when keepTail
	// total counts every byte seen (Lane A channel truth:
	// stderr volume must be known, not just its tail, or a
	// stderr-channel tool reads as degraded-empty).
	total int
}

func (w *streamWriter) Write(p []byte) (int, error) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.total += len(p)
	if len(p) > 0 {
		events.NoteProgress() // real growth only, never empty writes
	}
	if w.keepTail {
		w.tail = append(w.tail, p...)
		if len(w.tail) > MaxStderrTailBytes {
			w.tail = w.tail[len(w.tail)-MaxStderrTailBytes:]
		}
	}
	w.rest = append(w.rest, p...)
	for {
		i := bytes.IndexByte(w.rest, '\n')
		if i < 0 {
			break
		}
		line := w.rest[:i+1]
		if w.buf != nil {
			w.buf.Write(line)
		}
		w.writeRawLine(line)
		w.rest = w.rest[i+1:]
	}
	return len(p), nil
}

// writeRawLine appends one complete line to the raw file unless
// the cap is reached. Caller must hold w.mu. A line that would
// push the file past MaxRawOutputBytes is dropped whole (never
// half-written) and marks the file truncated; the marker itself
// is appended by appendTruncationMarker after the run ends. A
// nil capState means no cap (defensive only — runToolCmd always
// supplies one). A raw-file write error is best-effort, as
// before: the run continues on the in-memory buffer alone.
func (w *streamWriter) writeRawLine(line []byte) {
	if w.raw == nil {
		return
	}
	if w.capState == nil {
		_, _ = w.raw.Write(line)
		return
	}
	if w.capState.truncated {
		return
	}
	if w.capState.written+int64(len(line)) > MaxRawOutputBytes {
		w.capState.truncated = true
		return
	}
	if _, err := w.raw.Write(line); err == nil {
		w.capState.written += int64(len(line))
	}
}

// appendTruncationMarker appends the visible truncation marker
// to the shared raw file when the cap was hit. Call once, after
// both writers have flushed — no more writes can arrive after
// cmd.Wait returns. Idempotent; a no-op when nothing was cut.
func (w *streamWriter) appendTruncationMarker() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.raw == nil || w.capState == nil || !w.capState.truncated || w.capState.marked {
		return
	}
	_, _ = w.raw.Write([]byte(fmt.Sprintf(rawTruncationMarker, MaxRawOutputBytes)))
	w.capState.marked = true
}

// tailString returns the stderr tail kept by this writer: the
// last MaxStderrTailBytes bytes, trimmed to start at a line
// boundary when the tail was cut mid-line, with surrounding
// whitespace removed. Empty when nothing was captured.
func (w *streamWriter) tailString() string {
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.tail) == 0 {
		return ""
	}
	t := w.tail
	if len(t) == MaxStderrTailBytes {
		if i := bytes.IndexByte(t, '\n'); i >= 0 {
			t = t[i+1:]
		}
	}
	return strings.TrimSpace(string(t))
}

// flush writes a final unterminated line (a tool that prints
// without a trailing newline still gets its last line). Call
// after cmd.Wait has returned, when no more writes can arrive.
func (w *streamWriter) flush() {
	w.mu.Lock()
	defer w.mu.Unlock()
	if len(w.rest) == 0 {
		return
	}
	line := append(append([]byte{}, w.rest...), '\n')
	if w.buf != nil {
		w.buf.Write(line)
	}
	w.writeRawLine(line)
	w.rest = nil
}

// runTool runs an external binary with a timeout and returns its stdout.
// When the binary is absent it reports Found=false and runs nothing.
// It never claims a scan ran when the binary is absent. Resolution
// is ResolveToolPath: bundled dir first, then $SHIKARI_TOOLS_DIR,
// ~/workspace/bin etc. (plan/50, bundled-first fix).
//
// Plan/67: before running, the argv is checked against
// tools/pipelines.json. An argv that matches no documented
// invocation for the tool is reported LOUDLY in the status note
// (PIPELINE DRIFT) — the tool still runs, so behaviour is
// preserved, but the drift is visible instead of silent.
//
// Plan/86 Phase 2: output streams line-buffered to
// <outDir>/raw/<name>.out while the tool runs (stdout to the
// return buffer AND the file, stderr to the file only), so the
// TUI's tool inspector can tail it live. cmd.Stdout/Stderr as
// writers (not StdoutPipe) is deliberate: Wait waits for the
// copying to complete, so no trailing line can be lost.
func runTool(outDir, name string, timeoutSec int, args ...string) ([]byte, ToolStatus) {
	return runToolCmd(outDir, name, timeoutSec, "", args, args)
}

// runToolStrat applies a strategy's fragments to the base argv
// and runs it (Brain v2 Phase C, C2, H3). The plan/67 drift
// check runs against the BASE argv: a strategy fragment is a
// documented variation, not drift — otherwise every strategy
// run would carry a loud PIPELINE DRIFT note. A runner's own
// drift still reports exactly as before (the base argv is what
// is checked).
func runToolStrat(outDir, name string, timeoutSec int, frags []string, baseArgs ...string) ([]byte, ToolStatus) {
	args := tools.ApplyFragments(baseArgs, frags)
	return runToolCmd(outDir, name, timeoutSec, "", args, baseArgs)
}

// runToolStdin is runTool with stdin input (dnsx / httpx take host lists
// on stdin). Same plan/67 drift annotation as runTool.
func runToolStdin(outDir, name string, timeoutSec int, stdin string, args ...string) ([]byte, ToolStatus) {
	return runToolCmd(outDir, name, timeoutSec, stdin, args, args)
}

// runToolStdinStrat is runToolStrat with stdin input.
func runToolStdinStrat(outDir, name string, timeoutSec int, stdin string, frags []string, baseArgs ...string) ([]byte, ToolStatus) {
	args := tools.ApplyFragments(baseArgs, frags)
	return runToolCmd(outDir, name, timeoutSec, stdin, args, baseArgs)
}

// runToolInDir is runTool with a working directory (Lane C
// SubOver: the tool looks up providers.json relative to its
// CWD, so it must run from the providers file's directory --
// preflight finding the file beside the binary while the
// child ran in shikari's launch dir was the exit-1 shape).
func runToolInDir(outDir, name, dir string, timeoutSec int, args ...string) ([]byte, ToolStatus) {
	return runToolCmdDir(outDir, name, dir, timeoutSec, "", args, args)
}

func runToolCmd(outDir, name string, timeoutSec int, stdin string, args []string, checkArgs []string) ([]byte, ToolStatus) {
	return runToolCmdDir(outDir, name, "", timeoutSec, stdin, args, checkArgs)
}

// next3: enrichment crawlers (gospider/cariddi/hakrawler) run
// hard-capped at their soft bound. The 0.150 run gospider
// soft 120 earned a progress extension to the 1.5x hard cap
// (180s) and cariddi burned normal+stall-window (181s);
// partial harvest is the design for enrichment, so extension
// buys static assets with essential-window time.
func runToolStratHard(outDir, name string, timeoutSec int, frags []string, baseArgs ...string) ([]byte, ToolStatus) {
	args := tools.ApplyFragments(baseArgs, frags)
	return runToolCmdDirHard(outDir, name, "", timeoutSec, timeoutSec, "", args, baseArgs)
}

func runToolStdinStratHard(outDir, name string, timeoutSec int, stdin string, frags []string, baseArgs ...string) ([]byte, ToolStatus) {
	args := tools.ApplyFragments(baseArgs, frags)
	return runToolCmdDirHard(outDir, name, "", timeoutSec, timeoutSec, stdin, args, baseArgs)
}

func runToolCmdDir(outDir, name, dir string, timeoutSec int, stdin string, args []string, checkArgs []string) ([]byte, ToolStatus) {
	return runToolCmdDirHard(outDir, name, dir, timeoutSec, 0, stdin, args, checkArgs)
}

// materializeDevStdin (lease next7): argv ka exact
// /dev/stdin token stdin payload wali temp file se badlo.
// SubOver -l /dev/stdin bounded-stdin shape hai --
// derivation ne stdin payload gina tha, file me wahi
// payload jaata hai, isliye bound asal hai. Windows par
// /dev/stdin hota hi nahi; ye substitution wahan bhi
// wahi argv chalata hai (ek raasta, platform fork nahi).
// Token na ho ya stdin khaali ho to argv/stdin waisa hi.
func materializeDevStdin(args []string, stdin string) ([]string, string, func(), error) {
	found := false
	for _, a := range args {
		if a == "/dev/stdin" {
			found = true
			break
		}
	}
	if !found || stdin == "" {
		return args, stdin, func() {}, nil
	}
	f, err := os.CreateTemp("", "shikari-stdin-*.txt")
	if err != nil {
		return args, stdin, func() {}, err
	}
	if _, err := f.WriteString(stdin); err != nil {
		_ = f.Close()
		_ = os.Remove(f.Name())
		return args, stdin, func() {}, err
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(f.Name())
		return args, stdin, func() {}, err
	}
	out := append([]string{}, args...)
	for i, a := range out {
		if a == "/dev/stdin" {
			out[i] = f.Name()
		}
	}
	return out, "", func() { _ = os.Remove(f.Name()) }, nil
}

func runToolCmdDirHard(outDir, name, dir string, timeoutSec, hardCapSec int, stdin string, args []string, checkArgs []string) ([]byte, ToolStatus) {
	path, ok := ResolveToolPath(name)
	if !ok {
		note := tools.MissingNote()
		// Integration: missing binary = blocked journal record
		// with the exact reason (deduped vs the summary writer).
		core.RecordToolSkipClassified(name, note)
		st := ToolStatus{Tool: name, Found: false, Ran: false, Note: note, Status: "skipped", ExitCode: -1}
		return nil, EnsureSkipRecord(outDir, st)
	}
	// checkArgs is the argv the drift check runs against: the
	// runner's base argv for runToolStrat calls (the strategy's
	// fragments are a documented variation, not drift), the run
	// argv itself for plain runTool calls.
	if checkArgs == nil {
		checkArgs = args
	}
	drift := pipelineDriftNote(name, checkArgs)
	argv := append([]string{name}, args...)
	// Root-cause lane B: reserve the argv rate budget in the
	// aggregate per-host lease before exec (katana/ffuf-class
	// tools were outside it). No reservation, no launch: a
	// skipped-with-reason status, never an unleased burst.
	// Tools-run lane D: fair (partial) grant + rate-flag rewrite
	// so a tool runs slower under contention instead of starving
	// behind exact full-cap leases. Exec the rewritten args.
	lease, leaseHosts, fairArgv, leaseErr := core.AcquireArgvLeaseFair(argv, stdin, 2*time.Minute)
	if leaseErr != nil {
		note := name + " skipped: " + leaseErr.Error()
		core.RecordToolSkipClassified(name, note)
		st := ToolStatus{Tool: name, Found: true, Ran: false, Note: note, Status: "skipped", ExitCode: -1}
		return nil, EnsureSkipRecord(outDir, st)
	}
	argv = fairArgv
	args = fairArgv[1:]
	if lease != nil {
		defer lease.Release()
	}
	// Lease next7: /dev/stdin token ko stdin payload temp
	// file se badlo (lease derivation upar asal argv+stdin
	// par hui thi; exec file wala argv chalata hai).
	{
		matArgs, matStdin, cleanup, matErr := materializeDevStdin(args, stdin)
		if matErr != nil {
			note := name + " skipped: stdin materialize: " + matErr.Error()
			core.RecordToolSkipClassified(name, note)
			st := ToolStatus{Tool: name, Found: true, Ran: false, Note: note, Status: "skipped", ExitCode: -1}
			return nil, EnsureSkipRecord(outDir, st)
		}
		defer cleanup()
		args, stdin = matArgs, matStdin
	}
	// Plan/83: a tool that actually runs gets a tool_start /
	// tool_done pair (argv + exit code + ms) in the event stream.
	// A tool with no binary never emits — it never ran.
	start := time.Now()
	events.Emit(events.ToolStart(argv))
	ctx, cancel := context.WithCancel(core.HuntContext()) // Lane D watchTool governs soft/stall/hard
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...)
	// Lane J1: python launchers (uro/arjun class) inherit
	// cp1252 stdout on Windows and die with
	// UnicodeEncodeError on non-ASCII URLs (uro 0.144,
	// Arabic-char path). Force UTF-8 for every tool child;
	// non-python tools ignore these variables.
	cmd.Env = toolChildEnvFor(name, os.Environ())
	cmd.WaitDelay = 5 * time.Second // bound pipe wait after kill (grandchild-held pipes hung suites)
	// Lane C zombie fix: tree lifetime, not direct-child
	// only. PrepareContext makes ctx cancel kill the whole
	// tree; Attach (after Start) puts the child in a
	// kill-on-close Job Object on Windows / its own process
	// group on Unix; Close reaps daemon grandchildren a
	// clean-exit tool left behind (amass engine class).
	guard := procguard.PrepareContext(cmd)
	if dir != "" {
		cmd.Dir = dir
	}
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	// NEXT131: secret-bearing mode raw kabhi disk par
	// nahi -- trufflehog lab hunt me raw/<tool>.out me
	// secret-shaped value gaya aur report bundle
	// redaction scan fail hua. Placeholder note hi
	// likhta hai; in-memory buffer parser ke liye waisa
	// hi hai, journal excerpt hash-only pehle se hai.
	var raw *os.File
	if core.SensitiveToolOutputMode(name, append([]string{name}, args...)) {
		if f := openRawStream(outDir, name); f != nil {
			_, _ = f.WriteString("[suppressed: secret-bearing tool output, raw kabhi disk par nahi]\n")
			_ = f.Close()
		}
	} else {
		raw = openRawStream(outDir, name)
		if raw != nil {
			defer raw.Close()
		}
	}
	var mu sync.Mutex
	var buf bytes.Buffer
	capState := &rawCapState{}
	outW := &streamWriter{mu: &mu, buf: &buf, raw: raw, capState: capState}
	errW := &streamWriter{mu: &mu, raw: raw, capState: capState, keepTail: true}
	cmd.Stdout = outW
	cmd.Stderr = errW
	// Lane B run-2: progress is output growth OR child CPU
	// activity, judged against the tool's normal silent
	// duration (tool_watch_laneD.go). The pid lands after
	// Start; until then CPU reads unavailable (-1) and only
	// output + normal duration govern, never a false stall.
	var childPID atomic.Int64
	stopWatch := watchToolArgvHard(ctx, cancel, name, args, time.Duration(timeoutSec)*time.Second, time.Duration(hardCapSec)*time.Second, func() toolActivity {
		mu.Lock()
		total := int64(outW.total + errW.total)
		mu.Unlock()
		return toolActivity{Bytes: total, CPUMillis: processCPUMillis(int(childPID.Load()))}
	})
	var runErr error
	var attachErr error
	if startErr := cmd.Start(); startErr != nil {
		runErr = startErr
	} else {
		childPID.Store(int64(cmd.Process.Pid))
		attachErr = guard.Attach()
		runErr = cmd.Wait()
	}
	_ = guard.Close() // reap leftover grandchildren, always
	watch := stopWatch()
	timedOut := watch.Reason == "timeout" || watch.Reason == "hard-cap"
	stalled := watch.Reason == "stalled"
	outW.flush()
	errW.flush()
	outW.appendTruncationMarker()
	exit, note := 0, "ran OK"+drift
	status := "ok"
	if runErr != nil {
		if ee, ok := runErr.(*exec.ExitError); ok {
			exit = ee.ExitCode()
		} else {
			exit = -1
		}
		note = "ran but exited with error: " + runErr.Error() + drift
		// Lane C: panic/permission/import-class failures get
		// a named BLOCKED reason in the note itself, so the
		// summary/coverage/report carry WHY, not just exit N.
		// The "ran but exited with error" substring stays:
		// downstream partial/failure checks match on it.
		if blocked := classifyToolFailure(name, exit, errW.tailString()); blocked != "" {
			note = blocked + ": " + note
			if strings.HasPrefix(blocked, "CLEAN:") {
				// NEXT12: clean negative is a definitive verdict
				// (sourcemapper: no sourcemap URL in the JS, or
				// .map 404) -- the tool RAN and answered. It was
				// degraded-empty (Lane J1), which reads as
				// unproven; favirecon verdict precedent says a
				// definitive negative is done, not degraded.
				// Remaining JS files still get checked (no
				// breaker trip: RunSourceMapper keys the breaker
				// on failed/timeout only).
				status = "ok"
				note += "; clean negative (definitive verdict, exit 1 tolerated)"
			}
		}
		if status != "ok" {
			status = "failed"
		}
	}
	if timedOut || stalled {
		exit = -1
		partialBytes := buf.Len()
		parsed := parsedRecordCount(buf.Bytes())
		if stalled {
			status = "stalled"
			note = fmt.Sprintf("stalled: no progress past normal duration %s, killed early [%s] (partial output kept partial_bytes=%d parsed_records=%d, raw streamed to raw/%s.out)%s", normalDurationFor(name, time.Duration(timeoutSec)*time.Second), watch.Signals, partialBytes, parsed, name, drift)
		} else {
			status = "timeout"
			note = fmt.Sprintf("timed out after %ds verdict=%s elapsed=%s [%s] (partial output kept partial_bytes=%d parsed_records=%d, raw streamed to raw/%s.out)%s", timeoutSec, watch.Reason, watch.Elapsed.Round(time.Second), watch.Signals, partialBytes, parsed, name, drift)
		}
		if watch.Extended {
			note += " [progress extension to 1.5x was granted]"
		}
		events.Emit(events.ToolPartial(name, status, partialBytes, parsed))
	} else if watch.Extended && status == "ok" {
		note += " [finished inside progress extension past soft timeout]"
	}
	// Lane A channel contract: degraded only when stdout AND
	// stderr delivered 0 bytes (parsed is unknown at the choke
	// point; RefineParsed re-judges with file/summary/parsed).
	// A stderr/file-channel tool (nextr4y: 46,053B, 0 stdout)
	// is never degraded on stdout alone.
	// Hunt-next7: file channel yahin asal ginno. Pehle
	// fileBytes=0 hardcode tha aur journal ko errStr pehle
	// se bhara milta tha, isliye whatweb --log-json 404B /
	// ferox -o json ke bawjud degraded-empty pakka tha --
	// journal-side argvOutputFileBytes kabhi faisla badal
	// hi nahi sakta tha. Relative output cmd dir, phir
	// outDir, phir cwd/capture se resolve hota hai.
	fileBytes := core.ArgvOutputFileBytes(argv, dir, outDir)
	if status == "ok" && core.DegradedEmpty(exit, buf.Len(), errW.total, fileBytes, 0, 0, false) {
		status = "degraded-empty"
		note = core.DegradedDetail(buf.Len(), errW.total, fileBytes, 0, 0) + "; raw streamed to raw/" + name + ".out" + drift
	}
	// Fix 2: on a non-zero exit the tool_done event carries the
	// stderr tail (last MaxStderrTailBytes), so the next katana
	// exit 1 is diagnosable from events.jsonl instead of a guess.
	// ToolStatus.Note — the runner's return — is unchanged, and
	// an exit-0 run's event is untouched: only failures gain the
	// tail, and the full stderr stays in the raw file.
	eventNote := note
	if exit != 0 {
		if tail := errW.tailString(); tail != "" {
			eventNote = note + " — stderr: " + tail
		}
	}
	if attachErr != nil {
		note += " (procguard attach failed: " + attachErr.Error() + "; tree-kill fallback armed)"
		eventNote = note
		if exit != 0 {
			if tail := errW.tailString(); tail != "" {
				eventNote = note + " — stderr: " + tail
			}
		}
	}
	ms := time.Since(start).Milliseconds()
	events.Emit(events.ToolDone(argv, exit, ms, eventNote))
	// Journal + 429 feedback: every discovery tool run lands in
	// toolruns.jsonl (report/session-book source), and a target
	// 429 pauses every lane, not just this tool.
	errStr := ""
	if status != "ok" {
		errStr = note
	}
	if status == "ok" && exit != 0 {
		// NEXT12 clean negative: exit 1 is the verdict, not a
		// failure -- tolerated journal (raw exit still recorded).
		core.JournalToolRunTolerated(name, argv, exit, ms, buf.Bytes(), []byte(errW.tailString()), note)
	} else {
		core.JournalToolRun(name, argv, exit, ms, buf.Bytes(), []byte(errW.tailString()), errStr)
	}
	if lease != nil {
		core.ReportSubprocessOutcome(leaseHosts, buf.String()+" "+errW.tailString())
		core.AddToolRequestsEstimate(int64(lease.Rate) * ms / 1000)
	}
	st := ToolStatus{Tool: name, Found: true, Ran: true, Note: note,
		Status: status, ExitCode: exit, DurationMS: ms, StdoutBytes: buf.Len(), StderrBytes: errW.total}
	if status == "degraded-empty" || status == "failed" || status == "timeout" {
		st.Reason = core.OutcomeReason(map[string]string{"degraded-empty": "degraded", "failed": "error", "timeout": "error"}[status], note)
	}
	return buf.Bytes(), st
}

// pipelineDriftNote consults tools/pipelines.json for one tool: ""
// when the argv matches a documented invocation, a loud drift note
// otherwise. A pipelines file that cannot load is not a discovery
// failure — the note stays empty and the tool still runs.
func pipelineDriftNote(name string, args []string) string {
	p, err := tools.LoadPipelines()
	if err != nil {
		return ""
	}
	ok, err := p.MatchesAnyInvocation(name, args)
	if err != nil {
		return ""
	}
	if ok {
		return ""
	}
	return " — PIPELINE DRIFT: argv does not match any invocation in tools/pipelines.json for " + name
}

// toolChildEnv returns env with PYTHONUTF8=1 and
// PYTHONIOENCODING=utf-8 forced (Lane J1 uro root cause:
// cp1252 stdout UnicodeEncodeError on non-ASCII URLs).
// Existing values are replaced, never duplicated.
func toolChildEnv(env []string) []string {
	return toolChildEnvFor("", env)
}

// toolChildEnvFor adds NEXT131 offline egress pins: the
// staged SAST/supply tools must not phone home for a DB
// or module fetch during an offline scan (lane A argv
// header named this runner duty; it was unimplemented).
// grype/syft update checks are env-only switches;
// gosec/govulncheck module fetch is GOPROXY. An absent
// grype DB then fails by name, never a silent download.
// Operator-set values are replaced for these tools: an
// offline flow's no-egress contract outranks ambient env.
func toolChildEnvFor(name string, env []string) []string {
	pins := map[string]string{}
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "grype":
		pins["GRYPE_DB_AUTO_UPDATE"] = "false"
		pins["GRYPE_CHECK_FOR_APP_UPDATE"] = "false"
	case "syft":
		pins["SYFT_CHECK_FOR_APP_UPDATE"] = "false"
	case "gosec", "govulncheck":
		pins["GOPROXY"] = "off"
		pins["GOSUMDB"] = "off"
	}
	out := make([]string, 0, len(env)+2+len(pins))
	for _, kv := range env {
		if strings.HasPrefix(kv, "PYTHONUTF8=") || strings.HasPrefix(kv, "PYTHONIOENCODING=") {
			continue
		}
		skip := false
		for k := range pins {
			if strings.HasPrefix(kv, k+"=") {
				skip = true
				break
			}
		}
		if skip {
			continue
		}
		out = append(out, kv)
	}
	out = append(out, "PYTHONUTF8=1", "PYTHONIOENCODING=utf-8")
	keys := make([]string, 0, len(pins))
	for k := range pins {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		out = append(out, k+"="+pins[k])
	}
	return out
}

// classifyToolFailure names the blocked class of a failed
// tool run from its exit code + stderr tail (Lane C):
// subEX panic exit 2, pylibs PermissionError (shodan/arjun/
// uro), python import tracebacks, fingerprint-data errors.
// Empty means an ordinary failure with no named class. The
// reason travels in ToolStatus.Note -> summary json ->
// coverage, instead of dying in the raw file.
func classifyToolFailure(name string, exit int, stderrTail string) string {
	lower := strings.ToLower(stderrTail)
	switch {
	case name == "sourcemapper" && strings.Contains(lower, "no sourcemap url found"):
		// NEXT12 lab: twin app.js has no sourceMappingURL;
		// sourcemapper fetched the JS and answered "No
		// sourcemap URL found", exit 1. Definitive negative,
		// same class as the 404-map case below -- was failed.
		return "CLEAN:no-sourcemap (JS fetched, no sourceMappingURL in it; exit 1 is the verdict)"
	case name == "sourcemapper" && strings.Contains(lower, "non-200 status code: 404") && strings.Contains(lower, "error parsing json"):
		// Lane J1: the .map URL 404s and sourcemapper tries
		// to parse the 404 body as JSON, exit 1. That is a
		// CLEAN negative (source map not exposed), never a
		// tool failure. CLEAN: prefix reclassifies the
		// status at the choke point below.
		return "CLEAN:no-sourcemap (source map 404, not exposed; exit 1 is the tool parsing the 404 body)"
	case name == "subEX" && exit == 2 && strings.Contains(lower, "panic:"):
		return "BLOCKED:tool-panic (subEX crashed inside the tool on the upstream DNSdumpster scrape returning an empty page; not a clean 0-result run; alternate subdomain sources subfinder/chaos/github-subdomains union already ran in this discover, subEX names not covered)"
	case exit == 2 && strings.Contains(lower, "panic:"):
		return "BLOCKED:tool-panic (" + name + " crashed inside the tool; not a clean 0-result run)"
	case strings.Contains(lower, "permissionerror") && strings.Contains(lower, "pylibs"):
		return "BLOCKED:pylibs-permission (bundled pylibs ACL denies read; run `shikari tools repair`)"
	case strings.Contains(lower, "modulenotfounderror") || strings.Contains(lower, "importerror"):
		return "BLOCKED:python-import (" + name + " python package import failed; run `shikari tools repair`)"
	case strings.Contains(lower, "traceback (most recent call last)"):
		return "BLOCKED:python-traceback (" + name + " died in python before producing results)"
	case strings.Contains(lower, "providers.json") || strings.Contains(lower, "fingerprints.json"):
		return "BLOCKED:fingerprint-data (" + name + " fingerprint file missing/invalid beside the binary)"
	}
	return ""
}

// versionProbeCache caches probe output by binary identity
// (path + mtime + size): a version probe is not a scan and
// must not re-run (or re-daemonise) on every chain pass.
var versionProbeCache sync.Map // string -> []byte

func versionProbeKey(path string) string {
	if st, err := os.Stat(path); err == nil {
		return fmt.Sprintf("%s|%d|%d", path, st.ModTime().UnixNano(), st.Size())
	}
	return path
}

// runVersionProbe runs a version probe capturing stdout AND
// stderr combined (Lane C amass fix: amass v4 prints
// "v4.2.0" to stderr with empty stdout, so the old
// stdout-only runTool probe read major 0 and enum never
// dispatched). A probe is NOT a scan: no tool_start/tool_done
// events, no journal row, no rate lease, no drift check --
// the old probe polluted all four (DEGRADED-EMPTY +
// PIPELINE DRIFT for a -version call). Output is cached by
// binary path+mtime+size and kept at raw/<name>.version.out.
// The child is tree-guarded: a probe must never daemonise
// (interactsh-client -v zombie class).
func runVersionProbe(outDir, name string, timeoutSec int, args ...string) ([]byte, ToolStatus) {
	path, ok := ResolveToolPath(name)
	if !ok {
		return nil, ToolStatus{Tool: name, Found: false, Ran: false,
			Note: tools.MissingNote(), Status: "skipped", ExitCode: -1}
	}
	return runVersionProbePath(outDir, name, path, timeoutSec, args...)
}

func runVersionProbePath(outDir, name, path string, timeoutSec int, args ...string) ([]byte, ToolStatus) {
	key := versionProbeKey(path) + "|" + strings.Join(args, " ")
	if cached, ok := versionProbeCache.Load(key); ok {
		return cached.([]byte), ToolStatus{Tool: name, Found: true, Ran: false,
			Note: "version probe (kind=probe, cached)", Status: "probe", ExitCode: 0}
	}
	ctx, cancel := context.WithTimeout(core.HuntContext(), time.Duration(timeoutSec)*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.WaitDelay = 5 * time.Second
	out, err := procguard.CombinedOutput(cmd)
	exit := 0
	if err != nil {
		if ee, ok := err.(*exec.ExitError); ok {
			exit = ee.ExitCode()
		} else {
			exit = -1
		}
	}
	if outDir != "" && len(out) > 0 {
		_ = WriteRaw(outDir, name+".version.out", out)
	}
	// Cache only a probe that produced output: an empty
	// failure must re-probe next run, not stick forever.
	if len(out) > 0 {
		versionProbeCache.Store(key, out)
	}
	note := "version probe (kind=probe, combined stdout+stderr)"
	if err != nil && len(out) == 0 {
		note += " failed: " + err.Error()
	}
	return out, ToolStatus{Tool: name, Found: true, Ran: false,
		Note: note, Status: "probe", ExitCode: exit}
}

// RunPortVariant executes ONE multiflow pilot variant argv
// (nmap/naabu) through the same lease choke point as the
// legacy runners (runToolCmd: per-host lease, journal skip
// records, drift note) and returns scope-filtered port rows.
// The host is scope-checked fail-closed before any launch;
// result rows for any other host are dropped. Missing binary
// is a named skip in ToolStatus, never fabricated rows.
func RunPortVariant(s *core.Scope, outDir, host, tool string, argv []string, timeoutSec int) ([]PortResult, ToolStatus) {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if s == nil || host == "" || !s.HostAllowed(host) {
		return nil, ToolStatus{Tool: tool, Found: false, Ran: false, Status: "skipped",
			Note: tool + " multiflow variant: host " + host + " not in scope (fail-closed, not launched)"}
	}
	if len(argv) == 0 || argv[0] != tool {
		return nil, ToolStatus{Tool: tool, Found: false, Ran: false, Status: "skipped",
			Note: tool + " multiflow variant: argv/tool mismatch (not launched)"}
	}
	out, st := runToolStrat(outDir, tool, timeoutSec, nil, argv[1:]...)
	if !st.Found {
		return nil, st
	}
	// Lane C batch-1: runToolCmd already sets Ran truthfully
	// (lease denial = Found, Ran=false, Status="skipped").
	// The old unconditional st.Ran=true upgraded a lease-
	// denied variant to a fake "ran" with zero rows.
	if !st.Ran {
		return nil, st
	}
	var parsed []PortResult
	var err error
	if tool == "naabu" {
		parsed, err = ParseNaabuJSON(out)
	} else {
		parsed, err = ParseNmapXML(out)
		if err != nil || len(parsed) == 0 {
			parsed, err = ParseNmapGrepable(out)
		}
	}
	if err != nil {
		st.Note = tool + " multiflow variant: parse failed: " + err.Error()
		return nil, st
	}
	var kept []PortResult
	for _, pr := range parsed {
		if strings.ToLower(pr.Host) == host {
			pr.Host = host
			kept = append(kept, pr)
		}
	}
	kept = dedupePorts(kept)
	st.Funnel = Funnel{In: 1, Parsed: len(parsed), Deduped: len(kept), InScope: len(kept), Routed: len(kept)}
	st.Feed = ToolFeedLabel(tool)
	return kept, st
}
