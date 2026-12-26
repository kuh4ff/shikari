package external

// Lane H2 (20 Dec 2026): web-pipeline tools that were installed
// with verified argv but had NO runner, so they could never
// execute in any hunt (real test 0.143: webanalyze/gobuster/
// interactsh-client not-scheduled, x8/kiterunner wordlist-gated).
//
// Multi-flow chains (one tool output feeds the next):
//   webanalyze (auto fingerprint) -> tech signal -> wpprobe /
//     wpscan / shortscan CMS-IIS gate + nuclei tech shard.
//   gobuster (payload-gated fallback) -> found paths -> inventory
//     endpoints -> gf / nuclei / arjun. Runs ONLY when ffuf and
//     feroxbuster both unavailable/failed; otherwise a named
//     superseded record, never a fourth brute-force pass.
//   interactsh-client (OAST watch) -> callback rows -> validate
//     blind-XSS/SSRF confirmation. Only with a configured OAST
//     host; never invents a server.
//   bundled wordlists -> x8 param discovery + kiterunner routes
//     when SHIKARI_X8_WORDLIST / SHIKARI_KITERUNNER_WORDLIST unset
//     (env override still wins). x8 params feed dalfox/bxss/kxss.
//
// Safety: scope.HostAllowed on every target, rate-capped argv,
// summaries via writeReconSummary, missing binary = named skip.

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"shikari/core"
	"shikari/core/events"
	"shikari/core/oast"
	"shikari/core/strategy"
	"shikari/core/toolwatch"
	"shikari/discovery"
	"shikari/tools"
)

const (
	laneH2WebanalyzeTimeout  = 120 * time.Second
	laneH2GobusterTimeout    = 300 * time.Second
	laneH2InteractshTimeout  = 60 * time.Second
	laneH2MaxFingerprintBase = 4
)

// laneH2ParamWordlist: common hidden-parameter names for x8.
// Small on purpose: x8 --max 64 caps requests per endpoint and
// the scope rate delay applies per request.
const laneH2ParamWordlist = `id
page
q
query
search
s
keyword
name
user
username
email
token
key
api_key
apikey
auth
session
redirect
url
next
return
callback
file
path
dir
folder
download
upload
image
img
src
dest
destination
host
domain
site
lang
locale
format
type
mode
view
action
cmd
command
exec
debug
test
admin
role
group
status
state
sort
order
filter
limit
offset
count
category
cat
tag
slug
title
content
data
input
value
code
ref
source
target
template
theme
config
settings
version
v
callback_url
return_url
redirect_uri
client_id
response_type
scope
state_param
nonce
sig
signature
hash
checksum
id_user
user_id
account_id
order_id
product_id
item_id
doc_id
file_id
page_id
post_id
`

// laneH2RoutesWordlist: common content-discovery paths for
// gobuster fallback / kiterunner text wordlist. Benign GET paths
// only; rate delay in argv governs request pace.
const laneH2RoutesWordlist = `admin
login
dashboard
api
api/v1
api/v2
graphql
swagger
openapi.json
docs
robots.txt
sitemap.xml
.well-known/security.txt
health
healthz
status
metrics
debug
config
backup
uploads
upload
files
images
static
assets
js
css
search
profile
account
settings
users
user
register
signup
signin
logout
password
reset
forgot
verify
oauth
auth
callback
webhook
hooks
export
import
download
report
reports
invoice
billing
payment
checkout
cart
order
orders
product
products
blog
news
about
contact
support
help
faq
terms
privacy
wp-admin
wp-login.php
xmlrpc.php
administrator
phpmyadmin
.git/HEAD
.env
server-status
actuator
actuator/health
swagger-ui
api-docs
v1
v2
rest
internal
private
staging
dev
test
old
new
bak
zip
sql
db
database
`

// LaneH2Wordlist materialises the bundled wordlist for kind
// ("params" | "routes") under outDir and returns its path.
// Env override is the caller's job and always wins.
func LaneH2Wordlist(kind, outDir string) (string, error) {
	var body, name string
	switch kind {
	case "params":
		body, name = laneH2ParamWordlist, "laneH2-params.txt"
	case "routes":
		body, name = laneH2RoutesWordlist, "laneH2-routes.txt"
	default:
		return "", fmt.Errorf("laneH2 wordlist: unknown kind %q", kind)
	}
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return "", err
	}
	p := filepath.Join(outDir, name)
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		return "", err
	}
	return p, nil
}

// laneH2WordlistOrBundled resolves env wordlist first, bundled
// second. Returns (path, source, error).
func laneH2WordlistOrBundled(envVar, kind, outDir string) (string, string, error) {
	if wl := strings.TrimSpace(os.Getenv(envVar)); wl != "" {
		if _, err := os.Stat(wl); err != nil {
			return "", "", fmt.Errorf("wordlist %s not readable: %v", wl, err)
		}
		return wl, "env:" + envVar, nil
	}
	p, err := LaneH2Wordlist(kind, outDir)
	if err != nil {
		return "", "", err
	}
	return p, "bundled:laneH2", nil
}

// WebanalyzeStats is discovery/webanalyze.json.
type WebanalyzeStats struct {
	Tool    string              `json:"tool"`
	Found   bool                `json:"found"`
	Ran     bool                `json:"ran"`
	Skipped bool                `json:"skipped"`
	Reason  string              `json:"reason,omitempty"`
	Techs   map[string][]string `json:"techs,omitempty"` // base -> tech names
}

// parseWebanalyzeJSON extracts tech names from webanalyze
// -output json. Shape: [{"hostname":..,"matches":[{"app_name":..}]}]
// with defensive fallbacks; unknown shape = no techs, never error.
func parseWebanalyzeJSON(out []byte) []string {
	var rows []map[string]any
	if err := json.Unmarshal(out, &rows); err != nil {
		var one map[string]any
		if err2 := json.Unmarshal(out, &one); err2 != nil {
			return nil
		}
		rows = []map[string]any{one}
	}
	seen := map[string]bool{}
	var techs []string
	var walk func(v any)
	walk = func(v any) {
		switch t := v.(type) {
		case map[string]any:
			for _, k := range []string{"app_name", "appName", "name", "technology"} {
				if s, ok := t[k].(string); ok && s != "" && !seen[s] {
					// "name" alone is too generic outside a
					// matches/apps container; only accept it
					// when the row also carries categories.
					if k == "name" {
						if _, has := t["categories"]; !has {
							continue
						}
					}
					seen[s] = true
					techs = append(techs, s)
				}
			}
			for _, child := range t {
				walk(child)
			}
		case []any:
			for _, child := range t {
				walk(child)
			}
		}
	}
	for _, r := range rows {
		walk(r)
	}
	sort.Strings(techs)
	return techs
}

// RunWebanalyzeLaneH2 fingerprints crawl bases (auto gate, one
// request set per base, crawl 0). Output feeds the CMS/IIS signal
// gate (LaneH2TechSignal) and nuclei tech selection.
func RunWebanalyzeLaneH2(scope *core.Scope, bases []string, outDir string, strat *strategy.Strategy) discovery.ToolStatus {
	st := discovery.ToolStatus{Tool: "webanalyze", Status: "skipped", ExitCode: -1}
	stats := WebanalyzeStats{Tool: "webanalyze", Techs: map[string][]string{}}
	defer func() { _ = writeReconSummary(outDir, "webanalyze.json", stats) }()
	bin, hint := resolveNative("webanalyze")
	if bin == "" {
		st.Note = "webanalyze skipped: " + hint
		stats.Skipped, stats.Reason = true, st.Note
		return st
	}
	st.Found, stats.Found = true, true
	// Lane FLOW-ARGV: without -apps <technologies.json> the binary
	// FTLs on its cwd default and fingerprints nothing. Missing
	// definitions = named BLOCKED skip, never a 0-tech claim.
	apps := tools.WebanalyzeAppsFile()
	if apps == "" {
		st.Note = "webanalyze skipped: BLOCKED:dep-missing technologies.json not found beside the binary (run `shikari tools install webanalyze` to provision it) — never 0 tech claimed"
		stats.Skipped, stats.Reason = true, st.Note
		return st
	}
	var targets []string
	for _, b := range bases {
		if u, err := url.Parse(b); err == nil && scope != nil && scope.HostAllowed(u.Hostname()) {
			targets = append(targets, b)
		}
	}
	if len(targets) > laneH2MaxFingerprintBase {
		targets = targets[:laneH2MaxFingerprintBase]
	}
	if len(targets) == 0 {
		st.Note = "webanalyze skipped: no in-scope crawl bases"
		stats.Skipped, stats.Reason = true, st.Note
		return st
	}
	for _, base := range targets {
		// E1 help-verified argv.
		out, exit, timedOut, err := runReconWithStrategy("", laneH2WebanalyzeTimeout, 1, strat,
			bin, "-host", base, "-silent", "-output", "json", "-search=false", "-worker", "1", "-crawl", "0", "-apps", apps)
		if timedOut || err != nil {
			st.Note = fmt.Sprintf("webanalyze: %s failed (exit %d, timeout=%v): %v", base, exit, timedOut, err)
			continue
		}
		stats.Techs[base] = parseWebanalyzeJSON(out)
	}
	if len(stats.Techs) == 0 {
		st.Status = "failed"
		if st.Note == "" {
			st.Note = "webanalyze: no base fingerprinted"
		}
		stats.Skipped, stats.Reason = true, st.Note
		return st
	}
	st.Ran, st.Status, st.ExitCode = true, "ok", 0
	stats.Ran = true
	total := 0
	for _, v := range stats.Techs {
		total += len(v)
	}
	st.Note = fmt.Sprintf("webanalyze: %d tech(s) across %d base(s) -> CMS/IIS signal + nuclei tech shard", total, len(stats.Techs))
	st.Feed = "fingerprint->wpprobe/wpscan/shortscan-signal,nuclei-tech"
	return st
}

// LaneH2TechSignal reads discovery/webanalyze.json (+ whatweb.json
// text) and reports CMS/IIS signals for the gated runners.
// Benign control: no signal file / no match = all false, gated
// tools stay skipped with their named no-fingerprint reason.
func LaneH2TechSignal(discoveryDir string) (wordpress, joomla, iis bool, techs []string) {
	seen := map[string]bool{}
	add := func(s string) {
		s = strings.TrimSpace(s)
		if s != "" && !seen[strings.ToLower(s)] {
			seen[strings.ToLower(s)] = true
			techs = append(techs, s)
		}
	}
	if data, err := os.ReadFile(filepath.Join(discoveryDir, "webanalyze.json")); err == nil {
		var stats WebanalyzeStats
		if json.Unmarshal(data, &stats) == nil {
			for _, list := range stats.Techs {
				for _, tech := range list {
					add(tech)
				}
			}
		}
	}
	if data, err := os.ReadFile(filepath.Join(discoveryDir, "whatweb.json")); err == nil {
		text := strings.ToLower(string(data))
		for _, probe := range []string{"wordpress", "joomla", "microsoft-iis", "iis"} {
			if strings.Contains(text, probe) {
				add(probe)
			}
		}
	}
	for _, tech := range techs {
		switch strings.ToLower(tech) {
		case "wordpress":
			wordpress = true
		case "joomla":
			joomla = true
		case "microsoft-iis", "iis", "microsoft iis":
			iis = true
		}
	}
	sort.Strings(techs)
	return wordpress, joomla, iis, techs
}

// GobusterStats is discovery/gobuster.json.
type GobusterStats struct {
	Tool     string   `json:"tool"`
	Found    bool     `json:"found"`
	Ran      bool     `json:"ran"`
	Skipped  bool     `json:"skipped"`
	Reason   string   `json:"reason,omitempty"`
	Wordlist string   `json:"wordlist,omitempty"`
	Paths    []string `json:"paths,omitempty"`
}

// RunGobusterLaneH2 is the payload-gated content-discovery
// fallback. primaryRan=true (ffuf or feroxbuster executed) means
// gobuster records a named superseded skip instead of sending a
// fourth brute-force pass. Found paths merge into inv endpoints
// for gf/nuclei/arjun downstream.
func RunGobusterLaneH2(scope *core.Scope, inv *discovery.Inventory, bases []string, approved, primaryRan bool, outDir string, strat *strategy.Strategy) discovery.ToolStatus {
	st := discovery.ToolStatus{Tool: "gobuster", Status: "skipped", ExitCode: -1}
	stats := GobusterStats{Tool: "gobuster"}
	defer func() { _ = writeReconSummary(outDir, "gobuster.json", stats) }()
	if primaryRan {
		st.Found = true
		st.Note = "gobuster: superseded this run by ffuf/feroxbuster content-discovery (fallback only, no fourth brute-force pass)"
		stats.Found, stats.Skipped, stats.Reason = true, true, st.Note
		return st
	}
	if !approved {
		st.Note = "gobuster: payload-gated -- needs --payloads --approve payloads"
		stats.Skipped, stats.Reason = true, st.Note
		return st
	}
	bin, hint := resolveNative("gobuster")
	if bin == "" {
		st.Note = "gobuster skipped: " + hint
		stats.Skipped, stats.Reason = true, st.Note
		return st
	}
	st.Found, stats.Found = true, true
	wl, source, err := laneH2WordlistOrBundled("SHIKARI_GOBUSTER_WORDLIST", "routes", outDir)
	if err != nil {
		st.Note = "gobuster: " + err.Error()
		stats.Skipped, stats.Reason = true, st.Note
		return st
	}
	stats.Wordlist = wl + " (" + source + ")"
	rate := discovery.SubprocessRate(scope)
	delayMs := 1000 / rate
	seen := map[string]bool{}
	for _, base := range bases {
		u, err := url.Parse(base)
		if err != nil || scope == nil || !scope.HostAllowed(u.Hostname()) {
			continue
		}
		// E1 help-verified argv, delay pinned to scope rate.
		// toleratedExit -1: gobuster exit 1 = asal error
		// (connection/argv), no-find par exit 0 aata hai.
		// Pehle 1 tolerated tha, error ran=true/0-path ban
		// kar chhup jata tha (suite 23 Dec).
		out, exit, timedOut, err := runReconWithStrategy("", laneH2GobusterTimeout, -1, strat,
			bin, "dir", "-u", base, "-w", wl, "-t", "2",
			"--delay", fmt.Sprintf("%dms", delayMs),
			"-s", "200,301,302,403", "-q", "--no-progress", "-e",
			"--status-codes-blacklist=")
		if timedOut || err != nil {
			st.Note = fmt.Sprintf("gobuster: %s failed (exit %d, timeout=%v): %v | output: %s", base, exit, timedOut, err, tailString(string(out), 300))
			continue
		}
		st.Ran = true
		for _, line := range strings.Split(string(out), "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			found := strings.Fields(line)[0]
			fu, err := url.Parse(found)
			if err != nil || !scope.HostAllowed(fu.Hostname()) || seen[found] {
				continue
			}
			seen[found] = true
			stats.Paths = append(stats.Paths, found)
		}
	}
	if !st.Ran {
		st.Status = "failed"
		if st.Note == "" {
			st.Note = "gobuster: no in-scope base scanned"
		}
		stats.Skipped, stats.Reason = true, st.Note
		return st
	}
	st.Status, st.ExitCode = "ok", 0
	stats.Ran = true
	if inv != nil {
		for _, p := range stats.Paths {
			if pu, err := url.Parse(p); err == nil {
				inv.Endpoints = append(inv.Endpoints, discovery.Endpoint{
					URL: p, Path: pu.Path, Method: "GET", Source: "gobuster",
				})
			}
		}
	}
	st.Note = fmt.Sprintf("gobuster: %d path(s) merged to inventory -> gf/nuclei/arjun (wordlist %s)", len(stats.Paths), stats.Wordlist)
	st.Feed = "content-discovery->inventory->gf,nuclei,arjun"
	return st
}

// InteractshStats is interactsh-client.json in the hunt run dir.
type InteractshStats struct {
	Tool    string `json:"tool"`
	Found   bool   `json:"found"`
	Ran     bool   `json:"ran"`
	Skipped bool   `json:"skipped"`
	// Degraded (NEXT20): the callback channel could not be
	// observed this run (named in Reason) -- never read as
	// "no callbacks happened".
	Degraded  bool     `json:"degraded,omitempty"`
	Channel   string   `json:"channel,omitempty"` // managed-log | own-poll
	Reason    string   `json:"reason,omitempty"`
	Callbacks []string `json:"callbacks,omitempty"` // protocol:hash only
}

// interactshServerHost derives the interactsh SERVER host from
// a configured OAST host (Lane J1). The configured host is the
// managed client's payload host (<correlation>.oast.fun);
// passing it as -s made the client register a nested payload
// under the payload host itself, which can never observe the
// managed callbacks. Strip the correlation label when the host
// has 3+ labels; a bare server host (oast.fun) is unchanged.
func interactshServerHost(oastHost string) string {
	host := strings.TrimSpace(oastHost)
	// NEXT8: an IP literal is never a payload host with a
	// correlation label. Stripping its first octet turned
	// the lab twin OAST host 127.0.0.1 into "-s 0.0.1" and
	// burned the whole poll window on a nonsense server.
	if net.ParseIP(host) != nil {
		return host
	}
	labels := strings.Split(host, ".")
	if len(labels) >= 3 {
		return strings.Join(labels[1:], ".")
	}
	return host
}

// interactshOASTHostUsable reports whether a configured OAST
// host can name an interactsh server at all (NEXT8). The
// hunt-next7 multiflow fix stopped stamping the target as
// oast_server, but this legacy runner still received the
// twin/self-hosted OAST URL host (127.0.0.1) and polled it
// as if it were an interactsh server. An IP literal or
// localhost is a self-hosted callback endpoint, not an
// interactsh server: named skip, never a poll, never a
// timeout journal row. Only an operator-configured DNS
// name (managed payload host or own interactsh server)
// is usable.
func interactshOASTHostUsable(oastHost string) bool {
	host := strings.ToLower(strings.TrimSpace(oastHost))
	if host == "" || host == "localhost" || strings.HasSuffix(host, ".localhost") {
		return false
	}
	return net.ParseIP(host) == nil
}

// interactshPollCompleted classifies a poll outcome (Lane J1):
// interactsh-client is a daemon poll that never exits on its
// own, so hitting the window timeout AFTER registration is the
// designed end of the poll window with partial harvest, not a
// failure. Timeout without registration, or an early error
// exit, is a failure.
func interactshPollCompleted(timedOut bool, output string, callbacks int) bool {
	if callbacks > 0 {
		return true
	}
	registered := strings.Contains(output, "Listing 1 payload") ||
		strings.Contains(output, "Listing 1 payloads") ||
		strings.Contains(output, "payload for OOB")
	if timedOut {
		return registered
	}
	return registered
}

// interactshPollWindow is the bounded poll duration:
// SHIKARI_INTERACTSH_POLL_SECONDS overrides (10..300), default
// the laneH2 60s window.
func interactshPollWindow() time.Duration {
	if v := strings.TrimSpace(os.Getenv("SHIKARI_INTERACTSH_POLL_SECONDS")); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 10 && n <= 300 {
			return time.Duration(n) * time.Second
		}
	}
	return laneH2InteractshTimeout
}

// RunInteractshClientLaneH2 polls the configured OAST server
// once (bounded window) for blind-callback evidence. oastHost
// empty = named blocked; a server is never invented or started
// here. Lane J1: correct -s server derivation, window-expiry
// is poll completion with partial harvest named (not timeout
// failure), 15s progress heartbeat, single journal record with
// the truthful status.
func RunInteractshClientLaneH2(oastHost, outDir string, strat *strategy.Strategy) (InteractshStats, []string) {
	return RunInteractshClientLaneH2Logs(oastHost, outDir, strat, nil)
}

// readLogTail reads at most max bytes from the end of path.
func readLogTail(path string, max int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	if fi, err := f.Stat(); err == nil && fi.Size() > max {
		_, _ = f.Seek(fi.Size()-max, 0)
	}
	return io.ReadAll(io.LimitReader(f, max))
}

// RunInteractshClientLaneH2Logs is RunInteractshClientLaneH2
// with the managed client's callback logs. NEXT20: when the
// configured host is the MANAGED payload host, spawning a
// second client registers a NEW payload that can never
// observe managed callbacks -- the old poll burned its full
// 60s window and harvested ~0 by construction, then read as
// "ran, no callbacks". The managed log IS the channel:
// harvest it (distinct protocol:hash rows), spawn nothing.
// No readable managed log = named degraded skip, no poll.
func RunInteractshClientLaneH2Logs(oastHost, outDir string, strat *strategy.Strategy, logPaths []string) (InteractshStats, []string) {
	stats := InteractshStats{Tool: "interactsh-client"}
	defer func() { _ = writeReconSummary(outDir, "interactsh-client.json", stats) }()
	oastHost = strings.TrimSpace(oastHost)
	if oastHost == "" {
		stats.Skipped = true
		stats.Degraded = true
		stats.Reason = "interactsh-client: OAST host not configured (sessions/OAST named blocked, server never invented) -- degraded: blind callbacks have nowhere to land"
		return stats, []string{stats.Reason}
	}
	if oast.IsInteractshPayloadURL("https://" + oastHost) {
		stats.Channel = "managed-log"
		seen := map[string]bool{}
		total := 0
		for _, p := range logPaths {
			// NEXT21: tail-bound the harvest read (8 MiB,
			// same as FindInLogs). Rotation bounds the file,
			// but a pre-rotation legacy file must not be
			// slurped whole into memory.
			data, err := readLogTail(p, 8<<20)
			if err != nil {
				continue
			}
			for _, line := range strings.Split(string(data), "\n") {
				line = strings.TrimSpace(line)
				if line == "" {
					continue
				}
				proto := ""
				var row map[string]any
				if json.Unmarshal([]byte(line), &row) == nil {
					if pr, ok := row["protocol"].(string); ok {
						proto = strings.ToLower(pr)
					}
				} else if strings.Contains(line, "Received DNS interaction") {
					proto = "dns"
				} else if strings.Contains(line, "Received HTTP interaction") {
					proto = "http"
				}
				if proto == "" {
					continue
				}
				key := proto + ":" + proofHash(line)[:12]
				if seen[key] {
					continue
				}
				seen[key] = true
				total++
				if len(stats.Callbacks) < 200 {
					stats.Callbacks = append(stats.Callbacks, key)
				}
			}
		}
		if len(logPaths) == 0 {
			stats.Skipped = true
			stats.Degraded = true
			stats.Reason = "interactsh-client: degraded -- configured host " + oastHost + " is the managed payload host but no managed callback log is readable, so callbacks cannot be observed this run (a second client would register a different payload and see nothing); fix: `shikari setup --only oast --oast-restart --probe`"
			return stats, []string{stats.Reason}
		}
		stats.Found = true
		stats.Ran = true
		stats.Reason = fmt.Sprintf("interactsh-client: managed-log harvest from %d log(s) for payload host %s (no duplicate client spawned; the managed client is the callback channel); %d distinct callback row(s) harvested, token correlation in config/oast-correlations.jsonl", len(logPaths), oastHost, total)
		return stats, nil
	}
	stats.Channel = "own-poll"
	if strings.HasPrefix(oastHost, "-") || strings.ContainsAny(oastHost, " \t/") {
		stats.Skipped = true
		stats.Reason = "interactsh-client: OAST host shape refused: " + oastHost
		return stats, []string{stats.Reason}
	}
	if !interactshOASTHostUsable(oastHost) {
		stats.Skipped = true
		stats.Reason = "interactsh-client: OAST host " + oastHost + " is an IP literal/localhost self-hosted callback endpoint, not an interactsh server -- named skip, no poll (configure an operator interactsh server/payload host to enable)"
		return stats, []string{stats.Reason}
	}
	bin, hint := resolveNative("interactsh-client")
	if bin == "" {
		stats.Skipped = true
		stats.Reason = "interactsh-client skipped: " + hint
		return stats, []string{stats.Reason}
	}
	stats.Found = true
	server := interactshServerHost(oastHost)
	window := interactshPollWindow()
	outFile := filepath.Join(outDir, "interactsh-callbacks.jsonl")
	argv := []string{bin, "-s", server, "-n", "1", "-json", "-o", outFile, "-pi", "5", "-duc", "-auth=false"}
	argv = strategy.ApplyFragments(argv, strat)
	// Lane C toolwatch: the poll window is a completion
	// bound, not a stall judgement — silent polling is by
	// design, so stall kill is disabled and hard=window.
	// The old 15s stdout print heartbeat (elapsed only, no
	// signal) is replaced by tool_heartbeat journal rows
	// carrying measured -o file bytes/CPU.
	ctx, cancel := context.WithCancel(core.HuntContext())
	events.Emit(events.ToolStart(argv))
	start := time.Now()
	cmd := boundToolCmd(exec.CommandContext(ctx, argv[0], argv[1:]...))
	watched := runWatchedProfile(ctx, cancel, cmd, toolwatch.Profile{
		Tool: "interactsh-client", Argv: argv, Soft: window,
		HardCap: window, StallWindow: -1, OutputFiles: []string{outFile},
	})
	out, runErr := watched.Out, watched.Err
	stderrBuf := watched.Stderr
	timedOut := watched.TimedOut() || ctx.Err() != nil
	cancel()
	ms := time.Since(start).Milliseconds()
	exit := -1
	if cmd.ProcessState != nil {
		exit = cmd.ProcessState.ExitCode()
	}
	// Harvest callbacks from the -o file (partial on window
	// expiry is the point), plus any managed-client interaction
	// log sitting in the run dir.
	var rawLines []string
	seenFile := map[string]bool{}
	harvest := func(path string) {
		if seenFile[path] {
			return
		}
		seenFile[path] = true
		data, err := os.ReadFile(path)
		if err != nil || len(data) == 0 {
			return
		}
		for _, line := range strings.Split(string(data), "\n") {
			if strings.TrimSpace(line) != "" {
				rawLines = append(rawLines, strings.TrimSpace(line))
			}
		}
	}
	harvest(outFile)
	if matches, _ := filepath.Glob(filepath.Join(outDir, "*interact*.jsonl")); matches != nil {
		for _, m := range matches {
			harvest(m)
		}
	}
	for _, line := range rawLines {
		proto := "unknown"
		var row map[string]any
		if json.Unmarshal([]byte(line), &row) == nil {
			if p, ok := row["protocol"].(string); ok && p != "" {
				proto = strings.ToLower(p)
			}
		}
		stats.Callbacks = append(stats.Callbacks, proto+":"+proofHash(line)[:12])
	}
	combined := string(out) + "\n" + string(stderrBuf)
	completed := interactshPollCompleted(timedOut, combined, len(stats.Callbacks))
	parsed := len(stats.Callbacks)
	if !completed {
		stats.Skipped = true
		stats.Reason = fmt.Sprintf("interactsh-client: poll failed on server %s (exit %d, timeout=%v, no registration observed): %v | stderr: %s",
			server, exit, timedOut, runErr, tailString(string(stderrBuf), 200))
		events.Emit(events.ToolDone(argv, exit, ms, stats.Reason))
		core.JournalToolRun("interactsh-client", argv, exit, ms, out, stderrBuf, stats.Reason)
		return stats, []string{stats.Reason}
	}
	stats.Ran = true
	stats.Reason = fmt.Sprintf("interactsh-client: poll window %s complete on server %s (daemon poll; window expiry is the designed end, partial harvest named); %d callback(s) harvested; callbacks to the managed payload host %s are recorded by the managed client process, this poll registered its own payload on the same server",
		window, server, len(stats.Callbacks), oastHost)
	events.Emit(events.ToolDone(argv, 0, ms, stats.Reason))
	core.JournalToolRunParsed("interactsh-client", argv, 0, ms, out, stderrBuf, "", &parsed, stats.Reason)
	return stats, nil
}

// laneH2RouteEndpoints returns up to max in-scope non-static
// route endpoint URLs (x8 fallback surface). Static assets and
// _next internals are excluded with the same discipline as
// paramURLs: they are not param-discovery surfaces.
func laneH2RouteEndpoints(inv discovery.Inventory, scope *core.Scope, max int) []string {
	var out []string
	seen := map[string]bool{}
	for _, ep := range inv.Endpoints {
		if len(out) >= max {
			break
		}
		if ep.URL == "" || ep.Kind == "static" || discovery.IsStaticAsset(ep.Path) ||
			strings.HasPrefix(ep.Path, "/_next/") {
			continue
		}
		u, err := url.Parse(ep.URL)
		if err != nil || scope == nil || !scope.HostAllowed(u.Hostname()) {
			continue
		}
		if seen[ep.URL] {
			continue
		}
		seen[ep.URL] = true
		out = append(out, ep.URL)
	}
	return out
}
