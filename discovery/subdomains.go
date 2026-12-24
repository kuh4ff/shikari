package discovery

import (
	"fmt"
	"net"
	"strings"

	"shikari/core"
	"shikari/tools"
)

// SubdomainResult is one row of discovery/subdomains.json.
type SubdomainResult struct {
	Name   string `json:"name"`
	Live   bool   `json:"live"`
	Status int    `json:"status"`
	// Wave9: httpx/dnsx fields are preserved, not dropped.
	URL   string `json:"url,omitempty"`
	Title string `json:"title,omitempty"`
	// phase374 httpx record carry-through.
	ContentLength int      `json:"content_length,omitempty"`
	Location      string   `json:"location,omitempty"`
	WebServer     string   `json:"webserver,omitempty"`
	Tech          []string `json:"tech,omitempty"`
	CNAME         []string `json:"cname,omitempty"`
	IPs           []string `json:"ips,omitempty"`
	Sources       []string `json:"sources,omitempty"` // enum tools that found it
}

// RunSubdomains runs the enum → resolve → probe chain with live parsing:
// subfinder -json → dnsx -json → httpx -json. Missing tools are logged,
// not faked. The target itself is always recorded as the seed subdomain.
//
// Plan/67: the enum step walks the pipeline's empty-output fallback
// chain from tools/pipelines.json (subfinder -> amass -> assetfinder
// -> seed-target-only), resolving each step's argv from the pipeline
// definition instead of hardcoding it twice. It stops at the first
// tool that yields names; every attempt is recorded in statuses.
// EnumSource is one additional subdomain-enumeration source
// that runs inside RunSubdomains and feeds its names into
// the shared enum map: func(s, outDir) (names, status).
// It exists because package external already imports package
// discovery, so discovery cannot call the cred-lane runners
// (chaos, github-subdomains, gitlab-subdomains in
// modules/external) directly — an import cycle. main.go
// passes them as values instead; the names they return are
// scope-filtered by mergeEnumNames here, exactly like the
// discovery-side sources below.
type EnumSource func(s *core.Scope, outDir string) ([]string, ToolStatus)

// SubdomainStrats carries the H3 strategies for the subdomain
// chain tools (Brain v2 Phase C, C2). A nil field means the
// §4.5 baseline for that tool. Amass/assetfinder run in the
// chain too but are DAG (H2) tools, not H3 — they take no
// strategy here.
type SubdomainStrats struct {
	Subfinder []string
	Dnsx      []string
	Httpx     []string
}

func RunSubdomains(s *core.Scope, bus *core.Bus, outDir string, strats SubdomainStrats, extra ...EnumSource) ([]SubdomainResult, []ToolStatus) {
	var statuses []ToolStatus
	names := map[string]bool{s.Target: true}
	prov := map[string][]string{s.Target: {"seed"}}
	snap := func() map[string]bool {
		cp := map[string]bool{}
		for n := range names {
			cp[n] = true
		}
		return cp
	}
	markNew := func(before map[string]bool, source string) {
		for n := range names {
			if !before[n] {
				prov[n] = mergeStrs(prov[n], source)
			}
		}
	}
	_ = markNew
	_ = snap

	statuses = append(statuses, runSubdomainChainProv(s, outDir, names, prov, strats)...)

	// Passive sources, wire-all Phase 2 Batch 1 (2026-11-28):
	// the cred-lane runners (chaos, github-subdomains,
	// gitlab-subdomains — passed in as EnumSource values by
	// main.go, see the type above) run inside
	// runExtraSources (subdomains_extra.go) and merge into
	// the shared map; the discovery-side passive sources
	// (crobat, sigsubs, subEX) run here, right after the
	// enum chain and before dnsx, so every name they add
	// flows through dnsx -> puredns -> httpx like any
	// enumerated name. Each runner scope-filters its own
	// output; mergeEnumNames re-filters here anyway. A
	// source that skips (no key, no binary) leaves the
	// chain unchanged.
	statuses = append(statuses, runExtraSources(s, outDir, names, extra...)...)
	statuses = append(statuses, RunSigsubs(s, outDir, names))
	statuses = append(statuses, RunSubEX(s, outDir, names))

	// Mass subdomain brute-force, Batch 5 (tools lane,
	// 2026-11-27): shuffledns brute-forces <target> from a
	// wordlist and adds the names it finds to the shared
	// `names` map, so they flow through dnsx -> puredns ->
	// httpx like any enumerated name. It runs HERE, before
	// dnsx, because the pipelines.json fallback order (dnsx ->
	// puredns -> shuffledns) cannot be honoured literally: a
	// brute-force that runs last produces names nothing
	// downstream ever probes. It runs only when a wordlist is
	// configured (none is bundled — see
	// ResolveShufflednsWordlist); otherwise it skips with a
	// reason and the chain is unchanged.
	statuses = append(statuses, RunShuffledns(s, outDir, names))

	// Permutation + brute-force, wire-all Phase 2 Batch 1
	// (2026-11-28): alterx and gotator permute the names
	// the chain + passive sources produced (so they run
	// after those sources), and ksubdomain brute-forces
	// from a wordlist (or its built-in dictionary). All
	// three add names to the shared map, so they run HERE,
	// before dnsx — a name added after dnsx would never be
	// resolved or probed. Each skips independently when its
	// prerequisites are missing.
	statuses = append(statuses, RunAlterx(s, outDir, names))
	statuses = append(statuses, RunGotator(s, outDir, names))

	// dnsRecords keeps the dnsx answers for sdlookup below
	// (it needs the resolved IPs); empty when dnsx did not
	// run or parsed nothing.
	var dnsRecords []DNSRecord
	dnsByHost := map[string]DNSRecord{}
	dnsxInput := inScopeSubdomainNames(s, names)
	if out, st := runToolStdinStrat(outDir, "dnsx", 300, strings.Join(dnsxInput, "\n"), strats.Dnsx, DnsxArgs(SubprocessRate(s))...); st.Found {
		st.Ran = true
		if parsed, err := ParseDNSXJSON(out); err == nil {
			inScope := 0
			for _, r := range parsed {
				// batch06: dnsx output is re-checked against
				// scope before merging — a mismatched/poisoned
				// answer must not inject an OOS host (and its
				// IPs into hak*/httpx) into the chain.
				host := strings.ToLower(strings.TrimSpace(r.Host))
				if !subdomainInScope(s, host) {
					continue
				}
				names[host] = true
				dnsByHost[host] = r
				// batch07: only in-scope records feed sdlookup/hak*
				// (OOS record IPs were queried downstream).
				dnsRecords = append(dnsRecords, r)
				inScope++
				prov[host] = mergeStrs(prov[host], "dnsx")
			}
			st.Funnel = Funnel{In: len(dnsxInput), Parsed: len(parsed), Deduped: len(parsed), InScope: inScope, Routed: inScope}
			st.Feed = ToolFeedLabel("dnsx")
		} else {
			// Raw output was already streamed to
			// discovery/raw/dnsx.out while the tool ran.
			st.Note = "parse failed, raw output streamed to discovery/raw/dnsx.out: " + err.Error()
		}
		statuses = append(statuses, st)
	} else {
		statuses = append(statuses, st)
	}

	// IP -> hostname enrichment, wire-all Phase 2 Batch 1
	// (2026-11-28): sdlookup mines Shodan internetdb
	// hostnames for the IPs dnsx just resolved. It runs
	// HERE — after dnsx (it needs those IPs) and before
	// puredns — so a hostname it adds still reaches puredns
	// -> httpx. A skip (no IPs, no binary) leaves the chain
	// unchanged.
	statuses = append(statuses, RunSdlookup(s, outDir, names, dnsRecords))

	// IP -> hostname enrichment, wire-all Phase 2 Batch 2
	// (2026-11-28): hakrevdns (PTR) and hakip2host (PTR +
	// TLS SAN/CN) map the IPs dnsx just resolved back to
	// hostnames - sibling hosts on shared infra. They run
	// HERE - after dnsx (they need those IPs) and before
	// puredns - so a hostname they add still reaches puredns
	// -> httpx. In-scope hostnames only (subdomainInScope);
	// anything else is dropped and counted. A skip (no IPs,
	// no binary) leaves the chain unchanged.
	statuses = append(statuses, RunHakrevdns(s, outDir, names, dnsRecords))
	statuses = append(statuses, RunHakip2host(s, outDir, names, dnsRecords))

	// High-speed resolution + wildcard filtering, Batch 5
	// (tools lane, 2026-11-27): puredns re-resolves the
	// enumerated names with massdns and validates them against
	// trusted resolvers, filtering wildcard and poisoned
	// answers (dnsx has no such filter). Its confirmed set
	// becomes the httpx probe set — but only when it ran OK
	// and confirmed at least one name; a 0-confirmation run
	// returns nil and the caller keeps the full set (a
	// 0-confirmation run is a resolver-side failure, never
	// proof the names are dead). The seed target is never
	// pruned. Names puredns drops stay in `names`, so they
	// still appear below as Live:false rows, and puredns.json
	// lists them.
	probeNames := names
	puConfirmed, puSt := RunPuredns(s, outDir, names)
	statuses = append(statuses, puSt)
	if puSt.Ran && puConfirmed != nil {
		probeNames = puConfirmed
	}
	// Wildcard-DNS filter (wave7 Worker C): random-name
	// probes prove a wildcard, then names answering with
	// only the wildcard set leave the httpx probe set (they
	// stay in `names` as Live:false rows). No wildcard or a
	// failed probe keeps every name and says so in the note.
	var wcSt ToolStatus
	probeNames, wcSt = filterWildcardProbeNames(s, probeNames)
	statuses = append(statuses, wcSt)
	results := []SubdomainResult{{Name: s.Target, Live: true, Status: 0, Sources: prov[s.Target]}}
	seen := map[string]bool{s.Target: true}
	httpxInput := inScopeSubdomainNames(s, probeNames)
	if out, st := runToolStdinStrat(outDir, "httpx", 300, strings.Join(httpxInput, "\n"), strats.Httpx, HttpxArgs(SubprocessRate(s))...); st.Found {
		st.Ran = true
		if parsed, err := ParseHttpxJSONL(out); err == nil {
			inScope := 0
			for _, r := range parsed {
				host := strings.ToLower(r.Host)
				// batch07: httpx output was merged with NO scope
				// check (redirect/TLS-extracted OOS host became a
				// live result). Scope veto applies here too.
				if host == "" || !subdomainInScope(s, host) {
					continue
				}
				inScope++
				prov[host] = mergeStrs(prov[host], "httpx")
				if !seen[host] {
					seen[host] = true
					sr := SubdomainResult{Name: host, Live: true, Status: r.StatusCode,
						URL: r.URL, Title: r.Title, Tech: r.Tech, Sources: prov[host],
						ContentLength: r.ContentLength, Location: r.Location, WebServer: r.WebServer}
					if dr, ok := dnsByHost[host]; ok {
						sr.CNAME = dr.CNAME
						sr.IPs = mergeStrs(dr.A, dr.AAAA...)
					}
					results = append(results, sr)
				}
			}
			st.Funnel = Funnel{In: len(httpxInput), Parsed: len(parsed), Deduped: len(parsed), InScope: inScope, Routed: inScope}
			st.Feed = ToolFeedLabel("httpx")
		} else {
			st.Note = "parse failed, raw output streamed to discovery/raw/httpx.out: " + err.Error()
		}
		statuses = append(statuses, st)
	} else {
		statuses = append(statuses, st)
	}
	// Names enumerated + resolved but never probed are recorded as
	// not-live so the gap is visible, not hidden.
	for name := range names {
		if !seen[name] {
			sr := SubdomainResult{Name: name, Live: false, Status: 0, Sources: prov[name]}
			if dr, ok := dnsByHost[strings.ToLower(name)]; ok {
				sr.CNAME = dr.CNAME
				sr.IPs = mergeStrs(dr.A, dr.AAAA...)
			}
			results = append(results, sr)
		}
	}
	bus.Publish(core.Event{Kind: "discovery.subdomains",
		Summary: fmt.Sprintf("subdomain enum: %d tool(s) found; %d subdomains (%d live)",
			countFound(statuses), len(results), countLive(results))})
	_ = WriteJSON(outDir, "subdomains.json", map[string]any{
		"target": s.Target, "subdomains": results, "tools": statuses,
	})
	return results, statuses
}

// runSubdomainChain walks one pipeline fallback chain: starting at
// subfinder, each tool's discover argv comes from
// tools/pipelines.json (never hardcoded here), its output is parsed
// per the pipeline's parse spec (subfinder: JSONL, the rest: plain
// lines), and an empty result follows the pipeline's empty.fallback
// to the next tool. It stops at the first tool that yields names.
// A chain that exhausts every tool keeps the seed target only and
// says so — the run never silently continues on an empty enum.
func runSubdomainChain(s *core.Scope, outDir string, names map[string]bool, strats SubdomainStrats) []ToolStatus {
	return runSubdomainChainProv(s, outDir, names, map[string][]string{}, strats)
}

func runSubdomainChainProv(s *core.Scope, outDir string, names map[string]bool, prov map[string][]string, strats SubdomainStrats) []ToolStatus {
	// An IP target has no subdomains to enumerate: subfinder,
	// amass and assetfinder all return nothing for an IP, so the
	// chain would burn ~40s (twin: subfinder 16s + amass 12s +
	// assetfinder 14s) and end at the seed target anyway. Skip
	// the chain and record why; dnsx/httpx still run on the IP.
	if net.ParseIP(s.Target) != nil {
		return []ToolStatus{{Tool: "subfinder", Found: false, Ran: false,
			Note: "IP target - subdomain enum skipped (no names to enumerate for an IP); seed target only"}}
	}
	var statuses []ToolStatus
	p, err := tools.LoadPipelines()
	if err != nil {
		// A broken pipelines file must not break discovery: fall
		// back to the single-tool call, loudly.
		if out, st := runToolStrat(outDir, "subfinder", 300, strats.Subfinder, SubfinderArgs(s.Target, SubprocessRate(s))...); st.Found {
			st.Ran = true
			if parsed, perr := ParseSubfinderJSONL(out); perr == nil {
				for _, n := range parsed {
					if subdomainInScope(s, n) {
						names[strings.ToLower(n)] = true
						prov[strings.ToLower(n)] = mergeStrs(prov[strings.ToLower(n)], "subfinder")
					}
				}
			} else {
				st.Note = "parse failed, raw output streamed to discovery/raw/subfinder.out: " + perr.Error()
			}
			statuses = append(statuses, st)
		} else {
			st.Note += " (pipelines.json unloadable: " + err.Error() + " — fallback chain unavailable, seed target only)"
			statuses = append(statuses, st)
		}
		return statuses
	}
	tool := "subfinder"
	visited := map[string]bool{}
	for tool != "" {
		if visited[tool] {
			break // loader forbids cycles; this is belt-and-braces
		}
		visited[tool] = true
		pipe, ok := p.PipelineFor(tool)
		if !ok {
			break
		}
		if tool == "amass" {
			// Amass v5 (lane A S6): enum drives the background
			// engine + asset DB and prints no names; read names
			// back with `subs -d <target> -names`. Parsing enum
			// stdout (old argv) is a silent 0-yield. Passive by
			// default; -active is approve-gated, never default.
			// subs can return stale-DB names from earlier runs:
			// scope-filter below counts them as drops.
			// Version gate (live 16 Dec: installed amass is
			// v4.2.0, catalog package is v5): probe -version and
			// pick the matching shape; unknown major is BLOCKED,
			// never a silent wrong-shape parse.
			// Lane C: combined-output probe, no scan events.
			// amass v4 prints the version to stderr; the old
			// stdout-only runTool probe read major 0 and the
			// enum scan never dispatched (19 Dec live run).
			vout, vst := runVersionProbe(outDir, tool, 30, "-version")
			if !vst.Found {
				statuses = append(statuses, vst)
				tool = nextFallback(p, pipe)
				continue
			}
			major := AmassMajorVersion(string(vout))
			var out []byte
			var st ToolStatus
			switch major {
			case 4:
				out, st = runTool(outDir, tool, 300, AmassV4EnumArgs(s.Target)...)
			case 5:
				if _, est := runTool(outDir, tool, 300, AmassV5EnumArgs(s.Target, false)...); !est.Found {
					statuses = append(statuses, est)
					tool = nextFallback(p, pipe)
					continue
				}
				out, st = runTool(outDir, tool, 120, AmassV5SubsArgs(s.Target)...)
			default:
				probeText := strings.TrimSpace(string(vout))
				if len(probeText) > 120 {
					probeText = probeText[:120]
				}
				statuses = append(statuses, ToolStatus{Tool: tool, Found: true, Ran: false,
					Status: "skipped", ExitCode: -1,
					Note: "BLOCKED:amass-version unparseable/unsupported major from -version probe output " + fmt.Sprintf("%q", probeText) + "; enum not dispatched"})
				tool = nextFallback(p, pipe)
				continue
			}
			st.Ran = true
			parsed := ParseAmassSubsNames(out)
			kept := 0
			for _, n := range parsed {
				if subdomainInScope(s, n) {
					if !names[n] {
						kept++
					}
					names[n] = true
					prov[n] = mergeStrs(prov[n], tool)
				}
			}
			st.Funnel = Funnel{In: 1, Parsed: len(parsed), Deduped: len(parsed), InScope: kept, Routed: kept}
			st.Feed = ToolFeedLabel(tool)
			st.Note = "amass v" + itoa(major) + " enum(passive) shape-matched: " + st.Note
			statuses = append(statuses, st)
			tool = nextFallback(p, pipe)
			continue
		}
		argv, _, err := p.DefaultInvocation(tool, "discover", map[string]string{"{target}": s.Target})
		if tool == "subfinder" {
			// batch06: rate/timeout/update-check discipline
			// lives in the runner argv, not only the contract.
			argv = SubfinderArgs(s.Target, SubprocessRate(s))
		}
		if tool == "findomain" {
			// phase374: findomain 11.0.0 IS installed (bin/) and
			// is the terminal union source. Verified flags only;
			// no -r (dnsx/puredns resolve), no bruteforce wordlist,
			// no monitoring/webhook. Passive API/CT only.
			argv = []string{"-t", s.Target, "-q", "--lightweight-threads", "5", "--source-timeout", "30"}
		}
		if err != nil {
			statuses = append(statuses, ToolStatus{Tool: tool, Found: false, Ran: false,
				Note: "pipeline invocation unresolvable: " + err.Error()})
			break
		}
		callArgv := argv
		if tool == "subfinder" {
			callArgv = tools.ApplyFragments(argv, strats.Subfinder)
		}
		// batch06: passive line sources (assetfinder/
		// findomain) have no vendor timeout flag and dead
		// sources hang — 120s bound, not the 300s bulk bound.
		chainTimeout := 300
		if tool == "assetfinder" || tool == "findomain" {
			chainTimeout = 120
		}
		out, st := runTool(outDir, tool, chainTimeout, callArgv...)
		if !st.Found {
			statuses = append(statuses, st)
			tool = nextFallback(p, pipe)
			continue
		}
		st.Ran = true
		var parsed []string
		if pipe.Parse.Parser == "discovery.ParseSubfinderJSONL" {
			parsed, err = ParseSubfinderJSONL(out)
			if err != nil {
				st.Note = "parse failed, raw output streamed to discovery/raw/" + tool + ".out: " + err.Error()
				statuses = append(statuses, st)
				return statuses
			}
		} else {
			parsed = splitNonEmptyLines(out)
		}
		kept := 0
		for _, n := range parsed {
			// phase374 normalise: wildcard strip, trailing dot,
			// scheme/port/path forms, fatal/error lines rejected
			// by hostname shape (findomain -q still prints them).
			n = normaliseEnumName(n)
			if n != "" && subdomainInScope(s, n) {
				if !names[n] {
					kept++
				}
				names[n] = true
				prov[n] = mergeStrs(prov[n], tool)
			}
		}
		// Wave9 UNION: every enum source runs and merges;
		// fallback only on missing tool, never on success.
		st.Funnel = Funnel{In: 1, Parsed: len(parsed), Deduped: len(parsed), InScope: kept, Routed: kept}
		st.Feed = ToolFeedLabel(tool)
		st.Note = fmt.Sprintf("ran OK (%d subdomain(s), %d new in-scope); union continues", len(parsed), kept)
		if len(parsed) == 0 {
			st.Note = "ran OK, 0 names returned (degraded-empty possible: passive sources/keyless quotas - not proof of no subdomains); union continues"
		}
		statuses = append(statuses, st)
		tool = nextFallback(p, pipe)
	}
	return statuses
}

// nextFallback returns the next tool in a pipeline empty-behaviour
// chain: the fallback tool name, or "" when the chain ends (skip,
// shikari:<internal-runner>, or unknown). The seed target is the
// terminal fallback for subdomain enumeration, so "" here means
// "keep the seed target only".
func nextFallback(p *tools.Pipelines, pipe tools.Pipeline) string {
	if pipe.Empty.Action != "fallback" {
		return ""
	}
	fb := pipe.Empty.Fallback
	if strings.HasPrefix(fb, "shikari:") {
		return ""
	}
	if _, ok := p.PipelineFor(fb); !ok {
		return ""
	}
	return fb
}

// fallbackLabel renders the pipeline's empty behaviour for a status
// note: the fallback tool, or the skip reason.
func fallbackLabel(pipe tools.Pipeline) string {
	if pipe.Empty.Action == "fallback" {
		return pipe.Empty.Fallback
	}
	return "SKIP: " + pipe.Empty.Reason
}

func splitNonEmptyLines(data []byte) []string {
	var out []string
	for _, l := range strings.Split(string(data), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}
	return out
}

func namesList(m map[string]bool) string {
	var out []string
	for n := range m {
		out = append(out, n)
	}
	return strings.Join(out, "\n")
}

func countLive(rs []SubdomainResult) int {
	n := 0
	for _, r := range rs {
		if r.Live {
			n++
		}
	}
	return n
}

// SubfinderArgs builds the subfinder argv (batch06).
// -rl caps passive-source HTTP rate at the scope budget
// (contract declared it; runner never passed it — vendor
// default is unlimited). -timeout 15 / -max-time 3 bound a
// hung source (defaults 30s / 10min inside a 300s runner
// timeout meant silent truncation). -duc: no per-run update
// check network call. Passive only: -active (DNS brute /
// resolving) is never default.
// DnsxArgs builds the dnsx argv (batch07): -t 10 threads
// (vendor default 100), -duc no update check, -omit-raw (raw
// DNS response bloats JSONL), -retry 1 (default 2), -timeout 3s.
// -rl carries the global per-host budget. No -axfr/-all ever.
func DnsxArgs(budget int) []string {
	if budget <= 0 {
		budget = 5
	}
	return []string{"-silent", "-json", "-cname", "-a", "-aaaa",
		"-rl", fmt.Sprintf("%d", budget), "-t", "10", "-duc",
		"-omit-raw", "-retry", "1", "-timeout", "3s"}
}

// HttpxArgs builds the httpx argv (batch07): -t 10 threads
// (vendor default 50), -duc, -timeout 10, -retries 1.
// -rl carries the global per-host budget. No -follow-redirects,
// -tls-probe or -csp-probe by default (OOS host extraction).
func HttpxArgs(budget int) []string {
	if budget <= 0 {
		budget = 5
	}
	return []string{"-silent", "-json", "-td", "-title", "-sc", "-cl", "-location", "-ws",
		"-rl", fmt.Sprintf("%d", budget), "-t", "10", "-duc",
		"-timeout", "10", "-retries", "1"}
}

func SubfinderArgs(target string, budget int) []string {
	if budget <= 0 {
		budget = 5
	}
	return []string{"-d", target, "-silent", "-json",
		"-rl", fmt.Sprintf("%d", budget),
		"-timeout", "15", "-max-time", "3", "-duc"}
}

// normaliseEnumName canonicalises one passive-enum line to a bare
// hostname or "" (phase374 findomain/assetfinder): lowercase, strip
// "*.", trailing dot, scheme, port and path; reject anything that
// is not hostname-shaped (error/fatal lines, spaces, underscores
// in labels are tolerated only as-is by scope check downstream).
func normaliseEnumName(n string) string {
	n = strings.ToLower(strings.TrimSpace(n))
	if i := strings.Index(n, "://"); i >= 0 {
		n = n[i+3:]
	}
	if i := strings.IndexAny(n, "/?#"); i >= 0 {
		n = n[:i]
	}
	if i := strings.LastIndex(n, ":"); i > 0 {
		n = n[:i]
	}
	n = strings.TrimSuffix(strings.TrimPrefix(n, "*."), ".")
	if n == "" || strings.ContainsAny(n, " \t_") || !strings.Contains(n, ".") {
		return ""
	}
	for _, label := range strings.Split(n, ".") {
		if label == "" {
			return ""
		}
		for _, r := range label {
			if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '-' {
				return ""
			}
		}
	}
	return n
}
