package main

// Allrun successor Lane M: producer-input supply for bridge
// (multiflow) jobs.
//
// Root cause of the lab hunt's 105 distinct missing-input
// flows (ALLRUN-FINAL.md said 103; the accounting jsonl
// recounts 105 distinct, deduped by flow_id): the tuned
// recon/scan runner stamps execution attrs no signal can
// prove (output_file, provision wordlist/template in
// multiflowRunGenericJob), but the bridge runner never did.
// Every bridge job therefore reached BuildFlowArgv with
// output_file / wordlist / input_file / apps_file / keyword
// empty and gapped missing-input before any other check.
//
// This lane stamps those attrs at bridge-job construction
// (multiflowBridgeExecRequest, the one hook), from proven
// sources only, in this order per input:
//
//   - output_file/output_base: a runDir artifact path, the
//     same convention the generic runner already uses.
//   - base_url/host/domain/ports/keyword: derived from the
//     job's own URL/target fact (origin keeps the proven
//     scheme+port; keyword is the target's registrable DNS
//     label, never for an IP/localhost).
//   - wordlist: user env override, else the pinned
//     provision cache (SHA-verified), else a SecLists file
//     ResolveWordlist finds, else a hunt-derived list staged
//     from the asset-store corpus (content path segments /
//     param names / subdomain labels by purpose). A purpose
//     the corpus cannot prove stays empty and gaps by name.
//     jsleak's {wordlist} is really its -pattern file (env /
//     ~/.config only, the secrets_extra precedent) and
//     kiterunner's is a routes dataset (env only): neither
//     is ever fed a generic wordlist.
//   - input_file: a staged list built from the job fact +
//     in-scope asset-store corpus (hosts for tlsx/puredns,
//     URLs for crlfuzz/getJS/gowitness/subjs/xnlinkfinder,
//     JS URLs for jsubfinder, the staged JS file for
//     jsluice, the corpus itself for unew dedup, an empty
//     suffixlist for s3enum -- proven required-empty).
//
// Allrun successor lane1 (the 17 honest Lane M leftovers:
// jsleak 5, kiterunner 4, puredns 2, shuffledns 2, gf 2,
// jsluice f3/f4 2; deduped distinct flows):
//   - puredns/shuffledns -r now rides its own
//     {resolvers_file} placeholder (pipelines.json +
//     FlowArgvInput.ResolversFile), never the host list.
//     Resolvers are operator data only: SHIKARI_RESOLVERS_
//     FILE, the SHIKARI_DNS_RESOLVERS list / scope.yaml
//     dns_resolvers (the DNSConfigFromScope sources,
//     staged one IP per line), a provision-cache drop
//     (resolvers.txt), ~/.config/puredns/resolvers.txt,
//     ./resolvers.txt. No operator resolvers = named
//     missing-input, never invented public resolvers.
//   - jsleak patterns / kiterunner routes / jsluice f3
//     patterns: operator file only (env -- kiterunner
//     honours the runner's real SHIKARI_KITERUNNER_
//     WORDLIST too -- provision-cache drop, proven
//     ~/.config path where one exists). No file = named
//     missing; generic wordlists are never substituted.
//   - gf f1 class: operator env/attrs first, else derived
//     from observed param shapes (core/paramroute
//     families) AND only when that class's pattern file
//     is installed where gf actually reads it
//     (~/.config/gf, ~/.gf). gf f2: attrs/env pattern, or
//     the single custom pattern file installed there;
//     several = ambiguous = named missing.
//   - jsluice f4 query: attrs/env/query-file first, else
//     the upstream --help example '(string) @matches'
//     (flow-semantic default, jq hosts/urls precedent;
//     verified rc0 on the local binary 25 Dec 2026).
//   - apps_file: tools.WebanalyzeAppsFile() when provisioned.
//   - query: gf pattern class / jq query-id only from job
//     attrs, except the two jq flows whose query-id is
//     flow-semantic (flowrunlab precedent: f1 hosts, f2
//     urls) over a staged hunt-records JSONL.
//   - stdin bundle (gitleaks.stdin-bundle): the staged JS
//     bundle content, capped; no staged JS = named gap.
//
// Nothing here grants an approval, widens scope, or touches
// manual flows: PlanFlowExec still checks gate/scope/lease
// after supply, and a supplied input only moves a flow to
// its next honest state (built, lease-uncovered,
// flags-unverified, approve-required, tool-missing...).
// Staged files are written only on the execute path
// (write=true); observe/classify stamps the same
// deterministic paths without touching disk.

import (
	"encoding/json"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"

	"shikari/core"
	"shikari/core/multiflow"
	"shikari/core/paramroute"
	"shikari/core/provision"
	"shikari/discovery"
	"shikari/tools"
)

// laneMCorpus is the hunt-data snapshot supply reads: the
// asset store (hosts/endpoints) for one runDir, cached by
// assets-file mtime so checkpoint re-plans stay cheap and a
// growing corpus is picked up when the store is rewritten.
type laneMCorpus struct {
	hosts     []string // in-scope host names, sorted dedup
	endpoints []discovery.Endpoint
}

var laneMCorpusCache struct {
	sync.Mutex
	runDir string
	stamp  int64
	corpus *laneMCorpus
}

func laneMLoadCorpus(runDir string, s *core.Scope) *laneMCorpus {
	if runDir == "" {
		return &laneMCorpus{}
	}
	var stamp int64
	for _, rel := range []string{
		filepath.Join("discovery", "assets.json"), "assets.json",
		"inventory.json",
	} {
		if fi, err := os.Stat(filepath.Join(runDir, rel)); err == nil {
			if m := fi.ModTime().UnixNano(); m > stamp {
				stamp = m
			}
		}
	}
	laneMCorpusCache.Lock()
	defer laneMCorpusCache.Unlock()
	if laneMCorpusCache.corpus != nil &&
		laneMCorpusCache.runDir == runDir &&
		laneMCorpusCache.stamp == stamp {
		return laneMCorpusCache.corpus
	}
	c := &laneMCorpus{}
	seenHost := map[string]bool{}
	addHost := func(name string) {
		name = strings.ToLower(strings.TrimSpace(name))
		if name == "" || seenHost[name] {
			return
		}
		if s != nil && !s.HostAllowed(name) {
			return
		}
		seenHost[name] = true
		c.hosts = append(c.hosts, name)
	}
	seenEP := map[string]bool{}
	addEP := func(ep discovery.Endpoint) {
		if ep.URL == "" || seenEP[ep.URL] {
			return
		}
		if s != nil {
			if u, err := url.Parse(ep.URL); err != nil ||
				!s.HostAllowed(u.Hostname()) {
				return
			}
		}
		seenEP[ep.URL] = true
		c.endpoints = append(c.endpoints, ep)
	}
	if store, _, err := discovery.LoadAssetStore(runDir); err == nil && store != nil {
		for _, h := range store.Hosts {
			addHost(h.Name)
		}
		for _, ep := range store.Endpoints {
			addEP(ep)
		}
	}
	// Hunt-next7: inventory.json is the hunt's own surface
	// file (twin setup / discover writes it before hunt;
	// discovery/assets.json only lands at hunt end). Corpus
	// supply read assets.json alone, so at every checkpoint
	// wordlist terms, URL lists, gf classes and JS URLs
	// starved on a surface the hunt already knew --
	// feroxbuster/gobuster wordlist, gf class and subjs
	// input all gapped missing-input with 34 inventory
	// endpoints on disk (next6 lab). Merge inventory rows
	// (same Endpoint shape), scope-filtered and deduped
	// against the asset store exactly as above.
	if data, err := os.ReadFile(filepath.Join(runDir, "inventory.json")); err == nil {
		var inv struct {
			Target    string               `json:"target"`
			Endpoints []discovery.Endpoint `json:"endpoints"`
		}
		if json.Unmarshal(data, &inv) == nil {
			addHost(inv.Target)
			for _, ep := range inv.Endpoints {
				addHost(ep.Subdomain)
				addEP(ep)
			}
		}
	}
	sort.Strings(c.hosts)
	laneMCorpusCache.runDir = runDir
	laneMCorpusCache.stamp = stamp
	laneMCorpusCache.corpus = c
	return c
}

// laneMStage writes one deterministic staged-input file
// under runDir/multiflow-inputs (execute path only) and
// returns its path either way.
func laneMStage(runDir, name, content string, write bool) string {
	if runDir == "" {
		return ""
	}
	p := filepath.Join(runDir, "multiflow-inputs", name)
	if write {
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err == nil {
			_ = os.WriteFile(p, []byte(content), 0o644)
		}
	}
	return p
}

func laneMJobURL(job multiflow.Job) *url.URL {
	for _, raw := range []string{
		job.Attrs["url"], job.Attrs["base_url"], job.Target,
	} {
		raw = strings.TrimSpace(raw)
		if !strings.Contains(raw, "://") {
			continue
		}
		if u, err := url.Parse(raw); err == nil && u.Hostname() != "" &&
			(u.Scheme == "http" || u.Scheme == "https") {
			return u
		}
	}
	return nil
}

// laneMKeyword derives the cloud-enum/s3enum keyword from a
// hostname: the registrable label (www stripped, second
// level for subdomains). "" for IPs, localhost and bare
// labels -- no keyword is ever invented for them.
func laneMKeyword(host string) string {
	host = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(host), "."))
	if host == "" || host == "localhost" || net.ParseIP(host) != nil {
		return ""
	}
	labels := strings.Split(host, ".")
	if len(labels) < 2 {
		return ""
	}
	if labels[0] == "www" {
		labels = labels[1:]
	}
	if len(labels) < 2 {
		return ""
	}
	kw := labels[len(labels)-2]
	if kw == "" {
		return ""
	}
	for _, r := range kw {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-') {
			return ""
		}
	}
	return kw
}

// laneMWordlistPurpose maps a flow to the wordlist purpose
// its argv actually consumes, or "" when the flow needs no
// wordlist from this lane. Purpose is per tool semantics,
// never one generic list stamped everywhere. Next9:
// shuffledns yahan nahi hai -- bridge brute argv ab bounded
// stdin wordlist leta hai (-w /dev/stdin), file wordlist
// supply uske liye jhoothi hoti.
func laneMWordlistPurpose(flowID string) string {
	tool := strings.SplitN(flowID, ".", 2)[0]
	switch tool {
	case "feroxbuster", "wfuzz", "dirsearch":
		return provision.WordlistWebContent
	case "x8", "arjun":
		return provision.WordlistParams
	case "ffuf":
		if strings.Contains(flowID, "vhost") {
			return provision.WordlistDNS
		}
		return provision.WordlistWebContent
	case "dnsx":
		if strings.Contains(flowID, "brute") {
			return provision.WordlistDNS
		}
		return ""
	case "gobuster":
		if strings.Contains(flowID, "vhost") {
			return provision.WordlistDNS
		}
		return provision.WordlistWebContent
	case "jsleak":
		return "jsleak-patterns"
	case "s3enum":
		return "bucket-terms"
	case "kiterunner":
		return "kiterunner-routes"
	}
	return ""
}

var laneMWordlistFile = map[string]string{
	provision.WordlistWebContent: "common.txt",
	provision.WordlistDNS:        "subdomains-top1million-5000.txt",
	provision.WordlistParams:     "burp-parameter-names.txt",
}

// laneMCorpusTerms extracts hunt-derived wordlist terms for
// one purpose from the corpus. Every term was observed in
// this hunt; nothing is dictionary-invented.
func laneMCorpusTerms(purpose string, c *laneMCorpus, keyword string) []string {
	seen := map[string]bool{}
	var out []string
	minLen := 2
	if purpose == provision.WordlistParams {
		minLen = 1 // param names can be one char (q, id is 2)
	}
	add := func(t string) {
		t = strings.ToLower(strings.TrimSpace(t))
		if len(t) < minLen || len(t) > 64 || seen[t] {
			return
		}
		seen[t] = true
		out = append(out, t)
	}
	switch purpose {
	case provision.WordlistWebContent, "bucket-terms":
		for _, ep := range c.endpoints {
			p := ep.Path
			if p == "" {
				if u, err := url.Parse(ep.URL); err == nil {
					p = u.Path
				}
			}
			for _, seg := range strings.FieldsFunc(p, func(r rune) bool {
				return r == '/' || r == '.' || r == '_' || r == '-'
			}) {
				if laneMWordToken(seg) {
					add(seg)
				}
			}
		}
		if purpose == "bucket-terms" {
			add(keyword)
			for _, h := range c.hosts {
				for _, l := range strings.Split(h, ".") {
					if laneMWordToken(l) {
						add(l)
					}
				}
			}
		}
	case provision.WordlistParams:
		for _, ep := range c.endpoints {
			for _, p := range ep.Params {
				add(p)
			}
			for _, p := range ep.JSONFields {
				add(p)
			}
			if u, err := url.Parse(ep.URL); err == nil {
				for k := range u.Query() {
					add(k)
				}
			}
		}
	case provision.WordlistDNS:
		for _, h := range c.hosts {
			labels := strings.Split(h, ".")
			// Subdomain labels only: the registrable root
			// and TLD are the target, not brute words.
			for _, l := range labels[:max(0, len(labels)-2)] {
				if laneMWordToken(l) {
					add(l)
				}
			}
		}
	}
	sort.Strings(out)
	if len(out) > 5000 {
		out = out[:5000]
	}
	return out
}

func laneMWordToken(s string) bool {
	if s == "" {
		return false
	}
	digits := true
	for _, r := range s {
		switch {
		case r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z':
			digits = false
		case r >= '0' && r <= '9':
		default:
			return false
		}
	}
	return !digits
}

// laneMOperatorFile resolves an operator-data file (patterns,
// routes, resolvers): env vars first (in order), then a
// provision-cache drop path (provision.CacheRoot()/rel --
// where a future `provision fetch` or the operator places
// it; this lane downloads nothing), then proven ~/.config
// paths. Regular non-empty files only: an empty file is not
// supply. "" = operator data absent, named missing stands.
func laneMOperatorFile(envs, provisionRels, configRels []string) string {
	usable := func(p string) bool {
		st, err := os.Stat(p)
		return err == nil && !st.IsDir() && st.Size() > 0
	}
	for _, env := range envs {
		if p := multiflowEnvFile(env); p != "" && usable(p) {
			return p
		}
	}
	if root := provision.CacheRoot(); root != "" {
		for _, rel := range provisionRels {
			if p := filepath.Join(root, rel); usable(p) {
				return p
			}
		}
	}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		for _, rel := range configRels {
			if p := filepath.Join(home, rel); usable(p) {
				return p
			}
		}
	}
	return ""
}

// laneMResolveWordlist resolves one purpose to a real file:
// env override -> pinned provision cache -> SecLists file
// on disk -> hunt-derived staged list. "" = not provable.
func laneMResolveWordlist(purpose, runDir string, c *laneMCorpus, keyword string, write bool) string {
	switch purpose {
	case "jsleak-patterns":
		// secrets_extra precedent: env or ~/.config only,
		// never a CWD file, never invented patterns.
		// Successor lane1 adds the provision-cache drop.
		return laneMOperatorFile(
			[]string{"SHIKARI_JSLEAK_PATTERNS"},
			[]string{filepath.Join("jsleak", "patterns.txt")},
			[]string{filepath.Join(".config", "jsleak", "patterns.txt")})
	case "kiterunner-routes":
		// Routes dataset (.kite or text) is not hunt data
		// and not a generic wordlist; only an operator
		// file. SHIKARI_KITERUNNER_WORDLIST is the env the
		// tuned runner actually reads (webhunt.go) -- Lane
		// M only checked the ROUTES name, so an operator
		// who had configured the runner still gapped.
		return laneMOperatorFile(
			[]string{"SHIKARI_KITERUNNER_WORDLIST",
				"SHIKARI_KITERUNNER_ROUTES"},
			[]string{filepath.Join("kiterunner", "routes.kite"),
				filepath.Join("kiterunner", "routes.txt")},
			nil)
	}
	if env, ok := multiflowWordlistEnv[purpose]; ok {
		if p := multiflowEnvFile(env); p != "" {
			return p
		}
	}
	if p, ok := provision.ResolveWordlist(purpose); ok {
		return p
	}
	if name, ok := laneMWordlistFile[purpose]; ok {
		if p := tools.ResolveWordlist(name); p != "" {
			return p
		}
	}
	terms := laneMCorpusTerms(purpose, c, keyword)
	if len(terms) == 0 {
		return ""
	}
	return laneMStage(runDir, "wordlist-"+purpose+".txt",
		strings.Join(terms, "\n")+"\n", write)
}

// laneMResolverIPs validates operator resolver entries
// (bare IP, [ipv6], ip:port), deduped in order. NEXT129:
// a non-53 port is preserved (subjack -r / dnsx -r read
// ip:port lines; the twin lab resolver lives on 15353).
// NEXT131: an explicit :53 is the same resolver as the
// bare IP -- normalising it away restores dedup (probe:
// "192.0.2.53" + "192.0.2.53:53" staged two lines for one
// resolver, massdns-family consumers reject port lines).
// A non-numeric / out-of-range port is not a resolver.
// Massdns-family consumers may reject a port line -- that
// surfaces as their named degraded run, never a silent
// drop to the system resolver.
func laneMResolverIPs(entries []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, e := range entries {
		e = strings.TrimSpace(e)
		if e == "" {
			continue
		}
		ip := net.ParseIP(strings.Trim(e, "[]"))
		entry := ""
		if ip != nil {
			entry = ip.String()
		} else if host, port, err := net.SplitHostPort(e); err == nil {
			if hip := net.ParseIP(host); hip != nil {
				if pn, perr := strconv.Atoi(port); perr == nil &&
					pn >= 1 && pn <= 65535 {
					if pn == 53 {
						entry = hip.String()
					} else {
						entry = net.JoinHostPort(hip.String(), port)
					}
				}
			}
		}
		if entry == "" || seen[entry] {
			continue
		}
		seen[entry] = true
		out = append(out, entry)
	}
	return out
}

// laneMResolversFileValid: a resolvers file counts only
// with at least one bare-IP line (discovery precedent).
func laneMResolversFileValid(p string) bool {
	data, err := os.ReadFile(p)
	if err != nil {
		return false
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if net.ParseIP(line) != nil {
			return true
		}
		if host, port, err := net.SplitHostPort(line); err == nil &&
			net.ParseIP(host) != nil {
			if pn, perr := strconv.Atoi(port); perr == nil &&
				pn >= 1 && pn <= 65535 {
				return true
			}
		}
	}
	return false
}

// laneMResolversFile resolves the operator resolvers list
// for puredns/shuffledns -r, in order:
//  1. SHIKARI_RESOLVERS_FILE (operator file, IP-validated)
//  2. SHIKARI_DNS_RESOLVERS env list, else scope.yaml
//     dns_resolvers (core.DNSConfigFromScope sources --
//     the operator's already-configured resolvers, staged
//     one IP per line; env replaces scope there, and the
//     same precedence is kept here)
//  3. provision-cache drop resolvers.txt
//  4. ~/.config/puredns/resolvers.txt, ./resolvers.txt
//     (discovery's existing puredns convention)
//
// "" = no operator resolvers anywhere: named missing-input
// stands. Public resolvers are never invented -- resolver
// choice is operator policy (scope dns_resolvers comment:
// no rotation/evasion mode).
func laneMResolversFile(runDir string, s *core.Scope, write bool) string {
	if p := multiflowEnvFile("SHIKARI_RESOLVERS_FILE"); p != "" &&
		laneMResolversFileValid(p) {
		return p
	}
	var entries []string
	if v := strings.TrimSpace(os.Getenv("SHIKARI_DNS_RESOLVERS")); v != "" {
		entries = strings.Split(v, ",")
	} else if s != nil {
		entries = s.DNSResolvers
	}
	if ips := laneMResolverIPs(entries); len(ips) > 0 {
		if p := laneMStage(runDir, "resolvers-operator.txt",
			strings.Join(ips, "\n")+"\n", write); p != "" {
			return p
		}
	}
	if p := laneMOperatorFile(nil, []string{"resolvers.txt"},
		[]string{filepath.Join(".config", "puredns", "resolvers.txt")}); p != "" &&
		laneMResolversFileValid(p) {
		return p
	}
	if laneMResolversFileValid("resolvers.txt") {
		return "resolvers.txt"
	}
	return ""
}

// laneMStagedJS picks the staged JS file for a job: the
// manifest row for the job's JS URL when known, else the
// first staged file (sorted, deterministic). "" when the
// hunt staged no JS -- jsluice/gitleaks then gap by name.
func laneMStagedJS(runDir string, job multiflow.Job) string {
	dir := filepath.Join(runDir, "js-staged")
	want := strings.TrimSpace(job.Attrs["url"])
	if want != "" {
		if data, err := os.ReadFile(filepath.Join(dir, "manifest.tsv")); err == nil {
			for _, line := range strings.Split(string(data), "\n") {
				name, u, ok := strings.Cut(line, "\t")
				if ok && strings.TrimSpace(u) == want {
					p := filepath.Join(dir, strings.TrimSpace(name))
					if _, err := os.Stat(p); err == nil {
						return p
					}
				}
			}
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		return ""
	}
	var names []string
	for _, e := range entries {
		if !e.IsDir() && strings.HasSuffix(e.Name(), ".js") {
			names = append(names, e.Name())
		}
	}
	if len(names) == 0 {
		return ""
	}
	sort.Strings(names)
	return filepath.Join(dir, names[0])
}

func laneMURLList(job multiflow.Job, c *laneMCorpus, jsOnly bool) []string {
	seen := map[string]bool{}
	var out []string
	add := func(raw string) {
		raw = strings.TrimSpace(raw)
		if !strings.Contains(raw, "://") || seen[raw] {
			return
		}
		if jsOnly {
			u, err := url.Parse(raw)
			if err != nil || !strings.HasSuffix(
				strings.ToLower(u.Path), ".js") {
				return
			}
		}
		seen[raw] = true
		out = append(out, raw)
	}
	add(job.Attrs["url"])
	if u := laneMJobURL(job); u != nil {
		add(u.String())
	}
	for _, ep := range c.endpoints {
		add(ep.URL)
		if len(out) >= 500 {
			break
		}
	}
	sort.Strings(out)
	return out
}

// laneMInputFile stages the input_file one flow's argv
// consumes, per tool semantics. "" = not provable from
// hunt data; the builder's named missing-input stands.
func laneMInputFile(runDir string, s *core.Scope, job multiflow.Job, c *laneMCorpus, write bool) string {
	tool := strings.SplitN(job.FlowID, ".", 2)[0]
	name := "input-" + job.FlowID + "-" + job.ID() + ".txt"
	switch tool {
	case "tlsx", "puredns":
		// Host list (tlsx -l, puredns resolve positional);
		// job host first, corpus hosts after,
		// scope-filtered. puredns/shuffledns -r resolvers
		// ride resolvers_file, never this file (successor
		// lane1 placeholder split). Lease next7:
		// shuffledns f1 resolve ab native stdin host list
		// leta hai (bridge stdin supply), input_file
		// staging uske liye band; brute/wildcard -w
		// wordlist lete hain, host list nahi.
		seen := map[string]bool{}
		var lines []string
		add := func(h string) {
			h = strings.ToLower(strings.TrimSpace(h))
			if h == "" || seen[h] {
				return
			}
			if s != nil && !s.HostAllowed(
				strings.SplitN(h, ":", 2)[0]) {
				return
			}
			seen[h] = true
			lines = append(lines, h)
		}
		if u := laneMJobURL(job); u != nil {
			add(u.Host) // host:port when the fact carries one
		}
		add(job.Attrs["host"])
		for _, h := range c.hosts {
			add(h)
		}
		if len(lines) == 0 {
			return ""
		}
		return laneMStage(runDir, name, strings.Join(lines, "\n")+"\n", write)
	case "crlfuzz", "getJS", "gowitness", "subjs", "xnlinkfinder":
		lines := laneMURLList(job, c, false)
		if len(lines) == 0 {
			return ""
		}
		return laneMStage(runDir, name, strings.Join(lines, "\n")+"\n", write)
	case "gotator":
		// Offline permutation over observed domain hosts.
		// IP literals permute to nonsense -- domain hosts
		// only, warna named missing-input stands.
		var lines []string
		for _, h := range c.hosts {
			if net.ParseIP(strings.SplitN(h, ":", 2)[0]) == nil {
				lines = append(lines, h)
			}
		}
		if len(lines) == 0 {
			return ""
		}
		return laneMStage(runDir, name, strings.Join(lines, "\n")+"\n", write)
	case "jsubfinder":
		lines := laneMURLList(job, c, true)
		if len(lines) == 0 {
			return ""
		}
		return laneMStage(runDir, name, strings.Join(lines, "\n")+"\n", write)
	case "jsluice":
		return laneMStagedJS(runDir, job)
	case "unew":
		// Dedup corpus: stdin URLs are checked against the
		// URLs this hunt already knows.
		lines := laneMURLList(job, c, false)
		if len(lines) == 0 {
			return ""
		}
		return laneMStage(runDir, name, strings.Join(lines, "\n")+"\n", write)
	case "s3enum":
		// Empty suffixlist is proven required-and-enough
		// (osint_extra, 3 Dec 2026): the binary then scans
		// with its built-in suffixes.
		return laneMStage(runDir, name, "", write)
	case "retire", "titus", "gitleaks":
		// Staged-JS directory scan: only when this hunt
		// actually staged JS (producer-missing otherwise).
		if laneMStagedJS(runDir, job) == "" {
			return ""
		}
		return filepath.Join(runDir, "js-staged")
	case "jq":
		// Staged hunt records, one JSON object per endpoint,
		// so the allowlisted hosts/urls/params queries
		// extract real hunt data.
		var b strings.Builder
		for _, ep := range c.endpoints {
			host := ""
			if u, err := url.Parse(ep.URL); err == nil {
				host = u.Hostname()
			}
			b.WriteString(`{"host":` + strconv.Quote(host) +
				`,"url":` + strconv.Quote(ep.URL) + "}\n")
		}
		if b.Len() == 0 {
			return ""
		}
		return laneMStage(runDir,
			"input-"+job.FlowID+"-"+job.ID()+".jsonl", b.String(), write)
	}
	// Every other tool keeps its named gap.
	return ""
}

// laneMGFClasses is the gf f1 class set (flow title order
// is xss/sqli/ssrf/redirect/lfi; GFRouteOrder ranks the
// first four the same way). One class per gf run.
var laneMGFClasses = []string{"xss", "sqli", "ssrf", "redirect", "lfi"}

// laneMGFClass normalises an operator/signal class name to
// a gf class, "" when it is not one.
func laneMGFClass(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "xss", "cross-site-scripting":
		return "xss"
	case "sqli", "sql-injection", "sqlinjection":
		return "sqli"
	case "ssrf":
		return "ssrf"
	case "redirect", "open-redirect":
		return "redirect"
	case "lfi", "path-traversal", "file-path":
		return "lfi"
	}
	return ""
}

// laneMGFPatternDirs delegates to tools.GFPatternDirs
// (passwd home + $HOME; see tools/gf_patterns.go).
func laneMGFPatternDirs() []string { return tools.GFPatternDirs() }

func laneMGFPatternInstalled(class string) bool {
	return tools.GFPatternInstalled(class)
}

var laneMGFBundledPatterns = tools.GFBundledPatterns

// laneMGFStdinURLs is the gf stdin corpus: observed
// endpoint URLs with their observed param names stamped
// as ?name= when the URL itself carries no query (gf is
// an offline grep over URL text; the param name is the
// routing signal and no request is ever made). Without
// this, gf stdin was the one job URL -- usually paramless
// -- and a correct pattern still matched nothing.
func laneMGFStdinURLs(job multiflow.Job, c *laneMCorpus) string {
	seen := map[string]bool{}
	var lines []string
	add := func(u string) {
		u = strings.TrimSpace(u)
		if u == "" || seen[u] || len(lines) >= 500 {
			return
		}
		seen[u] = true
		lines = append(lines, u)
	}
	if u := laneMJobURL(job); u != nil {
		add(u.String())
	}
	for _, ep := range c.endpoints {
		if len(ep.Params) == 0 || strings.Contains(ep.URL, "?") {
			add(ep.URL)
			continue
		}
		var qs []string
		for _, p := range ep.Params {
			if p = strings.TrimSpace(p); p != "" {
				qs = append(qs, p+"=")
			}
		}
		if len(qs) == 0 {
			add(ep.URL)
		} else {
			add(ep.URL + "?" + strings.Join(qs, "&"))
		}
	}
	if len(lines) == 0 {
		return ""
	}
	return strings.Join(lines, "\n") + "\n"
}

func laneMGFEnsurePattern(class string, write bool) {
	if write {
		tools.GFEnsureBundledPattern(class)
	}
}

// laneMGFDerivedClasses ranks gf classes by observed param
// shapes: every param name this hunt actually saw (job URL
// + corpus endpoints, capped) is classified by
// core/paramroute and its families mapped to gf classes
// (open-redirect->redirect, lfi stays lfi). Score is the
// best paramroute budget per class; ties break by
// laneMGFClasses order. No observed param, no class --
// derivation never invents a routing class.
func laneMGFDerivedClasses(job multiflow.Job, c *laneMCorpus) []string {
	familyClass := map[string]string{
		"xss": "xss", "sqli": "sqli", "ssrf": "ssrf",
		"open-redirect": "redirect", "lfi": "lfi",
	}
	score := map[string]int{}
	seen := map[string]bool{}
	classify := func(name, value, path string) {
		key := name + "\x00" + path
		if name == "" || seen[key] {
			return
		}
		seen[key] = true
		r := paramroute.Classify(paramroute.Input{
			Name: name, Value: value, Path: path})
		for _, fam := range r.Families {
			if class, ok := familyClass[fam]; ok &&
				r.Budget > score[class] {
				score[class] = r.Budget
			}
		}
	}
	if u := laneMJobURL(job); u != nil {
		for name, vals := range u.Query() {
			v := ""
			if len(vals) > 0 {
				v = vals[0]
			}
			classify(name, v, u.Path)
		}
	}
	for _, name := range strings.FieldsFunc(
		job.Attrs["param"]+","+job.Attrs["params"],
		func(r rune) bool { return r == ',' || r == ' ' }) {
		classify(name, "", "")
	}
	for i, ep := range c.endpoints {
		if i >= 500 {
			break
		}
		for _, name := range ep.Params {
			classify(name, "", ep.Path)
		}
		if u, err := url.Parse(ep.URL); err == nil {
			for name, vals := range u.Query() {
				v := ""
				if len(vals) > 0 {
					v = vals[0]
				}
				classify(name, v, u.Path)
			}
		}
	}
	var out []string
	for _, class := range laneMGFClasses {
		if score[class] > 0 {
			out = append(out, class)
		}
	}
	sort.SliceStable(out, func(i, j int) bool {
		return score[out[i]] > score[out[j]]
	})
	return out
}

// laneMGFCustomPattern returns the single custom (non-class)
// gf pattern name installed in gf's pattern dirs. Exactly
// one distinct name = the operator's custom pattern; zero
// or several = "" (ambiguous, named missing stands).
func laneMGFCustomPattern() string {
	standard := map[string]bool{}
	for _, class := range laneMGFClasses {
		standard[class] = true
	}
	found := map[string]bool{}
	for _, dir := range laneMGFPatternDirs() {
		entries, err := os.ReadDir(dir)
		if err != nil {
			continue
		}
		for _, e := range entries {
			name := strings.TrimSuffix(e.Name(), ".json")
			if e.IsDir() || name == e.Name() || standard[name] {
				continue
			}
			if laneMNameToken(name) {
				found[name] = true
			}
		}
	}
	if len(found) != 1 {
		return ""
	}
	for name := range found {
		return name
	}
	return ""
}

// laneMNameToken mirrors the builder's gf pattern-name
// token rule ([a-z0-9_-]+, never flag-like or a path).
func laneMNameToken(s string) bool {
	if s == "" {
		return false
	}
	for _, r := range s {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' ||
			r == '-' || r == '_') {
			return false
		}
	}
	return true
}

// laneMJsluicePatternsFile resolves the f3 custom-patterns
// JSON file (operator data only; --patterns format is JSON
// per upstream --help, so a non-JSON file is not supply).
func laneMJsluicePatternsFile() string {
	p := laneMOperatorFile(
		[]string{"SHIKARI_JSLUICE_PATTERNS"},
		[]string{filepath.Join("jsluice", "patterns.json")},
		[]string{filepath.Join(".config", "jsluice", "patterns.json")})
	if p == "" {
		return ""
	}
	data, err := os.ReadFile(p)
	if err != nil || !json.Valid(data) {
		return ""
	}
	return p
}

// laneMJsluiceQuery resolves the f4 tree-sitter query:
// operator env / query file first, else the upstream
// --help example. The default extracts string literals
// from staged JS (offline, read-only); it is a
// flow-semantic default like jq hosts/urls, not a guess
// at operator intent, and any operator query wins.
func laneMJsluiceQuery() string {
	if q := strings.TrimSpace(os.Getenv("SHIKARI_JSLUICE_QUERY")); q != "" {
		return q
	}
	if p := laneMOperatorFile(
		[]string{"SHIKARI_JSLUICE_QUERY_FILE"},
		[]string{filepath.Join("jsluice", "query.scm")},
		[]string{filepath.Join(".config", "jsluice", "query.scm")}); p != "" {
		if data, err := os.ReadFile(p); err == nil {
			if q := strings.TrimSpace(string(data)); q != "" &&
				len(q) <= 4096 {
				return q
			}
		}
	}
	return "(string) @matches"
}

// multiflowBridgeSupplyInputs stamps producer inputs onto
// one bridge job. Only empty attrs are filled; a signal-
// supplied value always wins. write=false (observe) stamps
// deterministic paths without touching disk.
func multiflowBridgeSupplyInputs(runDir string, s *core.Scope, job multiflow.Job, write bool) multiflow.Job {
	if job.Attrs == nil {
		job.Attrs = map[string]string{}
	}
	a := job.Attrs
	// Hunt-next4 (sabse bada bina-wajah): signal producers
	// base_url "https://"+host fabricate karte the, scheme/
	// port drop -- twin http://127.0.0.1:12787 par whatweb/
	// cewl/nikto https://127.0.0.1:443 gaye, sslscan/openssl
	// 443 par, asal target par external scan 0. Scope Bases
	// (operator-proven) ya corpus endpoint origin (observed)
	// authoritative hai; fabricated shape hi override hota
	// hai, asal endpoint URL kabhi nahi badalta.
	host0 := strings.ToLower(strings.TrimSpace(a["host"]))
	if host0 == "" {
		for _, raw := range []string{a["url"], a["base_url"], job.Target} {
			if strings.Contains(raw, "://") {
				if pu, err := url.Parse(raw); err == nil && pu.Hostname() != "" {
					host0 = strings.ToLower(pu.Hostname())
					break
				}
			}
		}
	}
	if host0 == "" && !strings.Contains(job.Target, "://") {
		host0 = strings.ToLower(strings.TrimSpace(job.Target))
	}
	if host0 != "" {
		origin := ""
		if s != nil {
			for _, b := range s.Bases {
				if bu, err := url.Parse(strings.TrimSpace(b)); err == nil &&
					strings.EqualFold(bu.Hostname(), host0) &&
					(bu.Scheme == "http" || bu.Scheme == "https") {
					origin = bu.Scheme + "://" + bu.Host
					break
				}
			}
		}
		if origin == "" {
			for _, ep := range laneMLoadCorpus(runDir, s).endpoints {
				if eu, err := url.Parse(strings.TrimSpace(ep.URL)); err == nil &&
					strings.EqualFold(eu.Hostname(), host0) &&
					(eu.Scheme == "http" || eu.Scheme == "https") {
					origin = eu.Scheme + "://" + eu.Host
					break
				}
			}
		}
		if origin != "" && origin != "https://"+host0 {
			if a["base_url"] == "" || a["base_url"] == "https://"+host0 {
				a["base_url"] = origin
			}
			if a["url"] == "https://"+host0 || a["url"] == "https://"+host0+"/" {
				a["url"] = origin + "/"
			}
			if ou, err := url.Parse(origin); err == nil && ou.Port() != "" {
				if a["ports"] == "" {
					a["ports"] = ou.Port()
				}
				a["host_port"] = ou.Host
				a["scheme"] = ou.Scheme
			}
		}
	}
	u := laneMJobURL(job)
	host := strings.ToLower(strings.TrimSpace(a["host"]))
	if u != nil {
		if a["base_url"] == "" {
			a["base_url"] = u.Scheme + "://" + u.Host
		}
		if a["url"] == "" {
			a["url"] = u.String()
		}
		if host == "" {
			host = strings.ToLower(u.Hostname())
			a["host"] = host
		}
		if a["domain"] == "" {
			a["domain"] = strings.ToLower(u.Hostname())
		}
		if a["ports"] == "" && u.Port() != "" {
			a["ports"] = u.Port()
		}
	}
	if host == "" && !strings.Contains(job.Target, "://") {
		host = strings.ToLower(strings.TrimSpace(job.Target))
	}
	if a["ports"] == "" && a["port"] != "" {
		a["ports"] = a["port"]
	}
	keyword := laneMKeyword(host)
	if a["keyword"] == "" && keyword != "" {
		a["keyword"] = keyword
	}
	if runDir != "" {
		base := filepath.Join(runDir,
			"multiflow-"+job.FlowID+"-"+job.ID())
		if a["output_file"] == "" {
			if strings.HasPrefix(job.FlowID, "wafme0w.") {
				// Hunt-next5: wafme0w rejects an unknown
				// --output extension (".out" exit 1 in the
				// lab hunt, every flow); it wants .json.
				a["output_file"] = base + ".json"
			} else if strings.HasPrefix(job.FlowID, "sourcemapper.") {
				// -output is a directory it unpacks into,
				// not a file.
				a["output_file"] = base + "-maps"
				if write {
					_ = os.MkdirAll(a["output_file"], 0o755)
				}
			} else if strings.HasPrefix(job.FlowID, "gowitness.") {
				// --screenshot-path is a directory.
				a["output_file"] = base + "-shots"
				if write {
					_ = os.MkdirAll(a["output_file"], 0o755)
				}
			} else {
				a["output_file"] = base + ".out"
			}
		}
		if a["output_base"] == "" {
			a["output_base"] = base
		}
	}
	if a["apps_file"] == "" {
		if p := tools.WebanalyzeAppsFile(); p != "" {
			a["apps_file"] = p
		}
	}
	// Hunt-next7: oast_server sirf operator OAST config se
	// (scope oast_url / env, core.ResolveOASTURL). Target
	// host kabhi OAST server nahi -- pehle interactsh
	// `-s <target>` register karne gaya aur har run fail.
	if a["oast_server"] == "" && s != nil {
		if oastURL, src := core.ResolveOASTURL(s.OASTURL); src != "unset" {
			if u, err := url.Parse(oastURL); err == nil && u.Host != "" {
				// A webhook-style oast_url pointing at the
				// target itself (lab twin) or an IP literal
				// is not an interactsh server: registration
				// needs a domain the operator controls.
				// Stamping it re-created `-s <target>`.
				host := u.Hostname()
				if net.ParseIP(host) == nil && !strings.EqualFold(host, s.Target) {
					a["oast_server"] = u.Host
				}
			}
		}
	}
	if a["template"] == "" && strings.HasPrefix(job.FlowID, "nuclei.") {
		// Same resolution as multiflowProvisionStamp, without
		// its hard block: a miss stays a named missing-input.
		if shard, ok := provision.TemplateShardForFlow(job.FlowID); ok {
			if root := strings.TrimSpace(os.Getenv("SHIKARI_NUCLEI_TEMPLATES")); root != "" {
				p := filepath.Join(root, shard)
				if st, err := os.Stat(p); err == nil && st.IsDir() {
					a["template"] = p
				} else if st, err := os.Stat(root); err == nil && st.IsDir() {
					a["template"] = root
				}
			}
			if a["template"] == "" {
				if p, ok := provision.TemplateShardPath(job.FlowID); ok {
					a["template"] = p
				}
			}
		}
	}
	corpus := laneMLoadCorpus(runDir, s)
	if a["wordlist"] == "" {
		if purpose := laneMWordlistPurpose(job.FlowID); purpose != "" {
			// s3enum/cloud bucket work needs a keyword base;
			// an IP target has none and stays named.
			if purpose != "bucket-terms" || keyword != "" {
				if p := laneMResolveWordlist(purpose, runDir,
					corpus, keyword, write); p != "" {
					a["wordlist"] = p
				}
			}
		}
	}
	// NEXT131 staged-file supply: a hash-validated
	// staged-manifest artefact feeds its flow's
	// input_file (hashid: hash_file) before the generic
	// corpus staging -- the operator staged that exact
	// artefact for these flows. No validated artefact =
	// named missing-input stands, never a corpus guess.
	if p := stagedInputForJob(runDir, job, write); p != "" {
		if strings.HasPrefix(job.FlowID, "hashid.") {
			if a["hash_file"] == "" {
				a["hash_file"] = p
			}
		} else if a["input_file"] == "" {
			a["input_file"] = p
		}
	}
	if a["input_file"] == "" {
		if p := laneMInputFile(runDir, s, job, corpus, write); p != "" {
			a["input_file"] = p
		}
	}
	// Lease next6: argv-visible bounded comma lists.
	// subzy f1 hosts_csv / jsubfinder f2 urls_csv corpus se,
	// scope-filtered, cap 20 (derivation bound); cap se zyada
	// corpus ho to pehle 20 is run me, baki hosts/URLs apne
	// per-job flows se cover hote hain -- list chup-chaap
	// bada karke lease refuse nahi karwana.
	if a["hosts_csv"] == "" && strings.HasPrefix(job.FlowID, "subzy.") {
		seen := map[string]bool{}
		var hs []string
		addH := func(h string) {
			h = strings.ToLower(strings.TrimSpace(strings.SplitN(h, ":", 2)[0]))
			if h == "" || seen[h] || len(hs) >= 20 {
				return
			}
			if s != nil && !s.HostAllowed(h) {
				return
			}
			seen[h] = true
			hs = append(hs, h)
		}
		addH(a["host"])
		for _, h := range corpus.hosts {
			addH(h)
		}
		if len(hs) > 0 {
			a["hosts_csv"] = strings.Join(hs, ",")
		}
	}
	if a["urls_csv"] == "" && strings.HasPrefix(job.FlowID, "jsubfinder.") {
		lines := laneMURLList(job, corpus, true)
		// Comma URL me nahi hona chahiye (stringSlice split
		// kar dega); aisi URL list se bahar, named skip nahi
		// -- baki URLs chalte hain.
		var us []string
		for _, u := range lines {
			if strings.Contains(u, ",") || len(us) >= 20 {
				continue
			}
			us = append(us, u)
		}
		if len(us) > 0 {
			a["urls_csv"] = strings.Join(us, ",")
		}
	}
	// Hunt-next7: sourcemapper -jsurl ko asal JS URL chahiye,
	// base HTML nahi (next6: -jsurl http://127.0.0.1:12796,
	// "No sourcemap URL found" har flow). Corpus JS URL
	// proven hai to wahi url attr; JS corpus nahi to purana
	// base hi rahega aur clean-negative named hoga.
	if strings.HasPrefix(job.FlowID, "sourcemapper.") {
		if js := laneMURLList(job, corpus, true); len(js) > 0 {
			a["url"] = js[0]
		}
	}
	// Successor lane1: puredns/shuffledns resolvers ride
	// their own attr (the {resolvers_file} placeholder),
	// from operator data only. Supply is not approval:
	// puredns.f2/shuffledns.f2 stay approve:bruteforce.
	if a["resolvers_file"] == "" &&
		(strings.HasPrefix(job.FlowID, "puredns.") ||
			strings.HasPrefix(job.FlowID, "shuffledns.")) {
		if p := laneMResolversFile(runDir, s, write); p != "" {
			a["resolvers_file"] = p
		}
	}
	// jsluice f3 custom patterns ride Template (builder
	// contract); operator JSON file only.
	if a["template"] == "" &&
		job.FlowID == "jsluice.f3-custom-patterns" {
		if p := laneMJsluicePatternsFile(); p != "" {
			a["template"] = p
		}
	}
	// Query inputs: job attrs / operator env first, then
	// derivation (gf) or flow-semantic defaults (jq,
	// jsluice f4). Nothing here grants an approval.
	if a["query"] == "" {
		switch {
		case job.FlowID == "gf.f1-pattern-class-routing-over":
			if class := laneMGFClass(os.Getenv("SHIKARI_GF_CLASS")); class != "" {
				a["query"] = class
			}
			if a["query"] == "" {
				for _, cand := range []string{
					a["class"], a["candidate_class"],
					a["pattern_class"], a["bug_class"],
					a["payload_class"], a["family"],
				} {
					if class := laneMGFClass(cand); class != "" {
						a["query"] = class
						break
					}
				}
			}
			if a["query"] == "" {
				// Derived from observed params, and only
				// a class gf can actually run (pattern
				// file installed, or bundled-installable)
				// is supplied.
				for _, class := range laneMGFDerivedClasses(job, corpus) {
					if laneMGFPatternInstalled(class) {
						a["query"] = class
						break
					}
				}
			}
			if a["query"] != "" {
				laneMGFEnsurePattern(a["query"], write)
			}
		case job.FlowID == "gf.f2-custom-pattern-target-specific":
			a["query"] = strings.TrimSpace(a["pattern"])
			if a["query"] == "" {
				a["query"] = strings.TrimSpace(
					os.Getenv("SHIKARI_GF_PATTERN"))
			}
			if a["query"] == "" {
				a["query"] = laneMGFCustomPattern()
			}
		case job.FlowID == "jsluice.f4-query-mode":
			for _, cand := range []string{
				a["tree_sitter_query"], a["jsluice_query"],
			} {
				if q := strings.TrimSpace(cand); q != "" {
					a["query"] = q
					break
				}
			}
			if a["query"] == "" {
				a["query"] = laneMJsluiceQuery()
			}
		case strings.HasPrefix(job.FlowID, "jq."):
			if a["query_id"] != "" {
				a["query"] = a["query_id"]
			} else if job.FlowID == "jq.f1-pipeline-glue-for-json" {
				a["query"] = "hosts"
			} else if job.FlowID == "jq.f2-hunter-query-over-session" {
				a["query"] = "urls"
			}
		}
	}
	// gitleaks stdin bundle: staged JS content is the bundle
	// the js.bundle trigger proved exists.
	if job.FlowID == "gitleaks.stdin-bundle" && a["stdin"] == "" {
		if p := laneMStagedJS(runDir, job); p != "" {
			if data, err := os.ReadFile(p); err == nil && len(data) > 0 {
				if len(data) > 1<<20 {
					data = data[:1<<20]
				}
				a["stdin"] = string(data)
			}
		}
	}
	job.Attrs = a
	return job
}
