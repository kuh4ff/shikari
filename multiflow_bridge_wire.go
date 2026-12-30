package main

// Multiflow-all integration: the dynamic bridge table in
// the hunt wire + generic executor dispatch for bridge jobs.
//
// Table: tools.DynamicMultiflowVariants() = hand-tuned
// AllVariants + one bridge variant per seeded flow they do
// not own, built live from the registry (no hardcoded
// denominator: a sibling catalog/seed change moves every
// count together). Bridge accounting is verified inside;
// on error the wire falls back to the hand-tuned table and
// says so loudly -- a table that would miss or double-own
// a seeded flow is never scheduled.
//
// Dispatch: pilot/recon/scan jobs keep their tuned builders.
// Every other (bridge) job goes to discovery.ExecuteFlowExec,
// the fail-closed generic executor: manual never builds,
// approve:* needs the exact class token from this run's
// --approve args (ApproveConfirmed is set only from those
// explicit tokens, never from a saved grant), platform /
// no-builder / missing-input / flags-unverified / scope /
// stdin / lease-uncovered are named blocked records, and
// nothing launches on a gap. Executed is claimed only when
// the executor returns State=ran and the seeded parser
// parses records; degraded-empty / no-records end the job
// failed by name, never a fake clean.
//
// Signals come only from parsed records (seeded
// ParseFlowOutput + generic toolparse + lane3 shapes),
// in-scope where a host is known. The bridge variant's
// declared Produces never mints a signal by itself.

import (
	"fmt"
	"net/url"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"

	"shikari/core"
	"shikari/core/multiflow"
	"shikari/discovery"
	"shikari/tools"
)

// multiflowDynamicTable builds the integration variant
// table once per worklist creation and names every defect
// it finds. Returns the table plus the bridge census.
func multiflowDynamicTable() ([]multiflow.Variant, tools.BridgeCensus) {
	variants, census, err := tools.DynamicMultiflowVariants()
	if err != nil {
		fmt.Printf("hunt: multiflow WARNING bridge accounting failed (%s) -- falling back to hand-tuned %d variants, seeded flows beyond them stay legacy-owned in accounting\n",
			core.Redact(err.Error()), len(variants))
		return variants, census
	}
	if problems := multiflow.ValidateVariantTable(variants); len(problems) > 0 {
		fmt.Printf("hunt: multiflow WARNING variant table defects (%d): %s\n",
			len(problems), strings.Join(problems, "; "))
	}
	return variants, census
}

// multiflowScopeHosts lists scope roots for the argv
// builder's scope check: explicit in-scope entries plus the
// target, wildcards stripped to their root.
func multiflowScopeHosts(s *core.Scope, job multiflow.Job) []string {
	seen := map[string]bool{}
	var out []string
	add := func(h string) {
		h = strings.ToLower(strings.TrimSpace(h))
		h = strings.TrimPrefix(h, "*.")
		if u, err := url.Parse(h); err == nil && u.Hostname() != "" {
			h = strings.ToLower(u.Hostname())
		}
		h = strings.SplitN(h, "/", 2)[0]
		if h != "" && !seen[h] {
			seen[h] = true
			out = append(out, h)
		}
	}
	if s != nil {
		add(s.Target)
		for _, e := range s.InScope {
			add(e)
		}
	}
	add(job.Target)
	return out
}

// multiflowRunBridgeJob executes one bridge job through the
// generic executor and parses its output. args are the hunt
// args: approve confirmation comes only from explicit
// --approve tokens there (flowRoutingApprovals), per class.
// multiflowBridgeExecRequest builds the generic-executor
// request for one bridge job. Approve confirmation comes
// only from explicit --approve tokens in args, per class.
func multiflowBridgeExecRequest(runDir string, s *core.Scope, job multiflow.Job, rate int, args []string, dryRun bool) (discovery.FlowExecRequest, tools.ToolFlow, string, bool) {
	tool, _, flow, ok := tools.LookupSeededFlow(tools.SeedFlowRegistry(), job.FlowID)
	if !ok {
		return discovery.FlowExecRequest{}, flow, tool, false
	}
	approvals := flowRoutingApprovals(args)
	confirmed := false
	if strings.HasPrefix(flow.Gate, "approve:") {
		confirmed = approvals[strings.TrimPrefix(flow.Gate, "approve:")]
	}
	// Exploit-class choke point (0.153 regression): sqlmap/
	// ghauri/commix/metasploit NEVER run on payloads approval
	// alone, even if a seeded flow is ever mis-gated
	// approve:payloads again. Only exact --approve exploit
	// (or per-run --auto-approve, which grants exploit by
	// name) confirms. Pipeline --payloads threads only
	// --approve payloads, so it cannot unlock these tools.
	if exploitClassTool(tool) && flow.Gate == "approve:payloads" && !approvals["exploit"] {
		// Only a payloads mis-gate is forced closed: a flow
		// correctly gated approve:bruteforce/offline-crack/
		// exploit with that exact token typed stays confirmed.
		confirmed = false
	}
	wsl := false
	if runtime.GOOS == "windows" {
		_, wsl = tools.WSLAvailable()
	}
	// Lane M hook: stamp producer inputs (output/wordlist/
	// input-list/apps/keyword/base_url) from hunt data
	// before argv build; see allrun_missing_laneM.go.
	job = multiflowBridgeSupplyInputs(runDir, s, job, !dryRun)
	req := discovery.FlowExecRequest{
		Scope:  s,
		OutDir: runDir,
		FlowID: job.FlowID,
		Input: tools.FlowArgvInputFromJob(job,
			multiflowScopeHosts(s, job), approvals, rate),
		Stdin:            job.Attrs["stdin"],
		Approvals:        approvals,
		ApproveConfirmed: confirmed,
		// flags_verified=false argv stays held by name;
		// no wire path silently allows unverified flags.
		AllowUnverified: false,
		WSLAvailable:    wsl,
		DryRun:          dryRun,
	}
	// Lane M: FlowArgvInputFromJob does not map apps_file.
	if req.Input.AppsFile == "" {
		req.Input.AppsFile = job.Attrs["apps_file"]
	}
	// Successor lane1: same for resolvers_file (the second
	// puredns placeholder); supply stamps it only from
	// operator resolver data, never from the host list.
	if req.Input.ResolversFile == "" {
		req.Input.ResolversFile = job.Attrs["resolvers_file"]
	}
	// NEXT129: configured resolver for dig/dnsrecon/dnsx/
	// subjack argv wiring + subzy/SubOver named block.
	if req.Input.DNSResolver == "" {
		if cfg := core.DNSConfigFromScope(s); len(cfg.Servers) > 0 {
			req.Input.DNSResolver = cfg.Servers[0]
		}
	}
	// NEXT138: scope-configured whois server stamp.
	if req.Input.WhoisServer == "" && s != nil {
		req.Input.WhoisServer = s.WhoisServer
	}
	if req.Input.ResolversFile == "" && tool == "subjack" {
		if p := laneMResolversFile(runDir, s, !dryRun); p != "" {
			req.Input.ResolversFile = p
		}
	}
	if strings.TrimSpace(req.Stdin) == "" {
		// Chain lane (25 Dec 2026): 51 distinct bridge flows
		// declare a stdin list (hosts/urls/target/ips) and no
		// producer ever stamped attrs stdin, so every one of
		// them ended blocked missing-input:needs stdin --
		// the chain died at execution, before any signal.
		// Plan dry to learn the declared StdinKind, then feed
		// the one list line this job's own trigger fact
		// proves (its host / URL / IP). Bundle/wordlist kinds
		// need file content a signal cannot prove: they stay
		// empty and gap by name, never fabricated.
		planReq := req
		planReq.DryRun = true
		if plan := discovery.PlanFlowExec(planReq); plan.StdinKind != "" {
			req.Stdin = multiflowStdinPayload(plan.StdinKind, job)
			// Hunt-next7: gf routes the whole URL corpus
			// offline; one paramless job URL as stdin made
			// a correct pattern match nothing. Corpus URLs
			// with observed param names, capped, offline.
			if tool == "gf" && plan.StdinKind == "urls" {
				if payload := laneMGFStdinURLs(job, laneMLoadCorpus(runDir, s)); payload != "" {
					req.Stdin = payload
				}
			}
			// Next9: shuffledns brute bounded stdin
			// wordlist -- curated <=10 shabd, derivation
			// bound ke andar. Sirf shuffledns: ffuf ka
			// wordlist stdin web-content hai, DNS label
			// wahan galat supply hota.
			if tool == "shuffledns" && plan.StdinKind == "wordlist" {
				req.Stdin = core.ShufflednsBoundedWordlist
			}
			// Next10: dnsrecon brt bounded stdin wordlist
			// (<=9 label, derivation nominal bound).
			if tool == "dnsrecon" && plan.StdinKind == "wordlist" {
				req.Stdin = core.DnsreconBoundedWordlist
			}
			// NEXT118: alterx permutation seed ek host
			// line se nahi banta -- localhost single-label
			// seed par 0 output (hunt journal 17:44 IST),
			// jabki gotator input file ko 3 scope host
			// mile aur 108 permutation nikle. Alterx ko
			// wahi in-scope host list stdin par do
			// (multiflowScopeHosts, cap 20 lease bound
			// ke andar); offline permutation hai, koi
			// host fetch nahi hota.
			if tool == "alterx" && plan.StdinKind == "hosts" {
				if payload := next118AlterxStdin(multiflowScopeHosts(s, job)); payload != "" {
					req.Stdin = payload
				}
			}
		}
	}
	return req, flow, tool, true
}

// multiflowStdinPayload derives the stdin list for one job
// from its trigger fact alone. "" means this kind cannot be
// proven from a signal (bundle content, wordlist) and the
// executor's named missing-input gap is the honest result.
// next118AlterxStdin caps the in-scope host list at the
// lease derivation bound (20 seed line). Empty in, empty
// out -- seed kabhi fabricate nahi hota.
func next118AlterxStdin(hosts []string) string {
	if len(hosts) == 0 {
		return ""
	}
	if len(hosts) > 20 {
		hosts = hosts[:20]
	}
	return strings.Join(hosts, "\n") + "\n"
}

func multiflowStdinPayload(kind string, job multiflow.Job) string {
	a := job.Attrs
	hostOf := func(raw string) string {
		raw = strings.ToLower(strings.TrimSpace(raw))
		if u, err := url.Parse(raw); err == nil && u.Hostname() != "" {
			return strings.ToLower(u.Hostname())
		}
		return strings.SplitN(raw, "/", 2)[0]
	}
	switch kind {
	case "hosts", "target":
		for _, cand := range []string{a["host"], a["domain"], job.Target} {
			if h := hostOf(cand); h != "" {
				return h + "\n"
			}
		}
	case "urls":
		for _, cand := range []string{a["url"], a["value"], job.Target} {
			cand = strings.TrimSpace(cand)
			if strings.Contains(cand, "://") {
				return cand + "\n"
			}
		}
		if b := strings.TrimSpace(a["base_url"]); strings.Contains(b, "://") {
			return strings.TrimSuffix(b, "/") + "/\n"
		}
		if h := hostOf(job.Target); h != "" {
			return "https://" + h + "/\n"
		}
	case "ips":
		for _, cand := range []string{a["ip"], a["value"], job.Target} {
			cand = strings.TrimSpace(cand)
			if isIPLiteral(cand) {
				return cand + "\n"
			}
		}
	}
	return ""
}

// multiflowClassifyJob is the observe-mode dry-run
// classifier: would this job actually launch? Bridge jobs
// plan through the generic executor (DryRun, launches
// nothing); tuned jobs check their argv builder. A gap is
// a named blocked record in observe too, never observed.
func multiflowClassifyJob(runDir string, s *core.Scope, args []string) multiflow.Runner {
	rate := discovery.SubprocessRate(s)
	pilot := multiflow.PilotVariants()
	recon := multiflow.ReconVariants()
	scan := multiflow.ScanVariants()
	// PlanFlowExec reloads pipeline templates per call, so
	// cache by job identity for the worklist lifetime:
	// blocked jobs re-mint each checkpoint and must not
	// re-plan the same input three times.
	cache := map[string]multiflow.Result{}
	return func(job multiflow.Job) multiflow.Result {
		switch multiflowVariantCategory(job.FlowID, pilot, recon, scan) {
		case "pilot", "recon", "scan":
			return multiflow.Result{} // tuned builder path; observe hisaab as before
		}
		if hit, ok := cache[job.ID()]; ok {
			return hit
		}
		req, _, _, ok := multiflowBridgeExecRequest(runDir, s, job, rate, args, true)
		var res multiflow.Result
		if !ok {
			res = multiflow.Result{BlockedReason: "signal-producer-missing:no-variant-runner:" + job.FlowID}
		} else if outcome := discovery.PlanFlowExec(req); outcome.State == "gap" {
			res = multiflow.Result{BlockedReason: outcome.GapKind + ":" + outcome.Reason}
		}
		cache[job.ID()] = res
		return res
	}
}

// Hunt-next7 bridge argv dedup: distinct seeded flows of
// one tool often build the identical argv+stdin (wfuzz
// variants: same wordlist/URL, 40 executions in lab).
// Re-running the identical scan buys nothing and ate the
// hunt deadline. Cache the terminal Result per
// tool+input(stdin included, output paths excluded --
// they are per-job artifacts, not scan identity) for
// this runDir; a hit returns the same signals/verdict
// without launching. Gate/scope/lease checks already ran
// in request construction for every job, hit or miss.
var multiflowBridgeCache = map[string]multiflow.Result{}
var multiflowBridgeCacheDir string

func multiflowBridgeCacheKey(runDir, tool string, req discovery.FlowExecRequest) string {
	// NEXT131: key on the built argv, not just tool+input.
	// Variant flows of one tool share input but build
	// different argv (syft cyclonedx/spdx/syft-json, trivy
	// vuln/sbom/config/secret); tool+input key returned
	// f1's result for every variant -- f2-f4 never ran
	// and inherited f1's parse verdict. Identical argv
	// (wfuzz variants) still dedups. Output paths are
	// per-job artifacts, normalised out of the argv.
	planReq := req
	planReq.DryRun = true
	plan := discovery.PlanFlowExec(planReq)
	if len(plan.Argv) == 0 {
		return runDir + "\x00" + tool + "\x00" + req.FlowID
	}
	parts := make([]string, len(plan.Argv))
	for i, a := range plan.Argv {
		if req.Input.OutputFile != "" {
			a = strings.ReplaceAll(a, req.Input.OutputFile, "{out}")
		}
		if req.Input.OutputBase != "" {
			a = strings.ReplaceAll(a, req.Input.OutputBase, "{base}")
		}
		parts[i] = a
	}
	return runDir + "\x00" + tool + "\x00" +
		strings.Join(parts, "\x00") + "\x00" + req.Stdin
}

func multiflowRunBridgeJob(runDir string, s *core.Scope, job multiflow.Job, rate int, args []string) multiflow.Result {
	req, flow, tool, ok := multiflowBridgeExecRequest(runDir, s, job, rate, args, false)
	if !ok {
		return multiflow.Result{BlockedReason: "signal-producer-missing:no-variant-runner:" + job.FlowID}
	}
	if multiflowBridgeCacheDir != runDir {
		multiflowBridgeCache = map[string]multiflow.Result{}
		multiflowBridgeCacheDir = runDir
	}
	cacheKey := multiflowBridgeCacheKey(runDir, tool, req)
	if hit, ok := multiflowBridgeCache[cacheKey]; ok {
		return hit
	}
	res := multiflowRunBridgeJobExec(runDir, s, job, req, flow, tool)
	if res.BlockedReason == "" {
		multiflowBridgeCache[cacheKey] = res
	}
	return res
}

func multiflowRunBridgeJobExec(runDir string, s *core.Scope, job multiflow.Job, req discovery.FlowExecRequest, flow tools.ToolFlow, tool string) multiflow.Result {
	// NEXT131 shikari-internal convert flows (burpsuite
	// f3, interactsh-server f3): importer in-process hai,
	// koi external binary nahi -- executor use
	// tool-missing gin raha tha. Plan argv se pehchano,
	// staged file padho, ParseLaneH2Internal chalao,
	// journal row internal naam ke saath. External ran
	// daava isse nahi banta (server binary chala hi nahi).
	planReq := req
	planReq.DryRun = true
	if plan := discovery.PlanFlowExec(planReq); len(plan.Argv) > 2 &&
		plan.Argv[0] == "shikari-internal" {
		start := time.Now()
		data, err := os.ReadFile(plan.Argv[2])
		if err != nil {
			return multiflow.Result{BlockedReason: "missing-input:staged file unreadable: " + plan.Argv[2]}
		}
		res, perr := tools.ParseLaneH2Internal(job.FlowID, data,
			multiflowScopeHosts(s, job))
		status := "done"
		if perr != nil || res.Status != "parsed" {
			status = "degraded-empty"
		}
		core.RecordToolRun(core.ToolRun{
			Tool: tool, Module: "tools_" + tool, Status: status,
			Argv: plan.Argv, ExitCode: 0,
			DurationMS: time.Since(start).Milliseconds(),
			FlowID:     job.FlowID,
			Reason:     "shikari-internal importer (in-process, external binary nahi chala)",
		})
		multiflowArgv[job.ID()] = plan.Argv
		if perr != nil {
			return multiflow.Result{Err: fmt.Errorf("bridge internal %s: %w", job.FlowID, perr)}
		}
		if res.Status != "parsed" {
			return multiflow.Result{Err: fmt.Errorf("bridge parse %s: %s", job.FlowID, res.Status)}
		}
		var recs []tools.ParsedRecord
		for _, r := range res.Records {
			recs = append(recs, tools.ParsedRecord{
				Kind: r.Kind, Value: r.Value})
		}
		sigs := multiflowBridgeRecordSignals(job, flow, recs, s)
		return multiflow.Result{Signals: multiflowDedupSignals(sigs)}
	}
	outcome := discovery.ExecuteFlowExec(req)
	if len(outcome.Argv) > 0 {
		multiflowArgv[job.ID()] = outcome.Argv // already redacted
	}
	switch outcome.State {
	case "gap":
		// GapKind verbatim: no-builder / lease-uncovered /
		// missing-input / platform / approve-required /
		// flags-unverified / scope / manual ... The job
		// record and accounting row carry the exact name.
		return multiflow.Result{BlockedReason: outcome.GapKind + ":" + outcome.Reason}
	case "tool-missing":
		return multiflow.Result{BlockedReason: "tool-missing:" + outcome.Tool}
	case "not-launched":
		return multiflow.Result{BlockedReason: "not-launched:" + outcome.Reason}
	case "ran":
		// fall through to parse
	default:
		return multiflow.Result{BlockedReason: "not-launched:unexpected executor state " + outcome.State}
	}
	parsed := tools.ParseFlowOutput(tool, flow, string(outcome.Output))
	if parsed.Status != tools.FlowParseParsed {
		reason := parsed.GapReason
		if reason == "" {
			reason = parsed.Status
		}
		// Ran but nothing parseable: failed by name
		// (degraded-empty / no-records), never clean.
		return multiflow.Result{Err: fmt.Errorf("bridge parse %s: %s", job.FlowID, reason)}
	}
	sigs := multiflowBridgeRecordSignals(job, flow, parsed.Records, s)
	// Generic + lane3 shapes on the same bytes: hosts/URLs/
	// candidates the seeded parser typed differently. A
	// generic degraded verdict does not override a seeded
	// parsed result.
	if generic, gerr := multiflowParseToolOutput(job, outcome.Output, s); gerr == nil {
		sigs = append(sigs, generic.Signals...)
		multiflowMergeGenericAssets(runDir, generic)
	}
	var knownIPs map[string]bool
	if store, _, lerr := discovery.LoadAssetStore(runDir); lerr == nil && store != nil {
		knownIPs = lane3KnownIPs(store)
	}
	sigs = append(sigs, multiflowParseLane3Output(job, outcome.Output, s, knownIPs)...)
	return multiflow.Result{Signals: multiflowDedupSignals(sigs)}
}

// multiflowMergeGenericAssets writes generic-parser asset
// rows into the store, same as the recon/scan path.
func multiflowMergeGenericAssets(runDir string, parsed multiflowParsedOutput) {
	store, _, lerr := discovery.LoadAssetStore(runDir)
	if lerr != nil || store == nil {
		return
	}
	for _, h := range parsed.Hosts {
		store.AddHost(h)
	}
	for _, ep := range parsed.Endpoints {
		store.AddEndpoint(ep)
	}
	for _, cd := range parsed.Candidates {
		store.AddCandidate(cd)
	}
	if werr := store.Write(runDir); werr != nil {
		fmt.Println("hunt: multiflow asset store write failed:", core.Redact(werr.Error()))
	}
}

func multiflowDedupSignals(in []multiflow.Signal) []multiflow.Signal {
	seen := map[string]bool{}
	var out []multiflow.Signal
	for _, sig := range in {
		key := sig.Kind + "\x00" + sig.Target + "\x00" + sig.Fingerprint
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, sig)
	}
	return out
}

// multiflowBridgeRecordSignals mints signals only from
// actually-parsed seeded records. Host-bearing records must
// be in scope; offline records (no host) attach to the job
// target. Candidate records mint their own kind and, when
// the flow consumer names a candidate class, that class
// kind too -- the record is the proof, the consumer is
// only the routing label.
func multiflowBridgeRecordSignals(job multiflow.Job, flow tools.ToolFlow, recs []tools.ParsedRecord, s *core.Scope) []multiflow.Signal {
	var sigs []multiflow.Signal
	add := func(kind, target, value string, attrs map[string]string) {
		if kind == "" || target == "" {
			return
		}
		if attrs == nil {
			attrs = map[string]string{}
		}
		attrs["source_tool"] = job.Tool
		sigs = append(sigs, multiflow.Signal{
			Kind: kind, Target: target,
			Fingerprint: multiflow.Fingerprint(target, kind, value),
			Attrs:       attrs,
		})
	}
	for _, r := range recs {
		host := strings.ToLower(strings.TrimSpace(r.Host))
		if host == "" {
			if u, err := url.Parse(r.Value); err == nil && u.Hostname() != "" {
				host = strings.ToLower(u.Hostname())
			}
		}
		// A record naming an out-of-scope host mints
		// nothing; a hostless (offline) record is fine.
		// NEXT116 ek named apvaad: assetfinder related-
		// roots flow ka out-of-scope host scope-decision
		// queue signal banta hai (naam ke saath), host.
		// candidate kabhi nahi -- test target nahi hai.
		if host != "" && (s == nil || !s.HostAllowed(host)) {
			if r.Fields["class"] == "assetfinder-host" &&
				strings.Contains(flow.ID, "related") {
				ra := map[string]string{
					"value": capAttr(r.Value), "host": host,
					"class": "related-root", "source_tool": job.Tool,
				}
				sigs = append(sigs, multiflow.Signal{
					Kind:   "scope.related-root-candidate",
					Target: job.Target,
					Fingerprint: multiflow.Fingerprint(
						job.Target, "scope.related-root-candidate", host),
					Attrs: ra,
				})
			}
			continue
		}
		target := host
		if target == "" {
			target = job.Target
		}
		attrs := map[string]string{"value": capAttr(r.Value)}
		for k, v := range r.Fields {
			attrs[k] = capAttr(v)
		}
		// Chain lane: a URL-valued record carries its URL in
		// attrs url (the key every argv builder reads), not
		// only in value -- url.corpus consumers were building
		// argv for https://<host> and losing the corpus URL.
		if strings.Contains(r.Value, "://") && attrs["url"] == "" {
			attrs["url"] = capAttr(r.Value)
		}
		if host != "" && attrs["host"] == "" {
			attrs["host"] = host
		}
		// NEXT114: tools parser Kind capitalized hai
		// (Endpoint/Candidate/Host), bridge switch lowercase
		// tha -- seeded record signal kabhi mint hi nahi
		// hota tha, sirf generic toolparse bacha raha tha.
		kind := r.Kind
		switch r.Kind {
		case "Endpoint", "Candidate", "Host", "Context", "Tech", "Param":
			kind = strings.ToLower(r.Kind)
		}
		// Service/Secret capitalized hi rehte hain: port.open
		// generic toolparse aggregated mint karta hai, bridge
		// per-record mint duplicate trigger banata tha
		// (NEXT114 pilot chain probe).
		switch {
		case r.Fields["class"] == "s3-bucket-candidate" ||
			r.Fields["class"] == "cloud-bucket-candidate":
			// Bucket naam/host in-scope host nahi hai;
			// provenance job target hai, signal target
			// bucket hai (s3scanner/cloud-enum trigger).
			attrs["bucket"] = r.Value
			add("cloud.bucket-candidate", r.Value, r.Value, attrs)
		case r.Fields["class"] == "org-terms":
			attrs["org"] = r.Value
			add("org.terms-known", job.Target, r.Value, attrs)
		case r.Fields["class"] == "dangling-cname":
			// NEXT116 massdns NXDOMAIN+CNAME: takeover
			// candidate trigger, confirmed kabhi nahi.
			add("dns.cname-dangling", host, r.Value, attrs)
			if host != "" {
				add("host.candidate", host, r.Value, attrs)
			}
		case r.Fields["class"] == "target-wordlist":
			// NEXT116 cewl summary record: ek mint,
			// gobuster wordlist consumer trigger.
			add("wordlist.target-derived", job.Target, r.Value, attrs)
		case r.Fields["class"] == "service-banner":
			// NEXT119 ncat banner: product+version dono hon
			// tabhi tech.version-known (lane3 service-row
			// wala hi sach), warna banner evidence hi hai.
			if r.Fields["product"] != "" && r.Fields["version"] != "" {
				add("tech.version-known", job.Target, r.Value, attrs)
			}
		case r.Fields["class"] == "scrape-blocked":
			// NEXT116 subEX block: degraded naam, empty
			// ko clean samajhne ki galti nahi hogi.
			add("scrape.blocked", job.Target, r.Value, attrs)
		case kind == "host":
			if host != "" {
				add("host.candidate", host, r.Value, attrs)
				// dnsx-shaped host record: a/cname fields are
				// the resolution proof httpx/dnsx-cname
				// consumers trigger on.
				if r.Fields["a"] != "" || r.Fields["aaaa"] != "" ||
					r.Fields["cname"] != "" {
					ra := map[string]string{"host": host}
					if r.Fields["cname"] != "" {
						ra["cname"] = r.Fields["cname"]
					}
					ips := r.Fields["a"]
					if r.Fields["aaaa"] != "" {
						if ips != "" {
							ips += ","
						}
						ips += r.Fields["aaaa"]
					}
					if ips != "" {
						ra["ips"] = strconv.Itoa(len(strings.Split(ips, ",")))
						ra["ip"] = strings.Split(ips, ",")[0]
					}
					add("host.resolved", host, r.Value, ra)
				}
				// NEXT119 uncover-shaped host record: port
				// field engine-reported open service hai,
				// port.open mint (service record wala hi
				// attrs roop). Port na ho to mint 0.
				if p := r.Fields["port"]; p != "" {
					if n, err := strconv.Atoi(p); err == nil &&
						n >= 1 && n <= 65535 {
						add("port.open", host, p,
							map[string]string{"scope": "host",
								"ports": p, "proto": "tcp", "host": host})
						if svc := strings.ToLower(
							strings.TrimSpace(r.Fields["service"])); svc != "" {
							add("service.identified", host, svc+":"+p, attrs)
						}
					}
				}
			}
		case kind == "url" || kind == "endpoint":
			add("url.corpus", target, r.Value, attrs)
			if strings.Contains(r.Value, "://") {
				// The endpoint-shaped signals arjun/ffuf/
				// nuclei-DAST/js consumers trigger on; a
				// bare url.corpus left them unminted.
				add("endpoint.selected", r.Value, r.Value, attrs)
				if u, err := url.Parse(r.Value); err == nil {
					if len(u.Query()) > 0 {
						names := make([]string, 0, len(u.Query()))
						for k := range u.Query() {
							names = append(names, k)
						}
						pa := map[string]string{
							"url": capAttr(r.Value), "host": host,
							"params": strings.Join(names, ","),
						}
						add("endpoint.param:any", r.Value, r.Value, pa)
					}
					lp := strings.ToLower(u.Path)
					if strings.HasSuffix(lp, ".js") {
						add("js.bundle", target, r.Value, attrs)
					}
					if strings.Contains(lp, "/api/") || strings.Contains(lp, "graphql") {
						add("surface.api", r.Value, r.Value, attrs)
					}
				}
				// httpx-shaped endpoint record: status+tech
				// fields are the host.live proof (the bridge
				// Produces declaration said host.live, the
				// record mapping never minted it).
				if code, err := strconv.Atoi(r.Fields["status"]); err == nil &&
					code >= 100 && code < 600 && host != "" {
					la := map[string]string{
						"live": "true", "host": host, "url": capAttr(r.Value),
						"status": r.Fields["status"],
					}
					if r.Fields["tech"] != "" {
						la["tech"] = strings.ToLower(r.Fields["tech"])
						la["pivot"] = "true"
					}
					if r.Fields["title"] != "" {
						la["title"] = r.Fields["title"]
					}
					if code == 200 {
						la["knownfiles"] = "true"
					}
					if code >= 300 && code < 400 {
						la["redirect"] = "true"
					}
					add("host.live", host, r.Value, la)
					add("host.resolved", host, r.Value,
						map[string]string{"host": host, "live": "true"})
				}
			}
		case kind == "service":
			port := r.Fields["port"]
			if port == "" {
				if i := strings.LastIndex(r.Value, ":"); i > 0 {
					if _, err := strconv.Atoi(r.Value[i+1:]); err == nil {
						port = r.Value[i+1:]
					}
				}
			}
			if port != "" {
				a := map[string]string{"scope": "host", "ports": port, "proto": "tcp", "host": target}
				add("port.open", target, port, a)
				// httpx.f2 Match reads web=nonstandard: a
				// non-web port record must say so.
				if n, err := strconv.Atoi(port); err == nil &&
					!discovery.WebPortSet[n] {
					add("port.open", target, "nonstandard:"+port,
						map[string]string{"scope": "host", "web": "nonstandard",
							"ports": port, "proto": "tcp", "host": target})
				}
			}
			if svc := strings.ToLower(strings.TrimSpace(r.Fields["service"])); svc != "" {
				add("service.identified", target, svc+":"+port, attrs)
			}
		case kind == "secret" || kind == "candidate:secret-exposure":
			// Value is hash/identity-only by parser
			// contract; never copy secret material.
			add("candidate:secret", target, r.Value, map[string]string{"class": "secret"})
		case strings.HasPrefix(kind, "candidate:"):
			// URL-valued candidates target the URL (seed
			// shape); host-valued keep the host.
			ct := target
			if strings.Contains(r.Value, "://") {
				ct = r.Value
			}
			add(kind, ct, r.Value, attrs)
			if strings.HasPrefix(flow.Consumer, "candidate:") && flow.Consumer != kind {
				add(flow.Consumer, ct, r.Value, attrs)
			}
		case kind == "candidate":
			if strings.HasPrefix(flow.Consumer, "candidate:") {
				ct := target
				if strings.Contains(r.Value, "://") {
					ct = r.Value
				}
				add(flow.Consumer, ct, r.Value, attrs)
			}
		case kind == "tech":
			for _, kind := range lane3TechKinds(r.Value) {
				add(kind, target, r.Value, attrs)
			}
		case kind == "param":
			// Param records are "url?param" or a bare param
			// name: the signal targets the endpoint URL and
			// carries param/params attrs argv builders read.
			pt := target
			pa := map[string]string{"host": host}
			if i := strings.Index(r.Value, "?"); i > 0 &&
				strings.Contains(r.Value[:i], "://") {
				pt = r.Value[:i]
				pa["url"] = capAttr(pt)
				pa["param"] = r.Value[i+1:]
				pa["params"] = r.Value[i+1:]
			}
			if r.Fields["param"] != "" {
				pa["param"] = r.Fields["param"]
				pa["params"] = r.Fields["param"]
			}
			if pa["url"] == "" && strings.Contains(pt, "://") {
				pa["url"] = capAttr(pt)
			}
			add("endpoint.param:any", pt, r.Value, pa)
		default:
			// observation / negative / warning / context /
			// wordlist records are evidence, not triggers.
		}
	}
	return sigs
}

// exploitClassTool names tools whose every flow is
// exploitation-class: per-run --approve exploit only.
func exploitClassTool(tool string) bool {
	switch tool {
	case "sqlmap", "ghauri", "commix", "metasploit", "msfconsole",
		"xsser", "hydra", "hashcat", "john", "zaproxy", "swaks":
		// Deepwave: credential/exploit/active-scan tools
		// join the choke -- a seeded flow mis-gated
		// approve:payloads must never unlock them either.
		return true
	}
	return false
}
