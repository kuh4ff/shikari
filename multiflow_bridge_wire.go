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
	"runtime"
	"strconv"
	"strings"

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
	return discovery.FlowExecRequest{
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
	}, flow, tool, true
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

func multiflowRunBridgeJob(runDir string, s *core.Scope, job multiflow.Job, rate int, args []string) multiflow.Result {
	req, flow, tool, ok := multiflowBridgeExecRequest(runDir, s, job, rate, args, false)
	if !ok {
		return multiflow.Result{BlockedReason: "signal-producer-missing:no-variant-runner:" + job.FlowID}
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
		if host != "" && (s == nil || !s.HostAllowed(host)) {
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
		switch {
		case r.Kind == "host":
			if host != "" {
				add("host.candidate", host, r.Value, attrs)
			}
		case r.Kind == "url" || r.Kind == "endpoint":
			add("url.corpus", target, r.Value, attrs)
		case r.Kind == "service":
			port := r.Fields["port"]
			if port == "" {
				if i := strings.LastIndex(r.Value, ":"); i > 0 {
					if _, err := strconv.Atoi(r.Value[i+1:]); err == nil {
						port = r.Value[i+1:]
					}
				}
			}
			if port != "" {
				a := map[string]string{"scope": "host", "ports": port, "proto": "tcp"}
				add("port.open", target, port, a)
			}
			if svc := strings.ToLower(strings.TrimSpace(r.Fields["service"])); svc != "" {
				add("service.identified", target, svc+":"+port, attrs)
			}
		case r.Kind == "secret" || r.Kind == "candidate:secret-exposure":
			// Value is hash/identity-only by parser
			// contract; never copy secret material.
			add("candidate:secret", target, r.Value, map[string]string{"class": "secret"})
		case strings.HasPrefix(r.Kind, "candidate:"):
			add(r.Kind, target, r.Value, attrs)
			if strings.HasPrefix(flow.Consumer, "candidate:") && flow.Consumer != r.Kind {
				add(flow.Consumer, target, r.Value, attrs)
			}
		case r.Kind == "candidate":
			if strings.HasPrefix(flow.Consumer, "candidate:") {
				add(flow.Consumer, target, r.Value, attrs)
			}
		case r.Kind == "tech":
			for _, kind := range lane3TechKinds(r.Value) {
				add(kind, target, r.Value, attrs)
			}
		case r.Kind == "param":
			add("endpoint.param:any", target, r.Value, attrs)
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
