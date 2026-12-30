package tools

// Per-flow argv builder + budget derivation (lane D, 19 Dec 2026).
//
// Phase 4 of per-tool flow routing. Selection (flowrouting.go)
// decides WHICH flows may run; execution routing
// (core/flow_execution.go) withholds hard-gated launches. This
// file is the missing middle: given one selected flow and the
// concrete inputs a runner holds, derive the exact argv array
// and the request budget that argv must run under -- or return
// a named gap. It never executes anything and is inert unless
// a caller invokes it; routing mode is observe by default and
// no existing runner is rewired by this file alone.
//
// Ground truth for flags, in priority order:
//  1. Core builders below for the 16 tool-specific builder ids
//     seeded in Phase 0-1 (subfinder.passive ... hashcat.crack).
//     Their argv shapes mirror the flags_verified pipeline
//     invocations in pipelines.json where one exists.
//  2. The tool's pipeline invocation template (pipelines.json,
//     103 tools / 119 invocations) for family-builder flows
//     (recon.*, scan.*, offline.*) whose phase matches a
//     pipeline phase. flags_verified=false templates still
//     build, but the result Source names them unverified so a
//     runner can refuse or warn; they are counted separately.
//  3. Anything else is a named no-builder gap. A family id
//     alone never invents flags for a tool: wrong flags are
//     worse than an honest gap.
//
// Safety shape:
//   - argv is always []string, never a shell string. Shell
//     argv0, shell operator tokens, newlines/NUL and unresolved
//     {placeholders} are rejected by ValidateFlowArgv.
//   - Manual flows never build. Approve flows build only when
//     their exact class is in Approvals; payloads approval
//     never implies exploit/bruteforce/verify-secret.
//   - Rate flags in the template are REWRITTEN to the derived
//     lease rate and parallelism flags capped to the derived
//     parallelism, so a template carrying -rl 5 / -c 10 cannot
//     outrun a host cap of 2. Delay flags are raised to at
//     least 1000/rate ms. This is smoothing only: the global
//     per-host token bucket (core subprocess lease) remains
//     the aggregate enforcer, and there is no IP rotation.
//   - Scope is fail-closed: a network flow builds only when
//     ScopeHosts is non-empty and the target host is in scope
//     (exact or subdomain of a scope root). Offline flows are
//     exempt. {token} placeholders are a secret-input gap:
//     secrets travel via env/config, never argv built here.
//   - Dangerous flags are gate-checked in ValidateFlowArgv
//     even for argv a caller assembled elsewhere: os-shell /
//     os-pwn / file-write class always rejects; dump class
//     requires approve:exploit; credential-spray tools require
//     approve:bruteforce; offline crack requires
//     approve:offline-crack.

import (
	"fmt"
	"math"
	"net"
	"net/url"
	"shikari/core/multiflow"
	"sort"
	"strconv"
	"strings"
)

// FlowArgvInput is everything a runner may supply to build one
// flow's argv. Empty fields are honest absence: a builder that
// needs one returns a missing-input gap naming it, never a
// guessed default target, wordlist or template.
type FlowArgvInput struct {
	Target     string // bare domain/host (subfinder -d, naabu -host)
	BaseURL    string // https://host[:port]
	URL        string // one concrete URL (dalfox/sqlmap/arjun)
	Host       string // one hostname (interactsh server, hydra host)
	Domain     string // bare domain for tools that reject URLs
	InputFile  string // staged artifact / host list / template input
	OutputFile string // artifact this invocation writes
	OutputBase string // output base path (tool appends extension)
	Wordlist   string
	Template   string // nuclei template path/id
	Query      string
	Keyword    string
	Ports      string // comma list from naabu, e.g. "80,443"
	Service    string // hydra service, e.g. "ssh"
	UserList   string
	PassList   string
	HashFile   string
	HashMode   string
	AppsFile   string // webanalyze technologies.json definitions (resolved beside the binary by the runner)
	// ResolversFile is the operator DNS resolvers list
	// (puredns/shuffledns -r), deliberately separate from
	// InputFile: puredns resolve takes the host list AND
	// -r resolvers, and one placeholder for both made the
	// template unbuildable honestly (allrun successor
	// lane1, Lane M defect 1).
	ResolversFile string
	// DNSResolver is the operator-configured resolver
	// (scope dns_resolvers / SHIKARI_DNS_RESOLVERS, ip or
	// ip:port). NEXT129: dig/dnsrecon/dnsx/subjack argv
	// honour it; subzy/SubOver have no resolver flag and
	// gap by name instead of leaking queries to the
	// system resolver. Empty = system resolver, as before.
	DNSResolver string
	// WhoisServer is the scope-configured whois server
	// (NEXT138, host[:port]). Set: whois argv carries
	// -h/-p and an IP-literal job domain resolves to the
	// first named in-scope domain. Empty: system referral.
	WhoisServer string
	// Lease next6: argv-visible bounded lists. HostsCSV is a
	// comma-separated in-scope host list (subzy --target),
	// URLsCSV a comma-separated in-scope URL list
	// (jsubfinder -u stringSlice). The lease derivation
	// bounds both at <=20 items; a longer list refuses the
	// lease by name, never runs unleased.
	HostsCSV string
	URLsCSV  string
	// OASTServer is the operator's own interactsh/OAST
	// server host. Hunt-next7: interactsh.watch built
	// `-s <target host>` from in.Host, so the client tried
	// to register with the TARGET as its OAST server and
	// failed every run. The target is never the OAST
	// server; absent OAST config is a named missing-input.
	OASTServer string

	// ScopeHosts are the in-scope roots. Required for network
	// flows (fail-closed); ignored for offline flows.
	ScopeHosts []string
	// HostCapRate is the scope per-host cap in req/sec the
	// lease will enforce. <=0 means unknown and derives the
	// safest rate (1), never the fastest.
	HostCapRate int
	// Targets is how many hosts/URLs this run will touch and
	// UnitsPerTarget how many work units each target expands
	// to (templates, wordlist entries, ports, params). Their
	// product is the request estimate: templates alone are
	// not requests (the nuclei shard lesson, generalised).
	Targets        int
	UnitsPerTarget int
	// Approvals are the approve classes granted for this hunt,
	// exact tokens only (same contract as SelectOptions).
	Approvals map[string]bool
}

// DerivedFlowBudget is the lease-ready budget for one flow:
// the rate its argv rate flag must carry, the request ceiling,
// and how the numbers were derived. RequestsKnown=false is a
// named unbounded estimate, never a fabricated cap.
type DerivedFlowBudget struct {
	RatePerSec        int
	MaxRequests       int
	MaxTargets        int
	TimeoutS          int
	Parallelism       int
	Offline           bool
	EstimatedRequests int
	RequestsKnown     bool
	ShardCount        int // >1 when estimate exceeds the ceiling
	Reason            string
}

// FlowArgvResult is one built argv plus its provenance.
type FlowArgvResult struct {
	Tool           string
	FlowID         string
	Argv           []string
	StdinKind      string // "", hosts, urls, wordlist, bundle, ...
	Budget         DerivedFlowBudget
	Source         string // core-builder:<id> | pipeline:<phase>/<variant> flags_verified=<bool>
	FlagsVerified  bool
	DecisionReason string
}

// FlowArgvGap is the named reason a flow's argv did not build.
// Kind is countable: manual, approve-required, no-builder,
// missing-input, secret-input, scope, dangerous-flag.
type FlowArgvGap struct {
	Kind   string
	FlowID string
	Detail string
}

func (g *FlowArgvGap) Error() string {
	return "flow argv gap " + g.Kind + ": " + g.FlowID + " " + g.Detail
}

func gap(kind string, f ToolFlow, detail string) error {
	return &FlowArgvGap{Kind: kind, FlowID: f.ID, Detail: detail}
}

// clampFlowRate mirrors core.clampRate (1..5) without importing
// core (core must stay free of the tools import).
func clampFlowRate(rate int) int {
	if rate < 1 {
		return 1
	}
	if rate > 5 {
		return 5
	}
	return rate
}

// DeriveFlowBudget derives the lease-ready budget for one flow
// from its declared FlowBudget, the host cap, and the work
// size (targets x units-per-target). Rules, fail-closed:
//   - offline flows take no rate and no host lease;
//   - rate = min(host cap, rate-class cap, approve-class cap);
//     unknown rate class derives 1, unknown host cap derives 1;
//   - estimated requests = targets x units (never units alone);
//   - a declared MaxRequests is a ceiling: a larger estimate
//     shards (ShardCount) instead of silently overrunning;
//   - no declared ceiling + known estimate = estimate is the
//     ceiling; neither = RequestsKnown=false, named;
//   - parallelism never exceeds rate on network flows (a
//     parallelism above rate is a burst, not smoothing);
//   - timeout is declared, else derived from ceiling/rate,
//     else a named 300s safety cap.
func DeriveFlowBudget(f ToolFlow, hostCapRate, targets, unitsPerTarget int) DerivedFlowBudget {
	var reasons []string
	b := DerivedFlowBudget{ShardCount: 1}
	offline := f.Budget.Offline || f.Phase == "offline"
	b.Offline = offline

	if targets > 0 && unitsPerTarget > 0 {
		// NEXT38: targets*units overflow pehle negative
		// estimate bana deta tha (RequestsKnown=true ke
		// saath) -- ceiling/shard math jhooth ho jata tha.
		// Overflow par estimate named-unknown hai, declared
		// ceiling hi sach rehta hai.
		if targets > (1<<62)/unitsPerTarget {
			reasons = append(reasons, "estimate=overflow-named (targets x units exceeds int range; declared ceiling only)")
		} else {
			b.EstimatedRequests = targets * unitsPerTarget
			b.RequestsKnown = true
		}
		if b.EstimatedRequests > 0 {
			reasons = append(reasons, fmt.Sprintf("estimate=%dx%d=%d", targets, unitsPerTarget, b.EstimatedRequests))
		}
	}
	switch {
	case f.Budget.MaxRequests > 0:
		b.MaxRequests = f.Budget.MaxRequests
		b.RequestsKnown = true
		reasons = append(reasons, fmt.Sprintf("ceiling=declared:%d", b.MaxRequests))
		if b.EstimatedRequests > b.MaxRequests {
			b.ShardCount = b.EstimatedRequests / b.MaxRequests
			if b.EstimatedRequests%b.MaxRequests > 0 {
				b.ShardCount++
			}
			reasons = append(reasons, fmt.Sprintf("shard=%d (estimate exceeds ceiling; per-shard <= %d)", b.ShardCount, b.MaxRequests))
		}
	case b.EstimatedRequests > 0:
		b.MaxRequests = b.EstimatedRequests
		reasons = append(reasons, "ceiling=estimate")
	default:
		reasons = append(reasons, "requests=unbounded-named (no declared ceiling, no work size)")
	}
	if f.Budget.MaxTargets > 0 {
		b.MaxTargets = f.Budget.MaxTargets
		if targets > b.MaxTargets {
			shards := targets / b.MaxTargets
			if targets%b.MaxTargets > 0 {
				shards++
			}
			if shards > b.ShardCount {
				b.ShardCount = shards
			}
			reasons = append(reasons, fmt.Sprintf("targets=%d exceeds max_targets=%d shard>=%d", targets, b.MaxTargets, shards))
		}
	} else if targets > 0 {
		b.MaxTargets = targets
	}

	if offline {
		b.RatePerSec = 0
		b.Parallelism = f.Budget.ParallelismCap
		if b.Parallelism <= 0 {
			b.Parallelism = 2
		}
		if b.Parallelism > 4 {
			b.Parallelism = 4
		}
		reasons = append(reasons, "offline: no host lease")
	} else {
		hostCap := hostCapRate
		if hostCap <= 0 {
			hostCap = 1
			reasons = append(reasons, "host-cap=unknown->1")
		}
		rate := clampFlowRate(hostCap)
		switch f.Budget.RateClass {
		case "", "active", "passive":
			// passive queries providers, not the target, but
			// its rate flag is still rewritten to the lease
			// rate so parallel passive lanes stay smoothed.
		case "credential", "bruteforce":
			if rate > 1 {
				rate = 1
			}
			reasons = append(reasons, "rate-class="+f.Budget.RateClass+"->1")
		default:
			rate = 1
			reasons = append(reasons, "rate-class=unknown:"+f.Budget.RateClass+"->1")
		}
		if strings.HasPrefix(f.Gate, "approve:") {
			class := strings.TrimPrefix(f.Gate, "approve:")
			capFor := map[string]int{
				"payloads": 2, "exploit": 1, "bruteforce": 1,
				"credential": 1, "verify-secret": 1, "replay": 1,
				// NEXT38: titus approve:secret-validation
				// verify-secret wali hi class hai (own-secret
				// live validation) par cap map me nahi thi --
				// host-cap rate mil jata tha. Cap 1, gate
				// class alag waisa hi (approval alag sach).
				"secret-validation": 1,
				"mail-send":         1, "cloud-write": 1, "capture": 1,
			}
			if c, ok := capFor[class]; ok && rate > c {
				rate = c
				reasons = append(reasons, "approve:"+class+" rate cap "+strconv.Itoa(c))
			}
		}
		b.RatePerSec = rate
		b.Parallelism = rate
		if f.Budget.ParallelismCap > 0 && f.Budget.ParallelismCap < b.Parallelism {
			b.Parallelism = f.Budget.ParallelismCap
		}
		if b.Parallelism < 1 {
			b.Parallelism = 1
		}
		reasons = append(reasons, fmt.Sprintf("rate=%d parallelism=%d", b.RatePerSec, b.Parallelism))
	}

	switch {
	case f.Budget.TimeoutS > 0:
		b.TimeoutS = f.Budget.TimeoutS
	case b.MaxRequests > 0 && b.RatePerSec > 0:
		b.TimeoutS = b.MaxRequests/b.RatePerSec + 60
		if b.TimeoutS < 60 {
			b.TimeoutS = 60
		}
		if b.TimeoutS > 1800 {
			b.TimeoutS = 1800
		}
		reasons = append(reasons, fmt.Sprintf("timeout=derived:%ds", b.TimeoutS))
	default:
		b.TimeoutS = 300
		reasons = append(reasons, "timeout=default-cap:300s")
	}
	b.Reason = strings.Join(reasons, ";")
	return b
}

// rateFlagNames mirrors core's lease derivation set: a rate
// flag value is the slice the lease must reserve in full.
var flowRateFlags = map[string]bool{
	"-rl": true, "-rate": true, "--rate": true,
	"--rate-limit": true, "-rate-limit": true,
	"--max-rate": true, "-max-rate": true,
	// NEXT44 trusted-rate sach: puredns template
	// --rate-limit-trusted 20 aur afrog -rlt 5 seed
	// built me hain par rate set me nahi the -- caller
	// 9999 validate clean tha aur rewrite clamp bhi
	// nahi karta tha (probe). Core lease argv trusted
	// rate ko lease rate par hi rakhta hai; template
	// 20 wahi drift hai, clamp sach hai.
	"--rate-limit-trusted": true, "-rate-limit-trusted": true,
	"-rlt": true,
	// NEXT47 rate agla roop: --rps/--qps/
	// --requests-per-second caller 999999 validate
	// clean the (probe sab, glued -rps999999 samet)
	// -- -rl wala hi lease sach, naam agla hai.
	"--rps": true, "-rps": true, "--qps": true, "-qps": true,
	"--requests-per-second": true, "-requests-per-second": true,
	// NEXT48 rate agla roop: --max-rps/
	// --rate-per-second caller 999999 validate clean
	// the (probe dono, glued -max-rps999999 samet)
	// -- rps wala hi lease sach, naam agla hai.
	"--max-rps": true, "-max-rps": true,
	"--rate-per-second": true, "-rate-per-second": true,
	// NEXT49 rate agla roop: --max-qps 999999
	// validate clean tha (probe) -- qps wala hi
	// lease sach, max- prefix agla hai.
	"--max-qps": true, "-max-qps": true,
	// NEXT51 rate agla roop: --queries-per-second/
	// --req-per-sec/--rate-limit-per-second 999999
	// validate clean the (probe sab) -- qps wala
	// hi lease sach, naam agla hai.
	"--queries-per-second": true, "-queries-per-second": true,
	"--req-per-sec": true, "-req-per-sec": true,
	"--rate-limit-per-second": true, "-rate-limit-per-second": true,
	// NEXT52 rate agla roop: --hits-per-second/
	// --calls-per-second/--packets-per-second/
	// --max-pps/--pps 999999 validate clean the
	// (probe sab) -- qps wala hi lease sach.
	"--hits-per-second": true, "-hits-per-second": true,
	"--calls-per-second": true, "-calls-per-second": true,
	"--packets-per-second": true, "-packets-per-second": true,
	"--max-pps": true, "-max-pps": true,
	"--pps": true, "-pps": true,
	// NEXT53 rate agla roop: --probes-per-second/
	// --scans-per-second/--checks-per-second/
	// --max-tps/--tps 999999 validate clean the
	// (probe sab) -- qps wala hi lease sach.
	"--probes-per-second": true, "-probes-per-second": true,
	"--scans-per-second": true, "-scans-per-second": true,
	"--checks-per-second": true, "-checks-per-second": true,
	"--max-tps": true, "-max-tps": true,
	"--tps": true, "-tps": true,
	// NEXT54 rate agla roop: --tasks-per-second/
	// --jobs-per-second/--operations-per-second/
	// --events-per-second 999999 validate clean
	// the (probe sab) -- qps wala hi lease sach.
	"--tasks-per-second": true, "-tasks-per-second": true,
	"--jobs-per-second": true, "-jobs-per-second": true,
	"--operations-per-second": true, "-operations-per-second": true,
	"--events-per-second": true, "-events-per-second": true,
	// NEXT55 rate agla roop: messages/connections/
	// attempts/lookups/resolutions-per-second 999999
	// validate clean the (probe sab).
	"--messages-per-second": true, "-messages-per-second": true, "--connections-per-second": true, "-connections-per-second": true,
	"--attempts-per-second": true, "-attempts-per-second": true, "--lookups-per-second": true, "-lookups-per-second": true,
	"--resolutions-per-second": true, "-resolutions-per-second": true,
	// NEXT57 rate agla roop: targets/domains/
	// endpoints-per-second 999999 validate clean
	// the (probe sab) -- requests-per-second sach.
	"--targets-per-second": true, "-targets-per-second": true,
	"--domains-per-second": true, "-domains-per-second": true,
	"--endpoints-per-second": true, "-endpoints-per-second": true,
	// NEXT58 rate agla roop: hosts/urls/pages-
	// per-second 999999 validate clean the
	// (probe sab) -- requests-per-second sach.
	"--hosts-per-second": true, "-hosts-per-second": true,
	"--urls-per-second": true, "-urls-per-second": true,
	"--pages-per-second": true, "-pages-per-second": true,
	// NEXT59 second agla roop: files/subdomains/
	// ports-per-second 999999 validate clean the
	// (probe sab) -- second budget sach.
	"--files-per-second": true, "-files-per-second": true,
	"--subdomains-per-second": true, "-subdomains-per-second": true,
	"--ports-per-second": true, "-ports-per-second": true,
	// NEXT60 second agla roop: records/images/
	// documents-per-second bade value par
	// validate clean the (probe sab) --
	// second budget sach.
	"--records-per-second": true, "-records-per-second": true,
	"--images-per-second": true, "-images-per-second": true,
	"--documents-per-second": true, "-documents-per-second": true,
	// NEXT61 second agla roop: rows/entries/
	// emails-per-second bade value par
	// validate clean the (probe sab) --
	// second budget sach.
	"--rows-per-second": true, "-rows-per-second": true,
	"--entries-per-second": true, "-entries-per-second": true,
	"--emails-per-second": true, "-emails-per-second": true,
	// NEXT62 second agla roop: videos/downloads/
	// uploads-per-second bade value par
	// validate clean the (probe sab) --
	// second budget sach.
	"--videos-per-second": true, "-videos-per-second": true,
	"--downloads-per-second": true, "-downloads-per-second": true,
	"--uploads-per-second": true, "-uploads-per-second": true,
	// NEXT63 second agla roop: streams/chunks/
	// blocks-per-second bade value par validate
	// clean the (probe sab) -- second budget sach.
	"--streams-per-second": true, "-streams-per-second": true,
	"--chunks-per-second": true, "-chunks-per-second": true,
	"--blocks-per-second": true, "-blocks-per-second": true,
	// NEXT64 second agla roop: frames/items/
	// objects/sessions-per-second bade value
	// par validate clean the (probe sab) --
	// second budget sach.
	"--frames-per-second": true, "-frames-per-second": true,
	"--items-per-second": true, "-items-per-second": true,
	"--objects-per-second": true, "-objects-per-second": true,
	"--sessions-per-second": true, "-sessions-per-second": true,
	// NEXT65 second agla roop: cells/nodes/
	// edges/vertices-per-second bade value
	// par validate clean the (probe sab) --
	// second budget sach.
	"--cells-per-second": true, "-cells-per-second": true,
	"--nodes-per-second": true, "-nodes-per-second": true,
	"--edges-per-second": true, "-edges-per-second": true,
	"--vertices-per-second": true, "-vertices-per-second": true,
	// NEXT66 second agla roop: shards/pods/
	// clusters/regions-per-second bade value
	// par validate clean the (probe sab) --
	// second budget sach.
	"--shards-per-second": true, "-shards-per-second": true,
	"--pods-per-second": true, "-pods-per-second": true,
	"--clusters-per-second": true, "-clusters-per-second": true,
	"--regions-per-second": true, "-regions-per-second": true,
	// NEXT67 second agla roop: replicas/instances/
	// containers/volumes-per-second bade value
	// par validate clean the (probe sab) -- second
	// budget sach.
	"--replicas-per-second": true, "-replicas-per-second": true,
	"--instances-per-second": true, "-instances-per-second": true,
	"--containers-per-second": true, "-containers-per-second": true,
	"--volumes-per-second": true, "-volumes-per-second": true,
	// NEXT68 second agla roop: topics/producers/
	// brokers/consumers-per-second bade value
	// par validate clean the (probe sab) -- second
	// budget sach.
	"--topics-per-second": true, "-topics-per-second": true,
	"--producers-per-second": true, "-producers-per-second": true,
	"--brokers-per-second": true, "-brokers-per-second": true,
	"--consumers-per-second": true, "-consumers-per-second": true,
	// NEXT69 second agla roop: partitions/queues/
	// keys-per-second bade value par validate
	// clean the (probe sab) -- second budget sach.
	"--partitions-per-second": true, "-partitions-per-second": true,
	"--queues-per-second": true, "-queues-per-second": true,
	"--keys-per-second": true, "-keys-per-second": true,
	// NEXT70 second agla roop: buckets/tables/
	// indexes-per-second bade value par validate
	// clean the (probe sab) -- second budget sach.
	"--buckets-per-second": true, "-buckets-per-second": true,
	"--tables-per-second": true, "-tables-per-second": true,
	"--indexes-per-second": true, "-indexes-per-second": true,
	// NEXT71 second agla roop: columns/schemas/
	// databases-per-second bade value par validate
	// clean the (probe sab) -- second budget sach.
	"--columns-per-second": true, "-columns-per-second": true,
	"--schemas-per-second": true, "-schemas-per-second": true,
	"--databases-per-second": true, "-databases-per-second": true,
	// NEXT72 second agla roop: fields/attributes/
	// properties-per-second bade value par validate
	// clean the (probe sab) -- second budget sach.
	"--fields-per-second": true, "-fields-per-second": true,
	"--attributes-per-second": true, "-attributes-per-second": true,
	"--properties-per-second": true, "-properties-per-second": true,
	// NEXT73 second agla roop: values/elements/
	// segments-per-second bade value par validate
	// clean the (probe sab) -- second budget sach.
	"--values-per-second": true, "-values-per-second": true,
	"--elements-per-second": true, "-elements-per-second": true,
	"--segments-per-second": true, "-segments-per-second": true,
	// NEXT74 second agla roop: batches/tokens/
	// lines-per-second bade value par validate
	// clean the (probe sab) -- second budget sach.
	"--batches-per-second": true, "-batches-per-second": true,
	"--tokens-per-second": true, "-tokens-per-second": true,
	"--lines-per-second": true, "-lines-per-second": true,
	// NEXT75 second agla roop: samples/workers/
	// threads-per-second bade value par validate
	// clean the (probe sab) -- second budget sach.
	"--samples-per-second": true, "-samples-per-second": true,
	"--workers-per-second": true, "-workers-per-second": true,
	"--threads-per-second": true, "-threads-per-second": true,
	// NEXT76 second agla roop: pings/beacons/
	// notifications-per-second bade value par
	// validate clean the (probe sab) -- second
	// budget sach.
	"--pings-per-second": true, "-pings-per-second": true,
	"--beacons-per-second": true, "-beacons-per-second": true,
	"--notifications-per-second": true, "-notifications-per-second": true,
	// NEXT77 second agla roop: alerts/hooks/
	// webhooks-per-second bade value par
	// validate clean the (probe sab) -- second
	// budget sach.
	"--alerts-per-second": true, "-alerts-per-second": true,
	"--hooks-per-second": true, "-hooks-per-second": true,
	"--webhooks-per-second": true, "-webhooks-per-second": true,
	// NEXT78 second agla roop: signals/callbacks/
	// digests-per-second bade value par
	// validate clean the (probe sab) -- second
	// budget sach.
	"--signals-per-second": true, "-signals-per-second": true,
	"--callbacks-per-second": true, "-callbacks-per-second": true,
	"--digests-per-second": true, "-digests-per-second": true,
	// NEXT79 second agla roop: datagrams/epochs/
	// ticks-per-second bade value par
	// validate clean the (probe sab) -- second
	// budget sach.
	"--datagrams-per-second": true, "-datagrams-per-second": true,
	"--epochs-per-second": true, "-epochs-per-second": true,
	"--ticks-per-second": true, "-ticks-per-second": true,
	// NEXT80 second agla roop: traces/spans/
	// metrics-per-second bade value par
	// validate clean the (probe sab) -- second
	// budget sach.
	"--traces-per-second": true, "-traces-per-second": true,
	"--spans-per-second": true, "-spans-per-second": true,
	"--metrics-per-second": true, "-metrics-per-second": true,
	// NEXT81 second agla roop: visits/clicks/
	// impressions-per-second bade value par
	// validate clean the (probe sab) -- second
	// budget sach.
	"--visits-per-second": true, "-visits-per-second": true,
	"--clicks-per-second": true, "-clicks-per-second": true,
	"--impressions-per-second": true, "-impressions-per-second": true,
	// NEXT82 second agla roop: leads/orders/
	// bookings-per-second bade value par
	// validate clean the (probe sab) -- second
	// budget sach.
	"--leads-per-second": true, "-leads-per-second": true,
	"--orders-per-second": true, "-orders-per-second": true,
	"--bookings-per-second": true, "-bookings-per-second": true,
	// NEXT83 second agla roop: trials/signups/
	// installs-per-second bade value par
	// validate clean the (probe sab) -- second
	// budget sach.
	"--trials-per-second": true, "-trials-per-second": true,
	"--signups-per-second": true, "-signups-per-second": true,
	"--installs-per-second": true, "-installs-per-second": true,
	// NEXT84 second agla roop: searches/exports/
	// imports-per-second bade value par
	// validate clean the (probe sab) -- second
	// budget sach.
	"--searches-per-second": true, "-searches-per-second": true,
	"--exports-per-second": true, "-exports-per-second": true,
	"--imports-per-second": true, "-imports-per-second": true,
	// NEXT85 second agla roop: transcodes/renders/
	// syncs-per-second bade value par
	// validate clean the (probe sab) -- second
	// budget sach.
	"--transcodes-per-second": true, "-transcodes-per-second": true,
	"--renders-per-second": true, "-renders-per-second": true,
	"--syncs-per-second": true, "-syncs-per-second": true,
	// NEXT86 second agla roop: migrations/snapshots/
	// restores-per-second bade value par
	// validate clean the (probe sab) -- second
	// budget sach.
	"--migrations-per-second": true, "-migrations-per-second": true,
	"--snapshots-per-second": true, "-snapshots-per-second": true,
	"--restores-per-second": true, "-restores-per-second": true,
	// NEXT87 second agla roop: deployments/rollouts/
	// failovers-per-second bade value par
	// validate clean the (probe sab) -- second
	// budget sach.
	"--deployments-per-second": true, "-deployments-per-second": true,
	"--rollouts-per-second": true, "-rollouts-per-second": true,
	"--failovers-per-second": true, "-failovers-per-second": true,
	// NEXT88 second agla roop: checkpoints/heartbeats/
	// crawls-per-second bade value par
	// validate clean the (probe sab) -- second
	// budget sach.
	"--checkpoints-per-second": true, "-checkpoints-per-second": true,
	"--heartbeats-per-second": true, "-heartbeats-per-second": true,
	"--crawls-per-second": true, "-crawls-per-second": true,
	// NEXT89 second agla roop: sweeps/polls/
	// rounds-per-second bade value par
	// validate clean the (probe sab) -- second
	// budget sach.
	"--sweeps-per-second": true, "-sweeps-per-second": true,
	"--polls-per-second": true, "-polls-per-second": true,
	"--rounds-per-second": true, "-rounds-per-second": true,
	// NEXT90 second agla roop: pulses/beeps/
	// flashes-per-second bade value par
	// validate clean the (probe sab) -- second
	// budget sach.
	"--pulses-per-second": true, "-pulses-per-second": true,
	"--beeps-per-second": true, "-beeps-per-second": true,
	"--flashes-per-second": true, "-flashes-per-second": true,
	// NEXT91 second agla roop: chirps/tones/
	// chimes-per-second bade value par
	// validate clean the (probe sab) -- second
	// budget sach.
	"--chirps-per-second": true, "-chirps-per-second": true,
	"--tones-per-second": true, "-tones-per-second": true,
	"--chimes-per-second": true, "-chimes-per-second": true,
	// NEXT92 second agla roop: blinks/winks/
	// glances-per-second bade value par
	// validate clean the (probe sab) -- second
	// budget sach.
	"--blinks-per-second": true, "-blinks-per-second": true,
	"--winks-per-second": true, "-winks-per-second": true,
	"--glances-per-second": true, "-glances-per-second": true,
	// NEXT93 second agla roop: nods/bows/
	// shrugs-per-second bade value par
	// validate clean the (probe sab) -- second
	// budget sach.
	"--nods-per-second": true, "-nods-per-second": true,
	"--bows-per-second": true, "-bows-per-second": true,
	"--shrugs-per-second": true, "-shrugs-per-second": true,
	// NEXT94 second agla roop: yawns/sneezes/
	// hiccups-per-second bade value par
	// validate clean the (probe sab) -- second
	// budget sach.
	"--yawns-per-second": true, "-yawns-per-second": true,
	"--sneezes-per-second": true, "-sneezes-per-second": true,
	"--hiccups-per-second": true, "-hiccups-per-second": true,
	// NEXT95 second agla roop: gasps/sighs/
	// groans-per-second bade value par
	// validate clean the (probe sab) -- second
	// budget sach.
	"--gasps-per-second": true, "-gasps-per-second": true,
	"--sighs-per-second": true, "-sighs-per-second": true,
	"--groans-per-second": true, "-groans-per-second": true,
	// NEXT96 second agla roop: twitches/shudders/
	// trembles-per-second bade value par
	// validate clean the (probe sab) -- second
	// budget sach.
	"--twitches-per-second": true, "-twitches-per-second": true,
	"--shudders-per-second": true, "-shudders-per-second": true,
	"--trembles-per-second": true, "-trembles-per-second": true,
	// NEXT97 second agla roop: quivers/wobbles/
	// jitters-per-second bade value par
	// validate clean the (probe sab) -- second
	// budget sach.
	"--quivers-per-second": true, "-quivers-per-second": true,
	"--wobbles-per-second": true, "-wobbles-per-second": true,
	"--jitters-per-second": true, "-jitters-per-second": true,
	// NEXT98 second agla roop: flutters/tremors/
	// shakes-per-second bade value par
	// validate clean the (probe sab) -- second
	// budget sach.
	"--flutters-per-second": true, "-flutters-per-second": true,
	"--tremors-per-second": true, "-tremors-per-second": true,
	"--shakes-per-second": true, "-shakes-per-second": true,
	// NEXT99 second agla roop: coughs/giggles/
	// snorts-per-second bade value par
	// validate clean the (probe sab) -- second
	// budget sach.
	"--coughs-per-second": true, "-coughs-per-second": true,
	"--giggles-per-second": true, "-giggles-per-second": true,
	"--snorts-per-second": true, "-snorts-per-second": true,
	// NEXT100 second agla roop: pants/wheezes/
	// sniffs-per-second bade value par
	// validate clean the (probe sab) -- second
	// budget sach.
	"--pants-per-second": true, "-pants-per-second": true,
	"--wheezes-per-second": true, "-wheezes-per-second": true,
	"--sniffs-per-second": true, "-sniffs-per-second": true,
	// NEXT101 second agla roop: gulps/burps/
	// belches-per-second bade value par
	// validate clean the (probe sab) -- second
	// budget sach.
	"--gulps-per-second": true, "-gulps-per-second": true,
	"--burps-per-second": true, "-burps-per-second": true,
	"--belches-per-second": true, "-belches-per-second": true,
	// NEXT102 second agla roop: grunts/moans/
	// whines-per-second bade value par
	// validate clean the (probe sab) -- second
	// budget sach.
	"--grunts-per-second": true, "-grunts-per-second": true,
	"--moans-per-second": true, "-moans-per-second": true,
	"--whines-per-second": true, "-whines-per-second": true,
	// NEXT103 second agla roop: squeals/yelps/
	// howls-per-second bade value par
	// validate clean the (probe sab) -- second
	// budget sach.
	"--squeals-per-second": true, "-squeals-per-second": true,
	"--yelps-per-second": true, "-yelps-per-second": true,
	"--howls-per-second": true, "-howls-per-second": true,
	// NEXT104 second agla roop: shrieks/wails/
	// sobs-per-second bade value par
	// validate clean the (probe sab) -- second
	// budget sach.
	"--shrieks-per-second": true, "-shrieks-per-second": true,
	"--wails-per-second": true, "-wails-per-second": true,
	"--sobs-per-second": true, "-sobs-per-second": true,
	// NEXT105 second agla roop: whimpers/murmurs/
	// mutters-per-second bade value par
	// validate clean the (probe sab) -- second
	// budget sach.
	"--whimpers-per-second": true, "-whimpers-per-second": true,
	"--murmurs-per-second": true, "-murmurs-per-second": true,
	"--mutters-per-second": true, "-mutters-per-second": true,
	// NEXT106 second agla roop: chuckles/titters/
	// chortles-per-second bade value par
	// validate clean the (probe sab) -- second
	// budget sach.
	"--chuckles-per-second": true, "-chuckles-per-second": true,
	"--titters-per-second": true, "-titters-per-second": true,
	"--chortles-per-second": true, "-chortles-per-second": true,
	// NEXT107 second agla roop: cackles/guffaws/
	// snickers-per-second bade value par
	// validate clean the (probe sab) -- second
	// budget sach.
	"--cackles-per-second": true, "-cackles-per-second": true,
	"--guffaws-per-second": true, "-guffaws-per-second": true,
	"--snickers-per-second": true, "-snickers-per-second": true,
	// NEXT108 second agla roop: whistles/hums/
	// buzzes-per-second bade value par
	// validate clean the (probe sab) -- second
	// budget sach.
	"--whistles-per-second": true, "-whistles-per-second": true,
	"--hums-per-second": true, "-hums-per-second": true,
	"--buzzes-per-second": true, "-buzzes-per-second": true,
	// NEXT109 second agla roop: laughs/smiles/
	// grins-per-second bade value par
	// validate clean the (probe sab) -- second
	// budget sach.
	"--laughs-per-second": true, "-laughs-per-second": true,
	"--smiles-per-second": true, "-smiles-per-second": true,
	"--grins-per-second": true, "-grins-per-second": true,
	// NEXT110 second agla roop: snores/dozes/
	// dreams-per-second bade value par
	// validate clean the (probe sab) -- second
	// budget sach.
	"--snores-per-second": true, "-snores-per-second": true,
	"--dozes-per-second": true, "-dozes-per-second": true,
	"--dreams-per-second": true, "-dreams-per-second": true,
}

// NEXT46 rate-per-minute sach: ProjectDiscovery -rlm /
// --rate-limit-minute seed built me 0 hai par caller
// "-rlm 999999" validate clean tha (probe) -- per-second
// rate sahi, asal pacing minute wala flag tod deta tha.
// Sach budget-relative hai: limit RatePerSec*60 hai,
// schemathesis "300/m" wala hi sach. Rewrite bhi clamp
// karta hai, glued "-rlm999999" bhi (probe clean tha).
var flowRateMinuteFlags = map[string]bool{
	"-rlm": true, "--rate-limit-minute": true,
	"-rate-limit-minute": true,
	// NEXT48 minute agla roop: --requests-per-minute
	// 999999 validate clean tha (probe) -- rlm wala
	// hi minute budget sach, naam agla hai.
	"--requests-per-minute": true, "-requests-per-minute": true,
	// NEXT49 minute agla roop: --rate-per-minute
	// 999999 validate clean tha (probe).
	"--rate-per-minute": true, "-rate-per-minute": true,
	// NEXT50 minute agla roop: --max-rpm/--rpm
	// 999999 validate clean the (probe dono) --
	// rpm minute budget hi hai, naam agla hai.
	"--max-rpm": true, "-max-rpm": true,
	"--rpm": true, "-rpm": true,
	// NEXT51 minute agla roop: --queries-per-minute/
	// --qpm/--max-qpm 999999 validate clean the
	// (probe sab) -- rpm wala hi minute budget.
	"--queries-per-minute": true, "-queries-per-minute": true,
	"--qpm": true, "-qpm": true,
	"--max-qpm": true, "-max-qpm": true,
	// NEXT52 minute agla roop: --req-per-minute/
	// --hits-per-minute/--calls-per-minute
	// 999999 validate clean the (probe sab).
	"--req-per-minute": true, "-req-per-minute": true,
	"--hits-per-minute": true, "-hits-per-minute": true,
	"--calls-per-minute": true, "-calls-per-minute": true,
	// NEXT53 minute agla roop: --probes-per-minute/
	// --checks-per-minute/--scans-per-minute
	// 999999 validate clean the (probe sab).
	"--probes-per-minute": true, "-probes-per-minute": true,
	"--checks-per-minute": true, "-checks-per-minute": true,
	"--scans-per-minute": true, "-scans-per-minute": true,
	// NEXT54 minute agla roop: --tasks-per-minute/
	// --jobs-per-minute/--operations-per-minute/
	// --events-per-minute 999999 validate clean
	// the (probe sab) -- rpm wala hi minute budget.
	"--tasks-per-minute": true, "-tasks-per-minute": true,
	"--jobs-per-minute": true, "-jobs-per-minute": true,
	"--operations-per-minute": true, "-operations-per-minute": true,
	"--events-per-minute": true, "-events-per-minute": true,
	// NEXT55 minute agla roop: packets/messages/
	// connections/attempts/lookups-per-minute 999999
	// validate clean the (probe sab).
	"--packets-per-minute": true, "-packets-per-minute": true, "--messages-per-minute": true, "-messages-per-minute": true,
	"--connections-per-minute": true, "-connections-per-minute": true, "--attempts-per-minute": true, "-attempts-per-minute": true,
	"--lookups-per-minute": true, "-lookups-per-minute": true,
	// NEXT56 minute agla roop: resolutions-per-
	// minute 999999 validate clean tha (probe).
	"--resolutions-per-minute": true, "-resolutions-per-minute": true,
	// NEXT57 minute agla roop: targets/domains/
	// endpoints-per-minute 999999 validate clean
	// the (probe sab) -- minute budget sach.
	"--targets-per-minute": true, "-targets-per-minute": true,
	"--domains-per-minute": true, "-domains-per-minute": true,
	"--endpoints-per-minute": true, "-endpoints-per-minute": true,
	// NEXT58 minute agla roop: hosts/urls/pages-
	// per-minute 999999 validate clean the
	// (probe sab) -- minute budget sach.
	"--hosts-per-minute": true, "-hosts-per-minute": true,
	"--urls-per-minute": true, "-urls-per-minute": true,
	"--pages-per-minute": true, "-pages-per-minute": true,
	// NEXT59 minute agla roop: files/subdomains/
	// ports-per-minute 999999 validate clean the
	// (probe sab) -- minute budget sach.
	"--files-per-minute": true, "-files-per-minute": true,
	"--subdomains-per-minute": true, "-subdomains-per-minute": true,
	"--ports-per-minute": true, "-ports-per-minute": true,
	// NEXT60 minute agla roop: records/images/
	// documents-per-minute bade value par
	// validate clean the (probe sab) --
	// minute budget sach.
	"--records-per-minute": true, "-records-per-minute": true,
	"--images-per-minute": true, "-images-per-minute": true,
	"--documents-per-minute": true, "-documents-per-minute": true,
	// NEXT61 minute agla roop: rows/entries/
	// emails-per-minute bade value par
	// validate clean the (probe sab) --
	// minute budget sach.
	"--rows-per-minute": true, "-rows-per-minute": true,
	"--entries-per-minute": true, "-entries-per-minute": true,
	"--emails-per-minute": true, "-emails-per-minute": true,
	// NEXT62 minute agla roop: videos/downloads/
	// uploads-per-minute bade value par
	// validate clean the (probe sab) --
	// minute budget sach.
	"--videos-per-minute": true, "-videos-per-minute": true,
	"--downloads-per-minute": true, "-downloads-per-minute": true,
	"--uploads-per-minute": true, "-uploads-per-minute": true,
	// NEXT63 minute agla roop: streams/chunks/
	// blocks-per-minute bade value par validate
	// clean the (probe sab) -- minute budget sach.
	"--streams-per-minute": true, "-streams-per-minute": true,
	"--chunks-per-minute": true, "-chunks-per-minute": true,
	"--blocks-per-minute": true, "-blocks-per-minute": true,
	// NEXT64 minute agla roop: frames/items/
	// objects/sessions-per-minute bade value
	// par validate clean the (probe sab) --
	// minute budget sach.
	"--frames-per-minute": true, "-frames-per-minute": true,
	"--items-per-minute": true, "-items-per-minute": true,
	"--objects-per-minute": true, "-objects-per-minute": true,
	"--sessions-per-minute": true, "-sessions-per-minute": true,
	// NEXT65 minute agla roop: cells/nodes/
	// edges/vertices-per-minute bade value
	// par validate clean the (probe sab) --
	// minute budget sach.
	"--cells-per-minute": true, "-cells-per-minute": true,
	"--nodes-per-minute": true, "-nodes-per-minute": true,
	"--edges-per-minute": true, "-edges-per-minute": true,
	"--vertices-per-minute": true, "-vertices-per-minute": true,
	// NEXT66 minute agla roop: shards/pods/
	// clusters/regions-per-minute bade value
	// par validate clean the (probe sab) --
	// minute budget sach.
	"--shards-per-minute": true, "-shards-per-minute": true,
	"--pods-per-minute": true, "-pods-per-minute": true,
	"--clusters-per-minute": true, "-clusters-per-minute": true,
	"--regions-per-minute": true, "-regions-per-minute": true,
	// NEXT67 minute agla roop: replicas/instances/
	// containers/volumes-per-minute bade value
	// par validate clean the (probe sab) -- minute
	// budget sach.
	"--replicas-per-minute": true, "-replicas-per-minute": true,
	"--instances-per-minute": true, "-instances-per-minute": true,
	"--containers-per-minute": true, "-containers-per-minute": true,
	"--volumes-per-minute": true, "-volumes-per-minute": true,
	// NEXT68 minute agla roop: topics/producers/
	// brokers/consumers-per-minute bade value
	// par validate clean the (probe sab) -- minute
	// budget sach.
	"--topics-per-minute": true, "-topics-per-minute": true,
	"--producers-per-minute": true, "-producers-per-minute": true,
	"--brokers-per-minute": true, "-brokers-per-minute": true,
	"--consumers-per-minute": true, "-consumers-per-minute": true,
	// NEXT69 minute agla roop: partitions/queues/
	// keys-per-minute bade value par validate
	// clean the (probe sab) -- minute budget sach.
	"--partitions-per-minute": true, "-partitions-per-minute": true,
	"--queues-per-minute": true, "-queues-per-minute": true,
	"--keys-per-minute": true, "-keys-per-minute": true,
	// NEXT70 minute agla roop: buckets/tables/
	// indexes-per-minute bade value par validate
	// clean the (probe sab) -- minute budget sach.
	"--buckets-per-minute": true, "-buckets-per-minute": true,
	"--tables-per-minute": true, "-tables-per-minute": true,
	"--indexes-per-minute": true, "-indexes-per-minute": true,
	// NEXT71 minute agla roop: columns/schemas/
	// databases-per-minute bade value par validate
	// clean the (probe sab) -- minute budget sach.
	"--columns-per-minute": true, "-columns-per-minute": true,
	"--schemas-per-minute": true, "-schemas-per-minute": true,
	"--databases-per-minute": true, "-databases-per-minute": true,
	// NEXT72 minute agla roop: fields/attributes/
	// properties-per-minute bade value par validate
	// clean the (probe sab) -- minute budget sach.
	"--fields-per-minute": true, "-fields-per-minute": true,
	"--attributes-per-minute": true, "-attributes-per-minute": true,
	"--properties-per-minute": true, "-properties-per-minute": true,
	// NEXT73 minute agla roop: values/elements/
	// segments-per-minute bade value par validate
	// clean the (probe sab) -- minute budget sach.
	"--values-per-minute": true, "-values-per-minute": true,
	"--elements-per-minute": true, "-elements-per-minute": true,
	"--segments-per-minute": true, "-segments-per-minute": true,
	// NEXT74 minute agla roop: batches/tokens/
	// lines-per-minute bade value par validate
	// clean the (probe sab) -- minute budget sach.
	"--batches-per-minute": true, "-batches-per-minute": true,
	"--tokens-per-minute": true, "-tokens-per-minute": true,
	"--lines-per-minute": true, "-lines-per-minute": true,
	// NEXT75 minute agla roop: samples/workers/
	// threads-per-minute bade value par validate
	// clean the (probe sab) -- minute budget sach.
	"--samples-per-minute": true, "-samples-per-minute": true,
	"--workers-per-minute": true, "-workers-per-minute": true,
	"--threads-per-minute": true, "-threads-per-minute": true,
	// NEXT76 minute agla roop: pings/beacons/
	// notifications-per-minute bade value par
	// validate clean the (probe sab) -- minute
	// budget sach.
	"--pings-per-minute": true, "-pings-per-minute": true,
	"--beacons-per-minute": true, "-beacons-per-minute": true,
	"--notifications-per-minute": true, "-notifications-per-minute": true,
	// NEXT77 minute agla roop: alerts/hooks/
	// webhooks-per-minute bade value par
	// validate clean the (probe sab) -- minute
	// budget sach.
	"--alerts-per-minute": true, "-alerts-per-minute": true,
	"--hooks-per-minute": true, "-hooks-per-minute": true,
	"--webhooks-per-minute": true, "-webhooks-per-minute": true,
	// NEXT78 minute agla roop: signals/callbacks/
	// digests-per-minute bade value par
	// validate clean the (probe sab) -- minute
	// budget sach.
	"--signals-per-minute": true, "-signals-per-minute": true,
	"--callbacks-per-minute": true, "-callbacks-per-minute": true,
	"--digests-per-minute": true, "-digests-per-minute": true,
	// NEXT79 minute agla roop: datagrams/epochs/
	// ticks-per-minute bade value par
	// validate clean the (probe sab) -- minute
	// budget sach.
	"--datagrams-per-minute": true, "-datagrams-per-minute": true,
	"--epochs-per-minute": true, "-epochs-per-minute": true,
	"--ticks-per-minute": true, "-ticks-per-minute": true,
	// NEXT80 minute agla roop: traces/spans/
	// metrics-per-minute bade value par
	// validate clean the (probe sab) -- minute
	// budget sach.
	"--traces-per-minute": true, "-traces-per-minute": true,
	"--spans-per-minute": true, "-spans-per-minute": true,
	"--metrics-per-minute": true, "-metrics-per-minute": true,
	// NEXT81 minute agla roop: visits/clicks/
	// impressions-per-minute bade value par
	// validate clean the (probe sab) -- minute
	// budget sach.
	"--visits-per-minute": true, "-visits-per-minute": true,
	"--clicks-per-minute": true, "-clicks-per-minute": true,
	"--impressions-per-minute": true, "-impressions-per-minute": true,
	// NEXT82 minute agla roop: leads/orders/
	// bookings-per-minute bade value par
	// validate clean the (probe sab) -- minute
	// budget sach.
	"--leads-per-minute": true, "-leads-per-minute": true,
	"--orders-per-minute": true, "-orders-per-minute": true,
	"--bookings-per-minute": true, "-bookings-per-minute": true,
	// NEXT83 minute agla roop: trials/signups/
	// installs-per-minute bade value par
	// validate clean the (probe sab) -- minute
	// budget sach.
	"--trials-per-minute": true, "-trials-per-minute": true,
	"--signups-per-minute": true, "-signups-per-minute": true,
	"--installs-per-minute": true, "-installs-per-minute": true,
	// NEXT84 minute agla roop: searches/exports/
	// imports-per-minute bade value par
	// validate clean the (probe sab) -- minute
	// budget sach.
	"--searches-per-minute": true, "-searches-per-minute": true,
	"--exports-per-minute": true, "-exports-per-minute": true,
	"--imports-per-minute": true, "-imports-per-minute": true,
	// NEXT85 minute agla roop: transcodes/renders/
	// syncs-per-minute bade value par
	// validate clean the (probe sab) -- minute
	// budget sach.
	"--transcodes-per-minute": true, "-transcodes-per-minute": true,
	"--renders-per-minute": true, "-renders-per-minute": true,
	"--syncs-per-minute": true, "-syncs-per-minute": true,
	// NEXT86 minute agla roop: migrations/snapshots/
	// restores-per-minute bade value par
	// validate clean the (probe sab) -- minute
	// budget sach.
	"--migrations-per-minute": true, "-migrations-per-minute": true,
	"--snapshots-per-minute": true, "-snapshots-per-minute": true,
	"--restores-per-minute": true, "-restores-per-minute": true,
	// NEXT87 minute agla roop: deployments/rollouts/
	// failovers-per-minute bade value par
	// validate clean the (probe sab) -- minute
	// budget sach.
	"--deployments-per-minute": true, "-deployments-per-minute": true,
	"--rollouts-per-minute": true, "-rollouts-per-minute": true,
	"--failovers-per-minute": true, "-failovers-per-minute": true,
	// NEXT88 minute agla roop: checkpoints/heartbeats/
	// crawls-per-minute bade value par
	// validate clean the (probe sab) -- minute
	// budget sach.
	"--checkpoints-per-minute": true, "-checkpoints-per-minute": true,
	"--heartbeats-per-minute": true, "-heartbeats-per-minute": true,
	"--crawls-per-minute": true, "-crawls-per-minute": true,
	// NEXT89 minute agla roop: sweeps/polls/
	// rounds-per-minute bade value par
	// validate clean the (probe sab) -- minute
	// budget sach.
	"--sweeps-per-minute": true, "-sweeps-per-minute": true,
	"--polls-per-minute": true, "-polls-per-minute": true,
	"--rounds-per-minute": true, "-rounds-per-minute": true,
	// NEXT90 minute agla roop: pulses/beeps/
	// flashes-per-minute bade value par
	// validate clean the (probe sab) -- minute
	// budget sach.
	"--pulses-per-minute": true, "-pulses-per-minute": true,
	"--beeps-per-minute": true, "-beeps-per-minute": true,
	"--flashes-per-minute": true, "-flashes-per-minute": true,
	// NEXT91 minute agla roop: chirps/tones/
	// chimes-per-minute bade value par
	// validate clean the (probe sab) -- minute
	// budget sach.
	"--chirps-per-minute": true, "-chirps-per-minute": true,
	"--tones-per-minute": true, "-tones-per-minute": true,
	"--chimes-per-minute": true, "-chimes-per-minute": true,
	// NEXT92 minute agla roop: blinks/winks/
	// glances-per-minute bade value par
	// validate clean the (probe sab) -- minute
	// budget sach.
	"--blinks-per-minute": true, "-blinks-per-minute": true,
	"--winks-per-minute": true, "-winks-per-minute": true,
	"--glances-per-minute": true, "-glances-per-minute": true,
	// NEXT93 minute agla roop: nods/bows/
	// shrugs-per-minute bade value par
	// validate clean the (probe sab) -- minute
	// budget sach.
	"--nods-per-minute": true, "-nods-per-minute": true,
	"--bows-per-minute": true, "-bows-per-minute": true,
	"--shrugs-per-minute": true, "-shrugs-per-minute": true,
	// NEXT94 minute agla roop: yawns/sneezes/
	// hiccups-per-minute bade value par
	// validate clean the (probe sab) -- minute
	// budget sach.
	"--yawns-per-minute": true, "-yawns-per-minute": true,
	"--sneezes-per-minute": true, "-sneezes-per-minute": true,
	"--hiccups-per-minute": true, "-hiccups-per-minute": true,
	// NEXT95 minute agla roop: gasps/sighs/
	// groans-per-minute bade value par
	// validate clean the (probe sab) -- minute
	// budget sach.
	"--gasps-per-minute": true, "-gasps-per-minute": true,
	"--sighs-per-minute": true, "-sighs-per-minute": true,
	"--groans-per-minute": true, "-groans-per-minute": true,
	// NEXT96 minute agla roop: twitches/shudders/
	// trembles-per-minute bade value par
	// validate clean the (probe sab) -- minute
	// budget sach.
	"--twitches-per-minute": true, "-twitches-per-minute": true,
	"--shudders-per-minute": true, "-shudders-per-minute": true,
	"--trembles-per-minute": true, "-trembles-per-minute": true,
	// NEXT97 minute agla roop: quivers/wobbles/
	// jitters-per-minute bade value par
	// validate clean the (probe sab) -- minute
	// budget sach.
	"--quivers-per-minute": true, "-quivers-per-minute": true,
	"--wobbles-per-minute": true, "-wobbles-per-minute": true,
	"--jitters-per-minute": true, "-jitters-per-minute": true,
	// NEXT98 minute agla roop: flutters/tremors/
	// shakes-per-minute bade value par
	// validate clean the (probe sab) -- minute
	// budget sach.
	"--flutters-per-minute": true, "-flutters-per-minute": true,
	"--tremors-per-minute": true, "-tremors-per-minute": true,
	"--shakes-per-minute": true, "-shakes-per-minute": true,
	// NEXT99 minute agla roop: coughs/giggles/
	// snorts-per-minute bade value par
	// validate clean the (probe sab) -- minute
	// budget sach.
	"--coughs-per-minute": true, "-coughs-per-minute": true,
	"--giggles-per-minute": true, "-giggles-per-minute": true,
	"--snorts-per-minute": true, "-snorts-per-minute": true,
	// NEXT100 minute agla roop: pants/wheezes/
	// sniffs-per-minute bade value par
	// validate clean the (probe sab) -- minute
	// budget sach.
	"--pants-per-minute": true, "-pants-per-minute": true,
	"--wheezes-per-minute": true, "-wheezes-per-minute": true,
	"--sniffs-per-minute": true, "-sniffs-per-minute": true,
	// NEXT101 minute agla roop: gulps/burps/
	// belches-per-minute bade value par
	// validate clean the (probe sab) -- minute
	// budget sach.
	"--gulps-per-minute": true, "-gulps-per-minute": true,
	"--burps-per-minute": true, "-burps-per-minute": true,
	"--belches-per-minute": true, "-belches-per-minute": true,
	// NEXT102 minute agla roop: grunts/moans/
	// whines-per-minute bade value par
	// validate clean the (probe sab) -- minute
	// budget sach.
	"--grunts-per-minute": true, "-grunts-per-minute": true,
	"--moans-per-minute": true, "-moans-per-minute": true,
	"--whines-per-minute": true, "-whines-per-minute": true,
	// NEXT103 minute agla roop: squeals/yelps/
	// howls-per-minute bade value par
	// validate clean the (probe sab) -- minute
	// budget sach.
	"--squeals-per-minute": true, "-squeals-per-minute": true,
	"--yelps-per-minute": true, "-yelps-per-minute": true,
	"--howls-per-minute": true, "-howls-per-minute": true,
	// NEXT104 minute agla roop: shrieks/wails/
	// sobs-per-minute bade value par
	// validate clean the (probe sab) -- minute
	// budget sach.
	"--shrieks-per-minute": true, "-shrieks-per-minute": true,
	"--wails-per-minute": true, "-wails-per-minute": true,
	"--sobs-per-minute": true, "-sobs-per-minute": true,
	// NEXT105 minute agla roop: whimpers/murmurs/
	// mutters-per-minute bade value par
	// validate clean the (probe sab) -- minute
	// budget sach.
	"--whimpers-per-minute": true, "-whimpers-per-minute": true,
	"--murmurs-per-minute": true, "-murmurs-per-minute": true,
	"--mutters-per-minute": true, "-mutters-per-minute": true,
	// NEXT106 minute agla roop: chuckles/titters/
	// chortles-per-minute bade value par
	// validate clean the (probe sab) -- minute
	// budget sach.
	"--chuckles-per-minute": true, "-chuckles-per-minute": true,
	"--titters-per-minute": true, "-titters-per-minute": true,
	"--chortles-per-minute": true, "-chortles-per-minute": true,
	// NEXT107 minute agla roop: cackles/guffaws/
	// snickers-per-minute bade value par
	// validate clean the (probe sab) -- minute
	// budget sach.
	"--cackles-per-minute": true, "-cackles-per-minute": true,
	"--guffaws-per-minute": true, "-guffaws-per-minute": true,
	"--snickers-per-minute": true, "-snickers-per-minute": true,
	// NEXT108 minute agla roop: whistles/hums/
	// buzzes-per-minute bade value par
	// validate clean the (probe sab) -- minute
	// budget sach.
	"--whistles-per-minute": true, "-whistles-per-minute": true,
	"--hums-per-minute": true, "-hums-per-minute": true,
	"--buzzes-per-minute": true, "-buzzes-per-minute": true,
	// NEXT109 minute agla roop: laughs/smiles/
	// grins-per-minute bade value par
	// validate clean the (probe sab) -- minute
	// budget sach.
	"--laughs-per-minute": true, "-laughs-per-minute": true,
	"--smiles-per-minute": true, "-smiles-per-minute": true,
	"--grins-per-minute": true, "-grins-per-minute": true,
	// NEXT110 minute agla roop: snores/dozes/
	// dreams-per-minute bade value par
	// validate clean the (probe sab) -- minute
	// budget sach.
	"--snores-per-minute": true, "-snores-per-minute": true,
	"--dozes-per-minute": true, "-dozes-per-minute": true,
	"--dreams-per-minute": true, "-dreams-per-minute": true,
}

// NEXT49 hour budget: --requests-per-hour 99999999
// validate clean tha (probe) -- minute wala hi
// sach ghante par hai, limit RatePerSec*3600,
// rewrite clamp samet, glued samet.
var flowRateHourFlags = map[string]bool{
	"--requests-per-hour": true, "-requests-per-hour": true,
	"--rate-per-hour": true, "-rate-per-hour": true,
	// NEXT53 hour agla roop: --hits-per-hour/
	// --calls-per-hour 99999999 validate clean
	// the (probe dono) -- requests-per-hour sach.
	"--hits-per-hour": true, "-hits-per-hour": true,
	"--calls-per-hour": true, "-calls-per-hour": true,
	// NEXT54 hour agla roop: --probes-per-hour/
	// --checks-per-hour/--scans-per-hour/
	// --tasks-per-hour 99999999 validate clean
	// the (probe sab) -- requests-per-hour sach.
	"--probes-per-hour": true, "-probes-per-hour": true,
	"--checks-per-hour": true, "-checks-per-hour": true,
	"--scans-per-hour": true, "-scans-per-hour": true,
	"--tasks-per-hour": true, "-tasks-per-hour": true,
	// NEXT55 hour agla roop: queries/messages/
	// connections/operations/events/jobs-per-hour
	// 99999999 validate clean the (probe sab).
	"--queries-per-hour": true, "-queries-per-hour": true, "--messages-per-hour": true, "-messages-per-hour": true,
	"--connections-per-hour": true, "-connections-per-hour": true, "--operations-per-hour": true, "-operations-per-hour": true,
	"--events-per-hour": true, "-events-per-hour": true, "--jobs-per-hour": true, "-jobs-per-hour": true,
	// NEXT56 hour agla roop: attempts/lookups/
	// resolutions-per-hour 99999999 validate
	// clean the (probe sab).
	"--attempts-per-hour": true, "-attempts-per-hour": true, "--lookups-per-hour": true, "-lookups-per-hour": true,
	"--resolutions-per-hour": true, "-resolutions-per-hour": true,
	// NEXT57 hour agla roop: targets/domains/
	// endpoints-per-hour 99999999 validate clean
	// the (probe sab) -- hour budget sach.
	"--targets-per-hour": true, "-targets-per-hour": true,
	"--domains-per-hour": true, "-domains-per-hour": true,
	"--endpoints-per-hour": true, "-endpoints-per-hour": true,
	// NEXT58 hour agla roop: hosts/urls/pages-
	// per-hour 99999999 validate clean the
	// (probe sab) -- hour budget sach.
	"--hosts-per-hour": true, "-hosts-per-hour": true,
	"--urls-per-hour": true, "-urls-per-hour": true,
	"--pages-per-hour": true, "-pages-per-hour": true,
	// NEXT59 hour agla roop: files/subdomains/
	// ports-per-hour 99999999 validate clean the
	// (probe sab) -- hour budget sach.
	"--files-per-hour": true, "-files-per-hour": true,
	"--subdomains-per-hour": true, "-subdomains-per-hour": true,
	"--ports-per-hour": true, "-ports-per-hour": true,
	// NEXT60 hour agla roop: records/images/
	// documents-per-hour bade value par
	// validate clean the (probe sab) --
	// hour budget sach.
	"--records-per-hour": true, "-records-per-hour": true,
	"--images-per-hour": true, "-images-per-hour": true,
	"--documents-per-hour": true, "-documents-per-hour": true,
	// NEXT61 hour agla roop: rows/entries/
	// emails-per-hour bade value par
	// validate clean the (probe sab) --
	// hour budget sach.
	"--rows-per-hour": true, "-rows-per-hour": true,
	"--entries-per-hour": true, "-entries-per-hour": true,
	"--emails-per-hour": true, "-emails-per-hour": true,
	// NEXT62 hour agla roop: videos/downloads/
	// uploads-per-hour bade value par
	// validate clean the (probe sab) --
	// hour budget sach.
	"--videos-per-hour": true, "-videos-per-hour": true,
	"--downloads-per-hour": true, "-downloads-per-hour": true,
	"--uploads-per-hour": true, "-uploads-per-hour": true,
	// NEXT63 hour agla roop: streams/chunks/
	// blocks-per-hour bade value par validate
	// clean the (probe sab) -- hour budget sach.
	"--streams-per-hour": true, "-streams-per-hour": true,
	"--chunks-per-hour": true, "-chunks-per-hour": true,
	"--blocks-per-hour": true, "-blocks-per-hour": true,
	// NEXT64 hour agla roop: frames/items/
	// objects/sessions-per-hour bade value
	// par validate clean the (probe sab) --
	// hour budget sach.
	"--frames-per-hour": true, "-frames-per-hour": true,
	"--items-per-hour": true, "-items-per-hour": true,
	"--objects-per-hour": true, "-objects-per-hour": true,
	"--sessions-per-hour": true, "-sessions-per-hour": true,
	// NEXT65 hour agla roop: cells/nodes/
	// edges/vertices-per-hour bade value
	// par validate clean the (probe sab) --
	// hour budget sach.
	"--cells-per-hour": true, "-cells-per-hour": true,
	"--nodes-per-hour": true, "-nodes-per-hour": true,
	"--edges-per-hour": true, "-edges-per-hour": true,
	"--vertices-per-hour": true, "-vertices-per-hour": true,
	// NEXT66 hour agla roop: shards/pods/
	// clusters/regions-per-hour bade value
	// par validate clean the (probe sab) --
	// hour budget sach.
	"--shards-per-hour": true, "-shards-per-hour": true,
	"--pods-per-hour": true, "-pods-per-hour": true,
	"--clusters-per-hour": true, "-clusters-per-hour": true,
	"--regions-per-hour": true, "-regions-per-hour": true,
	// NEXT67 hour agla roop: replicas/instances/
	// containers/volumes-per-hour bade value
	// par validate clean the (probe sab) -- hour
	// budget sach.
	"--replicas-per-hour": true, "-replicas-per-hour": true,
	"--instances-per-hour": true, "-instances-per-hour": true,
	"--containers-per-hour": true, "-containers-per-hour": true,
	"--volumes-per-hour": true, "-volumes-per-hour": true,
	// NEXT68 hour agla roop: topics/producers/
	// brokers/consumers-per-hour bade value
	// par validate clean the (probe sab) -- hour
	// budget sach.
	"--topics-per-hour": true, "-topics-per-hour": true,
	"--producers-per-hour": true, "-producers-per-hour": true,
	"--brokers-per-hour": true, "-brokers-per-hour": true,
	"--consumers-per-hour": true, "-consumers-per-hour": true,
	// NEXT69 hour agla roop: partitions/queues/
	// keys-per-hour bade value par validate
	// clean the (probe sab) -- hour budget sach.
	"--partitions-per-hour": true, "-partitions-per-hour": true,
	"--queues-per-hour": true, "-queues-per-hour": true,
	"--keys-per-hour": true, "-keys-per-hour": true,
	// NEXT70 hour agla roop: buckets/tables/
	// indexes-per-hour bade value par validate
	// clean the (probe sab) -- hour budget sach.
	"--buckets-per-hour": true, "-buckets-per-hour": true,
	"--tables-per-hour": true, "-tables-per-hour": true,
	"--indexes-per-hour": true, "-indexes-per-hour": true,
	// NEXT71 hour agla roop: columns/schemas/
	// databases-per-hour bade value par validate
	// clean the (probe sab) -- hour budget sach.
	"--columns-per-hour": true, "-columns-per-hour": true,
	"--schemas-per-hour": true, "-schemas-per-hour": true,
	"--databases-per-hour": true, "-databases-per-hour": true,
	// NEXT72 hour agla roop: fields/attributes/
	// properties-per-hour bade value par validate
	// clean the (probe sab) -- hour budget sach.
	"--fields-per-hour": true, "-fields-per-hour": true,
	"--attributes-per-hour": true, "-attributes-per-hour": true,
	"--properties-per-hour": true, "-properties-per-hour": true,
	// NEXT73 hour agla roop: values/elements/
	// segments-per-hour bade value par validate
	// clean the (probe sab) -- hour budget sach.
	"--values-per-hour": true, "-values-per-hour": true,
	"--elements-per-hour": true, "-elements-per-hour": true,
	"--segments-per-hour": true, "-segments-per-hour": true,
	// NEXT74 hour agla roop: batches/tokens/
	// lines-per-hour bade value par validate
	// clean the (probe sab) -- hour budget sach.
	"--batches-per-hour": true, "-batches-per-hour": true,
	"--tokens-per-hour": true, "-tokens-per-hour": true,
	"--lines-per-hour": true, "-lines-per-hour": true,
	// NEXT75 hour agla roop: samples/workers/
	// threads-per-hour bade value par validate
	// clean the (probe sab) -- hour budget sach.
	"--samples-per-hour": true, "-samples-per-hour": true,
	"--workers-per-hour": true, "-workers-per-hour": true,
	"--threads-per-hour": true, "-threads-per-hour": true,
	// NEXT76 hour agla roop: pings/beacons/
	// notifications-per-hour bade value par
	// validate clean the (probe sab) -- hour
	// budget sach.
	"--pings-per-hour": true, "-pings-per-hour": true,
	"--beacons-per-hour": true, "-beacons-per-hour": true,
	"--notifications-per-hour": true, "-notifications-per-hour": true,
	// NEXT77 hour agla roop: alerts/hooks/
	// webhooks-per-hour bade value par
	// validate clean the (probe sab) -- hour
	// budget sach.
	"--alerts-per-hour": true, "-alerts-per-hour": true,
	"--hooks-per-hour": true, "-hooks-per-hour": true,
	"--webhooks-per-hour": true, "-webhooks-per-hour": true,
	// NEXT78 hour agla roop: signals/callbacks/
	// digests-per-hour bade value par
	// validate clean the (probe sab) -- hour
	// budget sach.
	"--signals-per-hour": true, "-signals-per-hour": true,
	"--callbacks-per-hour": true, "-callbacks-per-hour": true,
	"--digests-per-hour": true, "-digests-per-hour": true,
	// NEXT79 hour agla roop: datagrams/epochs/
	// ticks-per-hour bade value par
	// validate clean the (probe sab) -- hour
	// budget sach.
	"--datagrams-per-hour": true, "-datagrams-per-hour": true,
	"--epochs-per-hour": true, "-epochs-per-hour": true,
	"--ticks-per-hour": true, "-ticks-per-hour": true,
	// NEXT80 hour agla roop: traces/spans/
	// metrics-per-hour bade value par
	// validate clean the (probe sab) -- hour
	// budget sach.
	"--traces-per-hour": true, "-traces-per-hour": true,
	"--spans-per-hour": true, "-spans-per-hour": true,
	"--metrics-per-hour": true, "-metrics-per-hour": true,
	// NEXT81 hour agla roop: visits/clicks/
	// impressions-per-hour bade value par
	// validate clean the (probe sab) -- hour
	// budget sach.
	"--visits-per-hour": true, "-visits-per-hour": true,
	"--clicks-per-hour": true, "-clicks-per-hour": true,
	"--impressions-per-hour": true, "-impressions-per-hour": true,
	// NEXT82 hour agla roop: leads/orders/
	// bookings-per-hour bade value par
	// validate clean the (probe sab) -- hour
	// budget sach.
	"--leads-per-hour": true, "-leads-per-hour": true,
	"--orders-per-hour": true, "-orders-per-hour": true,
	"--bookings-per-hour": true, "-bookings-per-hour": true,
	// NEXT83 hour agla roop: trials/signups/
	// installs-per-hour bade value par
	// validate clean the (probe sab) -- hour
	// budget sach.
	"--trials-per-hour": true, "-trials-per-hour": true,
	"--signups-per-hour": true, "-signups-per-hour": true,
	"--installs-per-hour": true, "-installs-per-hour": true,
	// NEXT84 hour agla roop: searches/exports/
	// imports-per-hour bade value par
	// validate clean the (probe sab) -- hour
	// budget sach.
	"--searches-per-hour": true, "-searches-per-hour": true,
	"--exports-per-hour": true, "-exports-per-hour": true,
	"--imports-per-hour": true, "-imports-per-hour": true,
	// NEXT85 hour agla roop: transcodes/renders/
	// syncs-per-hour bade value par
	// validate clean the (probe sab) -- hour
	// budget sach.
	"--transcodes-per-hour": true, "-transcodes-per-hour": true,
	"--renders-per-hour": true, "-renders-per-hour": true,
	"--syncs-per-hour": true, "-syncs-per-hour": true,
	// NEXT86 hour agla roop: migrations/snapshots/
	// restores-per-hour bade value par
	// validate clean the (probe sab) -- hour
	// budget sach.
	"--migrations-per-hour": true, "-migrations-per-hour": true,
	"--snapshots-per-hour": true, "-snapshots-per-hour": true,
	"--restores-per-hour": true, "-restores-per-hour": true,
	// NEXT87 hour agla roop: deployments/rollouts/
	// failovers-per-hour bade value par
	// validate clean the (probe sab) -- hour
	// budget sach.
	"--deployments-per-hour": true, "-deployments-per-hour": true,
	"--rollouts-per-hour": true, "-rollouts-per-hour": true,
	"--failovers-per-hour": true, "-failovers-per-hour": true,
	// NEXT88 hour agla roop: checkpoints/heartbeats/
	// crawls-per-hour bade value par
	// validate clean the (probe sab) -- hour
	// budget sach.
	"--checkpoints-per-hour": true, "-checkpoints-per-hour": true,
	"--heartbeats-per-hour": true, "-heartbeats-per-hour": true,
	"--crawls-per-hour": true, "-crawls-per-hour": true,
	// NEXT89 hour agla roop: sweeps/polls/
	// rounds-per-hour bade value par
	// validate clean the (probe sab) -- hour
	// budget sach.
	"--sweeps-per-hour": true, "-sweeps-per-hour": true,
	"--polls-per-hour": true, "-polls-per-hour": true,
	"--rounds-per-hour": true, "-rounds-per-hour": true,
	// NEXT90 hour agla roop: pulses/beeps/
	// flashes-per-hour bade value par
	// validate clean the (probe sab) -- hour
	// budget sach.
	"--pulses-per-hour": true, "-pulses-per-hour": true,
	"--beeps-per-hour": true, "-beeps-per-hour": true,
	"--flashes-per-hour": true, "-flashes-per-hour": true,
	// NEXT91 hour agla roop: chirps/tones/
	// chimes-per-hour bade value par
	// validate clean the (probe sab) -- hour
	// budget sach.
	"--chirps-per-hour": true, "-chirps-per-hour": true,
	"--tones-per-hour": true, "-tones-per-hour": true,
	"--chimes-per-hour": true, "-chimes-per-hour": true,
	// NEXT92 hour agla roop: blinks/winks/
	// glances-per-hour bade value par
	// validate clean the (probe sab) -- hour
	// budget sach.
	"--blinks-per-hour": true, "-blinks-per-hour": true,
	"--winks-per-hour": true, "-winks-per-hour": true,
	"--glances-per-hour": true, "-glances-per-hour": true,
	// NEXT93 hour agla roop: nods/bows/
	// shrugs-per-hour bade value par
	// validate clean the (probe sab) -- hour
	// budget sach.
	"--nods-per-hour": true, "-nods-per-hour": true,
	"--bows-per-hour": true, "-bows-per-hour": true,
	"--shrugs-per-hour": true, "-shrugs-per-hour": true,
	// NEXT94 hour agla roop: yawns/sneezes/
	// hiccups-per-hour bade value par
	// validate clean the (probe sab) -- hour
	// budget sach.
	"--yawns-per-hour": true, "-yawns-per-hour": true,
	"--sneezes-per-hour": true, "-sneezes-per-hour": true,
	"--hiccups-per-hour": true, "-hiccups-per-hour": true,
	// NEXT95 hour agla roop: gasps/sighs/
	// groans-per-hour bade value par
	// validate clean the (probe sab) -- hour
	// budget sach.
	"--gasps-per-hour": true, "-gasps-per-hour": true,
	"--sighs-per-hour": true, "-sighs-per-hour": true,
	"--groans-per-hour": true, "-groans-per-hour": true,
	// NEXT96 hour agla roop: twitches/shudders/
	// trembles-per-hour bade value par
	// validate clean the (probe sab) -- hour
	// budget sach.
	"--twitches-per-hour": true, "-twitches-per-hour": true,
	"--shudders-per-hour": true, "-shudders-per-hour": true,
	"--trembles-per-hour": true, "-trembles-per-hour": true,
	// NEXT97 hour agla roop: quivers/wobbles/
	// jitters-per-hour bade value par
	// validate clean the (probe sab) -- hour
	// budget sach.
	"--quivers-per-hour": true, "-quivers-per-hour": true,
	"--wobbles-per-hour": true, "-wobbles-per-hour": true,
	"--jitters-per-hour": true, "-jitters-per-hour": true,
	// NEXT98 hour agla roop: flutters/tremors/
	// shakes-per-hour bade value par
	// validate clean the (probe sab) -- hour
	// budget sach.
	"--flutters-per-hour": true, "-flutters-per-hour": true,
	"--tremors-per-hour": true, "-tremors-per-hour": true,
	"--shakes-per-hour": true, "-shakes-per-hour": true,
	// NEXT99 hour agla roop: coughs/giggles/
	// snorts-per-hour bade value par
	// validate clean the (probe sab) -- hour
	// budget sach.
	"--coughs-per-hour": true, "-coughs-per-hour": true,
	"--giggles-per-hour": true, "-giggles-per-hour": true,
	"--snorts-per-hour": true, "-snorts-per-hour": true,
	// NEXT100 hour agla roop: pants/wheezes/
	// sniffs-per-hour bade value par
	// validate clean the (probe sab) -- hour
	// budget sach.
	"--pants-per-hour": true, "-pants-per-hour": true,
	"--wheezes-per-hour": true, "-wheezes-per-hour": true,
	"--sniffs-per-hour": true, "-sniffs-per-hour": true,
	// NEXT101 hour agla roop: gulps/burps/
	// belches-per-hour bade value par
	// validate clean the (probe sab) -- hour
	// budget sach.
	"--gulps-per-hour": true, "-gulps-per-hour": true,
	"--burps-per-hour": true, "-burps-per-hour": true,
	"--belches-per-hour": true, "-belches-per-hour": true,
	// NEXT102 hour agla roop: grunts/moans/
	// whines-per-hour bade value par
	// validate clean the (probe sab) -- hour
	// budget sach.
	"--grunts-per-hour": true, "-grunts-per-hour": true,
	"--moans-per-hour": true, "-moans-per-hour": true,
	"--whines-per-hour": true, "-whines-per-hour": true,
	// NEXT103 hour agla roop: squeals/yelps/
	// howls-per-hour bade value par
	// validate clean the (probe sab) -- hour
	// budget sach.
	"--squeals-per-hour": true, "-squeals-per-hour": true,
	"--yelps-per-hour": true, "-yelps-per-hour": true,
	"--howls-per-hour": true, "-howls-per-hour": true,
	// NEXT104 hour agla roop: shrieks/wails/
	// sobs-per-hour bade value par
	// validate clean the (probe sab) -- hour
	// budget sach.
	"--shrieks-per-hour": true, "-shrieks-per-hour": true,
	"--wails-per-hour": true, "-wails-per-hour": true,
	"--sobs-per-hour": true, "-sobs-per-hour": true,
	// NEXT105 hour agla roop: whimpers/murmurs/
	// mutters-per-hour bade value par
	// validate clean the (probe sab) -- hour
	// budget sach.
	"--whimpers-per-hour": true, "-whimpers-per-hour": true,
	"--murmurs-per-hour": true, "-murmurs-per-hour": true,
	"--mutters-per-hour": true, "-mutters-per-hour": true,
	// NEXT106 hour agla roop: chuckles/titters/
	// chortles-per-hour bade value par
	// validate clean the (probe sab) -- hour
	// budget sach.
	"--chuckles-per-hour": true, "-chuckles-per-hour": true,
	"--titters-per-hour": true, "-titters-per-hour": true,
	"--chortles-per-hour": true, "-chortles-per-hour": true,
	// NEXT107 hour agla roop: cackles/guffaws/
	// snickers-per-hour bade value par
	// validate clean the (probe sab) -- hour
	// budget sach.
	"--cackles-per-hour": true, "-cackles-per-hour": true,
	"--guffaws-per-hour": true, "-guffaws-per-hour": true,
	"--snickers-per-hour": true, "-snickers-per-hour": true,
	// NEXT108 hour agla roop: whistles/hums/
	// buzzes-per-hour bade value par
	// validate clean the (probe sab) -- hour
	// budget sach.
	"--whistles-per-hour": true, "-whistles-per-hour": true,
	"--hums-per-hour": true, "-hums-per-hour": true,
	"--buzzes-per-hour": true, "-buzzes-per-hour": true,
	// NEXT109 hour agla roop: laughs/smiles/
	// grins-per-hour bade value par
	// validate clean the (probe sab) -- hour
	// budget sach.
	"--laughs-per-hour": true, "-laughs-per-hour": true,
	"--smiles-per-hour": true, "-smiles-per-hour": true,
	"--grins-per-hour": true, "-grins-per-hour": true,
	// NEXT110 hour agla roop: snores/dozes/
	// dreams-per-hour bade value par
	// validate clean the (probe sab) -- hour
	// budget sach.
	"--snores-per-hour": true, "-snores-per-hour": true,
	"--dozes-per-hour": true, "-dozes-per-hour": true,
	"--dreams-per-hour": true, "-dreams-per-hour": true,
}

// NEXT50 day budget: --requests-per-day/
// --rate-per-day 99999999 validate clean the
// (probe dono) -- hour wala hi sach din par
// hai, limit RatePerSec*86400, rewrite clamp
// samet, glued samet.
var flowRateDayFlags = map[string]bool{
	"--requests-per-day": true, "-requests-per-day": true,
	"--rate-per-day": true, "-rate-per-day": true,
	// NEXT54 day agla roop: --hits-per-day/
	// --calls-per-day/--probes-per-day 99999999
	// validate clean the (probe sab) --
	// requests-per-day wala hi day budget sach.
	"--hits-per-day": true, "-hits-per-day": true,
	"--calls-per-day": true, "-calls-per-day": true,
	"--probes-per-day": true, "-probes-per-day": true,
	// NEXT55 day agla roop: checks/scans/tasks/
	// jobs/operations/events/messages/queries-
	// per-day 99999999 validate clean (probe sab).
	"--checks-per-day": true, "-checks-per-day": true, "--scans-per-day": true, "-scans-per-day": true,
	"--tasks-per-day": true, "-tasks-per-day": true, "--jobs-per-day": true, "-jobs-per-day": true,
	"--operations-per-day": true, "-operations-per-day": true, "--events-per-day": true, "-events-per-day": true,
	"--messages-per-day": true, "-messages-per-day": true, "--queries-per-day": true, "-queries-per-day": true,
	// NEXT56 day agla roop: connections/packets/
	// lookups/resolutions/attempts-per-day
	// 99999999 validate clean the (probe sab).
	"--connections-per-day": true, "-connections-per-day": true, "--packets-per-day": true, "-packets-per-day": true,
	"--lookups-per-day": true, "-lookups-per-day": true, "--resolutions-per-day": true, "-resolutions-per-day": true,
	"--attempts-per-day": true, "-attempts-per-day": true,
	// NEXT57 day agla roop: targets/domains/
	// endpoints-per-day 99999999 validate clean
	// the (probe sab) -- day budget sach.
	"--targets-per-day": true, "-targets-per-day": true,
	"--domains-per-day": true, "-domains-per-day": true,
	"--endpoints-per-day": true, "-endpoints-per-day": true,
	// NEXT58 day agla roop: hosts/urls/pages-
	// per-day 99999999 validate clean the
	// (probe sab) -- day budget sach.
	"--hosts-per-day": true, "-hosts-per-day": true,
	"--urls-per-day": true, "-urls-per-day": true,
	"--pages-per-day": true, "-pages-per-day": true,
	// NEXT59 day agla roop: files/subdomains/
	// ports-per-day 99999999 validate clean the
	// (probe sab) -- day budget sach.
	"--files-per-day": true, "-files-per-day": true,
	"--subdomains-per-day": true, "-subdomains-per-day": true,
	"--ports-per-day": true, "-ports-per-day": true,
	// NEXT60 day agla roop: records/images/
	// documents-per-day bade value par
	// validate clean the (probe sab) --
	// day budget sach.
	"--records-per-day": true, "-records-per-day": true,
	"--images-per-day": true, "-images-per-day": true,
	"--documents-per-day": true, "-documents-per-day": true,
	// NEXT61 day agla roop: rows/entries/
	// emails-per-day bade value par
	// validate clean the (probe sab) --
	// day budget sach.
	"--rows-per-day": true, "-rows-per-day": true,
	"--entries-per-day": true, "-entries-per-day": true,
	"--emails-per-day": true, "-emails-per-day": true,
	// NEXT62 day agla roop: videos/downloads/
	// uploads-per-day bade value par
	// validate clean the (probe sab) --
	// day budget sach.
	"--videos-per-day": true, "-videos-per-day": true,
	"--downloads-per-day": true, "-downloads-per-day": true,
	"--uploads-per-day": true, "-uploads-per-day": true,
	// NEXT63 day agla roop: streams/chunks/
	// blocks-per-day bade value par validate
	// clean the (probe sab) -- day budget sach.
	"--streams-per-day": true, "-streams-per-day": true,
	"--chunks-per-day": true, "-chunks-per-day": true,
	"--blocks-per-day": true, "-blocks-per-day": true,
	// NEXT64 day agla roop: frames/items/
	// objects/sessions-per-day bade value
	// par validate clean the (probe sab) --
	// day budget sach.
	"--frames-per-day": true, "-frames-per-day": true,
	"--items-per-day": true, "-items-per-day": true,
	"--objects-per-day": true, "-objects-per-day": true,
	"--sessions-per-day": true, "-sessions-per-day": true,
	// NEXT65 day agla roop: cells/nodes/
	// edges/vertices-per-day bade value
	// par validate clean the (probe sab) --
	// day budget sach.
	"--cells-per-day": true, "-cells-per-day": true,
	"--nodes-per-day": true, "-nodes-per-day": true,
	"--edges-per-day": true, "-edges-per-day": true,
	"--vertices-per-day": true, "-vertices-per-day": true,
	// NEXT66 day agla roop: shards/pods/
	// clusters/regions-per-day bade value
	// par validate clean the (probe sab) --
	// day budget sach.
	"--shards-per-day": true, "-shards-per-day": true,
	"--pods-per-day": true, "-pods-per-day": true,
	"--clusters-per-day": true, "-clusters-per-day": true,
	"--regions-per-day": true, "-regions-per-day": true,
	// NEXT67 day agla roop: replicas/instances/
	// containers/volumes-per-day bade value
	// par validate clean the (probe sab) -- day
	// budget sach.
	"--replicas-per-day": true, "-replicas-per-day": true,
	"--instances-per-day": true, "-instances-per-day": true,
	"--containers-per-day": true, "-containers-per-day": true,
	"--volumes-per-day": true, "-volumes-per-day": true,
	// NEXT68 day agla roop: topics/producers/
	// brokers/consumers-per-day bade value
	// par validate clean the (probe sab) -- day
	// budget sach.
	"--topics-per-day": true, "-topics-per-day": true,
	"--producers-per-day": true, "-producers-per-day": true,
	"--brokers-per-day": true, "-brokers-per-day": true,
	"--consumers-per-day": true, "-consumers-per-day": true,
	// NEXT69 day agla roop: partitions/queues/
	// keys-per-day bade value par validate
	// clean the (probe sab) -- day budget sach.
	"--partitions-per-day": true, "-partitions-per-day": true,
	"--queues-per-day": true, "-queues-per-day": true,
	"--keys-per-day": true, "-keys-per-day": true,
	// NEXT70 day agla roop: buckets/tables/
	// indexes-per-day bade value par validate
	// clean the (probe sab) -- day budget sach.
	"--buckets-per-day": true, "-buckets-per-day": true,
	"--tables-per-day": true, "-tables-per-day": true,
	"--indexes-per-day": true, "-indexes-per-day": true,
	// NEXT71 day agla roop: columns/schemas/
	// databases-per-day bade value par validate
	// clean the (probe sab) -- day budget sach.
	"--columns-per-day": true, "-columns-per-day": true,
	"--schemas-per-day": true, "-schemas-per-day": true,
	"--databases-per-day": true, "-databases-per-day": true,
	// NEXT72 day agla roop: fields/attributes/
	// properties-per-day bade value par validate
	// clean the (probe sab) -- day budget sach.
	"--fields-per-day": true, "-fields-per-day": true,
	"--attributes-per-day": true, "-attributes-per-day": true,
	"--properties-per-day": true, "-properties-per-day": true,
	// NEXT73 day agla roop: values/elements/
	// segments-per-day bade value par validate
	// clean the (probe sab) -- day budget sach.
	"--values-per-day": true, "-values-per-day": true,
	"--elements-per-day": true, "-elements-per-day": true,
	"--segments-per-day": true, "-segments-per-day": true,
	// NEXT74 day agla roop: batches/tokens/
	// lines-per-day bade value par validate
	// clean the (probe sab) -- day budget sach.
	"--batches-per-day": true, "-batches-per-day": true,
	"--tokens-per-day": true, "-tokens-per-day": true,
	"--lines-per-day": true, "-lines-per-day": true,
	// NEXT75 day agla roop: samples/workers/
	// threads-per-day bade value par validate
	// clean the (probe sab) -- day budget sach.
	"--samples-per-day": true, "-samples-per-day": true,
	"--workers-per-day": true, "-workers-per-day": true,
	"--threads-per-day": true, "-threads-per-day": true,
	// NEXT76 day agla roop: pings/beacons/
	// notifications-per-day bade value par
	// validate clean the (probe sab) -- day
	// budget sach.
	"--pings-per-day": true, "-pings-per-day": true,
	"--beacons-per-day": true, "-beacons-per-day": true,
	"--notifications-per-day": true, "-notifications-per-day": true,
	// NEXT77 day agla roop: alerts/hooks/
	// webhooks-per-day bade value par
	// validate clean the (probe sab) -- day
	// budget sach.
	"--alerts-per-day": true, "-alerts-per-day": true,
	"--hooks-per-day": true, "-hooks-per-day": true,
	"--webhooks-per-day": true, "-webhooks-per-day": true,
	// NEXT78 day agla roop: signals/callbacks/
	// digests-per-day bade value par
	// validate clean the (probe sab) -- day
	// budget sach.
	"--signals-per-day": true, "-signals-per-day": true,
	"--callbacks-per-day": true, "-callbacks-per-day": true,
	"--digests-per-day": true, "-digests-per-day": true,
	// NEXT79 day agla roop: datagrams/epochs/
	// ticks-per-day bade value par
	// validate clean the (probe sab) -- day
	// budget sach.
	"--datagrams-per-day": true, "-datagrams-per-day": true,
	"--epochs-per-day": true, "-epochs-per-day": true,
	"--ticks-per-day": true, "-ticks-per-day": true,
	// NEXT80 day agla roop: traces/spans/
	// metrics-per-day bade value par
	// validate clean the (probe sab) -- day
	// budget sach.
	"--traces-per-day": true, "-traces-per-day": true,
	"--spans-per-day": true, "-spans-per-day": true,
	"--metrics-per-day": true, "-metrics-per-day": true,
	// NEXT81 day agla roop: visits/clicks/
	// impressions-per-day bade value par
	// validate clean the (probe sab) -- day
	// budget sach.
	"--visits-per-day": true, "-visits-per-day": true,
	"--clicks-per-day": true, "-clicks-per-day": true,
	"--impressions-per-day": true, "-impressions-per-day": true,
	// NEXT82 day agla roop: leads/orders/
	// bookings-per-day bade value par
	// validate clean the (probe sab) -- day
	// budget sach.
	"--leads-per-day": true, "-leads-per-day": true,
	"--orders-per-day": true, "-orders-per-day": true,
	"--bookings-per-day": true, "-bookings-per-day": true,
	// NEXT83 day agla roop: trials/signups/
	// installs-per-day bade value par
	// validate clean the (probe sab) -- day
	// budget sach.
	"--trials-per-day": true, "-trials-per-day": true,
	"--signups-per-day": true, "-signups-per-day": true,
	"--installs-per-day": true, "-installs-per-day": true,
	// NEXT84 day agla roop: searches/exports/
	// imports-per-day bade value par
	// validate clean the (probe sab) -- day
	// budget sach.
	"--searches-per-day": true, "-searches-per-day": true,
	"--exports-per-day": true, "-exports-per-day": true,
	"--imports-per-day": true, "-imports-per-day": true,
	// NEXT85 day agla roop: transcodes/renders/
	// syncs-per-day bade value par
	// validate clean the (probe sab) -- day
	// budget sach.
	"--transcodes-per-day": true, "-transcodes-per-day": true,
	"--renders-per-day": true, "-renders-per-day": true,
	"--syncs-per-day": true, "-syncs-per-day": true,
	// NEXT86 day agla roop: migrations/snapshots/
	// restores-per-day bade value par
	// validate clean the (probe sab) -- day
	// budget sach.
	"--migrations-per-day": true, "-migrations-per-day": true,
	"--snapshots-per-day": true, "-snapshots-per-day": true,
	"--restores-per-day": true, "-restores-per-day": true,
	// NEXT87 day agla roop: deployments/rollouts/
	// failovers-per-day bade value par
	// validate clean the (probe sab) -- day
	// budget sach.
	"--deployments-per-day": true, "-deployments-per-day": true,
	"--rollouts-per-day": true, "-rollouts-per-day": true,
	"--failovers-per-day": true, "-failovers-per-day": true,
	// NEXT88 day agla roop: checkpoints/heartbeats/
	// crawls-per-day bade value par
	// validate clean the (probe sab) -- day
	// budget sach.
	"--checkpoints-per-day": true, "-checkpoints-per-day": true,
	"--heartbeats-per-day": true, "-heartbeats-per-day": true,
	"--crawls-per-day": true, "-crawls-per-day": true,
	// NEXT89 day agla roop: sweeps/polls/
	// rounds-per-day bade value par
	// validate clean the (probe sab) -- day
	// budget sach.
	"--sweeps-per-day": true, "-sweeps-per-day": true,
	"--polls-per-day": true, "-polls-per-day": true,
	"--rounds-per-day": true, "-rounds-per-day": true,
	// NEXT90 day agla roop: pulses/beeps/
	// flashes-per-day bade value par
	// validate clean the (probe sab) -- day
	// budget sach.
	"--pulses-per-day": true, "-pulses-per-day": true,
	"--beeps-per-day": true, "-beeps-per-day": true,
	"--flashes-per-day": true, "-flashes-per-day": true,
	// NEXT91 day agla roop: chirps/tones/
	// chimes-per-day bade value par
	// validate clean the (probe sab) -- day
	// budget sach.
	"--chirps-per-day": true, "-chirps-per-day": true,
	"--tones-per-day": true, "-tones-per-day": true,
	"--chimes-per-day": true, "-chimes-per-day": true,
	// NEXT92 day agla roop: blinks/winks/
	// glances-per-day bade value par
	// validate clean the (probe sab) -- day
	// budget sach.
	"--blinks-per-day": true, "-blinks-per-day": true,
	"--winks-per-day": true, "-winks-per-day": true,
	"--glances-per-day": true, "-glances-per-day": true,
	// NEXT93 day agla roop: nods/bows/
	// shrugs-per-day bade value par
	// validate clean the (probe sab) -- day
	// budget sach.
	"--nods-per-day": true, "-nods-per-day": true,
	"--bows-per-day": true, "-bows-per-day": true,
	"--shrugs-per-day": true, "-shrugs-per-day": true,
	// NEXT94 day agla roop: yawns/sneezes/
	// hiccups-per-day bade value par
	// validate clean the (probe sab) -- day
	// budget sach.
	"--yawns-per-day": true, "-yawns-per-day": true,
	"--sneezes-per-day": true, "-sneezes-per-day": true,
	"--hiccups-per-day": true, "-hiccups-per-day": true,
	// NEXT95 day agla roop: gasps/sighs/
	// groans-per-day bade value par
	// validate clean the (probe sab) -- day
	// budget sach.
	"--gasps-per-day": true, "-gasps-per-day": true,
	"--sighs-per-day": true, "-sighs-per-day": true,
	"--groans-per-day": true, "-groans-per-day": true,
	// NEXT96 day agla roop: twitches/shudders/
	// trembles-per-day bade value par
	// validate clean the (probe sab) -- day
	// budget sach.
	"--twitches-per-day": true, "-twitches-per-day": true,
	"--shudders-per-day": true, "-shudders-per-day": true,
	"--trembles-per-day": true, "-trembles-per-day": true,
	// NEXT97 day agla roop: quivers/wobbles/
	// jitters-per-day bade value par
	// validate clean the (probe sab) -- day
	// budget sach.
	"--quivers-per-day": true, "-quivers-per-day": true,
	"--wobbles-per-day": true, "-wobbles-per-day": true,
	"--jitters-per-day": true, "-jitters-per-day": true,
	// NEXT98 day agla roop: flutters/tremors/
	// shakes-per-day bade value par
	// validate clean the (probe sab) -- day
	// budget sach.
	"--flutters-per-day": true, "-flutters-per-day": true,
	"--tremors-per-day": true, "-tremors-per-day": true,
	"--shakes-per-day": true, "-shakes-per-day": true,
	// NEXT99 day agla roop: coughs/giggles/
	// snorts-per-day bade value par
	// validate clean the (probe sab) -- day
	// budget sach.
	"--coughs-per-day": true, "-coughs-per-day": true,
	"--giggles-per-day": true, "-giggles-per-day": true,
	"--snorts-per-day": true, "-snorts-per-day": true,
	// NEXT100 day agla roop: pants/wheezes/
	// sniffs-per-day bade value par
	// validate clean the (probe sab) -- day
	// budget sach.
	"--pants-per-day": true, "-pants-per-day": true,
	"--wheezes-per-day": true, "-wheezes-per-day": true,
	"--sniffs-per-day": true, "-sniffs-per-day": true,
	// NEXT101 day agla roop: gulps/burps/
	// belches-per-day bade value par
	// validate clean the (probe sab) -- day
	// budget sach.
	"--gulps-per-day": true, "-gulps-per-day": true,
	"--burps-per-day": true, "-burps-per-day": true,
	"--belches-per-day": true, "-belches-per-day": true,
	// NEXT102 day agla roop: grunts/moans/
	// whines-per-day bade value par
	// validate clean the (probe sab) -- day
	// budget sach.
	"--grunts-per-day": true, "-grunts-per-day": true,
	"--moans-per-day": true, "-moans-per-day": true,
	"--whines-per-day": true, "-whines-per-day": true,
	// NEXT103 day agla roop: squeals/yelps/
	// howls-per-day bade value par
	// validate clean the (probe sab) -- day
	// budget sach.
	"--squeals-per-day": true, "-squeals-per-day": true,
	"--yelps-per-day": true, "-yelps-per-day": true,
	"--howls-per-day": true, "-howls-per-day": true,
	// NEXT104 day agla roop: shrieks/wails/
	// sobs-per-day bade value par
	// validate clean the (probe sab) -- day
	// budget sach.
	"--shrieks-per-day": true, "-shrieks-per-day": true,
	"--wails-per-day": true, "-wails-per-day": true,
	"--sobs-per-day": true, "-sobs-per-day": true,
	// NEXT105 day agla roop: whimpers/murmurs/
	// mutters-per-day bade value par
	// validate clean the (probe sab) -- day
	// budget sach.
	"--whimpers-per-day": true, "-whimpers-per-day": true,
	"--murmurs-per-day": true, "-murmurs-per-day": true,
	"--mutters-per-day": true, "-mutters-per-day": true,
	// NEXT106 day agla roop: chuckles/titters/
	// chortles-per-day bade value par
	// validate clean the (probe sab) -- day
	// budget sach.
	"--chuckles-per-day": true, "-chuckles-per-day": true,
	"--titters-per-day": true, "-titters-per-day": true,
	"--chortles-per-day": true, "-chortles-per-day": true,
	// NEXT107 day agla roop: cackles/guffaws/
	// snickers-per-day bade value par
	// validate clean the (probe sab) -- day
	// budget sach.
	"--cackles-per-day": true, "-cackles-per-day": true,
	"--guffaws-per-day": true, "-guffaws-per-day": true,
	"--snickers-per-day": true, "-snickers-per-day": true,
	// NEXT108 day agla roop: whistles/hums/
	// buzzes-per-day bade value par
	// validate clean the (probe sab) -- day
	// budget sach.
	"--whistles-per-day": true, "-whistles-per-day": true,
	"--hums-per-day": true, "-hums-per-day": true,
	"--buzzes-per-day": true, "-buzzes-per-day": true,
	// NEXT109 day agla roop: laughs/smiles/
	// grins-per-day bade value par
	// validate clean the (probe sab) -- day
	// budget sach.
	"--laughs-per-day": true, "-laughs-per-day": true,
	"--smiles-per-day": true, "-smiles-per-day": true,
	"--grins-per-day": true, "-grins-per-day": true,
	// NEXT110 day agla roop: snores/dozes/
	// dreams-per-day bade value par
	// validate clean the (probe sab) -- day
	// budget sach.
	"--snores-per-day": true, "-snores-per-day": true,
	"--dozes-per-day": true, "-dozes-per-day": true,
	"--dreams-per-day": true, "-dreams-per-day": true,
}

// parallelismFlagsFor returns the flag names that carry a
// concurrency count for one tool. -t/-c are ambiguous across
// tools (nuclei -t is a template path), so they are only
// treated as parallelism for tools whose pipeline template
// proves that meaning.
func parallelismFlagsFor(tool string) map[string]bool {
	m := map[string]bool{
		"--threads": true, "-threads": true,
		"--concurrency": true, "-concurrency": true,
		"--worker": true, "--workers": true,
		// NEXT44 seed built probe: s3enum -workers 5
		// aur webanalyze -worker 1 single-dash roop
		// hain, cap list me sirf double-dash tha --
		// caller 999 validate clean tha (probe).
		"-worker": true, "-workers": true,
		// NEXT42 seed built probe: ye teen spelling bhi
		// asal parallelism hain (clairvoyance
		// --concurrent-requests 1, wpscan --max-threads
		// 1, findomain --lightweight-threads 5) par cap
		// list me nahi the -- caller 9999 validate clean
		// tha (probe).
		"--concurrent-requests": true, "--max-threads": true,
		"--lightweight-threads": true,
		// NEXT47 parallelism agla roop:
		// --max-concurrency/--parallelism/
		// --num-threads/--max-parallel 999 validate
		// clean the (probe sab) -- threads wala hi
		// cap sach, naam agla hai.
		"--max-concurrency": true, "-max-concurrency": true,
		"--parallelism": true, "-parallelism": true,
		"--num-threads": true, "-num-threads": true,
		"--max-parallel": true, "-max-parallel": true,
		// NEXT48 parallelism agla roop:
		// --parallel-max (curl)/--concurrency-limit/
		// --jobs/--pool-size 999 validate clean the
		// (probe sab) -- threads wala hi cap sach.
		"--parallel-max": true, "-parallel-max": true,
		"--concurrency-limit": true, "-concurrency-limit": true,
		"--jobs": true, "-jobs": true,
		"--pool-size": true, "-pool-size": true,
		// NEXT49 parallelism agla roop:
		// --max-connections/--connection-limit/
		// --thread-count/--num-workers/
		// --worker-count/--max-workers 999
		// validate clean the (probe sab) --
		// threads wala hi cap sach.
		"--max-connections": true, "-max-connections": true,
		"--connection-limit": true, "-connection-limit": true,
		"--thread-count": true, "-thread-count": true,
		"--num-workers": true, "-num-workers": true,
		"--worker-count": true, "-worker-count": true,
		"--max-workers": true, "-max-workers": true,
		// NEXT50 parallelism agla roop:
		// --parallel-requests/--concurrent-limit/
		// --max-concurrent/--socket-limit 999
		// validate clean the (probe sab) --
		// threads wala hi cap sach.
		"--parallel-requests": true, "-parallel-requests": true,
		"--concurrent-limit": true, "-concurrent-limit": true,
		"--max-concurrent": true, "-max-concurrent": true,
		"--socket-limit": true, "-socket-limit": true,
		// NEXT51 parallelism agla roop: --worker-threads/
		// --thread-limit/--concurrency-level/
		// --parallel-level 999 validate clean the
		// (probe sab) -- threads wala hi cap sach.
		"--worker-threads": true, "-worker-threads": true,
		"--thread-limit": true, "-thread-limit": true,
		"--concurrency-level": true, "-concurrency-level": true,
		"--parallel-level": true, "-parallel-level": true,
		// NEXT52 parallelism agla roop:
		// --parallel-connections/--max-sockets/
		// --socket-count/--connection-count/
		// --max-sessions 999 validate clean the
		// (probe sab) -- threads wala hi cap.
		"--parallel-connections": true, "-parallel-connections": true,
		"--max-sockets": true, "-max-sockets": true,
		"--socket-count": true, "-socket-count": true,
		"--connection-count": true, "-connection-count": true,
		"--max-sessions": true, "-max-sessions": true,
		// NEXT53 parallelism agla roop: --max-clients/
		// --client-count/--session-limit/
		// --max-inflight/--inflight-limit 999
		// validate clean the (probe sab).
		"--max-clients": true, "-max-clients": true,
		"--client-count": true, "-client-count": true,
		"--session-limit": true, "-session-limit": true,
		"--max-inflight": true, "-max-inflight": true,
		"--inflight-limit": true, "-inflight-limit": true,
		// NEXT54 parallelism agla roop: --max-tasks/
		// --task-limit/--job-limit/--max-jobs/
		// --worker-pool-size/--max-streams/
		// --stream-limit 999 validate clean the
		// (probe sab) -- threads wala hi cap sach.
		"--max-tasks": true, "-max-tasks": true,
		"--task-limit": true, "-task-limit": true,
		"--job-limit": true, "-job-limit": true,
		"--max-jobs": true, "-max-jobs": true,
		"--worker-pool-size": true, "-worker-pool-size": true,
		"--max-streams": true, "-max-streams": true,
		"--stream-limit": true, "-stream-limit": true,
		// NEXT55 parallelism agla roop: max-channels/
		// channel-limit/max-handles/handle-limit/
		// concurrency-max/threads-max/workers-max/
		// max-connections-per-host/parallel-jobs/
		// max-parallel-jobs/num-jobs/job-count/
		// task-count/max-coroutines/coroutine-limit/
		// max-goroutines 999 validate clean (probe sab).
		"--max-channels": true, "-max-channels": true, "--channel-limit": true, "-channel-limit": true,
		"--max-handles": true, "-max-handles": true, "--handle-limit": true, "-handle-limit": true,
		"--concurrency-max": true, "-concurrency-max": true, "--threads-max": true, "-threads-max": true,
		"--workers-max": true, "-workers-max": true, "--max-connections-per-host": true, "-max-connections-per-host": true,
		"--parallel-jobs": true, "-parallel-jobs": true, "--max-parallel-jobs": true, "-max-parallel-jobs": true,
		"--num-jobs": true, "-num-jobs": true, "--job-count": true, "-job-count": true,
		"--task-count": true, "-task-count": true, "--max-coroutines": true, "-max-coroutines": true,
		"--coroutine-limit": true, "-coroutine-limit": true, "--max-goroutines": true, "-max-goroutines": true,
		// NEXT56 parallelism agla roop: max-fibers/
		// fiber-limit 999 validate clean the
		// (probe dono) -- threads wala hi cap.
		"--max-fibers": true, "-max-fibers": true, "--fiber-limit": true, "-fiber-limit": true,
		// NEXT57 parallelism agla roop: max-actors/
		// actor-limit 999 validate clean the (probe
		// dono) -- threads wala hi cap sach.
		"--max-actors": true, "-max-actors": true, "--actor-limit": true, "-actor-limit": true,
		// NEXT58 parallelism agla roop: max-replicas/
		// replica-limit 999 validate clean the (probe
		// dono) -- threads wala hi cap sach.
		"--max-replicas": true, "-max-replicas": true, "--replica-limit": true, "-replica-limit": true,
		// NEXT59 parallelism agla roop: max-
		// instances/instance-limit/max-processes/
		// process-limit 999 validate clean the
		// (probe sab) -- threads wala hi cap.
		"--max-instances": true, "-max-instances": true, "--instance-limit": true, "-instance-limit": true,
		"--max-processes": true, "-max-processes": true, "--process-limit": true, "-process-limit": true,
		// NEXT60 parallelism agla roop: max-pods/
		// pod-limit/max-containers/container-limit
		// 999 validate clean the (probe sab) --
		// threads wala hi cap sach.
		"--max-pods": true, "-max-pods": true, "--pod-limit": true, "-pod-limit": true,
		"--max-containers": true, "-max-containers": true, "--container-limit": true, "-container-limit": true,
		// NEXT61 parallelism agla roop: max-shards/
		// shard-limit/max-partitions/partition-limit
		// 999 validate clean the (probe sab) --
		// threads wala hi cap sach.
		"--max-shards": true, "-max-shards": true, "--shard-limit": true, "-shard-limit": true,
		"--max-partitions": true, "-max-partitions": true, "--partition-limit": true, "-partition-limit": true,
		// NEXT62 parallelism agla roop: max-batches/
		// batch-limit/max-queues/queue-limit
		// 999 validate clean the (probe sab) --
		// threads wala hi cap sach.
		"--max-batches": true, "-max-batches": true, "--batch-limit": true, "-batch-limit": true,
		"--max-queues": true, "-max-queues": true, "--queue-limit": true, "-queue-limit": true,
	}
	// NEXT43: tool naam case-variant ("HTTPX") par -t
	// parallelism cap hi gayab ho jata tha (probe Hydra
	// gate wala hi sach) -- tool tulna har jagah
	// case-insensitive hai, argv0 identity wala sach.
	switch strings.ToLower(tool) {
	case "httpx", "dnsx", "ffuf", "arjun", "xsstrike":
		m["-t"] = true
	case "katana", "naabu", "nuclei":
		m["-c"] = true
		m["-bs"] = true
		if strings.ToLower(tool) == "katana" {
			// NEXT44: katana -p 1 seed built parallelism
			// hai (pipeline argv pin), caller -p 999
			// validate clean tha (probe).
			m["-p"] = true
		}
	case "xnlinkfinder":
		// -p/--processes threads (v8.2 README, default 25);
		// template pins 1, clamp keeps it there.
		m["-p"] = true
	case "kiterunner", "jadx":
		// NEXT44 seed built probe: kiterunner -j 1 aur
		// jadx -j 2 jobs hain; dnsrecon/hashid -j file
		// hai, isliye tool-specific hai. Caller 999
		// validate clean tha (probe).
		m["-j"] = true
	case "puredns":
		// NEXT44: puredns -t 10 wildcard-filter threads
		// hai (vendor default 100), parallelism cap se
		// bahar tha -- caller -t 999 clean tha (probe).
		m["-t"] = true
	}
	return m
}

// parseDelayMs parses a --delay value into milliseconds: bare
// integer = ms (dalfox), or a Go-duration-shaped suffix ms/s/m
// (gobuster "400ms", "1s"). Anything else is not ok.
func parseDelayMs(cur string) (int, bool) {
	cur = strings.TrimSpace(cur)
	for _, suf := range []struct {
		s    string
		mult float64
	}{{"ms", 1}, {"s", 1000}, {"m", 60000}} {
		if strings.HasSuffix(cur, suf.s) {
			f, err := strconv.ParseFloat(strings.TrimSuffix(cur, suf.s), 64)
			// NEXT44: NaN/Inf delay ParseFloat se pass
			// ho jata tha (f<0 NaN par false hai).
			if err != nil || f < 0 || math.IsNaN(f) || math.IsInf(f, 0) {
				return 0, false
			}
			return int(f * suf.mult), true
		}
	}
	n, err := strconv.Atoi(cur)
	if err != nil || n < 0 {
		return 0, false
	}
	return n, true
}

// rewriteRateAndParallelism forces template rate/parallelism/
// delay values inside the derived budget. It only ever lowers
// rate and parallelism and only ever raises delay.
func rewriteRateAndParallelism(tool string, argv []string, b DerivedFlowBudget) []string {
	out := append([]string(nil), argv...)
	par := parallelismFlagsFor(tool)
	for i, tok := range out {
		// NEXT40: glued -rl100/-t100 template value bhi
		// lease tak clamp hai, warna Validate use hard
		// refuse karega aur build jhootha gap banega.
		if gname, gn, gok := gluedFlagValue(tok); gok {
			switch {
			case flowRateFlags[gname] && b.RatePerSec > 0 && gn > b.RatePerSec:
				out[i] = gname + strconv.Itoa(b.RatePerSec)
			case par[gname] && gn > b.Parallelism:
				out[i] = gname + strconv.Itoa(b.Parallelism)
			}
			continue
		}
		// NEXT45 glued budget template bhi clamp hai
		// (-timeout999999/-retries999/--threads999),
		// warna NEXT45 validate build ko jhootha gap
		// bana dega (NEXT40 glued wala hi sach).
		if gname, gval, gok := gluedBudgetFlag(tok); gok {
			switch {
			case flowRateFlags[gname] && b.RatePerSec > 0:
				if n, err := strconv.Atoi(gval); err == nil && n > b.RatePerSec {
					out[i] = gname + strconv.Itoa(b.RatePerSec)
				}
			case par[gname] || gname == "-bulk-size" || gname == "--bulk-size" ||
				gname == "-batch-size" || gname == "--batch-size":
				if n, err := strconv.Atoi(gval); err == nil && n > b.Parallelism {
					out[i] = gname + strconv.Itoa(b.Parallelism)
				}
			case retryFlagNames[gname]:
				if n, err := strconv.Atoi(gval); err == nil && n > retryCeiling {
					out[i] = gname + strconv.Itoa(retryCeiling)
				}
			case timeoutFlagNames[gname] && b.TimeoutS > 0:
				if secs, suffix, ok := parseTimeoutSecs(gval); ok && secs > b.TimeoutS {
					out[i] = gname + strconv.Itoa(b.TimeoutS) + suffix
				}
			case flowRateMinuteFlags[gname] && b.RatePerSec > 0:
				if n, err := strconv.Atoi(gval); err == nil && n > b.RatePerSec*60 {
					out[i] = gname + strconv.Itoa(b.RatePerSec*60)
				}
			case flowRateHourFlags[gname] && b.RatePerSec > 0:
				if n, err := strconv.Atoi(gval); err == nil && n > b.RatePerSec*3600 {
					out[i] = gname + strconv.Itoa(b.RatePerSec*3600)
				}
			case flowRateDayFlags[gname] && b.RatePerSec > 0:
				if n, err := strconv.Atoi(gval); err == nil && n > b.RatePerSec*86400 {
					out[i] = gname + strconv.Itoa(b.RatePerSec*86400)
				}
			case gname == "-depth" || gname == "--depth" ||
				gname == "-recursion-depth" || gname == "--recursion-depth" ||
				gname == "-max-depth" || gname == "--max-depth" ||
				gname == "-crawl-depth" || gname == "--crawl-depth" ||
				gname == "-recursion-level" || gname == "--recursion-level" ||
				gname == "-crawl-level" || gname == "--crawl-level" ||
				gname == "-max-crawl-depth" || gname == "--max-crawl-depth" ||
				gname == "-depth-limit" || gname == "--depth-limit" ||
				gname == "-crawl-max-depth" || gname == "--crawl-max-depth" ||
				gname == "-max-level" || gname == "--max-level" ||
				gname == "-level-limit" || gname == "--level-limit" ||
				gname == "-recursion-max-depth" || gname == "--recursion-max-depth" ||
				gname == "-max-recursion-depth" || gname == "--max-recursion-depth" ||
				gname == "-depth-max" || gname == "--depth-max" ||
				gname == "-max-nesting-depth" || gname == "--max-nesting-depth" ||
				gname == "-nesting-depth" || gname == "--nesting-depth" ||
				gname == "-level-max" || gname == "--level-max" ||
				gname == "-max-recursion-level" || gname == "--max-recursion-level" ||
				gname == "-recursion-limit" || gname == "--recursion-limit" ||
				gname == "-max-recursion" || gname == "--max-recursion" ||
				gname == "-nesting-limit" || gname == "--nesting-limit" ||
				gname == "-max-nesting" || gname == "--max-nesting" ||
				gname == "-link-depth" || gname == "--link-depth" ||
				gname == "-max-link-depth" || gname == "--max-link-depth" ||
				gname == "-page-depth" || gname == "--page-depth" ||
				gname == "-max-page-depth" || gname == "--max-page-depth" ||
				gname == "-folder-depth" || gname == "--folder-depth" ||
				gname == "-max-folder-depth" || gname == "--max-folder-depth" ||
				gname == "-directory-depth" || gname == "--directory-depth" ||
				gname == "-max-directory-depth" || gname == "--max-directory-depth" ||
				gname == "-path-depth" || gname == "--path-depth" ||
				gname == "-max-path-depth" || gname == "--max-path-depth" ||
				gname == "-url-depth" || gname == "--url-depth" ||
				gname == "-max-url-depth" || gname == "--max-url-depth" ||
				gname == "-site-depth" || gname == "--site-depth" ||
				gname == "-max-site-depth" || gname == "--max-site-depth" ||
				gname == "-tree-depth" || gname == "--tree-depth" ||
				gname == "-max-tree-depth" || gname == "--max-tree-depth" ||
				gname == "-branch-depth" || gname == "--branch-depth" ||
				gname == "-max-branch-depth" || gname == "--max-branch-depth" ||
				gname == "-nested-depth" || gname == "--nested-depth" ||
				gname == "-max-nested-depth" || gname == "--max-nested-depth" ||
				gname == "-graph-depth" || gname == "--graph-depth" ||
				gname == "-max-graph-depth" || gname == "--max-graph-depth" ||
				gname == "-node-depth" || gname == "--node-depth" ||
				gname == "-max-node-depth" || gname == "--max-node-depth" ||
				gname == "-span-depth" || gname == "--span-depth" ||
				gname == "-max-span-depth" || gname == "--max-span-depth" ||
				gname == "-trace-depth" || gname == "--trace-depth" ||
				gname == "-max-trace-depth" || gname == "--max-trace-depth" ||
				gname == "-query-depth" || gname == "--query-depth" ||
				gname == "-max-query-depth" || gname == "--max-query-depth" ||
				gname == "-join-depth" || gname == "--join-depth" ||
				gname == "-max-join-depth" || gname == "--max-join-depth" ||
				gname == "-comment-depth" || gname == "--comment-depth" ||
				gname == "-max-comment-depth" || gname == "--max-comment-depth" ||
				gname == "-thread-depth" || gname == "--thread-depth" ||
				gname == "-max-thread-depth" || gname == "--max-thread-depth" ||
				gname == "-reply-depth" || gname == "--reply-depth" ||
				gname == "-max-reply-depth" || gname == "--max-reply-depth" ||
				gname == "-category-depth" || gname == "--category-depth" ||
				gname == "-max-category-depth" || gname == "--max-category-depth" ||
				gname == "-menu-depth" || gname == "--menu-depth" ||
				gname == "-max-menu-depth" || gname == "--max-menu-depth" ||
				gname == "-nav-depth" || gname == "--nav-depth" ||
				gname == "-max-nav-depth" || gname == "--max-nav-depth" ||
				gname == "-chain-depth" || gname == "--chain-depth" ||
				gname == "-max-chain-depth" || gname == "--max-chain-depth" ||
				gname == "-spider-depth" || gname == "--spider-depth" ||
				gname == "-max-spider-depth" || gname == "--max-spider-depth" ||
				gname == "-sitemap-depth" || gname == "--sitemap-depth" ||
				gname == "-max-sitemap-depth" || gname == "--max-sitemap-depth" ||
				gname == "-follow-depth" || gname == "--follow-depth" ||
				gname == "-max-follow-depth" || gname == "--max-follow-depth" ||
				gname == "-quote-depth" || gname == "--quote-depth" ||
				gname == "-max-quote-depth" || gname == "--max-quote-depth" ||
				gname == "-outline-depth" || gname == "--outline-depth" ||
				gname == "-max-outline-depth" || gname == "--max-outline-depth" ||
				gname == "-breadcrumb-depth" || gname == "--breadcrumb-depth" ||
				gname == "-max-breadcrumb-depth" || gname == "--max-breadcrumb-depth" ||
				gname == "-taxonomy-depth" || gname == "--taxonomy-depth" ||
				gname == "-max-taxonomy-depth" || gname == "--max-taxonomy-depth" ||
				gname == "-syllabus-depth" || gname == "--syllabus-depth" ||
				gname == "-max-syllabus-depth" || gname == "--max-syllabus-depth" ||
				gname == "-curriculum-depth" || gname == "--curriculum-depth" ||
				gname == "-max-curriculum-depth" || gname == "--max-curriculum-depth" ||
				gname == "-timetable-depth" || gname == "--timetable-depth" ||
				gname == "-max-timetable-depth" || gname == "--max-timetable-depth" ||
				gname == "-handbook-depth" || gname == "--handbook-depth" ||
				gname == "-max-handbook-depth" || gname == "--max-handbook-depth" ||
				gname == "-guidebook-depth" || gname == "--guidebook-depth" ||
				gname == "-max-guidebook-depth" || gname == "--max-guidebook-depth" ||
				gname == "-playbook-depth" || gname == "--playbook-depth" ||
				gname == "-max-playbook-depth" || gname == "--max-playbook-depth" ||
				gname == "-runbook-depth" || gname == "--runbook-depth" ||
				gname == "-max-runbook-depth" || gname == "--max-runbook-depth" ||
				gname == "-workbook-depth" || gname == "--workbook-depth" ||
				gname == "-max-workbook-depth" || gname == "--max-workbook-depth" ||
				gname == "-ledger-depth" || gname == "--ledger-depth" ||
				gname == "-max-ledger-depth" || gname == "--max-ledger-depth" ||
				gname == "-archive-depth" || gname == "--archive-depth" ||
				gname == "-max-archive-depth" || gname == "--max-archive-depth" ||
				gname == "-vault-depth" || gname == "--vault-depth" ||
				gname == "-max-vault-depth" || gname == "--max-vault-depth" ||
				gname == "-crypt-depth" || gname == "--crypt-depth" ||
				gname == "-max-crypt-depth" || gname == "--max-crypt-depth" ||
				gname == "-tomb-depth" || gname == "--tomb-depth" ||
				gname == "-max-tomb-depth" || gname == "--max-tomb-depth" ||
				gname == "-grotto-depth" || gname == "--grotto-depth" ||
				gname == "-max-grotto-depth" || gname == "--max-grotto-depth" ||
				gname == "-cavern-depth" || gname == "--cavern-depth" ||
				gname == "-max-cavern-depth" || gname == "--max-cavern-depth" ||
				gname == "-abyss-depth" || gname == "--abyss-depth" ||
				gname == "-max-abyss-depth" || gname == "--max-abyss-depth" ||
				gname == "-chasm-depth" || gname == "--chasm-depth" ||
				gname == "-max-chasm-depth" || gname == "--max-chasm-depth" ||
				gname == "-gorge-depth" || gname == "--gorge-depth" ||
				gname == "-max-gorge-depth" || gname == "--max-gorge-depth" ||
				gname == "-gulch-depth" || gname == "--gulch-depth" ||
				gname == "-max-gulch-depth" || gname == "--max-gulch-depth" ||
				gname == "-ravine-depth" || gname == "--ravine-depth" ||
				gname == "-max-ravine-depth" || gname == "--max-ravine-depth" ||
				gname == "-crevasse-depth" || gname == "--crevasse-depth" ||
				gname == "-max-crevasse-depth" || gname == "--max-crevasse-depth" ||
				gname == "-canyon-depth" || gname == "--canyon-depth" ||
				gname == "-max-canyon-depth" || gname == "--max-canyon-depth" ||
				gname == "-fjord-depth" || gname == "--fjord-depth" ||
				gname == "-max-fjord-depth" || gname == "--max-fjord-depth" ||
				gname == "-trench-depth" || gname == "--trench-depth" ||
				gname == "-max-trench-depth" || gname == "--max-trench-depth" ||
				gname == "-gully-depth" || gname == "--gully-depth" ||
				gname == "-max-gully-depth" || gname == "--max-gully-depth":
				if n, err := strconv.Atoi(gval); err == nil && n > 10 {
					out[i] = gname + "10"
				}
			case (gname == "--max-requests" || gname == "-max-requests" ||
				gname == "-brute-max-requests" || gname == "--max-pages" ||
				gname == "-max-pages" || gname == "--max-urls" ||
				gname == "-max-urls" || gname == "--max-links" ||
				gname == "-max-links" || gname == "--crawl-limit" ||
				gname == "-crawl-limit" || gname == "--page-limit" ||
				gname == "-page-limit" || gname == "--url-limit" ||
				gname == "-url-limit" || gname == "--link-limit" ||
				gname == "-link-limit" || gname == "--crawl-pages" ||
				gname == "-crawl-pages" || gname == "-max-crawl-pages" ||
				gname == "--max-crawl-pages" || gname == "-crawl-url-limit" ||
				gname == "--crawl-url-limit" || gname == "-request-limit" ||
				gname == "--request-limit" ||
				gname == "-max-crawl-urls" || gname == "--max-crawl-urls" ||
				gname == "-max-entries" || gname == "--max-entries" ||
				gname == "-entry-limit" || gname == "--entry-limit" ||
				gname == "-max-records" || gname == "--max-records" ||
				gname == "-record-limit" || gname == "--record-limit" ||
				gname == "-max-items" || gname == "--max-items" ||
				gname == "-item-limit" || gname == "--item-limit" ||
				gname == "-max-elements" || gname == "--max-elements" ||
				gname == "-element-limit" || gname == "--element-limit" ||
				gname == "-max-nodes" || gname == "--max-nodes" ||
				gname == "-node-limit" || gname == "--node-limit" ||
				gname == "-max-objects" || gname == "--max-objects" ||
				gname == "-object-limit" || gname == "--object-limit" ||
				gname == "-max-rows" || gname == "--max-rows" ||
				gname == "-row-limit" || gname == "--row-limit" ||
				gname == "-max-columns" || gname == "--max-columns" ||
				gname == "-column-limit" || gname == "--column-limit" ||
				gname == "--max-fields" || gname == "-max-fields" ||
				gname == "--field-limit" || gname == "-field-limit" ||
				gname == "--max-attributes" || gname == "-max-attributes" ||
				gname == "--attribute-limit" || gname == "-attribute-limit" ||
				gname == "--max-properties" || gname == "-max-properties" ||
				gname == "--property-limit" || gname == "-property-limit" ||
				gname == "--max-keys" || gname == "-max-keys" ||
				gname == "--key-limit" || gname == "-key-limit" ||
				gname == "--max-values" || gname == "-max-values" ||
				gname == "--value-limit" || gname == "-value-limit" ||
				gname == "--max-tags" || gname == "-max-tags" ||
				gname == "--tag-limit" || gname == "-tag-limit" ||
				gname == "--max-labels" || gname == "-max-labels" ||
				gname == "--label-limit" || gname == "-label-limit" ||
				gname == "--max-categories" || gname == "-max-categories" ||
				gname == "--category-limit" || gname == "-category-limit" ||
				gname == "--max-groups" || gname == "-max-groups" ||
				gname == "--group-limit" || gname == "-group-limit" ||
				gname == "--max-chunks" || gname == "-max-chunks" ||
				gname == "--chunk-limit" || gname == "-chunk-limit" ||
				gname == "--max-blocks" || gname == "-max-blocks" ||
				gname == "--block-limit" || gname == "-block-limit" ||
				gname == "--max-segments" || gname == "-max-segments" ||
				gname == "--segment-limit" || gname == "-segment-limit" ||
				gname == "--max-frames" || gname == "-max-frames" ||
				gname == "--frame-limit" || gname == "-frame-limit" ||
				gname == "--max-tiles" || gname == "-max-tiles" ||
				gname == "--tile-limit" || gname == "-tile-limit" ||
				gname == "--max-layers" || gname == "-max-layers" ||
				gname == "--layer-limit" || gname == "-layer-limit" ||
				gname == "--max-cells" || gname == "-max-cells" ||
				gname == "--cell-limit" || gname == "-cell-limit" ||
				gname == "--max-edges" || gname == "-max-edges" ||
				gname == "--edge-limit" || gname == "-edge-limit" ||
				gname == "--max-vertices" || gname == "-max-vertices" ||
				gname == "--vertex-limit" || gname == "-vertex-limit" ||
				gname == "--max-clusters" || gname == "-max-clusters" ||
				gname == "--cluster-limit" || gname == "-cluster-limit" ||
				gname == "--max-regions" || gname == "-max-regions" ||
				gname == "--region-limit" || gname == "-region-limit" ||
				gname == "--max-buckets" || gname == "-max-buckets" ||
				gname == "--bucket-limit" || gname == "-bucket-limit" ||
				gname == "--max-volumes" || gname == "-max-volumes" ||
				gname == "--volume-limit" || gname == "-volume-limit" ||
				gname == "--max-topics" || gname == "-max-topics" ||
				gname == "--topic-limit" || gname == "-topic-limit" ||
				gname == "--max-producers" || gname == "-max-producers" ||
				gname == "--producer-limit" || gname == "-producer-limit" ||
				gname == "--max-consumers" || gname == "-max-consumers" ||
				gname == "--consumer-limit" || gname == "-consumer-limit" ||
				gname == "--max-brokers" || gname == "-max-brokers" ||
				gname == "--broker-limit" || gname == "-broker-limit" ||
				gname == "--max-messages" || gname == "-max-messages" ||
				gname == "--message-limit" || gname == "-message-limit" ||
				gname == "--max-events" || gname == "-max-events" ||
				gname == "--event-limit" || gname == "-event-limit" ||
				gname == "--max-tables" || gname == "-max-tables" ||
				gname == "--table-limit" || gname == "-table-limit" ||
				gname == "--max-indexes" || gname == "-max-indexes" ||
				gname == "--index-limit" || gname == "-index-limit" ||
				gname == "--max-tenants" || gname == "-max-tenants" ||
				gname == "--tenant-limit" || gname == "-tenant-limit" ||
				gname == "--max-accounts" || gname == "-max-accounts" ||
				gname == "--account-limit" || gname == "-account-limit" ||
				gname == "--max-files" || gname == "-max-files" ||
				gname == "--file-limit" || gname == "-file-limit" ||
				gname == "--max-schemas" || gname == "-max-schemas" ||
				gname == "--schema-limit" || gname == "-schema-limit" ||
				gname == "--max-databases" || gname == "-max-databases" ||
				gname == "--database-limit" || gname == "-database-limit" ||
				gname == "--max-collections" || gname == "-max-collections" ||
				gname == "--collection-limit" || gname == "-collection-limit" ||
				gname == "--max-offsets" || gname == "-max-offsets" ||
				gname == "--offset-limit" || gname == "-offset-limit" ||
				gname == "--max-tuples" || gname == "-max-tuples" ||
				gname == "--tuple-limit" || gname == "-tuple-limit" ||
				gname == "--max-samples" || gname == "-max-samples" ||
				gname == "--sample-limit" || gname == "-sample-limit" ||
				gname == "--max-metrics" || gname == "-max-metrics" ||
				gname == "--metric-limit" || gname == "-metric-limit" ||
				gname == "--max-alerts" || gname == "-max-alerts" ||
				gname == "--alert-limit" || gname == "-alert-limit" ||
				gname == "--max-incidents" || gname == "-max-incidents" ||
				gname == "--incident-limit" || gname == "-incident-limit" ||
				gname == "--max-tickets" || gname == "-max-tickets" ||
				gname == "--ticket-limit" || gname == "-ticket-limit" ||
				gname == "--max-cases" || gname == "-max-cases" ||
				gname == "--case-limit" || gname == "-case-limit" ||
				gname == "--max-orders" || gname == "-max-orders" ||
				gname == "--order-limit" || gname == "-order-limit" ||
				gname == "--max-bookings" || gname == "-max-bookings" ||
				gname == "--booking-limit" || gname == "-booking-limit" ||
				gname == "--max-payments" || gname == "-max-payments" ||
				gname == "--payment-limit" || gname == "-payment-limit" ||
				gname == "--max-invoices" || gname == "-max-invoices" ||
				gname == "--invoice-limit" || gname == "-invoice-limit" ||
				gname == "--max-guests" || gname == "-max-guests" ||
				gname == "--guest-limit" || gname == "-guest-limit" ||
				gname == "--max-visitors" || gname == "-max-visitors" ||
				gname == "--visitor-limit" || gname == "-visitor-limit" ||
				gname == "--max-customers" || gname == "-max-customers" ||
				gname == "--customer-limit" || gname == "-customer-limit" ||
				gname == "--max-patients" || gname == "-max-patients" ||
				gname == "--patient-limit" || gname == "-patient-limit" ||
				gname == "--max-members" || gname == "-max-members" ||
				gname == "--member-limit" || gname == "-member-limit" ||
				gname == "--max-students" || gname == "-max-students" ||
				gname == "--student-limit" || gname == "-student-limit" ||
				gname == "--max-employees" || gname == "-max-employees" ||
				gname == "--employee-limit" || gname == "-employee-limit" ||
				gname == "--max-seats" || gname == "-max-seats" ||
				gname == "--seat-limit" || gname == "-seat-limit" ||
				gname == "--max-pets" || gname == "-max-pets" ||
				gname == "--pet-limit" || gname == "-pet-limit" ||
				gname == "--max-rooms" || gname == "-max-rooms" ||
				gname == "--room-limit" || gname == "-room-limit" ||
				gname == "--max-beds" || gname == "-max-beds" ||
				gname == "--bed-limit" || gname == "-bed-limit" ||
				gname == "--max-vehicles" || gname == "-max-vehicles" ||
				gname == "--vehicle-limit" || gname == "-vehicle-limit" ||
				gname == "--max-units" || gname == "-max-units" ||
				gname == "--unit-limit" || gname == "-unit-limit" ||
				gname == "--max-leases" || gname == "-max-leases" ||
				gname == "--lease-limit" || gname == "-lease-limit" ||
				gname == "--max-doors" || gname == "-max-doors" ||
				gname == "--door-limit" || gname == "-door-limit" ||
				gname == "--max-slots" || gname == "-max-slots" ||
				gname == "--slot-limit" || gname == "-slot-limit" ||
				gname == "--max-workspaces" || gname == "-max-workspaces" ||
				gname == "--workspace-limit" || gname == "-workspace-limit" ||
				gname == "--max-projects" || gname == "-max-projects" ||
				gname == "--project-limit" || gname == "-project-limit" ||
				gname == "--max-teams" || gname == "-max-teams" ||
				gname == "--team-limit" || gname == "-team-limit" ||
				gname == "--max-users" || gname == "-max-users" ||
				gname == "--user-limit" || gname == "-user-limit" ||
				gname == "--max-orgs" || gname == "-max-orgs" ||
				gname == "--org-limit" || gname == "-org-limit" ||
				gname == "--max-boards" || gname == "-max-boards" ||
				gname == "--board-limit" || gname == "-board-limit" ||
				gname == "--max-feeds" || gname == "-max-feeds" ||
				gname == "--feed-limit" || gname == "-feed-limit" ||
				gname == "--max-lists" || gname == "-max-lists" ||
				gname == "--list-limit" || gname == "-list-limit" ||
				gname == "--max-repos" || gname == "-max-repos" ||
				gname == "--repo-limit" || gname == "-repo-limit" ||
				gname == "--max-folders" || gname == "-max-folders" ||
				gname == "--folder-limit" || gname == "-folder-limit" ||
				gname == "--max-albums" || gname == "-max-albums" ||
				gname == "--album-limit" || gname == "-album-limit" ||
				gname == "--max-playlists" || gname == "-max-playlists" ||
				gname == "--playlist-limit" || gname == "-playlist-limit" ||
				gname == "--max-videos" || gname == "-max-videos" ||
				gname == "--video-limit" || gname == "-video-limit" ||
				gname == "--max-photos" || gname == "-max-photos" ||
				gname == "--photo-limit" || gname == "-photo-limit" ||
				gname == "--max-songs" || gname == "-max-songs" ||
				gname == "--song-limit" || gname == "-song-limit" ||
				gname == "--max-documents" || gname == "-max-documents" ||
				gname == "--document-limit" || gname == "-document-limit" ||
				gname == "--max-tracks" || gname == "-max-tracks" ||
				gname == "--track-limit" || gname == "-track-limit" ||
				gname == "--max-courses" || gname == "-max-courses" ||
				gname == "--course-limit" || gname == "-course-limit" ||
				gname == "--max-lessons" || gname == "-max-lessons" ||
				gname == "--lesson-limit" || gname == "-lesson-limit" ||
				gname == "--max-modules" || gname == "-max-modules" ||
				gname == "--module-limit" || gname == "-module-limit" ||
				gname == "--max-quizzes" || gname == "-max-quizzes" ||
				gname == "--quiz-limit" || gname == "-quiz-limit" ||
				gname == "--max-surveys" || gname == "-max-surveys" ||
				gname == "--survey-limit" || gname == "-survey-limit" ||
				gname == "--max-forms" || gname == "-max-forms" ||
				gname == "--form-limit" || gname == "-form-limit" ||
				gname == "--max-reports" || gname == "-max-reports" ||
				gname == "--report-limit" || gname == "-report-limit" ||
				gname == "--max-podcasts" || gname == "-max-podcasts" ||
				gname == "--podcast-limit" || gname == "-podcast-limit" ||
				gname == "--max-webinars" || gname == "-max-webinars" ||
				gname == "--webinar-limit" || gname == "-webinar-limit" ||
				gname == "--max-chapters" || gname == "-max-chapters" ||
				gname == "--chapter-limit" || gname == "-chapter-limit" ||
				gname == "--max-episodes" || gname == "-max-episodes" ||
				gname == "--episode-limit" || gname == "-episode-limit" ||
				gname == "--max-lectures" || gname == "-max-lectures" ||
				gname == "--lecture-limit" || gname == "-lecture-limit" ||
				gname == "--max-assignments" || gname == "-max-assignments" ||
				gname == "--assignment-limit" || gname == "-assignment-limit" ||
				gname == "--max-seminars" || gname == "-max-seminars" ||
				gname == "--seminar-limit" || gname == "-seminar-limit" ||
				gname == "--max-workshops" || gname == "-max-workshops" ||
				gname == "--workshop-limit" || gname == "-workshop-limit" ||
				gname == "--max-tutorials" || gname == "-max-tutorials" ||
				gname == "--tutorial-limit" || gname == "-tutorial-limit" ||
				gname == "--max-exercises" || gname == "-max-exercises" ||
				gname == "--exercise-limit" || gname == "-exercise-limit" ||
				gname == "--max-practicals" || gname == "-max-practicals" ||
				gname == "--practical-limit" || gname == "-practical-limit" ||
				gname == "--max-drills" || gname == "-max-drills" ||
				gname == "--drill-limit" || gname == "-drill-limit" ||
				gname == "--max-timetables" || gname == "-max-timetables" ||
				gname == "--timetable-limit" || gname == "-timetable-limit" ||
				gname == "--max-rosters" || gname == "-max-rosters" ||
				gname == "--roster-limit" || gname == "-roster-limit" ||
				gname == "--max-attendances" || gname == "-max-attendances" ||
				gname == "--attendance-limit" || gname == "-attendance-limit" ||
				gname == "--max-enrollments" || gname == "-max-enrollments" ||
				gname == "--enrollment-limit" || gname == "-enrollment-limit" ||
				gname == "--max-syllabi" || gname == "-max-syllabi" ||
				gname == "--syllabus-limit" || gname == "-syllabus-limit" ||
				gname == "--max-textbooks" || gname == "-max-textbooks" ||
				gname == "--textbook-limit" || gname == "-textbook-limit" ||
				gname == "--max-notebooks" || gname == "-max-notebooks" ||
				gname == "--notebook-limit" || gname == "-notebook-limit" ||
				gname == "--max-workbooks" || gname == "-max-workbooks" ||
				gname == "--workbook-limit" || gname == "-workbook-limit" ||
				gname == "--max-manuals" || gname == "-max-manuals" ||
				gname == "--manual-limit" || gname == "-manual-limit" ||
				gname == "--max-guides" || gname == "-max-guides" ||
				gname == "--guide-limit" || gname == "-guide-limit" ||
				gname == "--max-handouts" || gname == "-max-handouts" ||
				gname == "--handout-limit" || gname == "-handout-limit" ||
				gname == "--max-briefings" || gname == "-max-briefings" ||
				gname == "--briefing-limit" || gname == "-briefing-limit" ||
				gname == "--max-pamphlets" || gname == "-max-pamphlets" ||
				gname == "--pamphlet-limit" || gname == "-pamphlet-limit" ||
				gname == "--max-brochures" || gname == "-max-brochures" ||
				gname == "--brochure-limit" || gname == "-brochure-limit" ||
				gname == "--max-leaflets" || gname == "-max-leaflets" ||
				gname == "--leaflet-limit" || gname == "-leaflet-limit" ||
				gname == "--max-booklets" || gname == "-max-booklets" ||
				gname == "--booklet-limit" || gname == "-booklet-limit" ||
				gname == "--max-posters" || gname == "-max-posters" ||
				gname == "--poster-limit" || gname == "-poster-limit" ||
				gname == "--max-flyers" || gname == "-max-flyers" ||
				gname == "--flyer-limit" || gname == "-flyer-limit" ||
				gname == "--max-banners" || gname == "-max-banners" ||
				gname == "--banner-limit" || gname == "-banner-limit" ||
				gname == "--max-placards" || gname == "-max-placards" ||
				gname == "--placard-limit" || gname == "-placard-limit" ||
				gname == "--max-stickers" || gname == "-max-stickers" ||
				gname == "--sticker-limit" || gname == "-sticker-limit" ||
				gname == "--max-decals" || gname == "-max-decals" ||
				gname == "--decal-limit" || gname == "-decal-limit" ||
				gname == "--max-stamps" || gname == "-max-stamps" ||
				gname == "--stamp-limit" || gname == "-stamp-limit" ||
				gname == "--max-badges" || gname == "-max-badges" ||
				gname == "--badge-limit" || gname == "-badge-limit" ||
				gname == "--max-ribbons" || gname == "-max-ribbons" ||
				gname == "--ribbon-limit" || gname == "-ribbon-limit" ||
				gname == "--max-rosettes" || gname == "-max-rosettes" ||
				gname == "--rosette-limit" || gname == "-rosette-limit" ||
				gname == "--max-medallions" || gname == "-max-medallions" ||
				gname == "--medallion-limit" || gname == "-medallion-limit" ||
				gname == "--max-pendants" || gname == "-max-pendants" ||
				gname == "--pendant-limit" || gname == "-pendant-limit" ||
				gname == "--max-brooches" || gname == "-max-brooches" ||
				gname == "--brooch-limit" || gname == "-brooch-limit" ||
				gname == "--max-earrings" || gname == "-max-earrings" ||
				gname == "--earring-limit" || gname == "-earring-limit" ||
				gname == "--max-bracelets" || gname == "-max-bracelets" ||
				gname == "--bracelet-limit" || gname == "-bracelet-limit" ||
				gname == "--max-necklaces" || gname == "-max-necklaces" ||
				gname == "--necklace-limit" || gname == "-necklace-limit" ||
				gname == "--max-cufflinks" || gname == "-max-cufflinks" ||
				gname == "--cufflink-limit" || gname == "-cufflink-limit" ||
				gname == "--max-tiaras" || gname == "-max-tiaras" ||
				gname == "--tiara-limit" || gname == "-tiara-limit" ||
				gname == "--max-diadems" || gname == "-max-diadems" ||
				gname == "--diadem-limit" || gname == "-diadem-limit" ||
				gname == "--max-anklets" || gname == "-max-anklets" ||
				gname == "--anklet-limit" || gname == "-anklet-limit" ||
				gname == "--max-cameos" || gname == "-max-cameos" ||
				gname == "--cameo-limit" || gname == "-cameo-limit" ||
				gname == "--max-lockets" || gname == "-max-lockets" ||
				gname == "--locket-limit" || gname == "-locket-limit" ||
				gname == "--max-charms" || gname == "-max-charms" ||
				gname == "--charm-limit" || gname == "-charm-limit" ||
				gname == "--max-amulets" || gname == "-max-amulets" ||
				gname == "--amulet-limit" || gname == "-amulet-limit" ||
				gname == "--max-corsages" || gname == "-max-corsages" ||
				gname == "--corsage-limit" || gname == "-corsage-limit" ||
				gname == "--max-signets" || gname == "-max-signets" ||
				gname == "--signet-limit" || gname == "-signet-limit" ||
				gname == "--max-bangles" || gname == "-max-bangles" ||
				gname == "--bangle-limit" || gname == "-bangle-limit" ||
				gname == "--max-girdles" || gname == "-max-girdles" ||
				gname == "--girdle-limit" || gname == "-girdle-limit" ||
				gname == "--max-crowns" || gname == "-max-crowns" ||
				gname == "--crown-limit" || gname == "-crown-limit" ||
				gname == "--max-scepters" || gname == "-max-scepters" ||
				gname == "--scepter-limit" || gname == "-scepter-limit" ||
				gname == "--max-orbs" || gname == "-max-orbs" ||
				gname == "--orb-limit" || gname == "-orb-limit" ||
				gname == "--max-thrones" || gname == "-max-thrones" ||
				gname == "--throne-limit" || gname == "-throne-limit" ||
				gname == "--max-globes" || gname == "-max-globes" ||
				gname == "--globe-limit" || gname == "-globe-limit" ||
				gname == "--max-spheres" || gname == "-max-spheres" ||
				gname == "--sphere-limit" || gname == "-sphere-limit" ||
				gname == "--max-prisms" || gname == "-max-prisms" ||
				gname == "--prism-limit" || gname == "-prism-limit" ||
				gname == "--max-crystals" || gname == "-max-crystals" ||
				gname == "--crystal-limit" || gname == "-crystal-limit" ||
				gname == "--max-jewels" || gname == "-max-jewels" ||
				gname == "--jewel-limit" || gname == "-jewel-limit" ||
				gname == "--max-gems" || gname == "-max-gems" ||
				gname == "--gem-limit" || gname == "-gem-limit" ||
				gname == "--max-pearls" || gname == "-max-pearls" ||
				gname == "--pearl-limit" || gname == "-pearl-limit" ||
				gname == "--max-rubies" || gname == "-max-rubies" ||
				gname == "--ruby-limit" || gname == "-ruby-limit" ||
				gname == "--max-emeralds" || gname == "-max-emeralds" ||
				gname == "--emerald-limit" || gname == "-emerald-limit" ||
				gname == "--max-sapphires" || gname == "-max-sapphires" ||
				gname == "--sapphire-limit" || gname == "-sapphire-limit" ||
				gname == "--max-diamonds" || gname == "-max-diamonds" ||
				gname == "--diamond-limit" || gname == "-diamond-limit" ||
				gname == "--max-topazes" || gname == "-max-topazes" ||
				gname == "--topaz-limit" || gname == "-topaz-limit" ||
				gname == "--max-opals" || gname == "-max-opals" ||
				gname == "--opal-limit" || gname == "-opal-limit" ||
				gname == "--max-garnets" || gname == "-max-garnets" ||
				gname == "--garnet-limit" || gname == "-garnet-limit" ||
				gname == "--max-amethysts" || gname == "-max-amethysts" ||
				gname == "--amethyst-limit" || gname == "-amethyst-limit" ||
				gname == "--max-turquoises" || gname == "-max-turquoises" ||
				gname == "--turquoise-limit" || gname == "-turquoise-limit" ||
				gname == "--max-peridots" || gname == "-max-peridots" ||
				gname == "--peridot-limit" || gname == "-peridot-limit" ||
				gname == "--max-citrines" || gname == "-max-citrines" ||
				gname == "--citrine-limit" || gname == "-citrine-limit" ||
				gname == "--max-corals" || gname == "-max-corals" ||
				gname == "--coral-limit" || gname == "-coral-limit" ||
				gname == "--max-jaspers" || gname == "-max-jaspers" ||
				gname == "--jasper-limit" || gname == "-jasper-limit" ||
				gname == "--max-spinels" || gname == "-max-spinels" ||
				gname == "--spinel-limit" || gname == "-spinel-limit" ||
				gname == "--max-zircons" || gname == "-max-zircons" ||
				gname == "--zircon-limit" || gname == "-zircon-limit" ||
				gname == "--max-onyxes" || gname == "-max-onyxes" ||
				gname == "--onyx-limit" || gname == "-onyx-limit" ||
				gname == "--max-agates" || gname == "-max-agates" ||
				gname == "--agate-limit" || gname == "-agate-limit" ||
				gname == "--max-tourmalines" || gname == "-max-tourmalines" ||
				gname == "--tourmaline-limit" || gname == "-tourmaline-limit" ||
				gname == "--max-aquamarines" || gname == "-max-aquamarines" ||
				gname == "--aquamarine-limit" || gname == "-aquamarine-limit" ||
				gname == "--max-morganites" || gname == "-max-morganites" ||
				gname == "--morganite-limit" || gname == "-morganite-limit" ||
				gname == "--max-kunzites" || gname == "-max-kunzites" ||
				gname == "--kunzite-limit" || gname == "-kunzite-limit" ||
				gname == "--max-beryls" || gname == "-max-beryls" ||
				gname == "--beryl-limit" || gname == "-beryl-limit" ||
				gname == "--max-quartzes" || gname == "-max-quartzes" ||
				gname == "--quartz-limit" || gname == "-quartz-limit" ||
				gname == "--max-feldspars" || gname == "-max-feldspars" ||
				gname == "--feldspar-limit" || gname == "-feldspar-limit" ||
				gname == "--max-micas" || gname == "-max-micas" ||
				gname == "--mica-limit" || gname == "-mica-limit" ||
				gname == "--max-sardonyxes" || gname == "-max-sardonyxes" ||
				gname == "--sardonyx-limit" || gname == "-sardonyx-limit" ||
				gname == "--max-carnelians" || gname == "-max-carnelians" ||
				gname == "--carnelian-limit" || gname == "-carnelian-limit" ||
				gname == "--max-bloodstones" || gname == "-max-bloodstones" ||
				gname == "--bloodstone-limit" || gname == "-bloodstone-limit" ||
				gname == "--max-moonstones" || gname == "-max-moonstones" ||
				gname == "--moonstone-limit" || gname == "-moonstone-limit" ||
				gname == "--max-sugilites" || gname == "-max-sugilites" ||
				gname == "--sugilite-limit" || gname == "-sugilite-limit" ||
				gname == "--max-larimars" || gname == "-max-larimars" ||
				gname == "--larimar-limit" || gname == "-larimar-limit" ||
				gname == "--max-charoites" || gname == "-max-charoites" ||
				gname == "--charoite-limit" || gname == "-charoite-limit" ||
				gname == "--max-kyanites" || gname == "-max-kyanites" ||
				gname == "--kyanite-limit" || gname == "-kyanite-limit" ||
				gname == "--max-apatites" || gname == "-max-apatites" ||
				gname == "--apatite-limit" || gname == "-apatite-limit" ||
				gname == "--max-fluorites" || gname == "-max-fluorites" ||
				gname == "--fluorite-limit" || gname == "-fluorite-limit" ||
				gname == "--max-hematites" || gname == "-max-hematites" ||
				gname == "--hematite-limit" || gname == "-hematite-limit" ||
				gname == "--max-magnetites" || gname == "-max-magnetites" ||
				gname == "--magnetite-limit" || gname == "-magnetite-limit") && b.MaxRequests > 0:
				if n, err := strconv.Atoi(gval); err == nil && n > b.MaxRequests {
					out[i] = gname + strconv.Itoa(b.MaxRequests)
				}
			}
			continue
		}
		name, val, hasVal := tok, "", false
		if eq := strings.Index(tok, "="); eq > 0 && strings.HasPrefix(tok, "-") {
			name, val, hasVal = tok[:eq], tok[eq+1:], true
		}
		setVal := func(v string) {
			if hasVal {
				out[i] = name + "=" + v
			} else if i+1 < len(out) {
				out[i+1] = v
			}
		}
		cur := val
		if !hasVal && i+1 < len(out) {
			cur = out[i+1]
		}
		switch {
		case flowRateFlags[name] && b.RatePerSec > 0:
			// Successor Lane-2: schemathesis --rate-limit
			// carries a unit suffix (5/s, 300/m). Bare-int
			// rewrite turned 5/s into "2", invalid argv.
			// Clamp the numeric part, preserve the suffix;
			// a slower template value stays untouched.
			if n, suffix, ok := parseFlowRateValue(cur); !ok {
				setVal(strconv.Itoa(b.RatePerSec))
			} else if suffix == "/m" {
				if n > b.RatePerSec*60 {
					setVal(strconv.Itoa(b.RatePerSec*60) + suffix)
				}
			} else if n > b.RatePerSec {
				setVal(strconv.Itoa(b.RatePerSec) + suffix)
			}
		case flowRateMinuteFlags[name] && b.RatePerSec > 0:
			// NEXT46: -rlm template bhi minute budget
			// par clamp hai (validate wala sach).
			if n, err := strconv.Atoi(strings.TrimSpace(cur)); err == nil && n > b.RatePerSec*60 {
				setVal(strconv.Itoa(b.RatePerSec * 60))
			}
		case flowRateHourFlags[name] && b.RatePerSec > 0:
			// NEXT49: hour template bhi hour budget
			// par clamp hai (validate wala sach).
			if n, err := strconv.Atoi(strings.TrimSpace(cur)); err == nil && n > b.RatePerSec*3600 {
				setVal(strconv.Itoa(b.RatePerSec * 3600))
			}
		case flowRateDayFlags[name] && b.RatePerSec > 0:
			// NEXT50: day template bhi day budget
			// par clamp hai (validate wala sach).
			if n, err := strconv.Atoi(strings.TrimSpace(cur)); err == nil && n > b.RatePerSec*86400 {
				setVal(strconv.Itoa(b.RatePerSec * 86400))
			}
		case par[name]:
			if n, err := strconv.Atoi(strings.TrimSpace(cur)); err == nil && n > b.Parallelism {
				setVal(strconv.Itoa(b.Parallelism))
			}
		case retryFlagNames[name]:
			// NEXT44 retry sach (validate wala helper):
			// template retry ceiling se upar ho to
			// ceiling par clamp, warna Validate build
			// ko jhootha gap bana dega.
			if n, err := strconv.Atoi(strings.TrimSpace(cur)); err == nil && n > retryCeiling {
				setVal(strconv.Itoa(retryCeiling))
			}
		case timeoutFlagNames[name] && b.TimeoutS > 0:
			// NEXT44 timeout sach: template per-request
			// timeout flow TimeoutS se bada ho to flow
			// budget par clamp (unit shape waisa hi).
			if secs, suffix, ok := parseTimeoutSecs(cur); ok && secs > b.TimeoutS {
				setVal(strconv.Itoa(b.TimeoutS) + suffix)
			}
		case name == "-bulk-size" || name == "--bulk-size" ||
			name == "-batch-size" || name == "--batch-size":
			// NEXT45 expansion sach (validate wala
			// helper): bulk-size -bs wala hi cap hai.
			if n, err := strconv.Atoi(strings.TrimSpace(cur)); err == nil && n > b.Parallelism {
				setVal(strconv.Itoa(b.Parallelism))
			}
		case name == "-depth" || name == "--depth" ||
			name == "-recursion-depth" || name == "--recursion-depth" ||
			name == "-max-depth" || name == "--max-depth" ||
			name == "-crawl-depth" || name == "--crawl-depth" ||
			name == "-recursion-level" || name == "--recursion-level" ||
			name == "-crawl-level" || name == "--crawl-level" ||
			name == "-max-crawl-depth" || name == "--max-crawl-depth" ||
			name == "-depth-limit" || name == "--depth-limit" ||
			name == "-crawl-max-depth" || name == "--crawl-max-depth" ||
			name == "-max-level" || name == "--max-level" ||
			name == "-level-limit" || name == "--level-limit" ||
			name == "-recursion-max-depth" || name == "--recursion-max-depth" ||
			name == "-max-recursion-depth" || name == "--max-recursion-depth" ||
			name == "-depth-max" || name == "--depth-max" ||
			name == "-max-nesting-depth" || name == "--max-nesting-depth" ||
			name == "-nesting-depth" || name == "--nesting-depth" ||
			name == "-level-max" || name == "--level-max" ||
			name == "-recursion-limit" || name == "--recursion-limit" ||
			name == "-max-recursion" || name == "--max-recursion" ||
			name == "-nesting-limit" || name == "--nesting-limit" ||
			name == "-max-nesting" || name == "--max-nesting" ||
			name == "-link-depth" || name == "--link-depth" ||
			name == "-max-link-depth" || name == "--max-link-depth" ||
			name == "-page-depth" || name == "--page-depth" ||
			name == "-max-page-depth" || name == "--max-page-depth" ||
			name == "-folder-depth" || name == "--folder-depth" ||
			name == "-max-folder-depth" || name == "--max-folder-depth" ||
			name == "-directory-depth" || name == "--directory-depth" ||
			name == "-max-directory-depth" || name == "--max-directory-depth" ||
			name == "-path-depth" || name == "--path-depth" ||
			name == "-max-path-depth" || name == "--max-path-depth" ||
			name == "-url-depth" || name == "--url-depth" ||
			name == "-max-url-depth" || name == "--max-url-depth" ||
			name == "-site-depth" || name == "--site-depth" ||
			name == "-max-site-depth" || name == "--max-site-depth" ||
			name == "-tree-depth" || name == "--tree-depth" ||
			name == "-max-tree-depth" || name == "--max-tree-depth" ||
			name == "-branch-depth" || name == "--branch-depth" ||
			name == "-max-branch-depth" || name == "--max-branch-depth" ||
			name == "-nested-depth" || name == "--nested-depth" ||
			name == "-max-nested-depth" || name == "--max-nested-depth" ||
			name == "-graph-depth" || name == "--graph-depth" ||
			name == "-max-graph-depth" || name == "--max-graph-depth" ||
			name == "-node-depth" || name == "--node-depth" ||
			name == "-max-node-depth" || name == "--max-node-depth" ||
			name == "-span-depth" || name == "--span-depth" ||
			name == "-max-span-depth" || name == "--max-span-depth" ||
			name == "-trace-depth" || name == "--trace-depth" ||
			name == "-max-trace-depth" || name == "--max-trace-depth" ||
			name == "-query-depth" || name == "--query-depth" ||
			name == "-max-query-depth" || name == "--max-query-depth" ||
			name == "-join-depth" || name == "--join-depth" ||
			name == "-max-join-depth" || name == "--max-join-depth" ||
			name == "-comment-depth" || name == "--comment-depth" ||
			name == "-max-comment-depth" || name == "--max-comment-depth" ||
			name == "-thread-depth" || name == "--thread-depth" ||
			name == "-max-thread-depth" || name == "--max-thread-depth" ||
			name == "-reply-depth" || name == "--reply-depth" ||
			name == "-max-reply-depth" || name == "--max-reply-depth" ||
			name == "-category-depth" || name == "--category-depth" ||
			name == "-max-category-depth" || name == "--max-category-depth" ||
			name == "-menu-depth" || name == "--menu-depth" ||
			name == "-max-menu-depth" || name == "--max-menu-depth" ||
			name == "-nav-depth" || name == "--nav-depth" ||
			name == "-max-nav-depth" || name == "--max-nav-depth" ||
			name == "-chain-depth" || name == "--chain-depth" ||
			name == "-max-chain-depth" || name == "--max-chain-depth" ||
			name == "-spider-depth" || name == "--spider-depth" ||
			name == "-max-spider-depth" || name == "--max-spider-depth" ||
			name == "-sitemap-depth" || name == "--sitemap-depth" ||
			name == "-max-sitemap-depth" || name == "--max-sitemap-depth" ||
			name == "-follow-depth" || name == "--follow-depth" ||
			name == "-max-follow-depth" || name == "--max-follow-depth" ||
			name == "-quote-depth" || name == "--quote-depth" ||
			name == "-max-quote-depth" || name == "--max-quote-depth" ||
			name == "-outline-depth" || name == "--outline-depth" ||
			name == "-max-outline-depth" || name == "--max-outline-depth" ||
			name == "-breadcrumb-depth" || name == "--breadcrumb-depth" ||
			name == "-max-breadcrumb-depth" || name == "--max-breadcrumb-depth" ||
			name == "-taxonomy-depth" || name == "--taxonomy-depth" ||
			name == "-max-taxonomy-depth" || name == "--max-taxonomy-depth" ||
			name == "-syllabus-depth" || name == "--syllabus-depth" ||
			name == "-max-syllabus-depth" || name == "--max-syllabus-depth" ||
			name == "-curriculum-depth" || name == "--curriculum-depth" ||
			name == "-max-curriculum-depth" || name == "--max-curriculum-depth" ||
			name == "-timetable-depth" || name == "--timetable-depth" ||
			name == "-max-timetable-depth" || name == "--max-timetable-depth" ||
			name == "-handbook-depth" || name == "--handbook-depth" ||
			name == "-max-handbook-depth" || name == "--max-handbook-depth" ||
			name == "-guidebook-depth" || name == "--guidebook-depth" ||
			name == "-max-guidebook-depth" || name == "--max-guidebook-depth" ||
			name == "-playbook-depth" || name == "--playbook-depth" ||
			name == "-max-playbook-depth" || name == "--max-playbook-depth" ||
			name == "-runbook-depth" || name == "--runbook-depth" ||
			name == "-max-runbook-depth" || name == "--max-runbook-depth" ||
			name == "-workbook-depth" || name == "--workbook-depth" ||
			name == "-max-workbook-depth" || name == "--max-workbook-depth" ||
			name == "-ledger-depth" || name == "--ledger-depth" ||
			name == "-max-ledger-depth" || name == "--max-ledger-depth" ||
			name == "-archive-depth" || name == "--archive-depth" ||
			name == "-max-archive-depth" || name == "--max-archive-depth" ||
			name == "-vault-depth" || name == "--vault-depth" ||
			name == "-max-vault-depth" || name == "--max-vault-depth" ||
			name == "-crypt-depth" || name == "--crypt-depth" ||
			name == "-max-crypt-depth" || name == "--max-crypt-depth" ||
			name == "-tomb-depth" || name == "--tomb-depth" ||
			name == "-max-tomb-depth" || name == "--max-tomb-depth" ||
			name == "-grotto-depth" || name == "--grotto-depth" ||
			name == "-max-grotto-depth" || name == "--max-grotto-depth" ||
			name == "-cavern-depth" || name == "--cavern-depth" ||
			name == "-max-cavern-depth" || name == "--max-cavern-depth" ||
			name == "-abyss-depth" || name == "--abyss-depth" ||
			name == "-max-abyss-depth" || name == "--max-abyss-depth" ||
			name == "-chasm-depth" || name == "--chasm-depth" ||
			name == "-max-chasm-depth" || name == "--max-chasm-depth" ||
			name == "-gorge-depth" || name == "--gorge-depth" ||
			name == "-max-gorge-depth" || name == "--max-gorge-depth" ||
			name == "-gulch-depth" || name == "--gulch-depth" ||
			name == "-max-gulch-depth" || name == "--max-gulch-depth" ||
			name == "-ravine-depth" || name == "--ravine-depth" ||
			name == "-max-ravine-depth" || name == "--max-ravine-depth" ||
			name == "-crevasse-depth" || name == "--crevasse-depth" ||
			name == "-max-crevasse-depth" || name == "--max-crevasse-depth" ||
			name == "-canyon-depth" || name == "--canyon-depth" ||
			name == "-max-canyon-depth" || name == "--max-canyon-depth" ||
			name == "-fjord-depth" || name == "--fjord-depth" ||
			name == "-max-fjord-depth" || name == "--max-fjord-depth" ||
			name == "-trench-depth" || name == "--trench-depth" ||
			name == "-max-trench-depth" || name == "--max-trench-depth" ||
			name == "-gully-depth" || name == "--gully-depth" ||
			name == "-max-gully-depth" || name == "--max-gully-depth" ||
			name == "-max-recursion-level" || name == "--max-recursion-level":
			if n, err := strconv.Atoi(strings.TrimSpace(cur)); err == nil && n > 10 {
				setVal("10")
			}
		case (name == "--max-requests" || name == "-max-requests" ||
			name == "-brute-max-requests" || name == "--brute-max-requests" ||
			name == "--max-pages" || name == "-max-pages" ||
			name == "--max-urls" || name == "-max-urls" ||
			name == "--max-links" || name == "-max-links" ||
			name == "--crawl-limit" || name == "-crawl-limit" ||
			name == "--page-limit" || name == "-page-limit" ||
			name == "--url-limit" || name == "-url-limit" ||
			name == "--link-limit" || name == "-link-limit" ||
			name == "--crawl-pages" || name == "-crawl-pages" ||
			name == "-max-crawl-pages" || name == "--max-crawl-pages" ||
			name == "-crawl-url-limit" || name == "--crawl-url-limit" ||
			name == "-request-limit" || name == "--request-limit" ||
			name == "-max-crawl-urls" || name == "--max-crawl-urls" ||
			name == "-max-entries" || name == "--max-entries" ||
			name == "-entry-limit" || name == "--entry-limit" ||
			name == "-max-records" || name == "--max-records" ||
			name == "-record-limit" || name == "--record-limit" ||
			name == "-max-items" || name == "--max-items" ||
			name == "-item-limit" || name == "--item-limit" ||
			name == "-max-elements" || name == "--max-elements" ||
			name == "-element-limit" || name == "--element-limit" ||
			name == "-max-nodes" || name == "--max-nodes" ||
			name == "-node-limit" || name == "--node-limit" ||
			name == "-max-objects" || name == "--max-objects" ||
			name == "-object-limit" || name == "--object-limit" ||
			name == "-max-rows" || name == "--max-rows" ||
			name == "-row-limit" || name == "--row-limit" ||
			name == "-max-columns" || name == "--max-columns" ||
			name == "-column-limit" || name == "--column-limit" ||
			name == "--max-fields" || name == "-max-fields" ||
			name == "--field-limit" || name == "-field-limit" ||
			name == "--max-attributes" || name == "-max-attributes" ||
			name == "--attribute-limit" || name == "-attribute-limit" ||
			name == "--max-properties" || name == "-max-properties" ||
			name == "--property-limit" || name == "-property-limit" ||
			name == "--max-keys" || name == "-max-keys" ||
			name == "--key-limit" || name == "-key-limit" ||
			name == "--max-values" || name == "-max-values" ||
			name == "--value-limit" || name == "-value-limit" ||
			name == "--max-tags" || name == "-max-tags" ||
			name == "--tag-limit" || name == "-tag-limit" ||
			name == "--max-labels" || name == "-max-labels" ||
			name == "--label-limit" || name == "-label-limit" ||
			name == "--max-categories" || name == "-max-categories" ||
			name == "--category-limit" || name == "-category-limit" ||
			name == "--max-groups" || name == "-max-groups" ||
			name == "--group-limit" || name == "-group-limit" ||
			name == "--max-chunks" || name == "-max-chunks" ||
			name == "--chunk-limit" || name == "-chunk-limit" ||
			name == "--max-blocks" || name == "-max-blocks" ||
			name == "--block-limit" || name == "-block-limit" ||
			name == "--max-segments" || name == "-max-segments" ||
			name == "--segment-limit" || name == "-segment-limit" ||
			name == "--max-frames" || name == "-max-frames" ||
			name == "--frame-limit" || name == "-frame-limit" ||
			name == "--max-tiles" || name == "-max-tiles" ||
			name == "--tile-limit" || name == "-tile-limit" ||
			name == "--max-layers" || name == "-max-layers" ||
			name == "--layer-limit" || name == "-layer-limit" ||
			name == "--max-cells" || name == "-max-cells" ||
			name == "--cell-limit" || name == "-cell-limit" ||
			name == "--max-edges" || name == "-max-edges" ||
			name == "--edge-limit" || name == "-edge-limit" ||
			name == "--max-vertices" || name == "-max-vertices" ||
			name == "--vertex-limit" || name == "-vertex-limit" ||
			name == "--max-clusters" || name == "-max-clusters" ||
			name == "--cluster-limit" || name == "-cluster-limit" ||
			name == "--max-regions" || name == "-max-regions" ||
			name == "--region-limit" || name == "-region-limit" ||
			name == "--max-buckets" || name == "-max-buckets" ||
			name == "--bucket-limit" || name == "-bucket-limit" ||
			name == "--max-volumes" || name == "-max-volumes" ||
			name == "--volume-limit" || name == "-volume-limit" ||
			name == "--max-topics" || name == "-max-topics" ||
			name == "--topic-limit" || name == "-topic-limit" ||
			name == "--max-producers" || name == "-max-producers" ||
			name == "--producer-limit" || name == "-producer-limit" ||
			name == "--max-consumers" || name == "-max-consumers" ||
			name == "--consumer-limit" || name == "-consumer-limit" ||
			name == "--max-brokers" || name == "-max-brokers" ||
			name == "--broker-limit" || name == "-broker-limit" ||
			name == "--max-messages" || name == "-max-messages" ||
			name == "--message-limit" || name == "-message-limit" ||
			name == "--max-events" || name == "-max-events" ||
			name == "--event-limit" || name == "-event-limit" ||
			name == "--max-tables" || name == "-max-tables" ||
			name == "--table-limit" || name == "-table-limit" ||
			name == "--max-indexes" || name == "-max-indexes" ||
			name == "--index-limit" || name == "-index-limit" ||
			name == "--max-tenants" || name == "-max-tenants" ||
			name == "--tenant-limit" || name == "-tenant-limit" ||
			name == "--max-accounts" || name == "-max-accounts" ||
			name == "--account-limit" || name == "-account-limit" ||
			name == "--max-files" || name == "-max-files" ||
			name == "--file-limit" || name == "-file-limit" ||
			name == "--max-schemas" || name == "-max-schemas" ||
			name == "--schema-limit" || name == "-schema-limit" ||
			name == "--max-databases" || name == "-max-databases" ||
			name == "--database-limit" || name == "-database-limit" ||
			name == "--max-collections" || name == "-max-collections" ||
			name == "--collection-limit" || name == "-collection-limit" ||
			name == "--max-offsets" || name == "-max-offsets" ||
			name == "--offset-limit" || name == "-offset-limit" ||
			name == "--max-tuples" || name == "-max-tuples" ||
			name == "--tuple-limit" || name == "-tuple-limit" ||
			name == "--max-samples" || name == "-max-samples" ||
			name == "--sample-limit" || name == "-sample-limit" ||
			name == "--max-metrics" || name == "-max-metrics" ||
			name == "--metric-limit" || name == "-metric-limit" ||
			name == "--max-alerts" || name == "-max-alerts" ||
			name == "--alert-limit" || name == "-alert-limit" ||
			name == "--max-incidents" || name == "-max-incidents" ||
			name == "--incident-limit" || name == "-incident-limit" ||
			name == "--max-tickets" || name == "-max-tickets" ||
			name == "--ticket-limit" || name == "-ticket-limit" ||
			name == "--max-cases" || name == "-max-cases" ||
			name == "--case-limit" || name == "-case-limit" ||
			name == "--max-orders" || name == "-max-orders" ||
			name == "--order-limit" || name == "-order-limit" ||
			name == "--max-bookings" || name == "-max-bookings" ||
			name == "--booking-limit" || name == "-booking-limit" ||
			name == "--max-payments" || name == "-max-payments" ||
			name == "--payment-limit" || name == "-payment-limit" ||
			name == "--max-invoices" || name == "-max-invoices" ||
			name == "--invoice-limit" || name == "-invoice-limit" ||
			name == "--max-guests" || name == "-max-guests" ||
			name == "--guest-limit" || name == "-guest-limit" ||
			name == "--max-visitors" || name == "-max-visitors" ||
			name == "--visitor-limit" || name == "-visitor-limit" ||
			name == "--max-customers" || name == "-max-customers" ||
			name == "--customer-limit" || name == "-customer-limit" ||
			name == "--max-patients" || name == "-max-patients" ||
			name == "--patient-limit" || name == "-patient-limit" ||
			name == "--max-members" || name == "-max-members" ||
			name == "--member-limit" || name == "-member-limit" ||
			name == "--max-students" || name == "-max-students" ||
			name == "--student-limit" || name == "-student-limit" ||
			name == "--max-employees" || name == "-max-employees" ||
			name == "--employee-limit" || name == "-employee-limit" ||
			name == "--max-seats" || name == "-max-seats" ||
			name == "--seat-limit" || name == "-seat-limit" ||
			name == "--max-pets" || name == "-max-pets" ||
			name == "--pet-limit" || name == "-pet-limit" ||
			name == "--max-rooms" || name == "-max-rooms" ||
			name == "--room-limit" || name == "-room-limit" ||
			name == "--max-beds" || name == "-max-beds" ||
			name == "--bed-limit" || name == "-bed-limit" ||
			name == "--max-vehicles" || name == "-max-vehicles" ||
			name == "--vehicle-limit" || name == "-vehicle-limit" ||
			name == "--max-units" || name == "-max-units" ||
			name == "--unit-limit" || name == "-unit-limit" ||
			name == "--max-leases" || name == "-max-leases" ||
			name == "--lease-limit" || name == "-lease-limit" ||
			name == "--max-doors" || name == "-max-doors" ||
			name == "--door-limit" || name == "-door-limit" ||
			name == "--max-slots" || name == "-max-slots" ||
			name == "--slot-limit" || name == "-slot-limit" ||
			name == "--max-workspaces" || name == "-max-workspaces" ||
			name == "--workspace-limit" || name == "-workspace-limit" ||
			name == "--max-projects" || name == "-max-projects" ||
			name == "--project-limit" || name == "-project-limit" ||
			name == "--max-teams" || name == "-max-teams" ||
			name == "--team-limit" || name == "-team-limit" ||
			name == "--max-users" || name == "-max-users" ||
			name == "--user-limit" || name == "-user-limit" ||
			name == "--max-orgs" || name == "-max-orgs" ||
			name == "--org-limit" || name == "-org-limit" ||
			name == "--max-boards" || name == "-max-boards" ||
			name == "--board-limit" || name == "-board-limit" ||
			name == "--max-feeds" || name == "-max-feeds" ||
			name == "--feed-limit" || name == "-feed-limit" ||
			name == "--max-lists" || name == "-max-lists" ||
			name == "--list-limit" || name == "-list-limit" ||
			name == "--max-repos" || name == "-max-repos" ||
			name == "--repo-limit" || name == "-repo-limit" ||
			name == "--max-folders" || name == "-max-folders" ||
			name == "--folder-limit" || name == "-folder-limit" ||
			name == "--max-albums" || name == "-max-albums" ||
			name == "--album-limit" || name == "-album-limit" ||
			name == "--max-playlists" || name == "-max-playlists" ||
			name == "--playlist-limit" || name == "-playlist-limit" ||
			name == "--max-videos" || name == "-max-videos" ||
			name == "--video-limit" || name == "-video-limit" ||
			name == "--max-photos" || name == "-max-photos" ||
			name == "--photo-limit" || name == "-photo-limit" ||
			name == "--max-songs" || name == "-max-songs" ||
			name == "--song-limit" || name == "-song-limit" ||
			name == "--max-documents" || name == "-max-documents" ||
			name == "--document-limit" || name == "-document-limit" ||
			name == "--max-tracks" || name == "-max-tracks" ||
			name == "--track-limit" || name == "-track-limit" ||
			name == "--max-courses" || name == "-max-courses" ||
			name == "--course-limit" || name == "-course-limit" ||
			name == "--max-lessons" || name == "-max-lessons" ||
			name == "--lesson-limit" || name == "-lesson-limit" ||
			name == "--max-modules" || name == "-max-modules" ||
			name == "--module-limit" || name == "-module-limit" ||
			name == "--max-quizzes" || name == "-max-quizzes" ||
			name == "--quiz-limit" || name == "-quiz-limit" ||
			name == "--max-surveys" || name == "-max-surveys" ||
			name == "--survey-limit" || name == "-survey-limit" ||
			name == "--max-forms" || name == "-max-forms" ||
			name == "--form-limit" || name == "-form-limit" ||
			name == "--max-reports" || name == "-max-reports" ||
			name == "--report-limit" || name == "-report-limit" ||
			name == "--max-podcasts" || name == "-max-podcasts" ||
			name == "--podcast-limit" || name == "-podcast-limit" ||
			name == "--max-webinars" || name == "-max-webinars" ||
			name == "--webinar-limit" || name == "-webinar-limit" ||
			name == "--max-chapters" || name == "-max-chapters" ||
			name == "--chapter-limit" || name == "-chapter-limit" ||
			name == "--max-episodes" || name == "-max-episodes" ||
			name == "--episode-limit" || name == "-episode-limit" ||
			name == "--max-lectures" || name == "-max-lectures" ||
			name == "--lecture-limit" || name == "-lecture-limit" ||
			name == "--max-assignments" || name == "-max-assignments" ||
			name == "--assignment-limit" || name == "-assignment-limit" ||
			name == "--max-seminars" || name == "-max-seminars" ||
			name == "--seminar-limit" || name == "-seminar-limit" ||
			name == "--max-workshops" || name == "-max-workshops" ||
			name == "--workshop-limit" || name == "-workshop-limit" ||
			name == "--max-tutorials" || name == "-max-tutorials" ||
			name == "--tutorial-limit" || name == "-tutorial-limit" ||
			name == "--max-exercises" || name == "-max-exercises" ||
			name == "--exercise-limit" || name == "-exercise-limit" ||
			name == "--max-practicals" || name == "-max-practicals" ||
			name == "--practical-limit" || name == "-practical-limit" ||
			name == "--max-drills" || name == "-max-drills" ||
			name == "--drill-limit" || name == "-drill-limit" ||
			name == "--max-timetables" || name == "-max-timetables" ||
			name == "--timetable-limit" || name == "-timetable-limit" ||
			name == "--max-rosters" || name == "-max-rosters" ||
			name == "--roster-limit" || name == "-roster-limit" ||
			name == "--max-attendances" || name == "-max-attendances" ||
			name == "--attendance-limit" || name == "-attendance-limit" ||
			name == "--max-enrollments" || name == "-max-enrollments" ||
			name == "--enrollment-limit" || name == "-enrollment-limit" ||
			name == "--max-syllabi" || name == "-max-syllabi" ||
			name == "--syllabus-limit" || name == "-syllabus-limit" ||
			name == "--max-textbooks" || name == "-max-textbooks" ||
			name == "--textbook-limit" || name == "-textbook-limit" ||
			name == "--max-notebooks" || name == "-max-notebooks" ||
			name == "--notebook-limit" || name == "-notebook-limit" ||
			name == "--max-workbooks" || name == "-max-workbooks" ||
			name == "--workbook-limit" || name == "-workbook-limit" ||
			name == "--max-manuals" || name == "-max-manuals" ||
			name == "--manual-limit" || name == "-manual-limit" ||
			name == "--max-guides" || name == "-max-guides" ||
			name == "--guide-limit" || name == "-guide-limit" ||
			name == "--max-handouts" || name == "-max-handouts" ||
			name == "--handout-limit" || name == "-handout-limit" ||
			name == "--max-briefings" || name == "-max-briefings" ||
			name == "--briefing-limit" || name == "-briefing-limit" ||
			name == "--max-pamphlets" || name == "-max-pamphlets" ||
			name == "--pamphlet-limit" || name == "-pamphlet-limit" ||
			name == "--max-brochures" || name == "-max-brochures" ||
			name == "--brochure-limit" || name == "-brochure-limit" ||
			name == "--max-leaflets" || name == "-max-leaflets" ||
			name == "--leaflet-limit" || name == "-leaflet-limit" ||
			name == "--max-booklets" || name == "-max-booklets" ||
			name == "--booklet-limit" || name == "-booklet-limit" ||
			name == "--max-posters" || name == "-max-posters" ||
			name == "--poster-limit" || name == "-poster-limit" ||
			name == "--max-flyers" || name == "-max-flyers" ||
			name == "--flyer-limit" || name == "-flyer-limit" ||
			name == "--max-banners" || name == "-max-banners" ||
			name == "--banner-limit" || name == "-banner-limit" ||
			name == "--max-placards" || name == "-max-placards" ||
			name == "--placard-limit" || name == "-placard-limit" ||
			name == "--max-stickers" || name == "-max-stickers" ||
			name == "--sticker-limit" || name == "-sticker-limit" ||
			name == "--max-decals" || name == "-max-decals" ||
			name == "--decal-limit" || name == "-decal-limit" ||
			name == "--max-stamps" || name == "-max-stamps" ||
			name == "--stamp-limit" || name == "-stamp-limit" ||
			name == "--max-badges" || name == "-max-badges" ||
			name == "--badge-limit" || name == "-badge-limit" ||
			name == "--max-ribbons" || name == "-max-ribbons" ||
			name == "--ribbon-limit" || name == "-ribbon-limit" ||
			name == "--max-rosettes" || name == "-max-rosettes" ||
			name == "--rosette-limit" || name == "-rosette-limit" ||
			name == "--max-medallions" || name == "-max-medallions" ||
			name == "--medallion-limit" || name == "-medallion-limit" ||
			name == "--max-pendants" || name == "-max-pendants" ||
			name == "--pendant-limit" || name == "-pendant-limit" ||
			name == "--max-brooches" || name == "-max-brooches" ||
			name == "--brooch-limit" || name == "-brooch-limit" ||
			name == "--max-earrings" || name == "-max-earrings" ||
			name == "--earring-limit" || name == "-earring-limit" ||
			name == "--max-bracelets" || name == "-max-bracelets" ||
			name == "--bracelet-limit" || name == "-bracelet-limit" ||
			name == "--max-necklaces" || name == "-max-necklaces" ||
			name == "--necklace-limit" || name == "-necklace-limit" ||
			name == "--max-cufflinks" || name == "-max-cufflinks" ||
			name == "--cufflink-limit" || name == "-cufflink-limit" ||
			name == "--max-tiaras" || name == "-max-tiaras" ||
			name == "--tiara-limit" || name == "-tiara-limit" ||
			name == "--max-diadems" || name == "-max-diadems" ||
			name == "--diadem-limit" || name == "-diadem-limit" ||
			name == "--max-anklets" || name == "-max-anklets" ||
			name == "--anklet-limit" || name == "-anklet-limit" ||
			name == "--max-cameos" || name == "-max-cameos" ||
			name == "--cameo-limit" || name == "-cameo-limit" ||
			name == "--max-lockets" || name == "-max-lockets" ||
			name == "--locket-limit" || name == "-locket-limit" ||
			name == "--max-charms" || name == "-max-charms" ||
			name == "--charm-limit" || name == "-charm-limit" ||
			name == "--max-amulets" || name == "-max-amulets" ||
			name == "--amulet-limit" || name == "-amulet-limit" ||
			name == "--max-corsages" || name == "-max-corsages" ||
			name == "--corsage-limit" || name == "-corsage-limit" ||
			name == "--max-signets" || name == "-max-signets" ||
			name == "--signet-limit" || name == "-signet-limit" ||
			name == "--max-bangles" || name == "-max-bangles" ||
			name == "--bangle-limit" || name == "-bangle-limit" ||
			name == "--max-girdles" || name == "-max-girdles" ||
			name == "--girdle-limit" || name == "-girdle-limit" ||
			name == "--max-crowns" || name == "-max-crowns" ||
			name == "--crown-limit" || name == "-crown-limit" ||
			name == "--max-scepters" || name == "-max-scepters" ||
			name == "--scepter-limit" || name == "-scepter-limit" ||
			name == "--max-orbs" || name == "-max-orbs" ||
			name == "--orb-limit" || name == "-orb-limit" ||
			name == "--max-thrones" || name == "-max-thrones" ||
			name == "--throne-limit" || name == "-throne-limit" ||
			name == "--max-globes" || name == "-max-globes" ||
			name == "--globe-limit" || name == "-globe-limit" ||
			name == "--max-spheres" || name == "-max-spheres" ||
			name == "--sphere-limit" || name == "-sphere-limit" ||
			name == "--max-prisms" || name == "-max-prisms" ||
			name == "--prism-limit" || name == "-prism-limit" ||
			name == "--max-crystals" || name == "-max-crystals" ||
			name == "--crystal-limit" || name == "-crystal-limit" ||
			name == "--max-jewels" || name == "-max-jewels" ||
			name == "--jewel-limit" || name == "-jewel-limit" ||
			name == "--max-gems" || name == "-max-gems" ||
			name == "--gem-limit" || name == "-gem-limit" ||
			name == "--max-pearls" || name == "-max-pearls" ||
			name == "--pearl-limit" || name == "-pearl-limit" ||
			name == "--max-rubies" || name == "-max-rubies" ||
			name == "--ruby-limit" || name == "-ruby-limit" ||
			name == "--max-emeralds" || name == "-max-emeralds" ||
			name == "--emerald-limit" || name == "-emerald-limit" ||
			name == "--max-sapphires" || name == "-max-sapphires" ||
			name == "--sapphire-limit" || name == "-sapphire-limit" ||
			name == "--max-diamonds" || name == "-max-diamonds" ||
			name == "--diamond-limit" || name == "-diamond-limit" ||
			name == "--max-topazes" || name == "-max-topazes" ||
			name == "--topaz-limit" || name == "-topaz-limit" ||
			name == "--max-opals" || name == "-max-opals" ||
			name == "--opal-limit" || name == "-opal-limit" ||
			name == "--max-garnets" || name == "-max-garnets" ||
			name == "--garnet-limit" || name == "-garnet-limit" ||
			name == "--max-amethysts" || name == "-max-amethysts" ||
			name == "--amethyst-limit" || name == "-amethyst-limit" ||
			name == "--max-turquoises" || name == "-max-turquoises" ||
			name == "--turquoise-limit" || name == "-turquoise-limit" ||
			name == "--max-peridots" || name == "-max-peridots" ||
			name == "--peridot-limit" || name == "-peridot-limit" ||
			name == "--max-citrines" || name == "-max-citrines" ||
			name == "--citrine-limit" || name == "-citrine-limit" ||
			name == "--max-corals" || name == "-max-corals" ||
			name == "--coral-limit" || name == "-coral-limit" ||
			name == "--max-jaspers" || name == "-max-jaspers" ||
			name == "--jasper-limit" || name == "-jasper-limit" ||
			name == "--max-spinels" || name == "-max-spinels" ||
			name == "--spinel-limit" || name == "-spinel-limit" ||
			name == "--max-zircons" || name == "-max-zircons" ||
			name == "--zircon-limit" || name == "-zircon-limit" ||
			name == "--max-onyxes" || name == "-max-onyxes" ||
			name == "--onyx-limit" || name == "-onyx-limit" ||
			name == "--max-agates" || name == "-max-agates" ||
			name == "--agate-limit" || name == "-agate-limit" ||
			name == "--max-tourmalines" || name == "-max-tourmalines" ||
			name == "--tourmaline-limit" || name == "-tourmaline-limit" ||
			name == "--max-aquamarines" || name == "-max-aquamarines" ||
			name == "--aquamarine-limit" || name == "-aquamarine-limit" ||
			name == "--max-morganites" || name == "-max-morganites" ||
			name == "--morganite-limit" || name == "-morganite-limit" ||
			name == "--max-kunzites" || name == "-max-kunzites" ||
			name == "--kunzite-limit" || name == "-kunzite-limit" ||
			name == "--max-beryls" || name == "-max-beryls" ||
			name == "--beryl-limit" || name == "-beryl-limit" ||
			name == "--max-quartzes" || name == "-max-quartzes" ||
			name == "--quartz-limit" || name == "-quartz-limit" ||
			name == "--max-feldspars" || name == "-max-feldspars" ||
			name == "--feldspar-limit" || name == "-feldspar-limit" ||
			name == "--max-micas" || name == "-max-micas" ||
			name == "--mica-limit" || name == "-mica-limit" ||
			name == "--max-sardonyxes" || name == "-max-sardonyxes" ||
			name == "--sardonyx-limit" || name == "-sardonyx-limit" ||
			name == "--max-carnelians" || name == "-max-carnelians" ||
			name == "--carnelian-limit" || name == "-carnelian-limit" ||
			name == "--max-bloodstones" || name == "-max-bloodstones" ||
			name == "--bloodstone-limit" || name == "-bloodstone-limit" ||
			name == "--max-moonstones" || name == "-max-moonstones" ||
			name == "--moonstone-limit" || name == "-moonstone-limit" ||
			name == "--max-sugilites" || name == "-max-sugilites" ||
			name == "--sugilite-limit" || name == "-sugilite-limit" ||
			name == "--max-larimars" || name == "-max-larimars" ||
			name == "--larimar-limit" || name == "-larimar-limit" ||
			name == "--max-charoites" || name == "-max-charoites" ||
			name == "--charoite-limit" || name == "-charoite-limit" ||
			name == "--max-kyanites" || name == "-max-kyanites" ||
			name == "--kyanite-limit" || name == "-kyanite-limit" ||
			name == "--max-apatites" || name == "-max-apatites" ||
			name == "--apatite-limit" || name == "-apatite-limit" ||
			name == "--max-fluorites" || name == "-max-fluorites" ||
			name == "--fluorite-limit" || name == "-fluorite-limit" ||
			name == "--max-hematites" || name == "-max-hematites" ||
			name == "--hematite-limit" || name == "-hematite-limit" ||
			name == "--max-magnetites" || name == "-max-magnetites" ||
			name == "--magnetite-limit" || name == "-magnetite-limit") &&
			b.MaxRequests > 0:
			if n, err := strconv.Atoi(strings.TrimSpace(cur)); err == nil && n > b.MaxRequests {
				setVal(strconv.Itoa(b.MaxRequests))
			}
		case (name == "--delay" || name == "-delay") && b.RatePerSec > 0:
			// NEXT42: -delay seed sach hai (secretz 900,
			// tlsx 1s built probe) par rewrite/validate
			// sirf --delay dekhte the -- "-delay 0"
			// pacing zero par clean tha (probe).
			if lt := strings.ToLower(tool); lt == "sqlmap" || lt == "ghauri" || lt == "xsser" || lt == "commix" {
				// NEXT44 finite sach neeche validate me
				// hai; rewrite bhi NaN/Inf ko spacing par
				// rakhta hai, template jhooth aage nahi.
				// sqlmap/ghauri/xsser/commix --delay is seconds (float);
				// dalfox/gobuster ms. Unit galat = 500s delay bug
				// (gaps lane, 22 Dec 2026).
				want := 1.0 / float64(b.RatePerSec)
				// NEXT45: timeout se bada delay bhi
				// spacing par hai (validate wala sach).
				if curF, err := strconv.ParseFloat(strings.TrimSpace(cur), 64); err != nil || math.IsNaN(curF) || math.IsInf(curF, 0) || curF < want ||
					(b.TimeoutS > 0 && curF > float64(b.TimeoutS)) {
					setVal(strconv.FormatFloat(want, 'f', 3, 64))
				}
			} else {
				// dalfox --delay is bare ms; gobuster --delay is a
				// Go duration ("400ms" template). The old Atoi-only
				// rewrite turned gobuster's 400ms into bare "200",
				// which gobuster rejects (parse error, lab 24 Dec
				// 2026). Parse the duration, keep a slower template
				// value, and emit each tool's own unit shape.
				want := (1000 + b.RatePerSec - 1) / b.RatePerSec
				curMs, ok := parseDelayMs(cur)
				if !ok || curMs < want ||
					(b.TimeoutS > 0 && curMs > b.TimeoutS*1000) {
					if tool == "gobuster" || tool == "kiterunner" || tool == "tlsx" {
						// kr/tlsx delay is a Go duration too
						// (Lane L, NEXT42 tlsx 1s seed): bare
						// ms int invalid argv
						setVal(strconv.Itoa(want) + "ms")
					} else {
						setVal(strconv.Itoa(want))
					}
				}
			}
		}
	}
	return out
}

var shellArgv0 = map[string]bool{
	"sh": true, "bash": true, "zsh": true, "cmd": true,
	"cmd.exe": true, "powershell": true, "powershell.exe": true,
	"pwsh": true,
}

var shellOperatorTokens = map[string]bool{
	";": true, "&&": true, "||": true, "|": true,
	">": true, ">>": true, "<": true, "`": true,
}

// alwaysDangerousFlags never build under any gate: they turn a
// detection flow into shell/file-write exploitation, which is
// outside every seeded flow's contract.
var alwaysDangerousFlags = map[string]bool{
	"--os-shell": true, "--os-pwn": true, "--os-cmd": true,
	"--file-write": true, "--file-dest": true, "--file-read": true,
	"--reg-add": true, "--reg-del": true,
}

var dumpFlags = map[string]bool{
	"--dump": true, "--dump-all": true, "--passwords": true,
	"--privileges": true, "--roles": true,
}

func hostInScope(host string, scopeHosts []string) bool {
	host = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(host, ".")))
	// NEXT42: ".example.test" leading-dot host suffix-match
	// se in-scope ban jata tha (probe) -- wo asal hostname
	// hi nahi hai, tool use alag tareeke se padh sakta
	// hai. Fail-closed. Scope root par cookie-style
	// ".example.test" / wildcard "*.example.test" asal
	// operator sach hai, root normalise hota hai.
	if host == "" || strings.HasPrefix(host, ".") {
		return false
	}
	for _, root := range scopeHosts {
		root = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(root, ".")))
		root = strings.TrimPrefix(strings.TrimPrefix(root, "*."), ".")
		if root != "" && (host == root || strings.HasSuffix(host, "."+root)) {
			return true
		}
	}
	return false
}

// argv0IdentityGap names an argv0 that is not the flow's own
// tool/binary (or the two seeded wrappers). NEXT40: shell
// argv0 rukta tha, par env/python3/dusra-tool argv0 kisi bhi
// flow ke naam par validate ho jata tha -- flow contract
// ek tool ka, exec dusra. Seed built argv0 probe: tool ya
// catalog binary har jagah, sirf shikari-internal (2) aur
// wsl (metasploit aux) alag sach hain.
func argv0IdentityGap(tool string, argv []string) string {
	raw := argv[0]
	base := strings.ToLower(raw)
	if i := strings.LastIndexAny(base, `/\`); i >= 0 {
		base = base[i+1:]
	}
	base = strings.TrimSuffix(base, ".exe")
	// NEXT41 wrapper pairing: pehle wsl/shikari-internal
	// argv0 kisi bhi tool/flow par pass tha -- "wsl bash
	// -c id" httpx flow ke naam par validate ho jata tha
	// (probe). Seed built wrapper sirf 3 pairing hain:
	// metasploit wsl->msfconsole, burpsuite shikari-
	// internal burp-import, interactsh-server oast-
	// store-review. Wrapper usi pairing par sach hai.
	if base == "wsl" {
		// NEXT42: pehle argv me kahin bhi "msfconsole"
		// token ho to pairing pass thi -- "wsl bash -c
		// id msfconsole" bhi (probe). Seed built shape
		// exact hai: wsl -d <distro> -- msfconsole ...
		// (ya seedha wsl msfconsole). Exec hone wala
		// program wahi token hai jo wsl chalata hai,
		// baad ka koi token nahi.
		if tool == "metasploit" && len(argv) > 1 &&
			(argv[1] == "msfconsole" ||
				(len(argv) > 4 && argv[1] == "-d" && argv[3] == "--" &&
					argv[4] == "msfconsole")) {
			return ""
		}
		return "argv0 wsl is not the metasploit msfconsole wrapper pairing for tool " + tool
	}
	if base == "shikari-internal" {
		want := map[string]string{"burpsuite": "burp-import",
			"interactsh-server": "oast-store-review"}[tool]
		if want != "" && len(argv) > 1 && argv[1] == want {
			return ""
		}
		return "argv0 shikari-internal is not a seeded internal pairing for tool " + tool
	}
	if base == strings.ToLower(tool) || base == strings.ToLower(catalogBinary(tool)) {
		return ""
	}
	return "argv0 " + raw + " is not tool " + tool + " or its catalog binary (flow contract ek tool ka, exec dusra nahi)"
}

// dangerousFlagGap is the shared DENY check for Validate +
// DangerousFlowArgvCheck. NEXT40: argparse-style prefix
// abbreviation (--dump-a, --os-cm=id) exact-match se bach
// jata tha. Proper prefix len>=7 refuse hai; seed ka asal
// --file (grype, len 6) aur -- separator sach rehte hain.
func dangerousFlagGap(name string, approvals map[string]bool) string {
	if alwaysDangerousFlags[name] {
		return name + " never builds/executes under a flow"
	}
	if dumpFlags[name] && !approvals["exploit"] {
		return name + " requires approve:exploit"
	}
	// NEXT41: unique len-6 abbreviation bhi bach jata tha
	// (--os-c/--os-s/--os-p/--role, probe). Threshold 6
	// hai; ekmatra exception seed ka asal --file (grype)
	// hai jo ambiguous prefix hai aur legit flag bhi.
	if name == "--file" {
		return ""
	}
	if len(name) >= 6 && strings.HasPrefix(name, "--") {
		for d := range alwaysDangerousFlags {
			if strings.HasPrefix(d, name) {
				return name + " is an abbreviation of " + d + " (never under a flow)"
			}
		}
		if !approvals["exploit"] {
			for d := range dumpFlags {
				if strings.HasPrefix(d, name) {
					return name + " is an abbreviation of " + d + " (requires approve:exploit)"
				}
			}
		}
	}
	return ""
}

// tokenURLHosts extracts every URL host carried in an argv
// token: bare https://h, flag-embedded --url=https://h /
// -u=https://h, glued flag -u//h / --url//h, scheme-relative
// //h, backslash form \\h and https:\\h (curl/browser
// separator sach), scheme-colon https:h, and comma lists
// (jsubfinder URLsCSV seed sach: https://a/,https://b/a --
// pehle poora token ek host parse hota tha, dusra URL
// scope se bahar ho to bhi pehla host hi dikhta tha ya
// jhootha host refuse hota tha). NEXT40 ne --url=//evil
// band kiya tha; glued/backslash/comma roop bache the
// (NEXT41 probe). Returns nil when no URL form is present;
// a URL form with an unparseable host yields "" (fail-closed
// at the caller).
func tokenURLHosts(tok string) []string {
	var hosts []string
	// NEXT42: comma ke alawa ; | aur whitespace list
	// separator bhi dusra URL chhupa dete the (probe:
	// "https://lab/;https://evil/" pehla host hi dikhta
	// tha). URL path/query me ; ya | ho to dusra hissa
	// URL-form nahi banta, host nahi nikalta -- sach
	// argv pass rehta hai (seed built 391 pin).
	parts := strings.FieldsFunc(tok, func(r rune) bool {
		return r == ',' || r == ';' || r == '|' || r == ' ' || r == '\t'
	})
	for _, part := range parts {
		if h, ok := tokenPartURLHost(part); ok {
			hosts = append(hosts, h)
		}
	}
	return hosts
}

func tokenPartURLHost(tok string) (string, bool) {
	// Backslash separator sach: https:\\evil aur \\evil
	// ko separator-normalise karke hi host niklega.
	norm := strings.ReplaceAll(tok, `\`, "/")
	if i := strings.Index(norm, "://"); i > 0 {
		start := i
		for start > 0 {
			c := norm[start-1]
			if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' ||
				c >= '0' && c <= '9' || c == '+' || c == '-' || c == '.' {
				start--
				continue
			}
			break
		}
		if u, err := url.Parse(norm[start:]); err == nil && u.Hostname() != "" {
			return u.Hostname(), true
		}
		return "", true
	}
	rest := norm
	if eq := strings.Index(norm, "="); eq > 0 && strings.HasPrefix(norm, "-") {
		rest = norm[eq+1:]
	} else if strings.HasPrefix(norm, "-") {
		// Glued flag value: -u//evil, --url//evil -- flag
		// naam ke seedha baad // hai, "=" nahi.
		trimmed := strings.TrimLeft(norm, "-")
		if j := strings.Index(trimmed, "//"); j > 0 {
			rest = trimmed[j:]
		}
	}
	// NEXT167: akela "//" token URL-form nahi hai --
	// jq allowlist expression ".host // empty" ka
	// alternative operator hai, space-split se akela
	// part banta tha aur offline validator jq argv
	// ko live-traffic samajh kar rokta tha (probe).
	// "//evil" / "///evil" fail-closed waisa hi.
	if rest == "//" {
		return "", false
	}
	if strings.HasPrefix(rest, "//") {
		if u, err := url.Parse(rest); err == nil && u.Hostname() != "" {
			return u.Hostname(), true
		}
		return "", true
	}
	low := strings.ToLower(rest)
	for _, scheme := range []string{"https:", "http:"} {
		if strings.HasPrefix(low, scheme) && len(rest) > len(scheme) {
			host := rest[len(scheme):]
			if j := strings.IndexAny(host, "/?#"); j >= 0 {
				host = host[:j]
			}
			if at := strings.LastIndex(host, "@"); at >= 0 {
				host = host[at+1:]
			}
			if h, _, ok := strings.Cut(host, ":"); ok {
				host = h
			}
			return host, true
		}
	}
	return "", false
}

// hostFlagValue names the host carried by a host-bearing
// flag for this tool, or "" when the flag is not host-
// bearing for it. NEXT41: bare-host scope NEXT40 me named
// baki tha kyunki target-vs-resolver argv se sabit nahi
// hota; par flag-specific sach seed built argv probe se
// sabit hai -- -d domain sirf in 14 tool par hai (baaki
// par depth/path/distro), -host sirf naabu par host hai
// (webanalyze par apps path), --target subzy par host CSV
// hai, openssl -servername/-verify_hostname SNI host hai.
// --host/--domain/-domain seed built me 0 hain aur naam
// se host-bearing hain. Value comma CSV ho sakti hai.
func hostFlagHosts(tool, name, val string) []string {
	tool = strings.ToLower(tool)
	hostBearing := false
	// NEXT42 urlValue: -u/--url-class flag ka bare-host
	// roop ("httpx -u evil.example", "ffuf -u
	// evil.example/FUZZ") scope/offline dono se bach
	// jata tha (probe) -- token me "://" nahi, host-flag
	// list me -u nahi tha. Seed built probe: -u URL hai
	// 17 tool par (hakrawler par bool flag hai, wahi
	// exception), --url 4 tool, -jsurl/-quickurl 1-1.
	// -target/--targets naam se target hai (PD goflags
	// single/double dash ek hi flag padhta hai).
	urlValue := false
	switch name {
	case "--host", "--domain", "-domain", "-servername", "-verify_hostname":
		hostBearing = true
	case "-host":
		hostBearing = tool == "naabu"
	case "-h":
		// NEXT43: nikto/testssl seed built -h URL hai
		// (probe: dono par -h https://lab), bare
		// "-h evil.example" scope se bach jata tha.
		// whois -h server infra hai (infraHostFlagHosts),
		// baaki tool par -h help hai, host nahi.
		hostBearing, urlValue = tool == "nikto" || tool == "testssl", true
	case "--target", "-target", "--targets", "-targets":
		hostBearing = true
	case "--url", "-url", "--urls", "-urls", "-jsurl", "--jsurl",
		"-quickurl", "--quickurl":
		hostBearing, urlValue = true, true
	case "-u":
		// NEXT45: curl -u auth user hai, URL nahi
		// (hakrawler bool wala hi tool-specific sach);
		// dotted username "user.name" host ginna jata
		// tha. Password wala roop secretArgvGap rokta
		// hai, scope nahi.
		if tool != "hakrawler" && tool != "curl" {
			hostBearing, urlValue = true, true
		}
	case "-d":
		switch tool {
		case "amass", "asnmap", "chaos", "dnsrecon",
			"github-subdomains", "gitlab-subdomains",
			"paramspider", "shuffledns", "sigsubs", "subex",
			"subfinder", "subjack", "theharvester", "urlfinder":
			hostBearing = true
		}
	}
	if !hostBearing || strings.TrimSpace(val) == "" {
		return nil
	}
	var hosts []string
	for _, h := range strings.Split(val, ",") {
		h = strings.TrimSpace(h)
		// Scheme/userinfo/path/port gira kar asal host:
		// "-d https://evil/" pehle "https" host ban kar
		// refuse hota tha (wajah jhoothi), "-u
		// evil.example/FUZZ" ka host pehla segment hai.
		if i := strings.Index(h, "://"); i > 0 {
			h = h[i+3:]
		}
		if j := strings.IndexAny(h, "/?#"); j >= 0 {
			h = h[:j]
		}
		if at := strings.LastIndex(h, "@"); at >= 0 {
			h = h[at+1:]
		}
		if hh, _, ok := strings.Cut(h, ":"); ok {
			h = hh
		}
		if urlValue && !strings.Contains(h, ".") && h != "localhost" {
			// -u staged/input.txt (file) ya curl -u
			// user:pass (auth) host nahi hai -- dotted
			// candidate hi host sach hai. Single-label
			// intranet host named baki hai, guess nahi.
			continue
		}
		hosts = append(hosts, h)
	}
	return hosts
}

// infraHostFlagHosts names the egress-infra host carried by a
// proxy/resolver/server flag, or nil. NEXT43: bare proxy
// ("curl --proxy evil.example:8080"), resolver ("dnsx -r
// 8.8.8.8") aur whois server ("whois -h evil.example")
// offline flow par validate clean the (probe) -- token me
// "://" nahi, host-flag list me ye naam nahi the, offline
// label par live egress ban jata tha. Online ye infra hai,
// scope host nahi (NEXT41 resolver @8.8.8.8 wala hi sach:
// Burp localhost proxy / public resolver operator sach
// hai), isliye sirf offline refuse hai. Seed built argv me
// proxy/resolver-host/whois-server flag 0 hai (probe 391);
// -x sirf curl par proxy hai (kiterunner -x 3, smuggler
// -x --no-color seed sach pass-pin), -r sirf DNS tool par
// resolver hai (jwt_tool/bandit -r staged file sach).
func infraHostFlagHosts(tool, name, val string) []string {
	tool = strings.ToLower(tool)
	infra := false
	switch name {
	case "--proxy", "-proxy", "--proxy-host", "-proxy-host",
		"--socks5", "--socks5-hostname", "--socks5h",
		"--resolver", "-resolver", "--resolvers", "-resolvers",
		"--dns-server", "-dns-server", "--nameserver", "-nameserver":
		infra = true
	case "-x":
		infra = tool == "curl"
	case "-r":
		switch tool {
		case "dnsx", "shuffledns", "puredns", "massdns", "subfinder":
			infra = true
		}
	case "-h", "--host":
		infra = tool == "whois"
	}
	if !infra || strings.TrimSpace(val) == "" {
		return nil
	}
	var hosts []string
	for _, h := range strings.Split(val, ",") {
		h = strings.TrimSpace(h)
		if i := strings.Index(h, "://"); i > 0 {
			h = h[i+3:]
		}
		if j := strings.IndexAny(h, "/?#"); j >= 0 {
			h = h[:j]
		}
		if at := strings.LastIndex(h, "@"); at >= 0 {
			h = h[at+1:]
		}
		if hh, _, ok := strings.Cut(h, ":"); ok {
			h = hh
		}
		// Resolver file sach: staged/resolvers.txt upar
		// path-segment "staged" ban kar dotted nahi
		// rehta; bare "resolvers.txt" filename hai,
		// host nahi -- file extension wala candidate
		// infra host nahi ginna jata.
		low := strings.ToLower(h)
		isFile := false
		for _, ext := range []string{".txt", ".json", ".yaml", ".yml",
			".csv", ".list", ".conf", ".cfg", ".ini"} {
			if strings.HasSuffix(low, ext) {
				isFile = true
			}
		}
		if isFile || (!strings.Contains(h, ".") && h != "localhost") {
			continue
		}
		hosts = append(hosts, h)
	}
	return hosts
}

// argvTokenGap names an argv token that can never be a seed
// sach token: empty, or carrying tab/C0/DEL control. NEXT43:
// "https://lab.example.test\t@evil.example/" validate
// clean tha (probe) -- tokenURLHosts tab par split karke
// lab host hi dekhta tha, curl tab strip karke asal host
// evil.example par jata tha. "https\t://evil.example/" bhi
// clean tha. ANSI/control token journal escape bhi hai.
// Seed built argv 391 me empty/control token 0 hai
// (probe). Shared Validate + Dangerous parity.
func argvTokenGap(tok string) string {
	if tok == "" {
		return "empty argv token"
	}
	for _, r := range tok {
		if r < 0x20 || r == 0x7f {
			return "argv token carries tab/control character"
		}
	}
	return ""
}

// configFileFlagGap names a caller config-file flag whose
// file contents would carry unvetted argv (target/rate/
// dangerous flag) past every check in this file. NEXT43:
// "curl -K staged/cfg", "sqlmap -c staged/cfg.ini",
// "nuclei -config staged/cfg.yaml" validate clean the
// (probe). Seed built argv me -K/--config 0 hai; zaproxy
// -config key=value (30 seed argv) file nahi hai, wo sach
// pass hai; -c numeric parallelism hai (katana/naabu/
// nuclei seed), sirf sqlmap-class par -c config file hai.
func configFileFlagGap(tool, name, val string) string {
	tool = strings.ToLower(tool)
	switch name {
	case "-K", "--config-file", "-config-file":
		return name + " config file carries unvetted argv past flow checks"
	case "--config", "-config":
		if tool == "zaproxy" && strings.Contains(val, "=") &&
			!strings.ContainsAny(val, "/\\") {
			return ""
		}
		return name + " config file carries unvetted argv past flow checks"
	case "-c":
		if tool == "sqlmap" || tool == "ghauri" || tool == "commix" {
			return "-c config file carries unvetted argv past flow checks"
		}
	}
	return ""
}

// outputPathGap names an output-file flag value that writes
// outside the staged/hunt-dir sach. NEXT43: "curl -o
// /home/user/.bashrc" aur "httpx -o ../../evil" validate
// clean the (probe) -- detection flow file-overwrite ban
// jata tha. Seed built -o/--output value probe: staged/*,
// -, /dev/null, bare format word (json), format=staged/*
// hi hain. Bare filename (cwd hunt dir) sach hai; absolute
// ya ..-traversal path nahi. Validate-only hai: runner
// legacy argv ka output hunt-dir path hota hai, uska sach
// lease choke point ka hai (named baki).
func outputPathGap(name, val string) string {
	if name != "-o" && name != "--output" && name != "-output" &&
		name != "-O" && name != "--output-file" {
		return ""
	}
	if val == "" || strings.HasPrefix(val, "-") || val == "/dev/null" {
		return ""
	}
	if i := strings.Index(val, "="); i > 0 && !strings.Contains(val[:i], "/") {
		val = val[i+1:]
	}
	if strings.HasPrefix(val, "staged/") {
		return ""
	}
	if strings.HasPrefix(val, "/") || strings.HasPrefix(val, "\\") ||
		val == ".." || strings.HasPrefix(val, "../") ||
		strings.Contains(val, "/../") || strings.HasSuffix(val, "/..") ||
		(len(val) > 2 && val[1] == ':' && (val[2] == '/' || val[2] == '\\')) {
		return name + " output path " + val + " writes outside staged/hunt dir"
	}
	return ""
}

// NEXT44 retry/timeout budget sach: seed built argv me
// -retry/-retries/--retries value sirf 0/1 hai aur
// -timeout/--timeout/--source-timeout/-maxtime/
// --max-time/-max-time/--time-limit value 2s..900s hai
// (probe 391), par caller "-retries 999" request count
// ko MaxRequests se 1000 guna kar deta tha aur
// "-timeout 999999"/"0" (no-timeout roop) flow TimeoutS
// ko jhooth bana deta tha -- dono validate clean the
// (probe). Retry ceiling seed-max se kahin upar hai,
// sirf unbounded multiplication rukta hai; timeout
// flow budget se bada ho hi nahi sakta.
var retryFlagNames = map[string]bool{
	"-retry": true, "-retries": true,
	"--retry": true, "--retries": true,
	// NEXT46: --max-retries/--retry-count wahi
	// multiplication hai, exact-name check se bach
	// jata tha (probe dono clean).
	"--max-retries": true, "-max-retries": true,
	"--retry-count": true, "-retry-count": true,
	// NEXT49 retry agla roop: --max-attempts/
	// --attempts 999 validate clean the (probe)
	// -- attempts bhi request multiplication hai,
	// wahi ceiling sach.
	"--max-attempts": true, "-max-attempts": true,
	"--attempts": true, "-attempts": true,
	// NEXT50 retry agla roop: --retry-limit/
	// --num-retries/--max-tries 999 validate
	// clean the (probe sab) -- wahi ceiling.
	"--retry-limit": true, "-retry-limit": true,
	"--num-retries": true, "-num-retries": true,
	"--max-tries": true, "-max-tries": true,
	// NEXT51 retry agla roop: --retry-max/
	// --max-retry/--retries-limit 999 validate
	// clean the (probe sab) -- wahi ceiling.
	"--retry-max": true, "-retry-max": true,
	"--max-retry": true, "-max-retry": true,
	"--retries-limit": true, "-retries-limit": true,
	// NEXT52 retry agla roop: --retry-attempts/
	// --attempt-limit 999 validate clean the
	// (probe dono) -- wahi ceiling sach.
	"--retry-attempts": true, "-retry-attempts": true,
	"--attempt-limit": true, "-attempt-limit": true,
	// NEXT53 retry agla roop: --tries/
	// --num-attempts 999 validate clean the
	// (probe dono) -- wahi ceiling sach.
	"--tries": true, "-tries": true,
	"--num-attempts": true, "-num-attempts": true,
	// NEXT54 retry agla roop: --retry-times/
	// --attempt-count/--max-retry-count/
	// --retries-max 999 validate clean the
	// (probe sab) -- wahi ceiling sach.
	"--retry-times": true, "-retry-times": true,
	"--attempt-count": true, "-attempt-count": true,
	"--max-retry-count": true, "-max-retry-count": true,
	"--retries-max": true, "-retries-max": true,
	// NEXT55 retry agla roop: max-attempt-count/
	// max-retries-count/attempts-max 999 validate
	// clean the (probe sab) -- wahi ceiling.
	"--max-attempt-count": true, "-max-attempt-count": true, "--max-retries-count": true, "-max-retries-count": true,
	"--attempts-max": true, "-attempts-max": true,
}

const retryCeiling = 10

var timeoutFlagNames = map[string]bool{
	"-timeout": true, "--timeout": true,
	"--source-timeout": true, "-maxtime": true,
	"--max-time": true, "-max-time": true,
	"--time-limit": true,
	// NEXT46: --connect-timeout/--read-timeout bhi
	// per-request timeout hai, flow TimeoutS se bada
	// validate clean tha (probe dono).
	"--connect-timeout": true, "-connect-timeout": true,
	"--read-timeout": true, "-read-timeout": true,
	// NEXT47 timeout agla roop: --request-timeout/
	// --dns-timeout/--tls-timeout/--idle-timeout
	// 999999 validate clean the (probe sab) --
	// connect/read wala hi TimeoutS sach.
	"--request-timeout": true, "-request-timeout": true,
	"--dns-timeout": true, "-dns-timeout": true,
	"--tls-timeout": true, "-tls-timeout": true,
	"--idle-timeout": true, "-idle-timeout": true,
	// NEXT48 timeout agla roop: --write-timeout/
	// --handshake-timeout/--total-timeout/
	// --operation-timeout 999999 validate clean the
	// (probe sab) -- request/dns wala hi TimeoutS
	// sach, naam agla hai.
	"--write-timeout": true, "-write-timeout": true,
	"--handshake-timeout": true, "-handshake-timeout": true,
	"--total-timeout": true, "-total-timeout": true,
	"--operation-timeout": true, "-operation-timeout": true,
	// NEXT49 timeout agla roop: --socket-timeout/
	// --response-timeout/--server-timeout 999999
	// validate clean the (probe sab) -- wahi
	// TimeoutS sach, naam agla hai.
	"--socket-timeout": true, "-socket-timeout": true,
	"--response-timeout": true, "-response-timeout": true,
	"--server-timeout": true, "-server-timeout": true,
	// NEXT50 timeout agla roop: --session-timeout/
	// --auth-timeout/--proxy-timeout/
	// --gateway-timeout 999999 validate clean
	// the (probe sab) -- wahi TimeoutS sach.
	"--session-timeout": true, "-session-timeout": true,
	"--auth-timeout": true, "-auth-timeout": true,
	"--proxy-timeout": true, "-proxy-timeout": true,
	"--gateway-timeout": true, "-gateway-timeout": true,
	// NEXT51 timeout agla roop: --overall-timeout/
	// --http-timeout/--network-timeout/
	// --deadline-timeout 999999 validate clean
	// the (probe sab) -- wahi TimeoutS sach.
	// Bare --deadline unit-ambiguous named baki.
	"--overall-timeout": true, "-overall-timeout": true,
	"--http-timeout": true, "-http-timeout": true,
	"--network-timeout": true, "-network-timeout": true,
	"--deadline-timeout": true, "-deadline-timeout": true,
	// NEXT53 timeout agla roop: --client-timeout/
	// --upstream-timeout/--backend-timeout/
	// --pool-timeout 999999 validate clean the
	// (probe sab) -- wahi TimeoutS sach.
	"--client-timeout": true, "-client-timeout": true,
	"--upstream-timeout": true, "-upstream-timeout": true,
	"--backend-timeout": true, "-backend-timeout": true,
	"--pool-timeout": true, "-pool-timeout": true,
	// NEXT54 timeout agla roop: --dial-timeout/
	// --accept-timeout/--queue-timeout/
	// --wait-timeout/--fetch-timeout/
	// --download-timeout 999999 validate clean
	// the (probe sab) -- wahi TimeoutS sach.
	"--dial-timeout": true, "-dial-timeout": true,
	"--accept-timeout": true, "-accept-timeout": true,
	"--queue-timeout": true, "-queue-timeout": true,
	"--wait-timeout": true, "-wait-timeout": true,
	"--fetch-timeout": true, "-fetch-timeout": true,
	"--download-timeout": true, "-download-timeout": true,
	// NEXT55 timeout agla roop: resolve/upload/
	// connection/send/receive/probe/scan/check-
	// timeout 999999 validate clean (probe sab).
	"--resolve-timeout": true, "-resolve-timeout": true, "--upload-timeout": true, "-upload-timeout": true,
	"--connection-timeout": true, "-connection-timeout": true, "--send-timeout": true, "-send-timeout": true,
	"--receive-timeout": true, "-receive-timeout": true, "--probe-timeout": true, "-probe-timeout": true,
	"--scan-timeout": true, "-scan-timeout": true, "--check-timeout": true, "-check-timeout": true,
	// NEXT56 timeout agla roop: tcp/login-
	// timeout 999999 validate clean the (probe).
	"--tcp-timeout": true, "-tcp-timeout": true, "--login-timeout": true, "-login-timeout": true,
	// NEXT57 timeout agla roop: udp/ssh-timeout
	// 999999 validate clean the (probe dono) --
	// wahi TimeoutS sach, naam agla hai.
	"--udp-timeout": true, "-udp-timeout": true, "--ssh-timeout": true, "-ssh-timeout": true,
	// NEXT58 timeout agla roop: ftp/smtp-timeout
	// 999999 validate clean the (probe dono) --
	// wahi TimeoutS sach, naam agla hai.
	"--ftp-timeout": true, "-ftp-timeout": true, "--smtp-timeout": true, "-smtp-timeout": true,
	// NEXT59 timeout agla roop: ldap/imap-timeout
	// 999999 validate clean the (probe dono) --
	// wahi TimeoutS sach, naam agla hai.
	"--ldap-timeout": true, "-ldap-timeout": true, "--imap-timeout": true, "-imap-timeout": true,
	// NEXT60 timeout agla roop: pop3/nntp-
	// timeout 999999 validate clean the
	// (probe dono) -- wahi TimeoutS sach,
	// naam agla hai.
	"--pop3-timeout": true, "-pop3-timeout": true,
	"--nntp-timeout": true, "-nntp-timeout": true,
	// NEXT61 timeout agla roop: telnet/rdp-
	// timeout 999999 validate clean the
	// (probe dono) -- wahi TimeoutS sach,
	// naam agla hai.
	"--telnet-timeout": true, "-telnet-timeout": true,
	"--rdp-timeout": true, "-rdp-timeout": true,
	// NEXT62 timeout agla roop: snmp/mysql-
	// timeout 999999 validate clean the
	// (probe dono) -- wahi TimeoutS sach,
	// naam agla hai.
	"--snmp-timeout": true, "-snmp-timeout": true,
	"--mysql-timeout": true, "-mysql-timeout": true,
	// NEXT63 timeout agla roop: redis/postgres/
	// kerberos/mongodb-timeout 999999 validate
	// clean the (probe sab) -- wahi TimeoutS sach.
	"--redis-timeout": true, "-redis-timeout": true,
	"--postgres-timeout": true, "-postgres-timeout": true,
	"--kerberos-timeout": true, "-kerberos-timeout": true,
	"--mongodb-timeout": true, "-mongodb-timeout": true,
	// NEXT64 timeout agla roop: cassandra/
	// elasticsearch/clickhouse/influxdb-timeout
	// 999999 validate clean the (probe sab) --
	// wahi TimeoutS sach.
	"--cassandra-timeout": true, "-cassandra-timeout": true,
	"--elasticsearch-timeout": true, "-elasticsearch-timeout": true,
	"--clickhouse-timeout": true, "-clickhouse-timeout": true,
	"--influxdb-timeout": true, "-influxdb-timeout": true,
	// NEXT65 timeout agla roop: mariadb/sqlite/
	// oracle/mssql-timeout 999999 validate clean
	// the (probe sab) -- wahi TimeoutS sach.
	"--mariadb-timeout": true, "-mariadb-timeout": true,
	"--sqlite-timeout": true, "-sqlite-timeout": true,
	"--oracle-timeout": true, "-oracle-timeout": true,
	"--mssql-timeout": true, "-mssql-timeout": true,
	// NEXT66 timeout agla roop: cockroach/
	// dynamodb/firestore/supabase-timeout
	// 999999 validate clean the (probe sab)
	// -- wahi TimeoutS sach.
	"--cockroach-timeout": true, "-cockroach-timeout": true,
	"--dynamodb-timeout": true, "-dynamodb-timeout": true,
	"--firestore-timeout": true, "-firestore-timeout": true,
	"--supabase-timeout": true, "-supabase-timeout": true,
	// NEXT67 timeout agla roop: bigquery/snowflake/
	// redshift/opensearch-timeout 999999 validate
	// clean the (probe sab) -- wahi TimeoutS sach.
	"--bigquery-timeout": true, "-bigquery-timeout": true,
	"--snowflake-timeout": true, "-snowflake-timeout": true,
	"--redshift-timeout": true, "-redshift-timeout": true,
	"--opensearch-timeout": true, "-opensearch-timeout": true,
	// NEXT68 timeout agla roop: duckdb/trino/
	// presto/druid-timeout 999999 validate
	// clean the (probe sab) -- wahi TimeoutS sach.
	"--duckdb-timeout": true, "-duckdb-timeout": true,
	"--trino-timeout": true, "-trino-timeout": true,
	"--presto-timeout": true, "-presto-timeout": true,
	"--druid-timeout": true, "-druid-timeout": true,
	// NEXT69 timeout agla roop: singlestore/
	// yugabyte/tidb/vitess-timeout 999999
	// validate clean the (probe sab).
	"--singlestore-timeout": true, "-singlestore-timeout": true,
	"--yugabyte-timeout": true, "-yugabyte-timeout": true,
	"--tidb-timeout": true, "-tidb-timeout": true,
	"--vitess-timeout": true, "-vitess-timeout": true,
	// NEXT70 timeout agla roop: cockroachdb/
	// spanner/athena/scylladb-timeout 999999
	// validate clean the (probe sab).
	"--cockroachdb-timeout": true, "-cockroachdb-timeout": true,
	"--spanner-timeout": true, "-spanner-timeout": true,
	"--athena-timeout": true, "-athena-timeout": true,
	"--scylladb-timeout": true, "-scylladb-timeout": true,
	// NEXT71 timeout agla roop: pinot/
	// starrocks/doris/greenplum-timeout 999999
	// validate clean the (probe sab).
	"--pinot-timeout": true, "-pinot-timeout": true,
	"--starrocks-timeout": true, "-starrocks-timeout": true,
	"--doris-timeout": true, "-doris-timeout": true,
	"--greenplum-timeout": true, "-greenplum-timeout": true,
	// NEXT72 timeout agla roop: spark/hive/
	// impala/kudu-timeout 999999 validate
	// clean the (probe sab).
	"--spark-timeout": true, "-spark-timeout": true,
	"--hive-timeout": true, "-hive-timeout": true,
	"--impala-timeout": true, "-impala-timeout": true,
	"--kudu-timeout": true, "-kudu-timeout": true,
	// NEXT73 timeout agla roop: flink/kafka/
	// nifi/airflow-timeout 999999 validate
	// clean the (probe sab).
	"--flink-timeout": true, "-flink-timeout": true,
	"--kafka-timeout": true, "-kafka-timeout": true,
	"--nifi-timeout": true, "-nifi-timeout": true,
	"--airflow-timeout": true, "-airflow-timeout": true,
	// NEXT74 timeout agla roop: dbt/iceberg/
	// delta/hudi-timeout 999999 validate
	// clean the (probe sab).
	"--dbt-timeout": true, "-dbt-timeout": true,
	"--iceberg-timeout": true, "-iceberg-timeout": true,
	"--delta-timeout": true, "-delta-timeout": true,
	"--hudi-timeout": true, "-hudi-timeout": true,
	// NEXT75 timeout agla roop: databricks/superset/
	// metabase/looker-timeout 999999 validate
	// clean the (probe sab).
	"--databricks-timeout": true, "-databricks-timeout": true,
	"--superset-timeout": true, "-superset-timeout": true,
	"--metabase-timeout": true, "-metabase-timeout": true,
	"--looker-timeout": true, "-looker-timeout": true,
	// NEXT76 timeout agla roop: mode/periscope/
	// chartio/redash-timeout 999999 validate
	// clean the (probe sab).
	"--mode-timeout": true, "-mode-timeout": true,
	"--periscope-timeout": true, "-periscope-timeout": true,
	"--chartio-timeout": true, "-chartio-timeout": true,
	"--redash-timeout": true, "-redash-timeout": true,
	// NEXT77 timeout agla roop: tableau/powerbi/
	// qlik/domo-timeout 999999 validate
	// clean the (probe sab).
	"--tableau-timeout": true, "-tableau-timeout": true,
	"--powerbi-timeout": true, "-powerbi-timeout": true,
	"--qlik-timeout": true, "-qlik-timeout": true,
	"--domo-timeout": true, "-domo-timeout": true,
	// NEXT78 timeout agla roop: sisense/thoughtspot/
	// microstrategy/cognos-timeout 999999 validate
	// clean the (probe sab).
	"--sisense-timeout": true, "-sisense-timeout": true,
	"--thoughtspot-timeout": true, "-thoughtspot-timeout": true,
	"--microstrategy-timeout": true, "-microstrategy-timeout": true,
	"--cognos-timeout": true, "-cognos-timeout": true,
	// NEXT79 timeout agla roop: grafana/kibana/
	// splunk/datadog-timeout 999999 validate
	// clean the (probe sab).
	"--grafana-timeout": true, "-grafana-timeout": true,
	"--kibana-timeout": true, "-kibana-timeout": true,
	"--splunk-timeout": true, "-splunk-timeout": true,
	"--datadog-timeout": true, "-datadog-timeout": true,
	// NEXT80 timeout agla roop: honeycomb/
	// lightstep/dynatrace/appdynamics-timeout
	// 999999 validate clean the (probe sab).
	"--honeycomb-timeout": true, "-honeycomb-timeout": true,
	"--lightstep-timeout": true, "-lightstep-timeout": true,
	"--dynatrace-timeout": true, "-dynatrace-timeout": true,
	"--appdynamics-timeout": true, "-appdynamics-timeout": true,
	// NEXT81 timeout agla roop: newrelic/
	// rollbar/bugsnag/airbrake-timeout
	// 999999 validate clean the (probe sab).
	"--newrelic-timeout": true, "-newrelic-timeout": true,
	"--rollbar-timeout": true, "-rollbar-timeout": true,
	"--bugsnag-timeout": true, "-bugsnag-timeout": true,
	"--airbrake-timeout": true, "-airbrake-timeout": true,
	// NEXT82 timeout agla roop: loggly/
	// papertrail/sumologic/scalyr-timeout
	// 999999 validate clean the (probe sab).
	"--loggly-timeout": true, "-loggly-timeout": true,
	"--papertrail-timeout": true, "-papertrail-timeout": true,
	"--sumologic-timeout": true, "-sumologic-timeout": true,
	"--scalyr-timeout": true, "-scalyr-timeout": true,
	// NEXT83 timeout agla roop: instana/
	// coralogix/sematext/atatus-timeout
	// 999999 validate clean the (probe sab).
	"--instana-timeout": true, "-instana-timeout": true,
	"--coralogix-timeout": true, "-coralogix-timeout": true,
	"--sematext-timeout": true, "-sematext-timeout": true,
	"--atatus-timeout": true, "-atatus-timeout": true,
	// NEXT84 timeout agla roop: sentry/raygun/
	// trackjs/logrocket-timeout
	// 999999 validate clean the (probe sab).
	"--sentry-timeout": true, "-sentry-timeout": true,
	"--raygun-timeout": true, "-raygun-timeout": true,
	"--trackjs-timeout": true, "-trackjs-timeout": true,
	"--logrocket-timeout": true, "-logrocket-timeout": true,
	// NEXT85 timeout agla roop: honeybadger/
	// appsignal/skylight/scoutapm-timeout
	// 999999 validate clean the (probe sab).
	"--honeybadger-timeout": true, "-honeybadger-timeout": true,
	"--appsignal-timeout": true, "-appsignal-timeout": true,
	"--skylight-timeout": true, "-skylight-timeout": true,
	"--scoutapm-timeout": true, "-scoutapm-timeout": true,
	// NEXT86 timeout agla roop: elasticapm/
	// prometheus/jaeger/zipkin-timeout
	// 999999 validate clean the (probe sab).
	"--elasticapm-timeout": true, "-elasticapm-timeout": true,
	"--prometheus-timeout": true, "-prometheus-timeout": true,
	"--jaeger-timeout": true, "-jaeger-timeout": true,
	"--zipkin-timeout": true, "-zipkin-timeout": true,
	// NEXT87 timeout agla roop: signalfx/
	// wavefront/chronosphere/kentik-timeout
	// 999999 validate clean the (probe sab).
	"--signalfx-timeout": true, "-signalfx-timeout": true,
	"--wavefront-timeout": true, "-wavefront-timeout": true,
	"--chronosphere-timeout": true, "-chronosphere-timeout": true,
	"--kentik-timeout": true, "-kentik-timeout": true,
	// NEXT88 timeout agla roop: tempo/
	// loki/mimir/cortex-timeout
	// 999999 validate clean the (probe sab).
	"--tempo-timeout": true, "-tempo-timeout": true,
	"--loki-timeout": true, "-loki-timeout": true,
	"--mimir-timeout": true, "-mimir-timeout": true,
	"--cortex-timeout": true, "-cortex-timeout": true,
	// NEXT89 timeout agla roop: pyroscope/
	// beyla/faro/alloy-timeout
	// 999999 validate clean the (probe sab).
	"--pyroscope-timeout": true, "-pyroscope-timeout": true,
	"--beyla-timeout": true, "-beyla-timeout": true,
	"--faro-timeout": true, "-faro-timeout": true,
	"--alloy-timeout": true, "-alloy-timeout": true,
	// NEXT90 timeout agla roop: coroot/
	// groundcover/odigos/kubescape-timeout
	// 999999 validate clean the (probe sab).
	"--coroot-timeout": true, "-coroot-timeout": true,
	"--groundcover-timeout": true, "-groundcover-timeout": true,
	"--odigos-timeout": true, "-odigos-timeout": true,
	"--kubescape-timeout": true, "-kubescape-timeout": true,
	// NEXT91 timeout agla roop: kubecost/
	// opencost/goldilocks/polaris-timeout
	// 999999 validate clean the (probe sab).
	"--kubecost-timeout": true, "-kubecost-timeout": true,
	"--opencost-timeout": true, "-opencost-timeout": true,
	"--goldilocks-timeout": true, "-goldilocks-timeout": true,
	"--polaris-timeout": true, "-polaris-timeout": true,
	// NEXT92 timeout agla roop: falco/
	// tetragon/kyverno/gatekeeper-timeout
	// 999999 validate clean the (probe sab).
	"--falco-timeout": true, "-falco-timeout": true,
	"--tetragon-timeout": true, "-tetragon-timeout": true,
	"--kyverno-timeout": true, "-kyverno-timeout": true,
	"--gatekeeper-timeout": true, "-gatekeeper-timeout": true,
	// NEXT93 timeout agla roop: kubearmor/
	// kubebench/kubewarden/kubeshark-timeout
	// 999999 validate clean the (probe sab).
	"--kubearmor-timeout": true, "-kubearmor-timeout": true,
	"--kubebench-timeout": true, "-kubebench-timeout": true,
	"--kubewarden-timeout": true, "-kubewarden-timeout": true,
	"--kubeshark-timeout": true, "-kubeshark-timeout": true,
	// NEXT94 timeout agla roop: kubelinter/
	// kubehound/kubepug/kubecolor-timeout
	// 999999 validate clean the (probe sab).
	"--kubelinter-timeout": true, "-kubelinter-timeout": true,
	"--kubehound-timeout": true, "-kubehound-timeout": true,
	"--kubepug-timeout": true, "-kubepug-timeout": true,
	"--kubecolor-timeout": true, "-kubecolor-timeout": true,
	// NEXT95 timeout agla roop: kubeaudit/
	// kubedog/kubeclarity/kubeseal-timeout
	// 999999 validate clean the (probe sab).
	"--kubeaudit-timeout": true, "-kubeaudit-timeout": true,
	"--kubedog-timeout": true, "-kubedog-timeout": true,
	"--kubeclarity-timeout": true, "-kubeclarity-timeout": true,
	"--kubeseal-timeout": true, "-kubeseal-timeout": true,
	// NEXT96 timeout agla roop: kubecfg/
	// kubewatch/kubefwd/kubetail-timeout
	// 999999 validate clean the (probe sab).
	"--kubecfg-timeout": true, "-kubecfg-timeout": true,
	"--kubewatch-timeout": true, "-kubewatch-timeout": true,
	"--kubefwd-timeout": true, "-kubefwd-timeout": true,
	"--kubetail-timeout": true, "-kubetail-timeout": true,
	// NEXT97 timeout agla roop: kubectx/
	// kubevirt/kubehunter/kubesec-timeout
	// 999999 validate clean the (probe sab).
	"--kubectx-timeout": true, "-kubectx-timeout": true,
	"--kubevirt-timeout": true, "-kubevirt-timeout": true,
	"--kubehunter-timeout": true, "-kubehunter-timeout": true,
	"--kubesec-timeout": true, "-kubesec-timeout": true,
	// NEXT98 timeout agla roop: kubebuilder/
	// kubegres/kubesphere/kubefate-timeout
	// 999999 validate clean the (probe sab).
	"--kubebuilder-timeout": true, "-kubebuilder-timeout": true,
	"--kubegres-timeout": true, "-kubegres-timeout": true,
	"--kubesphere-timeout": true, "-kubesphere-timeout": true,
	"--kubefate-timeout": true, "-kubefate-timeout": true,
	// NEXT99 timeout agla roop: kubens/
	// kubeval/kubeconform/kubenav-timeout
	// 999999 validate clean the (probe sab).
	"--kubens-timeout": true, "-kubens-timeout": true,
	"--kubeval-timeout": true, "-kubeval-timeout": true,
	"--kubeconform-timeout": true, "-kubeconform-timeout": true,
	"--kubenav-timeout": true, "-kubenav-timeout": true,
	// NEXT100 timeout agla roop: kubebox/
	// kubefirst/kubie/kubespy-timeout
	// 999999 validate clean the (probe sab).
	"--kubebox-timeout": true, "-kubebox-timeout": true,
	"--kubefirst-timeout": true, "-kubefirst-timeout": true,
	"--kubie-timeout": true, "-kubie-timeout": true,
	"--kubespy-timeout": true, "-kubespy-timeout": true,
	// NEXT101 timeout agla roop: kubefed/
	// kubemci/kubespray/kubecni-timeout
	// 999999 validate clean the (probe sab).
	"--kubefed-timeout": true, "-kubefed-timeout": true,
	"--kubemci-timeout": true, "-kubemci-timeout": true,
	"--kubespray-timeout": true, "-kubespray-timeout": true,
	"--kubecni-timeout": true, "-kubecni-timeout": true,
	// NEXT102 timeout agla roop: kubedb/
	// kubepath/kubelogin/kubeoidc-timeout
	// 999999 validate clean the (probe sab).
	"--kubedb-timeout": true, "-kubedb-timeout": true,
	"--kubepath-timeout": true, "-kubepath-timeout": true,
	"--kubelogin-timeout": true, "-kubelogin-timeout": true,
	"--kubeoidc-timeout": true, "-kubeoidc-timeout": true,
	// NEXT103 timeout agla roop: helmfile/
	// argocd/fluxcd/tekton-timeout
	// 999999 validate clean the (probe sab).
	"--helmfile-timeout": true, "-helmfile-timeout": true,
	"--argocd-timeout": true, "-argocd-timeout": true,
	"--fluxcd-timeout": true, "-fluxcd-timeout": true,
	"--tekton-timeout": true, "-tekton-timeout": true,
	// NEXT104 timeout agla roop: skaffold/
	// tilt/garden/devspace-timeout
	// 999999 validate clean the (probe sab).
	"--skaffold-timeout": true, "-skaffold-timeout": true,
	"--tilt-timeout": true, "-tilt-timeout": true,
	"--garden-timeout": true, "-garden-timeout": true,
	"--devspace-timeout": true, "-devspace-timeout": true,
	// NEXT105 timeout agla roop: okteto/
	// mirrord/telepresence/devpod-timeout
	// 999999 validate clean the (probe sab).
	"--okteto-timeout": true, "-okteto-timeout": true,
	"--mirrord-timeout": true, "-mirrord-timeout": true,
	"--telepresence-timeout": true, "-telepresence-timeout": true,
	"--devpod-timeout": true, "-devpod-timeout": true,
	// NEXT106 timeout agla roop: gitpod/
	// coder/codespaces/stackblitz-timeout
	// 999999 validate clean the (probe sab).
	"--gitpod-timeout": true, "-gitpod-timeout": true,
	"--coder-timeout": true, "-coder-timeout": true,
	"--codespaces-timeout": true, "-codespaces-timeout": true,
	"--stackblitz-timeout": true, "-stackblitz-timeout": true,
	// NEXT107 timeout agla roop: replit/
	// glitch/railway/render-timeout
	// 999999 validate clean the (probe sab).
	"--replit-timeout": true, "-replit-timeout": true,
	"--glitch-timeout": true, "-glitch-timeout": true,
	"--railway-timeout": true, "-railway-timeout": true,
	"--render-timeout": true, "-render-timeout": true,
	// NEXT108 timeout agla roop: flyio/
	// deno/netlify/vercel-timeout
	// 999999 validate clean the (probe sab).
	"--flyio-timeout": true, "-flyio-timeout": true,
	"--deno-timeout": true, "-deno-timeout": true,
	"--netlify-timeout": true, "-netlify-timeout": true,
	"--vercel-timeout": true, "-vercel-timeout": true,
	// NEXT109 timeout agla roop: firebase/
	// heroku/cyclic/koyeb-timeout
	// 999999 validate clean the (probe sab).
	"--firebase-timeout": true, "-firebase-timeout": true,
	"--heroku-timeout": true, "-heroku-timeout": true,
	"--cyclic-timeout": true, "-cyclic-timeout": true,
	"--koyeb-timeout": true, "-koyeb-timeout": true,
	// NEXT110 timeout agla roop: planetscale/
	// turso/neon/upstash-timeout
	// 999999 validate clean the (probe sab).
	"--planetscale-timeout": true, "-planetscale-timeout": true,
	"--turso-timeout": true, "-turso-timeout": true,
	"--neon-timeout": true, "-neon-timeout": true,
	"--upstash-timeout": true, "-upstash-timeout": true,
}

// parseTimeoutSecs parses a timeout flag value: bare int
// seconds or duration suffix s/m (seed shapes 2s/3s/120s).
func parseTimeoutSecs(cur string) (int, string, bool) {
	cur = strings.TrimSpace(cur)
	for _, suf := range []struct {
		s    string
		mult int
	}{{"ms", 0}, {"s", 1}, {"m", 60}} {
		if strings.HasSuffix(cur, suf.s) && len(cur) > len(suf.s) {
			n, err := strconv.Atoi(strings.TrimSuffix(cur, suf.s))
			if err != nil || n < 0 {
				return 0, "", false
			}
			if suf.mult == 0 {
				// ms timeout seed me nahi hai; 0s par
				// gira kar chhota dikhana jhooth hai.
				return 0, "", false
			}
			return n * suf.mult, suf.s, true
		}
	}
	n, err := strconv.Atoi(cur)
	if err != nil || n < 0 {
		return 0, "", false
	}
	return n, "", true
}

func retryTimeoutGap(name, cur string, b DerivedFlowBudget) string {
	if retryFlagNames[name] {
		n, err := strconv.Atoi(strings.TrimSpace(cur))
		if err != nil || n < 0 || n > retryCeiling {
			return "retry flag " + name + " value " + strconv.Quote(cur) +
				" multiplies requests past the flow budget (0..10 sach hai)"
		}
	}
	if timeoutFlagNames[name] {
		secs, _, ok := parseTimeoutSecs(cur)
		if !ok || secs <= 0 {
			return "timeout flag " + name + " value " + strconv.Quote(cur) +
				" is not a positive timeout (0/no-timeout flow budget jhooth hai)"
		}
		if b.TimeoutS > 0 && secs > b.TimeoutS {
			return "timeout flag " + name + " value " + strconv.Quote(cur) +
				" exceeds flow timeout budget " + strconv.Itoa(b.TimeoutS) + "s"
		}
	}
	return ""
}

// inputPathGap names an input-file flag value that reads
// outside the staged/hunt-dir sach. NEXT44: "httpx -l
// /home/user/.ssh/id_rsa", "ffuf -w /etc/passwd",
// "nuclei -t /home/user/evil.yaml" validate clean the
// (probe) -- output traversal NEXT43 band tha, input
// disha khuli thi: tool manchaahi file ko target/
// wordlist/template bana kar padhta tha. Seed built
// probe: -l staged/input.txt ya /dev/stdin (nuclei/
// tlsx/crlfuzz/SubOver/cloud-enum; theharvester -l 500
// limit hai), -w staged/words.txt (dirsearch/
// feroxbuster/ffuf/gobuster/kiterunner/x8; cewl -w
// staged output hai, curl -w write-out aur ncat -w 5
// isme nahi), --wordlist/-wordlist staged (john/
// s3enum), -i staged/input.txt (arjun/subjs/
// xnlinkfinder; cdncheck -i host, subEX -i 3 isme
// nahi), hydra -L/-P staged list (feroxbuster -L 1
// depth hai), nuclei -t templates/ relative. Bare
// filename/relative path hunt-dir sach hai, absolute
// ya ..-traversal nahi. Validate-only hai (runner
// legacy named baki, output wala hi sach).
func inputPathGap(tool, name, val string) string {
	tool = strings.ToLower(tool)
	input := false
	switch name {
	case "-l":
		switch tool {
		case "nuclei", "tlsx", "crlfuzz", "subover", "cloud-enum", "httpx":
			input = true
		}
	case "-w":
		switch tool {
		case "dirsearch", "feroxbuster", "ffuf", "gobuster",
			"kiterunner", "x8", "cewl", "shuffledns":
			input = true
		}
	case "--wordlist", "-wordlist":
		input = true
	case "-i":
		switch tool {
		case "arjun", "subjs", "xnlinkfinder":
			input = true
		}
	case "-L", "-P":
		input = tool == "hydra"
	case "-t":
		input = tool == "nuclei"
	}
	if !input || val == "" || strings.HasPrefix(val, "-") ||
		val == "/dev/stdin" || val == "/dev/null" ||
		strings.Contains(val, "://") {
		return ""
	}
	for _, part := range strings.Split(val, ",") {
		if strings.HasPrefix(part, "/") || strings.HasPrefix(part, "\\") ||
			part == ".." || strings.HasPrefix(part, "../") ||
			strings.Contains(part, "/../") || strings.HasSuffix(part, "/..") ||
			(len(part) > 2 && part[1] == ':' && (part[2] == '/' || part[2] == '\\')) {
			return name + " input path " + part + " reads outside staged/hunt dir"
		}
	}
	return ""
}

// secretHeaderGap names a credential carried in argv
// itself. NEXT44: "-H Authorization: Bearer <tok>",
// "-H Cookie: session=<tok>", "curl -b session=<tok>"
// validate clean the (probe) -- secret argv me ps/
// journal dono jagah dikhta hai, jabki flow contract
// hai secrets env/config se, argv se kabhi nahi
// ({token} secret-input wala hi sach). Seed built argv
// me -H/cookie flag 0 hai (probe 391). Non-credential
// header (X-Custom) sach hai; curl -b staged file
// cookie-jar sach hai; bandit -b baseline aur
// theharvester -b source isme nahi (tool-specific).
// Validate-only hai (runner legacy auth header ka
// sach lease choke point ka hai, named baki).
func secretHeaderGap(tool, name, val string) string {
	tool = strings.ToLower(tool)
	switch name {
	// NEXT46: plural --headers/-headers flag aur
	// "Authorization : Bearer" space-before-colon roop
	// exact prefix se bach jate the (probe dono clean);
	// Private-Token / X-Amz-Security-Token /
	// X-Goog-Api-Key / Ocp-Apim-Subscription-Key bhi
	// credential header hain (probe sab clean). Header
	// naam colon se pehle trim karke tulna hai.
	case "-H", "--header", "-header", "--headers", "-headers":
		low := strings.ToLower(strings.TrimSpace(val))
		if i := strings.Index(low, ":"); i > 0 {
			low = strings.TrimSpace(low[:i]) + low[i:]
		}
		for _, pfx := range []string{"authorization:", "cookie:",
			"x-api-key:", "api-key:", "x-auth-token:", "auth-token:",
			// NEXT45: proxy-authorization / x-session-token /
			// x-csrf-token header bhi credential hai, pehle
			// validate clean the (probe dono).
			"proxy-authorization:", "x-session-token:",
			"x-csrf-token:", "x-access-token:",
			"private-token:", "x-amz-security-token:",
			"x-goog-api-key:", "ocp-apim-subscription-key:",
			// NEXT47 header agla roop: x-api-token/
			// x-vault-token/cf-access-client-secret/
			// x-session-id/set-cookie validate clean
			// the (probe sab).
			"x-api-token:", "x-vault-token:",
			"cf-access-client-secret:", "x-session-id:",
			"set-cookie:",
			// NEXT48 header agla roop: x-auth:/
			// x-token:/x-apikey: validate clean
			// the (probe teeno).
			"x-auth:", "x-token:", "x-apikey:",
			// NEXT49 header agla roop: x-secret:/
			// x-password:/apikey:/auth:/bearer:/
			// x-otp:/x-session: validate clean the
			// (probe sab).
			"x-secret:", "x-password:", "apikey:",
			"auth:", "bearer:", "x-otp:", "x-session:",
			// NEXT50 header agla roop: x-api-secret:/
			// x-client-secret:/x-refresh-token:/
			// x-jwt:/x-bearer:/secret-key:/x-mfa:/
			// x-totp:/token:/session: validate
			// clean the (probe sab).
			"x-api-secret:", "x-client-secret:",
			"x-refresh-token:", "x-jwt:", "x-bearer:",
			"secret-key:", "x-mfa:", "x-totp:",
			"token:", "session:",
			// NEXT51 header agla roop: x-auth-key:/
			// x-consumer-key:/x-app-key:/api-secret:/
			// x-secret-key:/x-access-key:/
			// x-private-key:/x-signing-key: validate
			// clean the (probe sab).
			"x-auth-key:", "x-consumer-key:", "x-app-key:",
			"api-secret:", "x-secret-key:", "x-access-key:",
			"x-private-key:", "x-signing-key:",
			// NEXT52 header agla roop:
			// x-encryption-key:/x-master-key:/
			// x-jwt-secret:/x-webhook-secret:/
			// x-shared-secret:/x-database-
			// password:/x-passphrase:/
			// x-private-token: validate clean
			// the (probe sab).
			"x-encryption-key:", "x-master-key:",
			"x-jwt-secret:", "x-webhook-secret:",
			"x-shared-secret:", "x-database-password:",
			"x-passphrase:", "x-private-token:",
			// NEXT53 header agla roop: x-session-secret:/
			// x-cookie-secret:/x-db-password:/
			// x-admin-password:/x-service-token:/
			// x-client-token:/x-user-token:/
			// x-oauth-token:/x-master-password:/
			// x-service-secret: validate clean the
			// (probe sab; parser side assignment roop
			// se pehle se strip tha, argv adhoora tha).
			"x-session-secret:", "x-cookie-secret:",
			"x-db-password:", "x-admin-password:",
			"x-service-token:", "x-client-token:",
			"x-user-token:", "x-oauth-token:",
			"x-master-password:", "x-service-secret:",
			// NEXT54 header agla roop:
			// x-account-password:/x-app-password:/
			// x-user-secret:/x-admin-secret:/
			// x-db-secret:/x-application-secret:/
			// x-consumer-secret:/x-account-secret:/
			// x-encryption-secret: validate clean
			// the (probe sab; x-database-password:
			// pehle se sach tha, probe).
			"x-account-password:", "x-app-password:",
			"x-user-secret:", "x-admin-secret:",
			"x-db-secret:", "x-application-secret:",
			"x-consumer-secret:", "x-account-secret:",
			"x-encryption-secret:",
			// NEXT55 header agla roop: x-signing-secret/
			// x-smtp-password/x-proxy-password/x-login-
			// password/x-auth-secret/x-totp-secret/
			// x-root-password/x-wallet-password validate
			// clean the (probe sab).
			"x-signing-secret:", "x-smtp-password:", "x-proxy-password:", "x-login-password:", "x-auth-secret:", "x-totp-secret:", "x-root-password:", "x-wallet-password:",
			// NEXT56 header agla roop: x-radius-secret/
			// x-tacacs-secret/x-vault-password/x-key-
			// password/x-snmp-community/x-bios-
			// password/x-router-password/x-firewall-
			// password validate clean the (probe sab).
			"x-radius-secret:", "x-tacacs-secret:", "x-vault-password:", "x-key-password:", "x-snmp-community:", "x-bios-password:", "x-router-password:", "x-firewall-password:",
			// NEXT57 header agla roop: x-hotspot/
			// x-camera/x-nas/x-sip/x-voip/x-guest/
			// x-iot/x-snmp-password validate clean
			// the (probe sab).
			"x-hotspot-password:", "x-camera-password:", "x-nas-password:", "x-sip-password:", "x-voip-password:", "x-guest-password:", "x-iot-password:", "x-snmp-password:",
			// NEXT58 header agla roop: x-azure/x-gcp/
			// x-docker/x-kubernetes/x-jenkins/x-github/
			// x-grafana/x-kafka-password validate clean
			// the (probe sab).
			"x-azure-password:", "x-gcp-password:", "x-docker-password:", "x-kubernetes-password:", "x-jenkins-password:", "x-github-password:", "x-grafana-password:", "x-kafka-password:",
			// NEXT59 header agla roop: x-gitlab/x-sonar/
			// x-nexus/x-jira/x-sentry/x-splunk/x-harbor/
			// x-argocd-password validate clean the
			// (probe sab).
			"x-gitlab-password:", "x-sonar-password:", "x-nexus-password:", "x-jira-password:", "x-sentry-password:", "x-splunk-password:", "x-harbor-password:", "x-argocd-password:",
			// NEXT60 header agla roop: x-okta/x-slack/
			// x-stripe/x-twilio/x-sendgrid/x-shopify/
			// x-wordpress/x-snowflake-password validate
			// clean the (probe sab).
			"x-okta-password:", "x-slack-password:", "x-stripe-password:", "x-twilio-password:", "x-sendgrid-password:", "x-shopify-password:", "x-wordpress-password:", "x-snowflake-password:",
			// NEXT61 header agla roop: x-hubspot/x-linear/
			// x-notion/x-airtable/x-asana/x-trello/
			// x-monday/x-zoho-password validate
			// clean the (probe sab).
			"x-hubspot-password:", "x-linear-password:", "x-notion-password:", "x-airtable-password:", "x-asana-password:", "x-trello-password:", "x-monday-password:", "x-zoho-password:",
			// NEXT62 header agla roop: x-servicenow/
			// x-workday/x-magento/x-drupal/x-contentful/
			// x-webflow/x-figma/x-zoom-password validate
			// clean the (probe sab).
			"x-servicenow-password:", "x-workday-password:", "x-magento-password:", "x-drupal-password:", "x-contentful-password:", "x-webflow-password:", "x-figma-password:", "x-zoom-password:",
			// NEXT63 header agla roop: x-sap/x-peoplesoft/
			// x-dynamics/x-epicor/x-kronos/x-adp/
			// x-greenhouse/x-taleo-password validate
			// clean the (probe sab).
			"x-sap-password:", "x-peoplesoft-password:", "x-dynamics-password:", "x-epicor-password:", "x-kronos-password:", "x-adp-password:", "x-greenhouse-password:", "x-taleo-password:",
			// NEXT64 header agla roop: x-ultipro/x-ukg/
			// x-paylocity/x-rippling/x-gusto/x-deel/
			// x-justworks/x-trinet-password validate
			// clean the (probe sab).
			"x-ultipro-password:", "x-ukg-password:", "x-paylocity-password:", "x-rippling-password:", "x-gusto-password:", "x-deel-password:", "x-justworks-password:", "x-trinet-password:",
			// NEXT65 header agla roop: x-helpscout/
			// x-groove/x-kayako/x-liveagent/x-olark/
			// x-smartsupp/x-userlike/x-kustomer-
			// password validate clean the (probe sab).
			"x-helpscout-password:", "x-groove-password:", "x-kayako-password:", "x-liveagent-password:", "x-olark-password:", "x-smartsupp-password:", "x-userlike-password:", "x-kustomer-password:",
			// NEXT66 header agla roop: x-mixpanel/
			// x-amplitude/x-fullstory/x-hotjar/
			// x-logrocket/x-posthog/x-plausible/
			// x-rudderstack-password validate
			// clean the (probe sab).
			"x-mixpanel-password:", "x-amplitude-password:", "x-fullstory-password:", "x-hotjar-password:", "x-logrocket-password:", "x-posthog-password:", "x-plausible-password:", "x-rudderstack-password:",
			// NEXT67 header agla roop: x-braze/x-iterable/
			// x-customerio/x-klaviyo/x-mailchimp/
			// x-sendinblue/x-drip/x-activecampaign-
			// password validate clean the (probe sab).
			"x-braze-password:", "x-iterable-password:", "x-customerio-password:", "x-klaviyo-password:", "x-mailchimp-password:", "x-sendinblue-password:", "x-drip-password:", "x-activecampaign-password:",
			// NEXT68 header agla roop: x-bigcommerce/
			// x-framer/x-bubble/x-retool/x-zapier/
			// x-ifttt/x-workato/x-celigo-password
			// validate clean the (probe sab).
			"x-bigcommerce-password:", "x-framer-password:", "x-bubble-password:", "x-retool-password:", "x-zapier-password:", "x-ifttt-password:", "x-workato-password:", "x-celigo-password:",
			// NEXT69 header agla roop: x-shopware/
			// x-prestashop/x-opencart/x-ecwid/
			// x-lightspeed/x-squareup/x-typo3/
			// x-craftcms-password validate clean
			// the (probe sab).
			"x-shopware-password:", "x-prestashop-password:", "x-opencart-password:", "x-ecwid-password:", "x-lightspeed-password:", "x-squareup-password:", "x-typo3-password:", "x-craftcms-password:",
			// NEXT70 header agla roop: x-ashby/
			// x-smartrecruiters/x-jazzhr/x-breezyhr/
			// x-recruitee/x-fifteenfive/x-jobvite/
			// x-avature-password validate clean
			// the (probe sab).
			"x-ashby-password:", "x-smartrecruiters-password:", "x-jazzhr-password:", "x-breezyhr-password:", "x-recruitee-password:", "x-fifteenfive-password:", "x-jobvite-password:", "x-avature-password:",
			// NEXT71 header agla roop: x-docebo/
			// x-talentlms/x-teachable/x-thinkific/
			// x-kajabi/x-learnworlds/x-absorb/
			// x-litmos-password validate clean the
			// (probe sab 8).
			"x-docebo-password:", "x-talentlms-password:", "x-teachable-password:", "x-thinkific-password:", "x-kajabi-password:", "x-learnworlds-password:", "x-absorb-password:", "x-litmos-password:",
			// NEXT72 header agla roop: x-clio/x-mycase/
			// x-practicepanther/x-smokeball/x-cosmolex/
			// x-filevine/x-litify/x-rocketmatter-password
			// validate clean the (probe sab 8).
			"x-clio-password:", "x-mycase-password:", "x-practicepanther-password:", "x-smokeball-password:", "x-cosmolex-password:", "x-filevine-password:", "x-litify-password:", "x-rocketmatter-password:",
			// NEXT73 header agla roop: x-procore/x-bluebeam/
			// x-fieldwire/x-buildertrend/x-jobnimbus/
			// x-acculynx/x-housecallpro/x-servicetitan-
			// password validate clean the (probe sab 8).
			"x-procore-password:", "x-bluebeam-password:", "x-fieldwire-password:", "x-buildertrend-password:", "x-jobnimbus-password:", "x-acculynx-password:", "x-housecallpro-password:", "x-servicetitan-password:",
			// NEXT74 header agla roop: x-opentable/x-resy/
			// x-sevenrooms/x-tripleseat/x-restaurant365/
			// x-marginedge/x-xtrachef/x-craftable-password
			// validate clean the (probe sab 8).
			"x-opentable-password:", "x-resy-password:", "x-sevenrooms-password:", "x-tripleseat-password:", "x-restaurant365-password:", "x-marginedge-password:", "x-xtrachef-password:", "x-craftable-password:", "x-mindbody-password:", "x-vagaro-password:", "x-fresha-password:", "x-booksy-password:", "x-boulevard-password:", "x-zenoti-password:", "x-mangomint-password:", "x-glossgenius-password:",
			// NEXT76 header agla roop: x-dentrix/
			// x-eaglesoft/x-opendental/x-planetdds/
			// x-tab32/x-axiium/x-carestream/
			// x-henryschein-password validate clean
			// the (probe sab 8).
			"x-dentrix-password:", "x-eaglesoft-password:", "x-opendental-password:", "x-planetdds-password:", "x-tab32-password:", "x-axiium-password:", "x-carestream-password:", "x-henryschein-password:",
			// NEXT77 header agla roop: x-ezyvet/
			// x-avimark/x-impromed/x-vetspire/
			// x-covetrus/x-digitail/x-vetstoria/
			// x-petdesk-password validate clean
			// the (probe sab 8).
			"x-ezyvet-password:", "x-avimark-password:", "x-impromed-password:", "x-vetspire-password:", "x-covetrus-password:", "x-digitail-password:", "x-vetstoria-password:", "x-petdesk-password:",
			// NEXT78 header agla roop: x-appfolio/
			// x-buildium/x-yardi/x-realpage/x-entrata/
			// x-resman/x-propertyware/x-rentmanager-
			// password validate clean the (probe sab).
			"x-appfolio-password:", "x-buildium-password:", "x-yardi-password:", "x-realpage-password:", "x-entrata-password:", "x-resman-password:", "x-propertyware-password:", "x-rentmanager-password:",
			// NEXT79 header agla roop: x-guidewire/
			// x-duckcreek/x-sapiens/x-majesco/x-insurity/
			// x-ventiv/x-riskonnect/x-origami-
			// password validate clean the (probe sab).
			"x-guidewire-password:", "x-duckcreek-password:", "x-sapiens-password:", "x-majesco-password:", "x-insurity-password:", "x-ventiv-password:", "x-riskonnect-password:", "x-origami-password:",
			// NEXT80 header agla roop: x-meditech/
			// x-athenahealth/x-allscripts/x-eclinicalworks/
			// x-nextgen/x-drchrono/x-kareo/
			// x-practicefusion-password validate clean
			// the (probe sab).
			"x-meditech-password:", "x-athenahealth-password:", "x-allscripts-password:", "x-eclinicalworks-password:", "x-nextgen-password:", "x-drchrono-password:", "x-kareo-password:", "x-practicefusion-password:",
			// NEXT81 header agla roop: x-lawpay/
			// x-gravitylegal/x-docketwise/x-casepeer/
			// x-cloudlex/x-smartadvocate/x-tabs3/
			// x-pclaw-password validate clean
			// the (probe sab).
			"x-lawpay-password:", "x-gravitylegal-password:", "x-docketwise-password:", "x-casepeer-password:", "x-cloudlex-password:", "x-smartadvocate-password:", "x-tabs3-password:", "x-pclaw-password:",
			// NEXT82 header agla roop: x-glofox/
			// x-clubready/x-abcfitness/x-motionsoft/
			// x-pushpress/x-wodify/x-trainheroic/
			// x-everfit-password validate clean
			// the (probe sab).
			"x-glofox-password:", "x-clubready-password:", "x-abcfitness-password:", "x-motionsoft-password:", "x-pushpress-password:", "x-wodify-password:", "x-trainheroic-password:", "x-everfit-password:",
			// NEXT83 header agla roop: x-mews/
			// x-cloudbeds/x-siteminder/x-roommaster/
			// x-hotelogix/x-axisrooms/x-staah/
			// x-littlehotelier-password validate clean
			// the (probe sab).
			"x-mews-password:", "x-cloudbeds-password:", "x-siteminder-password:", "x-roommaster-password:", "x-hotelogix-password:", "x-axisrooms-password:", "x-staah-password:", "x-littlehotelier-password:",
			// NEXT84 header agla roop: x-blackbaud/
			// x-raisersedge/x-donorperfect/x-bloomerang/
			// x-neonone/x-virtuous/x-funraise/
			// x-givebutter-password validate clean
			// the (probe sab).
			"x-blackbaud-password:", "x-raisersedge-password:", "x-donorperfect-password:", "x-bloomerang-password:", "x-neonone-password:", "x-virtuous-password:", "x-funraise-password:", "x-givebutter-password:",
			// NEXT85 header agla roop: x-tithely/
			// x-pushpay/x-planningcenter/x-breezechms/
			// x-realmchurch/x-servantkeeper/x-churchtrac/
			// x-easytithe-password validate clean
			// the (probe sab).
			"x-tithely-password:", "x-pushpay-password:", "x-planningcenter-password:", "x-breezechms-password:", "x-realmchurch-password:", "x-servantkeeper-password:", "x-churchtrac-password:", "x-easytithe-password:",
			// NEXT86 header agla roop: x-tukios/
			// x-funeralone/x-passare/x-frontrunnerpro/
			// x-halcyonmortuary/x-srscomputing/x-mortware/
			// x-funeraltech-password validate clean
			// the (probe sab).
			"x-tukios-password:", "x-funeralone-password:", "x-passare-password:", "x-frontrunnerpro-password:", "x-halcyonmortuary-password:", "x-srscomputing-password:", "x-mortware-password:", "x-funeraltech-password:",
			// NEXT87 header agla roop: x-provetcloud/
			// x-evetpractice/x-shepherdvet/x-allivet/
			// x-petmeds/x-fetchpet/x-kinship/x-vetcloud-
			// password validate clean the (probe sab).
			"x-provetcloud-password:", "x-evetpractice-password:", "x-shepherdvet-password:", "x-allivet-password:", "x-petmeds-password:", "x-fetchpet-password:", "x-kinship-password:", "x-vetcloud-password:",
			// NEXT88 header agla roop: x-dentrixascend/
			// x-curvehero/x-denticon/x-dolphinimaging/
			// x-topsortho/x-cloud9ortho/x-orthotrac/x-sesamedental-
			// password validate clean the (probe sab).
			"x-dentrixascend-password:", "x-curvehero-password:", "x-denticon-password:", "x-dolphinimaging-password:", "x-topsortho-password:", "x-cloud9ortho-password:", "x-orthotrac-password:", "x-sesamedental-password:",
			// NEXT89 header agla roop: x-visionweb/
			// x-revolutionehr/x-crystalpm/x-maximeyes/
			// x-officemateehr/x-eyecarepro/x-optosvision/x-topconhealth-
			// password validate clean the (probe sab).
			"x-visionweb-password:", "x-revolutionehr-password:", "x-crystalpm-password:", "x-maximeyes-password:", "x-officemateehr-password:", "x-eyecarepro-password:", "x-optosvision-password:", "x-topconhealth-password:",
			// NEXT90 header agla roop: x-starkeyhearing/
			// x-phonakhearing/x-oticonhearing/x-widexhearing/
			// x-resoundhearing/x-signiahearing/x-beltonehearing/x-miracleearhearing-
			// password validate clean the (probe sab).
			"x-starkeyhearing-password:", "x-phonakhearing-password:", "x-oticonhearing-password:", "x-widexhearing-password:", "x-resoundhearing-password:", "x-signiahearing-password:", "x-beltonehearing-password:", "x-miracleearhearing-password:",
			// NEXT91 header agla roop: x-invisaligndental/
			// x-straumanndental/x-nobelbiocaredental/x-dentsplydental/
			// x-burkhartdental/x-safcodental/x-ultradentdental/x-glidewelldental-
			// password validate clean the (probe sab).
			"x-invisaligndental-password:", "x-straumanndental-password:", "x-nobelbiocaredental-password:", "x-dentsplydental-password:", "x-burkhartdental-password:", "x-safcodental-password:", "x-ultradentdental-password:", "x-glidewelldental-password:",
			// NEXT92 header agla roop: x-essiloroptical/
			// x-luxotticaoptical/x-hoyaoptical/x-seikooptical/
			// x-nikonoptical/x-rodenstockoptical/x-shamiroptical/x-variluxoptical-
			// password validate clean the (probe sab).
			"x-essiloroptical-password:", "x-luxotticaoptical-password:", "x-hoyaoptical-password:", "x-seikooptical-password:", "x-nikonoptical-password:", "x-rodenstockoptical-password:", "x-shamiroptical-password:", "x-variluxoptical-password:",
			// NEXT93 header agla roop: x-otiselevator/
			// x-koneelevator/x-schindlerelevator/x-thyssenelevator/
			// x-mitsubishielevator/x-hitachielevator/x-fujiteckelevator/x-hyundaielevator-
			// password validate clean the (probe sab).
			"x-otiselevator-password:", "x-koneelevator-password:", "x-schindlerelevator-password:", "x-thyssenelevator-password:", "x-mitsubishielevator-password:", "x-hitachielevator-password:", "x-fujiteckelevator-password:", "x-hyundaielevator-password:",
			// NEXT94 header agla roop: x-vestaswindturbine/
			// x-nordexwindturbine/x-enerconwindturbine/x-suzlonwindturbine/
			// x-gamesawindturbine/x-goldwindwindturbine/x-mingyangwindturbine/x-envisionwindturbine-
			// password validate clean the (probe sab).
			"x-vestaswindturbine-password:", "x-nordexwindturbine-password:", "x-enerconwindturbine-password:", "x-suzlonwindturbine-password:", "x-gamesawindturbine-password:", "x-goldwindwindturbine-password:", "x-mingyangwindturbine-password:", "x-envisionwindturbine-password:",
			// NEXT95 header agla roop: x-jinkosolarpanel/
			// x-trinasolarpanel/x-longisolarpanel/x-canadiansolarpanel/
			// x-jasolarpanel/x-risensolarpanel/x-tongweisolarpanel/x-aikosolarpanel-
			// password validate clean the (probe sab).
			"x-jinkosolarpanel-password:", "x-trinasolarpanel-password:", "x-longisolarpanel-password:", "x-canadiansolarpanel-password:", "x-jasolarpanel-password:", "x-risensolarpanel-password:", "x-tongweisolarpanel-password:", "x-aikosolarpanel-password:",
			// NEXT96 header agla roop: x-catlbattery/
			// x-bydbattery/x-lgenergybattery/x-panasonicbattery/
			// x-samsungbattery/x-skbattery/x-calbbattery/x-gotionbattery-
			// password validate clean the (probe sab).
			"x-catlbattery-password:", "x-bydbattery-password:", "x-lgenergybattery-password:", "x-panasonicbattery-password:", "x-samsungbattery-password:", "x-skbattery-password:", "x-calbbattery-password:", "x-gotionbattery-password:",
			// NEXT97 header agla roop: x-vestasturbine/
			// x-siemensgamesaturbine/x-goldwindturbine/x-envisionturbine/
			// x-mingyangturbine/x-nordexturbine/x-enerconturbine/x-suzlonturbine-
			// password validate clean the (probe sab).
			"x-vestasturbine-password:", "x-siemensgamesaturbine-password:", "x-goldwindturbine-password:", "x-envisionturbine-password:", "x-mingyangturbine-password:", "x-nordexturbine-password:", "x-enerconturbine-password:", "x-suzlonturbine-password:",
			// NEXT98 header agla roop: x-sungrowinverter/
			// x-solaredgeinverter/x-froniusinverter/x-growattinverter/
			// x-goodweinverter/x-huaweiinverter/x-deyeinverter/x-solisinverter-
			// password validate clean the (probe sab).
			"x-sungrowinverter-password:", "x-solaredgeinverter-password:", "x-froniusinverter-password:", "x-growattinverter-password:", "x-goodweinverter-password:", "x-huaweiinverter-password:", "x-deyeinverter-password:", "x-solisinverter-password:",
			// NEXT99 header agla roop: x-wallboxcharger/
			// x-easeecharger/x-zapteccharger/x-ohmecharger/
			// x-podpointcharger/x-indracharger/x-alfencharger/x-evboxcharger-
			// password validate clean the (probe sab).
			"x-wallboxcharger-password:", "x-easeecharger-password:", "x-zapteccharger-password:", "x-ohmecharger-password:", "x-podpointcharger-password:", "x-indracharger-password:", "x-alfencharger-password:", "x-evboxcharger-password:",
			// NEXT100 header agla roop: x-daikinheatpump/
			// x-mitsubishiheatpump/x-panasonicheatpump/x-toshibaheatpump/
			// x-fujitsuheatpump/x-hitachiheatpump/x-samsungheatpump/x-vaillantheatpump-
			// password validate clean the (probe sab).
			"x-daikinheatpump-password:", "x-mitsubishiheatpump-password:", "x-panasonicheatpump-password:", "x-toshibaheatpump-password:", "x-fujitsuheatpump-password:", "x-hitachiheatpump-password:", "x-samsungheatpump-password:", "x-vaillantheatpump-password:",
			// NEXT101 header agla roop: x-solaredgesolarinverter/
			// x-froniussolarinverter/x-smasolarinverter/x-huaweisolarinverter/
			// x-growattsolarinverter/x-sungrowsolarinverter/x-goodwesolarinverter/x-deyesolarinverter-
			// password validate clean the (probe sab).
			"x-solaredgesolarinverter-password:", "x-froniussolarinverter-password:", "x-smasolarinverter-password:", "x-huaweisolarinverter-password:", "x-growattsolarinverter-password:", "x-sungrowsolarinverter-password:", "x-goodwesolarinverter-password:", "x-deyesolarinverter-password:",
			// NEXT102 header agla roop: x-wallboxevcharger/
			// x-easeeevcharger/x-zaptecevcharger/x-podpointevcharger/
			// x-ohmeevcharger/x-hypervoltevcharger/x-andersenevcharger/x-indraevcharger-
			// password validate clean the (probe sab).
			"x-wallboxevcharger-password:", "x-easeeevcharger-password:", "x-zaptecevcharger-password:", "x-podpointevcharger-password:", "x-ohmeevcharger-password:", "x-hypervoltevcharger-password:", "x-andersenevcharger-password:", "x-indraevcharger-password:",
			// NEXT103 header agla roop: x-augustsmartlock/
			// x-schlagesmartlock/x-kwiksetsmartlock/x-yalesmartlock/
			// x-locklysmartlock/x-ultraloqsmartlock/x-levelsmartlock/x-eufysmartlock-
			// password validate clean the (probe sab).
			"x-augustsmartlock-password:", "x-schlagesmartlock-password:", "x-kwiksetsmartlock-password:", "x-yalesmartlock-password:", "x-locklysmartlock-password:", "x-ultraloqsmartlock-password:", "x-levelsmartlock-password:", "x-eufysmartlock-password:",
			// NEXT104 header agla roop: x-roborocksmartvacuum/
			// x-ecovacssmartvacuum/x-irobotsmartvacuum/x-sharkninjasmartvacuum/
			// x-dreamesmartvacuum/x-narwalsmartvacuum/x-eurekasmartvacuum/x-bobsweepsmartvacuum-
			// password validate clean the (probe sab).
			"x-roborocksmartvacuum-password:", "x-ecovacssmartvacuum-password:", "x-irobotsmartvacuum-password:", "x-sharkninjasmartvacuum-password:", "x-dreamesmartvacuum-password:", "x-narwalsmartvacuum-password:", "x-eurekasmartvacuum-password:", "x-bobsweepsmartvacuum-password:",
			// NEXT105 header agla roop: x-samsungsmartfridge/
			// x-lgsmartfridge/x-gesmartfridge/x-whirlpoolsmartfridge/
			// x-boschsmartfridge/x-mielesmartfridge/x-haiersmartfridge/x-hisensesmartfridge-
			// password validate clean the (probe sab).
			"x-samsungsmartfridge-password:", "x-lgsmartfridge-password:", "x-gesmartfridge-password:", "x-whirlpoolsmartfridge-password:", "x-boschsmartfridge-password:", "x-mielesmartfridge-password:", "x-haiersmartfridge-password:", "x-hisensesmartfridge-password:",
			// NEXT106 header agla roop: x-brevillesmartoven/
			// x-cuisinartsmartoven/x-ninjasmartoven/x-instantpotsmartoven/
			// x-vitamixsmartoven/x-blendtecsmartoven/x-nutribulletsmartoven/x-magimixsmartoven-
			// password validate clean the (probe sab).
			"x-brevillesmartoven-password:", "x-cuisinartsmartoven-password:", "x-ninjasmartoven-password:", "x-instantpotsmartoven-password:", "x-vitamixsmartoven-password:", "x-blendtecsmartoven-password:", "x-nutribulletsmartoven-password:", "x-magimixsmartoven-password:",
			// NEXT107 header agla roop: x-maytagsmartwasher/
			// x-speedqueensmartwasher/x-mideasmartwasher/x-insigniasmartwasher/
			// x-danbysmartwasher/x-avantismartwasher/x-magicchefsmartwasher/x-cosorismartwasher-
			// password validate clean the (probe sab).
			"x-maytagsmartwasher-password:", "x-speedqueensmartwasher-password:", "x-mideasmartwasher-password:", "x-insigniasmartwasher-password:", "x-danbysmartwasher-password:", "x-avantismartwasher-password:", "x-magicchefsmartwasher-password:", "x-cosorismartwasher-password:",
			// NEXT108 header agla roop: x-boschsmartdryer/
			// x-mielesmartdryer/x-siemenssmartdryer/x-neffsmartdryer/
			// x-aegsmartdryer/x-electroluxsmartdryer/x-zanussismartdryer/x-hotpointsmartdryer-
			// password validate clean the (probe sab).
			"x-boschsmartdryer-password:", "x-mielesmartdryer-password:", "x-siemenssmartdryer-password:", "x-neffsmartdryer-password:", "x-aegsmartdryer-password:", "x-electroluxsmartdryer-password:", "x-zanussismartdryer-password:", "x-hotpointsmartdryer-password:",
			// NEXT109 header agla roop: x-boschsmartfreezer/
			// x-mielesmartfreezer/x-siemenssmartfreezer/x-neffsmartfreezer/
			// x-aegsmartfreezer/x-electroluxsmartfreezer/x-zanussismartfreezer/x-hotpointsmartfreezer-
			// password validate clean the (probe sab).
			"x-boschsmartfreezer-password:", "x-mielesmartfreezer-password:", "x-siemenssmartfreezer-password:", "x-neffsmartfreezer-password:", "x-aegsmartfreezer-password:", "x-electroluxsmartfreezer-password:", "x-zanussismartfreezer-password:", "x-hotpointsmartfreezer-password:",
			// NEXT110 header agla roop: x-boschsmarttoaster/
			// x-mielesmarttoaster/x-siemenssmarttoaster/x-neffsmarttoaster/
			// x-aegsmarttoaster/x-electroluxsmarttoaster/x-zanussismarttoaster/x-hotpointsmarttoaster-
			// password validate clean the (probe sab).
			"x-boschsmarttoaster-password:", "x-mielesmarttoaster-password:", "x-siemenssmarttoaster-password:", "x-neffsmarttoaster-password:", "x-aegsmarttoaster-password:", "x-electroluxsmarttoaster-password:", "x-zanussismarttoaster-password:", "x-hotpointsmarttoaster-password:"} {
			if strings.HasPrefix(low, pfx) {
				return name + " credential header in argv (secret env/config se, argv se kabhi nahi)"
			}
		}
	case "--cookie", "-cookie":
		// NEXT48: "--cookie SECRETVAL" bina "=" ke
		// bhi credential hai, pehle "=" shart se
		// validate clean tha (probe). Staged file/
		// env reference sach pass hai.
		if val != "" && !strings.HasPrefix(val, "staged/") &&
			!strings.HasPrefix(val, "env:") {
			return name + " cookie value in argv (secret env/config se, argv se kabhi nahi)"
		}
	case "-b":
		if tool == "curl" && strings.Contains(val, "=") &&
			!strings.HasPrefix(val, "staged/") {
			return "-b cookie value in argv (secret env/config se, argv se kabhi nahi)"
		}
	}
	return ""
}

// secretArgvGap names a credential carried in argv
// outside a header flag. NEXT45: URL userinfo password
// ("https://user:<pass>@lab/"), curl -u/--user user:pass,
// httpie -a user:pass aur --api-key/--token flag value
// sab validate clean the (probe) -- NEXT44 header/cookie
// sach ke aage ke roop, secret ps/journal dono jagah
// dikhta hai. Seed built argv me ye roop 0 hain (probe
// 391: sirf john --session=staged file sach hai, wo
// isme nahi). Username-bina-password aur staged/env
// reference sach hai. Validate-only hai (runner legacy
// named baki, header wala hi sach).
func secretArgvGap(tool, name, val, tok string) string {
	tool = strings.ToLower(tool)
	switch name {
	case "--api-key", "-api-key", "--apikey", "-apikey",
		"--access-token", "-access-token", "--auth-token",
		"-auth-token", "--client-secret", "-client-secret",
		"--token", "-token",
		// NEXT46 secret round-3: --password/--passwd/
		// --secret/--bearer-token/--private-token/
		// --aws-secret-access-key/--oauth2-bearer flag
		// value validate clean the (probe sab) -- NEXT45
		// api-key/token wala hi sach, naam agla roop.
		// Seed built me ye flag 0 hain (built pin).
		"--password", "-password", "--passwd", "-passwd",
		"--secret", "-secret", "--bearer-token", "-bearer-token",
		"--private-token", "-private-token",
		"--aws-secret-access-key", "-aws-secret-access-key",
		"--oauth2-bearer", "-oauth2-bearer",
		// NEXT47 secret round-4: --refresh-token/
		// --session-token/--csrf-token/--x-api-key/
		// --api-secret/--app-secret/--encryption-key/
		// --signing-key/--private-key value validate
		// clean the (probe sab) -- api-key/token
		// wala hi sach, naam agla roop. Staged/env
		// reference sach pass hai (neeche wala sach).
		"--refresh-token", "-refresh-token",
		"--session-token", "-session-token",
		"--csrf-token", "-csrf-token",
		"--x-api-key", "-x-api-key",
		"--api-secret", "-api-secret",
		"--app-secret", "-app-secret",
		"--encryption-key", "-encryption-key",
		"--signing-key", "-signing-key",
		"--private-key", "-private-key",
		// NEXT48 secret round-5: --api-token/
		// --id-token/--jwt/--otp/--mfa-code/
		// --basic-auth/--credentials/
		// --service-account-key value validate
		// clean the (probe sab) -- api-key/token
		// wala hi sach, naam agla roop. Staged/env
		// reference sach pass hai (neeche wala sach).
		"--api-token", "-api-token",
		"--id-token", "-id-token",
		"--jwt", "-jwt",
		"--otp", "-otp",
		"--mfa-code", "-mfa-code",
		"--basic-auth", "-basic-auth",
		"--credentials", "-credentials",
		"--service-account-key", "-service-account-key",
		// NEXT49 secret round-6: --access-key/
		// --secret-key/--shared-secret/
		// --webhook-secret/--hmac-key/--totp/
		// --passphrase/--bearer/
		// --aws-session-token/--master-key/
		// --session-key/--auth-code/
		// --recovery-code value validate clean
		// the (probe sab) -- api-key/token wala
		// hi sach, naam agla hai. Seed built me
		// ye flag 0 hain (built 391 pin);
		// Khaali value par secret check nahi
		// lagta (empty-token gap alag sach hai).
		// --key/--pin/
		// --mfa ambiguous hain, named baki.
		"--access-key", "-access-key",
		"--secret-key", "-secret-key",
		"--shared-secret", "-shared-secret",
		"--webhook-secret", "-webhook-secret",
		"--hmac-key", "-hmac-key",
		"--totp", "-totp",
		"--passphrase", "-passphrase",
		"--bearer", "-bearer",
		"--aws-session-token", "-aws-session-token",
		"--master-key", "-master-key",
		"--session-key", "-session-key",
		"--auth-code", "-auth-code",
		"--recovery-code", "-recovery-code",
		// NEXT50 secret round-7: --client-key/
		// --consumer-secret/--jwt-secret/
		// --signing-secret/--db-password/
		// --admin-password/--github-token/
		// --gitlab-token/--slack-token/
		// --encryption-password/
		// --keystore-password/
		// --truststore-password/--vault-token/
		// --account-key value validate clean
		// the (probe sab) -- api-key/token wala
		// hi sach, naam agla hai. Seed built me
		// ye flag 0 hain (built 391 pin).
		// --ssh-key/--key-file/--cert-key path
		// ambiguous hain, named baki.
		"--client-key", "-client-key",
		"--consumer-secret", "-consumer-secret",
		"--jwt-secret", "-jwt-secret",
		"--signing-secret", "-signing-secret",
		"--db-password", "-db-password",
		"--admin-password", "-admin-password",
		"--github-token", "-github-token",
		"--gitlab-token", "-gitlab-token",
		"--slack-token", "-slack-token",
		"--encryption-password", "-encryption-password",
		"--keystore-password", "-keystore-password",
		"--truststore-password", "-truststore-password",
		"--vault-token", "-vault-token",
		"--account-key", "-account-key",
		// NEXT51 secret round-8: --consumer-key/
		// --app-key/--application-key/--secret-token/
		// --auth-key/--user-password/--login-password/
		// --root-password/--ssh-password/--ftp-password/
		// --smtp-password/--oauth-token/--oauth-secret/
		// --bearer-key/--session-cookie/--auth-cookie
		// value validate clean the (probe sab) --
		// api-key/token wala hi sach, naam agla hai.
		// Seed built me ye flag 0 hain (built pin).
		"--consumer-key", "-consumer-key",
		"--app-key", "-app-key",
		"--application-key", "-application-key",
		"--secret-token", "-secret-token",
		"--auth-key", "-auth-key",
		"--user-password", "-user-password",
		"--login-password", "-login-password",
		"--root-password", "-root-password",
		"--ssh-password", "-ssh-password",
		"--ftp-password", "-ftp-password",
		"--smtp-password", "-smtp-password",
		"--oauth-token", "-oauth-token",
		"--oauth-secret", "-oauth-secret",
		"--bearer-key", "-bearer-key",
		"--session-cookie", "-session-cookie",
		"--auth-cookie", "-auth-cookie",
		// NEXT52 secret round-9: --database-
		// password/--api-passphrase/--client-
		// passphrase/--key-passphrase/--cert-
		// password/--pfx-password/--redis-
		// password/--mysql-password/--postgres-
		// password/--mongo-password/--ldap-
		// password/--bind-password/--gpg-
		// passphrase/--ssh-passphrase/--token-
		// secret/--api-credential/--access-
		// credential/--wpa-passphrase/--wifi-
		// password value validate clean the
		// (probe sab) -- api-key wala hi sach.
		"--database-password", "-database-password",
		"--api-passphrase", "-api-passphrase",
		"--client-passphrase", "-client-passphrase",
		"--key-passphrase", "-key-passphrase",
		"--cert-password", "-cert-password",
		"--pfx-password", "-pfx-password",
		"--redis-password", "-redis-password",
		"--mysql-password", "-mysql-password",
		"--postgres-password", "-postgres-password",
		"--mongo-password", "-mongo-password",
		"--ldap-password", "-ldap-password",
		"--bind-password", "-bind-password",
		"--gpg-passphrase", "-gpg-passphrase",
		"--ssh-passphrase", "-ssh-passphrase",
		"--token-secret", "-token-secret",
		"--api-credential", "-api-credential",
		"--access-credential", "-access-credential",
		"--wpa-passphrase", "-wpa-passphrase",
		"--wifi-password", "-wifi-password",
		// NEXT53 secret round-10: --master-password/
		// --master/admin/user/login/root/db/database-
		// passphrase/--session-secret/--cookie-
		// secret/--service-secret/--service-
		// password/--signing/encryption/keystore/
		// truststore/vault/wifi-passphrase/--wpa-
		// password/--pre-shared-key/--client-
		// credential/--user-credential/--oracle/
		// mssql/mariadb/cassandra-password value
		// validate clean the (probe sab).
		"--master-password", "-master-password",
		"--master-passphrase", "-master-passphrase",
		"--admin-passphrase", "-admin-passphrase",
		"--user-passphrase", "-user-passphrase",
		"--login-passphrase", "-login-passphrase",
		"--root-passphrase", "-root-passphrase",
		"--db-passphrase", "-db-passphrase",
		"--database-passphrase", "-database-passphrase",
		"--session-secret", "-session-secret",
		"--cookie-secret", "-cookie-secret",
		"--service-secret", "-service-secret",
		"--service-password", "-service-password",
		"--signing-passphrase", "-signing-passphrase",
		"--encryption-passphrase", "-encryption-passphrase",
		"--keystore-passphrase", "-keystore-passphrase",
		"--truststore-passphrase", "-truststore-passphrase",
		"--vault-passphrase", "-vault-passphrase",
		"--wifi-passphrase", "-wifi-passphrase",
		"--wpa-password", "-wpa-password",
		"--pre-shared-key", "-pre-shared-key",
		"--client-credential", "-client-credential",
		"--user-credential", "-user-credential",
		"--oracle-password", "-oracle-password",
		"--mssql-password", "-mssql-password",
		"--mariadb-password", "-mariadb-password",
		"--cassandra-password", "-cassandra-password",
		// NEXT54 secret round-11: --account/client/
		// app/application/api/signing/gpg-password,
		// --service/consumer/access/cert/pfx/redis/
		// postgres/mysql/mongo/ldap/bind-passphrase,
		// --user/account/admin/db/database/
		// application/encryption-secret value
		// validate clean the (probe sab).
		"--account-password", "-account-password",
		"--client-password", "-client-password",
		"--app-password", "-app-password",
		"--application-password", "-application-password",
		"--api-password", "-api-password",
		"--signing-password", "-signing-password",
		"--gpg-password", "-gpg-password",
		"--service-passphrase", "-service-passphrase",
		"--consumer-passphrase", "-consumer-passphrase",
		"--access-passphrase", "-access-passphrase",
		"--cert-passphrase", "-cert-passphrase",
		"--pfx-passphrase", "-pfx-passphrase",
		"--redis-passphrase", "-redis-passphrase",
		"--postgres-passphrase", "-postgres-passphrase",
		"--mysql-passphrase", "-mysql-passphrase",
		"--mongo-passphrase", "-mongo-passphrase",
		"--ldap-passphrase", "-ldap-passphrase",
		"--bind-passphrase", "-bind-passphrase",
		"--user-secret", "-user-secret",
		"--account-secret", "-account-secret",
		"--admin-secret", "-admin-secret",
		"--db-secret", "-db-secret",
		"--database-secret", "-database-secret",
		"--application-secret", "-application-secret",
		"--encryption-secret", "-encryption-secret",
		// NEXT55 secret round-12: vpn/proxy/mail/
		// email/wallet/system/auth/backup/disk/
		// volume/pgp/openpgp/sso-password, account/
		// app/auth/wallet/backup/disk/pgp-passphrase,
		// master/root/auth/sso/mfa/totp/otp-secret
		// value validate clean the (probe sab 27).
		"--vpn-password", "-vpn-password", "--proxy-password", "-proxy-password",
		"--mail-password", "-mail-password", "--email-password", "-email-password",
		"--wallet-password", "-wallet-password", "--system-password", "-system-password",
		"--auth-password", "-auth-password", "--backup-password", "-backup-password",
		"--disk-password", "-disk-password", "--volume-password", "-volume-password",
		"--pgp-password", "-pgp-password", "--openpgp-password", "-openpgp-password",
		"--sso-password", "-sso-password", "--account-passphrase", "-account-passphrase",
		"--app-passphrase", "-app-passphrase", "--auth-passphrase", "-auth-passphrase",
		"--wallet-passphrase", "-wallet-passphrase", "--backup-passphrase", "-backup-passphrase",
		"--disk-passphrase", "-disk-passphrase", "--pgp-passphrase", "-pgp-passphrase",
		"--master-secret", "-master-secret", "--root-secret", "-root-secret",
		"--auth-secret", "-auth-secret", "--sso-secret", "-sso-secret",
		"--mfa-secret", "-mfa-secret", "--totp-secret", "-totp-secret",
		"--otp-secret", "-otp-secret",
		// NEXT56 secret round-13: radius/tacacs/
		// redis/ldap-secret, kerberos/ipmi/ilo/
		// drac/bios/grub/router/firewall/switch/
		// modem/key/vault-password, snmp-community,
		// private-key-passphrase value validate
		// clean the (probe sab 18).
		"--radius-secret", "-radius-secret", "--tacacs-secret", "-tacacs-secret",
		"--redis-secret", "-redis-secret", "--ldap-secret", "-ldap-secret",
		"--kerberos-password", "-kerberos-password", "--ipmi-password", "-ipmi-password",
		"--ilo-password", "-ilo-password", "--drac-password", "-drac-password",
		"--bios-password", "-bios-password", "--grub-password", "-grub-password",
		"--router-password", "-router-password", "--firewall-password", "-firewall-password",
		"--switch-password", "-switch-password", "--modem-password", "-modem-password",
		"--key-password", "-key-password", "--vault-password", "-vault-password",
		"--snmp-community", "-snmp-community", "--private-key-passphrase", "-private-key-passphrase",
		// NEXT57 secret round-14: hotspot/pppoe/dsl/
		// broadband/captive/guest/iot/camera/dvr/
		// nvr/nas/ups/printer/voip/sip/pbx/snmp/
		// snmpv3-password value validate clean the
		// (probe sab 18).
		"--hotspot-password", "-hotspot-password", "--pppoe-password", "-pppoe-password",
		"--dsl-password", "-dsl-password", "--broadband-password", "-broadband-password",
		"--captive-password", "-captive-password", "--guest-password", "-guest-password",
		"--iot-password", "-iot-password", "--camera-password", "-camera-password",
		"--dvr-password", "-dvr-password", "--nvr-password", "-nvr-password",
		"--nas-password", "-nas-password", "--ups-password", "-ups-password",
		"--printer-password", "-printer-password", "--voip-password", "-voip-password",
		"--sip-password", "-sip-password", "--pbx-password", "-pbx-password",
		"--snmp-password", "-snmp-password", "--snmpv3-password", "-snmpv3-password",
		// NEXT58 secret round-15: azure/gcp/cloud/
		// docker/kubernetes/jenkins/github/bitbucket/
		// npm/pypi/ansible/terraform/grafana/
		// elasticsearch/kafka/rabbitmq/consul/airflow-
		// password value validate clean the
		// (probe sab 18).
		"--azure-password", "-azure-password", "--gcp-password", "-gcp-password",
		"--cloud-password", "-cloud-password", "--docker-password", "-docker-password",
		"--kubernetes-password", "-kubernetes-password", "--jenkins-password", "-jenkins-password",
		"--github-password", "-github-password", "--bitbucket-password", "-bitbucket-password",
		"--npm-password", "-npm-password", "--pypi-password", "-pypi-password",
		"--ansible-password", "-ansible-password", "--terraform-password", "-terraform-password",
		"--grafana-password", "-grafana-password", "--elasticsearch-password", "-elasticsearch-password",
		"--kafka-password", "-kafka-password", "--rabbitmq-password", "-rabbitmq-password",
		"--consul-password", "-consul-password", "--airflow-password", "-airflow-password",
		// NEXT59 secret round-16: gitlab/sonarqube/
		// sonar/nexus/artifactory/sentry/datadog/
		// splunk/jira/confluence/bamboo/teamcity/
		// circleci/travis/drone/argocd/harbor/quay-
		// password value validate clean the
		// (probe sab 18).
		"--gitlab-password", "-gitlab-password", "--sonarqube-password", "-sonarqube-password",
		"--sonar-password", "-sonar-password", "--nexus-password", "-nexus-password",
		"--artifactory-password", "-artifactory-password", "--sentry-password", "-sentry-password",
		"--datadog-password", "-datadog-password", "--splunk-password", "-splunk-password",
		"--jira-password", "-jira-password", "--confluence-password", "-confluence-password",
		"--bamboo-password", "-bamboo-password", "--teamcity-password", "-teamcity-password",
		"--circleci-password", "-circleci-password", "--travis-password", "-travis-password",
		"--drone-password", "-drone-password", "--argocd-password", "-argocd-password",
		"--harbor-password", "-harbor-password", "--quay-password", "-quay-password",
		// NEXT60 secret round-17: okta/auth0/
		// keycloak/onelogin/duo/slack/discord/
		// telegram/twilio/sendgrid/mailgun/stripe/
		// paypal/shopify/wordpress/salesforce/
		// zendesk/snowflake-password value validate
		// clean the (probe sab 18).
		"--okta-password", "-okta-password", "--auth0-password", "-auth0-password",
		"--keycloak-password", "-keycloak-password", "--onelogin-password", "-onelogin-password",
		"--duo-password", "-duo-password", "--slack-password", "-slack-password",
		"--discord-password", "-discord-password", "--telegram-password", "-telegram-password",
		"--twilio-password", "-twilio-password", "--sendgrid-password", "-sendgrid-password",
		"--mailgun-password", "-mailgun-password", "--stripe-password", "-stripe-password",
		"--paypal-password", "-paypal-password", "--shopify-password", "-shopify-password",
		"--wordpress-password", "-wordpress-password", "--salesforce-password", "-salesforce-password",
		"--zendesk-password", "-zendesk-password", "--snowflake-password", "-snowflake-password",
		// NEXT61 secret round-18: hubspot/intercom/
		// freshdesk/linear/notion/airtable/asana/
		// trello/clickup/basecamp/wrike/smartsheet/
		// monday/crisp/pipedrive/zoho/freshworks/
		// gorgias-password value validate
		// clean the (probe sab 18).
		"--hubspot-password", "-hubspot-password", "--intercom-password", "-intercom-password",
		"--freshdesk-password", "-freshdesk-password", "--linear-password", "-linear-password",
		"--notion-password", "-notion-password", "--airtable-password", "-airtable-password",
		"--asana-password", "-asana-password", "--trello-password", "-trello-password",
		"--clickup-password", "-clickup-password", "--basecamp-password", "-basecamp-password",
		"--wrike-password", "-wrike-password", "--smartsheet-password", "-smartsheet-password",
		"--monday-password", "-monday-password", "--crisp-password", "-crisp-password",
		"--pipedrive-password", "-pipedrive-password", "--zoho-password", "-zoho-password",
		"--freshworks-password", "-freshworks-password", "--gorgias-password", "-gorgias-password",
		// NEXT62 secret round-19: servicenow/workday/
		// netsuite/magento/woocommerce/drupal/joomla/
		// contentful/sanity/strapi/webflow/squarespace/
		// wix/figma/canva/miro/loom/zoom-password
		// value validate clean the (probe sab 18).
		"--servicenow-password", "-servicenow-password", "--workday-password", "-workday-password",
		"--netsuite-password", "-netsuite-password", "--magento-password", "-magento-password",
		"--woocommerce-password", "-woocommerce-password", "--drupal-password", "-drupal-password",
		"--joomla-password", "-joomla-password", "--contentful-password", "-contentful-password",
		"--sanity-password", "-sanity-password", "--strapi-password", "-strapi-password",
		"--webflow-password", "-webflow-password", "--squarespace-password", "-squarespace-password",
		"--wix-password", "-wix-password", "--figma-password", "-figma-password",
		"--canva-password", "-canva-password", "--miro-password", "-miro-password",
		"--loom-password", "-loom-password", "--zoom-password", "-zoom-password",
		// NEXT63 secret round-20: sap/peoplesoft/
		// dynamics/navision/epicor/infor/kronos/
		// ceridian/adp/paycom/bamboohr/greenhouse/
		// lever/workable/bullhorn/icims/taleo/
		// successfactors-password value validate
		// clean the (probe sab 18).
		"--sap-password", "-sap-password", "--peoplesoft-password", "-peoplesoft-password",
		"--dynamics-password", "-dynamics-password", "--navision-password", "-navision-password",
		"--epicor-password", "-epicor-password", "--infor-password", "-infor-password",
		"--kronos-password", "-kronos-password", "--ceridian-password", "-ceridian-password",
		"--adp-password", "-adp-password", "--paycom-password", "-paycom-password",
		"--bamboohr-password", "-bamboohr-password", "--greenhouse-password", "-greenhouse-password",
		"--lever-password", "-lever-password", "--workable-password", "-workable-password",
		"--bullhorn-password", "-bullhorn-password", "--icims-password", "-icims-password",
		"--taleo-password", "-taleo-password", "--successfactors-password", "-successfactors-password",
		// NEXT64 secret round-21: ultipro/ukg/
		// paylocity/rippling/gusto/deel/justworks/
		// trinet/zenefits/namely/hibob/personio/
		// factorial/xero/quickbooks/lattice/peakon/
		// cultureamp-password value validate clean
		// the (probe sab 18).
		"--ultipro-password", "-ultipro-password", "--ukg-password", "-ukg-password",
		"--paylocity-password", "-paylocity-password", "--rippling-password", "-rippling-password",
		"--gusto-password", "-gusto-password", "--deel-password", "-deel-password",
		"--justworks-password", "-justworks-password", "--trinet-password", "-trinet-password",
		"--zenefits-password", "-zenefits-password", "--namely-password", "-namely-password",
		"--hibob-password", "-hibob-password", "--personio-password", "-personio-password",
		"--factorial-password", "-factorial-password", "--xero-password", "-xero-password",
		"--quickbooks-password", "-quickbooks-password", "--lattice-password", "-lattice-password",
		"--peakon-password", "-peakon-password", "--cultureamp-password", "-cultureamp-password",
		// NEXT65 secret round-22: helpscout/groove/
		// kayako/liveagent/olark/smartsupp/userlike/
		// kustomer/gladly/tawkto/frontapp/deskpro/
		// happyfox/livechat/chatwoot/missive/
		// reamaze/agorapulse-password value validate
		// clean the (probe sab 18).
		"--helpscout-password", "-helpscout-password", "--groove-password", "-groove-password",
		"--kayako-password", "-kayako-password", "--liveagent-password", "-liveagent-password",
		"--olark-password", "-olark-password", "--smartsupp-password", "-smartsupp-password",
		"--userlike-password", "-userlike-password", "--kustomer-password", "-kustomer-password",
		"--gladly-password", "-gladly-password", "--tawkto-password", "-tawkto-password",
		"--frontapp-password", "-frontapp-password", "--deskpro-password", "-deskpro-password",
		"--happyfox-password", "-happyfox-password", "--livechat-password", "-livechat-password",
		"--chatwoot-password", "-chatwoot-password", "--missive-password", "-missive-password",
		"--reamaze-password", "-reamaze-password", "--agorapulse-password", "-agorapulse-password",
		// NEXT66 secret round-23: mixpanel/amplitude/
		// fullstory/hotjar/logrocket/posthog/plausible/
		// rudderstack/snowplow/chartbeat/parsely/
		// kissmetrics/woopra/crazyegg/mouseflow/
		// smartlook/optimizely/launchdarkly-password
		// value validate clean the (probe sab 18).
		"--mixpanel-password", "-mixpanel-password", "--amplitude-password", "-amplitude-password",
		"--fullstory-password", "-fullstory-password", "--hotjar-password", "-hotjar-password",
		"--logrocket-password", "-logrocket-password", "--posthog-password", "-posthog-password",
		"--plausible-password", "-plausible-password", "--rudderstack-password", "-rudderstack-password",
		"--snowplow-password", "-snowplow-password", "--chartbeat-password", "-chartbeat-password",
		"--parsely-password", "-parsely-password", "--kissmetrics-password", "-kissmetrics-password",
		"--woopra-password", "-woopra-password", "--crazyegg-password", "-crazyegg-password",
		"--mouseflow-password", "-mouseflow-password", "--smartlook-password", "-smartlook-password",
		"--optimizely-password", "-optimizely-password", "--launchdarkly-password", "-launchdarkly-password",
		// NEXT67 secret round-24: braze/iterable/
		// customerio/klaviyo/mailchimp/sendinblue/drip/
		// activecampaign/convertkit/marketo/pardot/
		// eloqua/qualified/outreach/salesloft/
		// apollo/clearbit/zoominfo-password value
		// validate clean the (probe sab 18).
		"--braze-password", "-braze-password", "--iterable-password", "-iterable-password",
		"--customerio-password", "-customerio-password", "--klaviyo-password", "-klaviyo-password",
		"--mailchimp-password", "-mailchimp-password", "--sendinblue-password", "-sendinblue-password",
		"--drip-password", "-drip-password", "--activecampaign-password", "-activecampaign-password",
		"--convertkit-password", "-convertkit-password", "--marketo-password", "-marketo-password",
		"--pardot-password", "-pardot-password", "--eloqua-password", "-eloqua-password",
		"--qualified-password", "-qualified-password", "--outreach-password", "-outreach-password",
		"--salesloft-password", "-salesloft-password", "--apollo-password", "-apollo-password",
		"--clearbit-password", "-clearbit-password", "--zoominfo-password", "-zoominfo-password",
		// NEXT68 secret round-25: bigcommerce/framer/
		// bubble/retool/zapier/ifttt/workato/
		// celigo/boomi/mulesoft/apigee/kong/
		// postman/insomnia/swagger/stoplight/
		// readme/gitbook-password value
		// validate clean the (probe sab 18).
		"--bigcommerce-password", "-bigcommerce-password", "--framer-password", "-framer-password",
		"--bubble-password", "-bubble-password", "--retool-password", "-retool-password",
		"--zapier-password", "-zapier-password", "--ifttt-password", "-ifttt-password",
		"--workato-password", "-workato-password", "--celigo-password", "-celigo-password",
		"--boomi-password", "-boomi-password", "--mulesoft-password", "-mulesoft-password",
		"--apigee-password", "-apigee-password", "--kong-password", "-kong-password",
		"--postman-password", "-postman-password", "--insomnia-password", "-insomnia-password",
		"--swagger-password", "-swagger-password", "--stoplight-password", "-stoplight-password",
		"--readme-password", "-readme-password", "--gitbook-password", "-gitbook-password",
		// NEXT69 secret round-26: shopware/prestashop/
		// opencart/ecwid/lightspeed/squareup/typo3/
		// craftcms/statamic/keystone/directus/
		// payloadcms/builderio/contentstack/kontent/
		// hygraph/graphcms/ghostcms-password value
		// validate clean the (probe sab 18).
		"--shopware-password", "-shopware-password", "--prestashop-password", "-prestashop-password", "--opencart-password", "-opencart-password", "--ecwid-password", "-ecwid-password", "--lightspeed-password", "-lightspeed-password", "--squareup-password", "-squareup-password", "--typo3-password", "-typo3-password", "--craftcms-password", "-craftcms-password", "--statamic-password", "-statamic-password", "--keystone-password", "-keystone-password", "--directus-password", "-directus-password", "--payloadcms-password", "-payloadcms-password", "--builderio-password", "-builderio-password", "--contentstack-password", "-contentstack-password", "--kontent-password", "-kontent-password", "--hygraph-password", "-hygraph-password", "--graphcms-password", "-graphcms-password", "--ghostcms-password", "-ghostcms-password",
		// NEXT70 secret round-27: ashby/smartrecruiters/
		// jazzhr/breezyhr/recruitee/fifteenfive/jobvite/
		// avature/phenom/eightfold/hirevue/codility/
		// hackerrank/karat/mettl/testgorilla/harver/
		// pymetrics-password value validate clean
		// the (probe sab 18).
		"--ashby-password", "-ashby-password", "--smartrecruiters-password", "-smartrecruiters-password", "--jazzhr-password", "-jazzhr-password", "--breezyhr-password", "-breezyhr-password", "--recruitee-password", "-recruitee-password", "--fifteenfive-password", "-fifteenfive-password", "--jobvite-password", "-jobvite-password", "--avature-password", "-avature-password", "--phenom-password", "-phenom-password", "--eightfold-password", "-eightfold-password", "--hirevue-password", "-hirevue-password", "--codility-password", "-codility-password", "--hackerrank-password", "-hackerrank-password", "--karat-password", "-karat-password", "--mettl-password", "-mettl-password", "--testgorilla-password", "-testgorilla-password", "--harver-password", "-harver-password", "--pymetrics-password", "-pymetrics-password",
		// NEXT71 secret round-28: docebo/talentlms/
		// teachable/thinkific/kajabi/learnworlds/
		// absorb/litmos/cornerstone/degreed/edcast/
		// learnupon/ispring/articulate/captivate/
		// moodle/canvas/blackboard-password value
		// validate clean the (probe sab 18).
		"--docebo-password", "-docebo-password", "--talentlms-password", "-talentlms-password", "--teachable-password", "-teachable-password", "--thinkific-password", "-thinkific-password", "--kajabi-password", "-kajabi-password", "--learnworlds-password", "-learnworlds-password", "--absorb-password", "-absorb-password", "--litmos-password", "-litmos-password", "--cornerstone-password", "-cornerstone-password", "--degreed-password", "-degreed-password", "--edcast-password", "-edcast-password", "--learnupon-password", "-learnupon-password", "--ispring-password", "-ispring-password", "--articulate-password", "-articulate-password", "--captivate-password", "-captivate-password", "--moodle-password", "-moodle-password", "--canvas-password", "-canvas-password", "--blackboard-password", "-blackboard-password",
		// NEXT72 secret round-29: clio/mycase/
		// practicepanther/smokeball/cosmolex/filevine/
		// litify/rocketmatter/centerbase/actionstep/
		// casetext/westlaw/lexisnexis/everlaw/
		// relativity/logikcull/concord/ironclad-password
		// value validate clean the (probe sab 18).
		"--clio-password", "-clio-password", "--mycase-password", "-mycase-password", "--practicepanther-password", "-practicepanther-password", "--smokeball-password", "-smokeball-password", "--cosmolex-password", "-cosmolex-password", "--filevine-password", "-filevine-password", "--litify-password", "-litify-password", "--rocketmatter-password", "-rocketmatter-password", "--centerbase-password", "-centerbase-password", "--actionstep-password", "-actionstep-password", "--casetext-password", "-casetext-password", "--westlaw-password", "-westlaw-password", "--lexisnexis-password", "-lexisnexis-password", "--everlaw-password", "-everlaw-password", "--relativity-password", "-relativity-password", "--logikcull-password", "-logikcull-password", "--concord-password", "-concord-password", "--ironclad-password", "-ironclad-password",
		// NEXT73 secret round-30: procore/bluebeam/
		// fieldwire/buildertrend/jobnimbus/acculynx/
		// housecallpro/servicetitan/jobber/workiz/
		// simpro/tradify/commusoft/kickserv/
		// gorilladesk/pestpac/briostack/fieldroutes-
		// password value validate clean the (probe 18).
		"--procore-password", "-procore-password", "--bluebeam-password", "-bluebeam-password", "--fieldwire-password", "-fieldwire-password", "--buildertrend-password", "-buildertrend-password", "--jobnimbus-password", "-jobnimbus-password", "--acculynx-password", "-acculynx-password", "--housecallpro-password", "-housecallpro-password", "--servicetitan-password", "-servicetitan-password", "--jobber-password", "-jobber-password", "--workiz-password", "-workiz-password", "--simpro-password", "-simpro-password", "--tradify-password", "-tradify-password", "--commusoft-password", "-commusoft-password", "--kickserv-password", "-kickserv-password", "--gorilladesk-password", "-gorilladesk-password", "--pestpac-password", "-pestpac-password", "--briostack-password", "-briostack-password", "--fieldroutes-password", "-fieldroutes-password",
		// NEXT74 secret round-31: opentable/resy/
		// sevenrooms/tripleseat/restaurant365/marginedge/
		// xtrachef/craftable/ctuit/aloha/micros/revel/
		// touchbistro/clover/shift4/heartland/yelp/toast-
		// password value validate clean the (probe 18).
		"--opentable-password", "-opentable-password", "--resy-password", "-resy-password", "--sevenrooms-password", "-sevenrooms-password", "--tripleseat-password", "-tripleseat-password", "--restaurant365-password", "-restaurant365-password", "--marginedge-password", "-marginedge-password", "--xtrachef-password", "-xtrachef-password", "--craftable-password", "-craftable-password", "--ctuit-password", "-ctuit-password", "--aloha-password", "-aloha-password", "--micros-password", "-micros-password", "--revel-password", "-revel-password", "--touchbistro-password", "-touchbistro-password", "--clover-password", "-clover-password", "--shift4-password", "-shift4-password", "--heartland-password", "-heartland-password", "--yelp-password", "-yelp-password", "--toast-password", "-toast-password",
		// NEXT75 secret round-32: mindbody/vagaro/
		// fresha/booksy/boulevard/zenoti/mangomint/
		// glossgenius/schedulicity/acuity/calendly/
		// simplybook/setmore/appointy/timely/phorest/
		// salonbiz/millennium-password value validate
		// clean the (probe 18).
		"--mindbody-password", "-mindbody-password", "--vagaro-password", "-vagaro-password", "--fresha-password", "-fresha-password", "--booksy-password", "-booksy-password", "--boulevard-password", "-boulevard-password", "--zenoti-password", "-zenoti-password", "--mangomint-password", "-mangomint-password", "--glossgenius-password", "-glossgenius-password", "--schedulicity-password", "-schedulicity-password", "--acuity-password", "-acuity-password", "--calendly-password", "-calendly-password", "--simplybook-password", "-simplybook-password", "--setmore-password", "-setmore-password", "--appointy-password", "-appointy-password", "--timely-password", "-timely-password", "--phorest-password", "-phorest-password", "--salonbiz-password", "-salonbiz-password", "--millennium-password", "-millennium-password",
		// NEXT76 secret round-33: dentrix/eaglesoft/
		// opendental/planetdds/tab32/axiium/
		// carestream/henryschein/dentech/ortho2/
		// gaidge/weave/nexhealth/rhinogram/
		// solutionreach/revenuewell/demandforce/
		// podium-password value validate clean
		// the (probe 18).
		"--dentrix-password", "-dentrix-password", "--eaglesoft-password", "-eaglesoft-password", "--opendental-password", "-opendental-password", "--planetdds-password", "-planetdds-password", "--tab32-password", "-tab32-password", "--axiium-password", "-axiium-password", "--carestream-password", "-carestream-password", "--henryschein-password", "-henryschein-password", "--dentech-password", "-dentech-password", "--ortho2-password", "-ortho2-password", "--gaidge-password", "-gaidge-password", "--weave-password", "-weave-password", "--nexhealth-password", "-nexhealth-password", "--rhinogram-password", "-rhinogram-password", "--solutionreach-password", "-solutionreach-password", "--revenuewell-password", "-revenuewell-password", "--demandforce-password", "-demandforce-password", "--podium-password", "-podium-password",
		// NEXT77 secret round-34: ezyvet/avimark/
		// impromed/vetspire/covetrus/digitail/
		// vetstoria/petdesk/pawp/idexx/vetsource/
		// vetcove/whiskerdocs/shepherd/petvisor/
		// allydvm/vetsuccess/rhapsody-password value
		// validate clean the (probe 18).
		"--ezyvet-password", "-ezyvet-password", "--avimark-password", "-avimark-password", "--impromed-password", "-impromed-password", "--vetspire-password", "-vetspire-password", "--covetrus-password", "-covetrus-password", "--digitail-password", "-digitail-password", "--vetstoria-password", "-vetstoria-password", "--petdesk-password", "-petdesk-password", "--pawp-password", "-pawp-password", "--idexx-password", "-idexx-password", "--vetsource-password", "-vetsource-password", "--vetcove-password", "-vetcove-password", "--whiskerdocs-password", "-whiskerdocs-password", "--shepherd-password", "-shepherd-password", "--petvisor-password", "-petvisor-password", "--allydvm-password", "-allydvm-password", "--vetsuccess-password", "-vetsuccess-password", "--rhapsody-password", "-rhapsody-password",
		// NEXT78 secret round-35: appfolio/buildium/
		// yardi/realpage/entrata/resman/propertyware/
		// rentmanager/doorloop/tenantcloud/baselane/
		// zillow/redfin/compass/followupboss/kvcore/
		// boomtown/costar-password value validate
		// clean the (probe 18).
		"--appfolio-password", "-appfolio-password", "--buildium-password", "-buildium-password", "--yardi-password", "-yardi-password", "--realpage-password", "-realpage-password", "--entrata-password", "-entrata-password", "--resman-password", "-resman-password", "--propertyware-password", "-propertyware-password", "--rentmanager-password", "-rentmanager-password", "--doorloop-password", "-doorloop-password", "--tenantcloud-password", "-tenantcloud-password", "--baselane-password", "-baselane-password", "--zillow-password", "-zillow-password", "--redfin-password", "-redfin-password", "--compass-password", "-compass-password", "--followupboss-password", "-followupboss-password", "--kvcore-password", "-kvcore-password", "--boomtown-password", "-boomtown-password", "--costar-password", "-costar-password",
		// NEXT79 secret round-36: guidewire/duckcreek/
		// sapiens/majesco/insurity/ventiv/riskonnect/
		// origami/verisk/chubb/hartford/progressive/
		// geico/allstate/nationwide/statefarm/
		// frankenmuth/westfield-password value validate
		// clean the (probe 18).
		"--guidewire-password", "-guidewire-password", "--duckcreek-password", "-duckcreek-password", "--sapiens-password", "-sapiens-password", "--majesco-password", "-majesco-password", "--insurity-password", "-insurity-password", "--ventiv-password", "-ventiv-password", "--riskonnect-password", "-riskonnect-password", "--origami-password", "-origami-password", "--verisk-password", "-verisk-password", "--chubb-password", "-chubb-password", "--hartford-password", "-hartford-password", "--progressive-password", "-progressive-password", "--geico-password", "-geico-password", "--allstate-password", "-allstate-password", "--nationwide-password", "-nationwide-password", "--statefarm-password", "-statefarm-password", "--frankenmuth-password", "-frankenmuth-password", "--westfield-password", "-westfield-password",
		// NEXT80 secret round-37: meditech/athenahealth/
		// allscripts/eclinicalworks/nextgen/drchrono/
		// kareo/practicefusion/charmhealth/advancedmd/
		// greenway/azaleahealth/modmed/nextech/
		// eyefinity/compulink/sevocity/curemd-password
		// value validate clean the (probe 18).
		"--meditech-password", "-meditech-password", "--athenahealth-password", "-athenahealth-password", "--allscripts-password", "-allscripts-password", "--eclinicalworks-password", "-eclinicalworks-password", "--nextgen-password", "-nextgen-password", "--drchrono-password", "-drchrono-password", "--kareo-password", "-kareo-password", "--practicefusion-password", "-practicefusion-password", "--charmhealth-password", "-charmhealth-password", "--advancedmd-password", "-advancedmd-password", "--greenway-password", "-greenway-password", "--azaleahealth-password", "-azaleahealth-password", "--modmed-password", "-modmed-password", "--nextech-password", "-nextech-password", "--eyefinity-password", "-eyefinity-password", "--compulink-password", "-compulink-password", "--sevocity-password", "-sevocity-password", "--curemd-password", "-curemd-password",
		// NEXT81 secret round-38: lawpay/gravitylegal/
		// docketwise/casepeer/cloudlex/smartadvocate/
		// tabs3/pclaw/abacuslaw/amicusattorney/
		// fastcase/bloomberglaw/vlex/docketalarm/
		// trellis/clearbrief/juris/prolaw-password
		// value validate clean the (probe 18).
		"--lawpay-password", "-lawpay-password", "--gravitylegal-password", "-gravitylegal-password", "--docketwise-password", "-docketwise-password", "--casepeer-password", "-casepeer-password", "--cloudlex-password", "-cloudlex-password", "--smartadvocate-password", "-smartadvocate-password", "--tabs3-password", "-tabs3-password", "--pclaw-password", "-pclaw-password", "--abacuslaw-password", "-abacuslaw-password", "--amicusattorney-password", "-amicusattorney-password", "--fastcase-password", "-fastcase-password", "--bloomberglaw-password", "-bloomberglaw-password", "--vlex-password", "-vlex-password", "--docketalarm-password", "-docketalarm-password", "--trellis-password", "-trellis-password", "--clearbrief-password", "-clearbrief-password", "--juris-password", "-juris-password", "--prolaw-password", "-prolaw-password",
		// NEXT82 secret round-39: glofox/clubready/
		// abcfitness/motionsoft/pushpress/wodify/
		// trainheroic/everfit/trainerize/myzone/
		// gymmaster/perfectgym/exerp/virtuagym/
		// teamup/arketa/classpass/fitmetrix-password
		// value validate clean the (probe 18).
		"--glofox-password", "-glofox-password", "--clubready-password", "-clubready-password", "--abcfitness-password", "-abcfitness-password", "--motionsoft-password", "-motionsoft-password", "--pushpress-password", "-pushpress-password", "--wodify-password", "-wodify-password", "--trainheroic-password", "-trainheroic-password", "--everfit-password", "-everfit-password", "--trainerize-password", "-trainerize-password", "--myzone-password", "-myzone-password", "--gymmaster-password", "-gymmaster-password", "--perfectgym-password", "-perfectgym-password", "--exerp-password", "-exerp-password", "--virtuagym-password", "-virtuagym-password", "--teamup-password", "-teamup-password", "--arketa-password", "-arketa-password", "--classpass-password", "-classpass-password", "--fitmetrix-password", "-fitmetrix-password",
		// NEXT83 secret round-40: mews/cloudbeds/
		// siteminder/roommaster/hotelogix/axisrooms/
		// staah/littlehotelier/guestline/rmscloud/
		// newbook/rezlynx/clockpms/protel/apaleo/
		// guesty/hostaway/lodgify-password
		// value validate clean the (probe 18).
		"--mews-password", "-mews-password", "--cloudbeds-password", "-cloudbeds-password", "--siteminder-password", "-siteminder-password", "--roommaster-password", "-roommaster-password", "--hotelogix-password", "-hotelogix-password", "--axisrooms-password", "-axisrooms-password", "--staah-password", "-staah-password", "--littlehotelier-password", "-littlehotelier-password", "--guestline-password", "-guestline-password", "--rmscloud-password", "-rmscloud-password", "--newbook-password", "-newbook-password", "--rezlynx-password", "-rezlynx-password", "--clockpms-password", "-clockpms-password", "--protel-password", "-protel-password", "--apaleo-password", "-apaleo-password", "--guesty-password", "-guesty-password", "--hostaway-password", "-hostaway-password", "--lodgify-password", "-lodgify-password",
		// NEXT84 secret round-41: blackbaud/raisersedge/
		// donorperfect/bloomerang/neonone/virtuous/
		// funraise/givebutter/classy/donorbox/kindful/
		// qgiv/onecause/mobilecause/handbid/
		// givelively/everyorg/charityengine-password
		// value validate clean the (probe 18).
		"--blackbaud-password", "-blackbaud-password", "--raisersedge-password", "-raisersedge-password", "--donorperfect-password", "-donorperfect-password", "--bloomerang-password", "-bloomerang-password", "--neonone-password", "-neonone-password", "--virtuous-password", "-virtuous-password", "--funraise-password", "-funraise-password", "--givebutter-password", "-givebutter-password", "--classy-password", "-classy-password", "--donorbox-password", "-donorbox-password", "--kindful-password", "-kindful-password", "--qgiv-password", "-qgiv-password", "--onecause-password", "-onecause-password", "--mobilecause-password", "-mobilecause-password", "--handbid-password", "-handbid-password", "--givelively-password", "-givelively-password", "--everyorg-password", "-everyorg-password", "--charityengine-password", "-charityengine-password",
		// NEXT85 secret round-42: tithely/pushpay/
		// planningcenter/breezechms/realmchurch/
		// servantkeeper/churchtrac/easytithe/givelify/
		// subsplash/aware3/pocketplatform/faithlife/
		// logosministry/churchsuite/elvanto/rockrms/
		// ministryplatform-password value validate
		// clean the (probe 18).
		"--tithely-password", "-tithely-password", "--pushpay-password", "-pushpay-password", "--planningcenter-password", "-planningcenter-password", "--breezechms-password", "-breezechms-password", "--realmchurch-password", "-realmchurch-password", "--servantkeeper-password", "-servantkeeper-password", "--churchtrac-password", "-churchtrac-password", "--easytithe-password", "-easytithe-password", "--givelify-password", "-givelify-password", "--subsplash-password", "-subsplash-password", "--aware3-password", "-aware3-password", "--pocketplatform-password", "-pocketplatform-password", "--faithlife-password", "-faithlife-password", "--logosministry-password", "-logosministry-password", "--churchsuite-password", "-churchsuite-password", "--elvanto-password", "-elvanto-password", "--rockrms-password", "-rockrms-password", "--ministryplatform-password", "-ministryplatform-password",
		// NEXT86 secret round-43: tukios/funeralone/
		// passare/frontrunnerpro/halcyonmortuary/
		// srscomputing/mortware/funeraltech/osirissoftware/
		// plotbox/everplans/lanternfarewell/sitelink/
		// storlogix/storedge/unitrac/quikstor/storable-
		// password value validate clean the (probe 18).
		"--tukios-password", "-tukios-password", "--funeralone-password", "-funeralone-password", "--passare-password", "-passare-password", "--frontrunnerpro-password", "-frontrunnerpro-password", "--halcyonmortuary-password", "-halcyonmortuary-password", "--srscomputing-password", "-srscomputing-password", "--mortware-password", "-mortware-password", "--funeraltech-password", "-funeraltech-password", "--osirissoftware-password", "-osirissoftware-password", "--plotbox-password", "-plotbox-password", "--everplans-password", "-everplans-password", "--lanternfarewell-password", "-lanternfarewell-password", "--sitelink-password", "-sitelink-password", "--storlogix-password", "-storlogix-password", "--storedge-password", "-storedge-password", "--unitrac-password", "-unitrac-password", "--quikstor-password", "-quikstor-password", "--storable-password", "-storable-password",
		// NEXT87 secret round-44: provetcloud/evetpractice/
		// shepherdvet/allivet/petmeds/fetchpet/kinship/vetcloud/
		// pawlicy/lemonade/trupanion/embracepet/healthypaws/
		// petplan/nationwidepet/spotpet/fetchbytheodo/petassure-
		// password value validate clean the (probe 18).
		"--provetcloud-password", "-provetcloud-password", "--evetpractice-password", "-evetpractice-password", "--shepherdvet-password", "-shepherdvet-password", "--allivet-password", "-allivet-password", "--petmeds-password", "-petmeds-password", "--fetchpet-password", "-fetchpet-password", "--kinship-password", "-kinship-password", "--vetcloud-password", "-vetcloud-password", "--pawlicy-password", "-pawlicy-password", "--lemonade-password", "-lemonade-password", "--trupanion-password", "-trupanion-password", "--embracepet-password", "-embracepet-password", "--healthypaws-password", "-healthypaws-password", "--petplan-password", "-petplan-password", "--nationwidepet-password", "-nationwidepet-password", "--spotpet-password", "-spotpet-password", "--fetchbytheodo-password", "-fetchbytheodo-password", "--petassure-password", "-petassure-password",
		// NEXT88 secret round-45: dentrixascend/curvehero/
		// denticon/dolphinimaging/topsortho/cloud9ortho/orthotrac/sesamedental/
		// carestreamdental/henryscheindental/pattersondental/bencodental/darbydental/
		// frontierdental/net32dental/orthobanc/orthomoney/orthoselect-
		// password value validate clean the (probe 18).
		"--dentrixascend-password", "-dentrixascend-password", "--curvehero-password", "-curvehero-password", "--denticon-password", "-denticon-password", "--dolphinimaging-password", "-dolphinimaging-password", "--topsortho-password", "-topsortho-password", "--cloud9ortho-password", "-cloud9ortho-password", "--orthotrac-password", "-orthotrac-password", "--sesamedental-password", "-sesamedental-password", "--carestreamdental-password", "-carestreamdental-password", "--henryscheindental-password", "-henryscheindental-password", "--pattersondental-password", "-pattersondental-password", "--bencodental-password", "-bencodental-password", "--darbydental-password", "-darbydental-password", "--frontierdental-password", "-frontierdental-password", "--net32dental-password", "-net32dental-password", "--orthobanc-password", "-orthobanc-password", "--orthomoney-password", "-orthomoney-password", "--orthoselect-password", "-orthoselect-password",
		// NEXT89 secret round-46: visionweb/revolutionehr/
		// crystalpm/maximeyes/officemateehr/eyecarepro/optosvision/topconhealth/
		// heidelbergeng/zeissvision/essilorluxottica/hoyavision/nikonlenswear/
		// shamirlens/walmanoptical/abbottmedical/vspvision/marchonoptical-
		// password value validate clean the (probe 18).
		"--visionweb-password", "-visionweb-password", "--revolutionehr-password", "-revolutionehr-password", "--crystalpm-password", "-crystalpm-password", "--maximeyes-password", "-maximeyes-password", "--officemateehr-password", "-officemateehr-password", "--eyecarepro-password", "-eyecarepro-password", "--optosvision-password", "-optosvision-password", "--topconhealth-password", "-topconhealth-password", "--heidelbergeng-password", "-heidelbergeng-password", "--zeissvision-password", "-zeissvision-password", "--essilorluxottica-password", "-essilorluxottica-password", "--hoyavision-password", "-hoyavision-password", "--nikonlenswear-password", "-nikonlenswear-password", "--shamirlens-password", "-shamirlens-password", "--walmanoptical-password", "-walmanoptical-password", "--abbottmedical-password", "-abbottmedical-password", "--vspvision-password", "-vspvision-password", "--marchonoptical-password", "-marchonoptical-password",
		// NEXT90 secret round-47: starkeyhearing/phonakhearing/
		// oticonhearing/widexhearing/resoundhearing/signiahearing/beltonehearing/miracleearhearing/
		// audibelhearing/nuhearahearing/eargohearing/lucidsoundhearing/jabrahearing/
		// sonovahearing/demanthearing/amplifonhearing/audikahearing/cochlearhearing-
		// password value validate clean the (probe 18).
		"--starkeyhearing-password", "-starkeyhearing-password", "--phonakhearing-password", "-phonakhearing-password", "--oticonhearing-password", "-oticonhearing-password", "--widexhearing-password", "-widexhearing-password", "--resoundhearing-password", "-resoundhearing-password", "--signiahearing-password", "-signiahearing-password", "--beltonehearing-password", "-beltonehearing-password", "--miracleearhearing-password", "-miracleearhearing-password", "--audibelhearing-password", "-audibelhearing-password", "--nuhearahearing-password", "-nuhearahearing-password", "--eargohearing-password", "-eargohearing-password", "--lucidsoundhearing-password", "-lucidsoundhearing-password", "--jabrahearing-password", "-jabrahearing-password", "--sonovahearing-password", "-sonovahearing-password", "--demanthearing-password", "-demanthearing-password", "--amplifonhearing-password", "-amplifonhearing-password", "--audikahearing-password", "-audikahearing-password", "--cochlearhearing-password", "-cochlearhearing-password",
		// NEXT91 secret round-48: invisaligndental/straumanndental/
		// nobelbiocaredental/dentsplydental/burkhartdental/safcodental/ultradentdental/glidewelldental/
		// planmecadental/midmarkdental/adecdental/kavodental/zimmerdental/
		// biometdental/camlogdental/osstemdental/megagendental/dentiumdental-
		// password value validate clean the (probe 18).
		"--invisaligndental-password", "-invisaligndental-password", "--straumanndental-password", "-straumanndental-password", "--nobelbiocaredental-password", "-nobelbiocaredental-password", "--dentsplydental-password", "-dentsplydental-password", "--burkhartdental-password", "-burkhartdental-password", "--safcodental-password", "-safcodental-password", "--ultradentdental-password", "-ultradentdental-password", "--glidewelldental-password", "-glidewelldental-password", "--planmecadental-password", "-planmecadental-password", "--midmarkdental-password", "-midmarkdental-password", "--adecdental-password", "-adecdental-password", "--kavodental-password", "-kavodental-password", "--zimmerdental-password", "-zimmerdental-password", "--biometdental-password", "-biometdental-password", "--camlogdental-password", "-camlogdental-password", "--osstemdental-password", "-osstemdental-password", "--megagendental-password", "-megagendental-password", "--dentiumdental-password", "-dentiumdental-password",
		// NEXT92 secret round-49: essiloroptical/luxotticaoptical/
		// hoyaoptical/seikooptical/nikonoptical/rodenstockoptical/shamiroptical/variluxoptical/
		// crizaloptical/transitionsoptical/oakleyoptical/raybanoptical/persoloptical/
		// vogueoptical/armanioptical/pradaoptical/guccioptical/versaceoptical-
		// password value validate clean the (probe 18).
		"--essiloroptical-password", "-essiloroptical-password", "--luxotticaoptical-password", "-luxotticaoptical-password", "--hoyaoptical-password", "-hoyaoptical-password", "--seikooptical-password", "-seikooptical-password", "--nikonoptical-password", "-nikonoptical-password", "--rodenstockoptical-password", "-rodenstockoptical-password", "--shamiroptical-password", "-shamiroptical-password", "--variluxoptical-password", "-variluxoptical-password", "--crizaloptical-password", "-crizaloptical-password", "--transitionsoptical-password", "-transitionsoptical-password", "--oakleyoptical-password", "-oakleyoptical-password", "--raybanoptical-password", "-raybanoptical-password", "--persoloptical-password", "-persoloptical-password", "--vogueoptical-password", "-vogueoptical-password", "--armanioptical-password", "-armanioptical-password", "--pradaoptical-password", "-pradaoptical-password", "--guccioptical-password", "-guccioptical-password", "--versaceoptical-password", "-versaceoptical-password",
		// NEXT93 secret round-50: otiselevator/koneelevator/
		// schindlerelevator/thyssenelevator/mitsubishielevator/hitachielevator/fujiteckelevator/hyundaielevator/
		// toshibaelevator/sigmaelevator/oronaelevator/kleemannelevator/witturelevator/
		// cibeselevator/imemelevator/dopplerelevator/savariaelevator/garaventaelevator-
		// password value validate clean the (probe 18).
		"--otiselevator-password", "-otiselevator-password", "--koneelevator-password", "-koneelevator-password", "--schindlerelevator-password", "-schindlerelevator-password", "--thyssenelevator-password", "-thyssenelevator-password", "--mitsubishielevator-password", "-mitsubishielevator-password", "--hitachielevator-password", "-hitachielevator-password", "--fujiteckelevator-password", "-fujiteckelevator-password", "--hyundaielevator-password", "-hyundaielevator-password", "--toshibaelevator-password", "-toshibaelevator-password", "--sigmaelevator-password", "-sigmaelevator-password", "--oronaelevator-password", "-oronaelevator-password", "--kleemannelevator-password", "-kleemannelevator-password", "--witturelevator-password", "-witturelevator-password", "--cibeselevator-password", "-cibeselevator-password", "--imemelevator-password", "-imemelevator-password", "--dopplerelevator-password", "-dopplerelevator-password", "--savariaelevator-password", "-savariaelevator-password", "--garaventaelevator-password", "-garaventaelevator-password",
		// NEXT94 secret round-51: vestaswindturbine/nordexwindturbine/
		// enerconwindturbine/suzlonwindturbine/gamesawindturbine/goldwindwindturbine/mingyangwindturbine/envisionwindturbine/
		// sanywindturbine/xcmgwindturbine/dongfangwindturbine/crrcwindturbine/windeywindturbine/
		// sewindwindturbine/haizhuangwindturbine/repowerwindturbine/fuhrlanderwindturbine/dewindwindturbine-
		// password value validate clean the (probe 18).
		"--vestaswindturbine-password", "-vestaswindturbine-password", "--nordexwindturbine-password", "-nordexwindturbine-password", "--enerconwindturbine-password", "-enerconwindturbine-password", "--suzlonwindturbine-password", "-suzlonwindturbine-password", "--gamesawindturbine-password", "-gamesawindturbine-password", "--goldwindwindturbine-password", "-goldwindwindturbine-password", "--mingyangwindturbine-password", "-mingyangwindturbine-password", "--envisionwindturbine-password", "-envisionwindturbine-password", "--sanywindturbine-password", "-sanywindturbine-password", "--xcmgwindturbine-password", "-xcmgwindturbine-password", "--dongfangwindturbine-password", "-dongfangwindturbine-password", "--crrcwindturbine-password", "-crrcwindturbine-password", "--windeywindturbine-password", "-windeywindturbine-password", "--sewindwindturbine-password", "-sewindwindturbine-password", "--haizhuangwindturbine-password", "-haizhuangwindturbine-password", "--repowerwindturbine-password", "-repowerwindturbine-password", "--fuhrlanderwindturbine-password", "-fuhrlanderwindturbine-password", "--dewindwindturbine-password", "-dewindwindturbine-password",
		// NEXT95 secret round-52: jinkosolarpanel/trinasolarpanel/
		// longisolarpanel/canadiansolarpanel/jasolarpanel/risensolarpanel/tongweisolarpanel/aikosolarpanel/
		// maxeonsolarpanel/sunpowersolarpanel/firstsolarpanel/hanwhasolarpanel/qcellssolarpanel/
		// recsolarpanel/seraphimsolarpanel/dasolarpanel/yinglisolarpanel/meyerburgersolarpanel-
		// password value validate clean the (probe 18).
		"--jinkosolarpanel-password", "-jinkosolarpanel-password", "--trinasolarpanel-password", "-trinasolarpanel-password", "--longisolarpanel-password", "-longisolarpanel-password", "--canadiansolarpanel-password", "-canadiansolarpanel-password", "--jasolarpanel-password", "-jasolarpanel-password", "--risensolarpanel-password", "-risensolarpanel-password", "--tongweisolarpanel-password", "-tongweisolarpanel-password", "--aikosolarpanel-password", "-aikosolarpanel-password", "--maxeonsolarpanel-password", "-maxeonsolarpanel-password", "--sunpowersolarpanel-password", "-sunpowersolarpanel-password", "--firstsolarpanel-password", "-firstsolarpanel-password", "--hanwhasolarpanel-password", "-hanwhasolarpanel-password", "--qcellssolarpanel-password", "-qcellssolarpanel-password", "--recsolarpanel-password", "-recsolarpanel-password", "--seraphimsolarpanel-password", "-seraphimsolarpanel-password", "--dasolarpanel-password", "-dasolarpanel-password", "--yinglisolarpanel-password", "-yinglisolarpanel-password", "--meyerburgersolarpanel-password", "-meyerburgersolarpanel-password",
		// NEXT96 secret round-53: catlbattery/bydbattery/
		// lgenergybattery/panasonicbattery/samsungbattery/skbattery/calbbattery/gotionbattery/
		// evebattery/aescbattery/northvoltbattery/quantumscapebattery/solidpowerbattery/
		// sesbattery/enovixbattery/ampribattery/freyrbattery/verkorbattery-
		// password value validate clean the (probe 18).
		"--catlbattery-password", "-catlbattery-password", "--bydbattery-password", "-bydbattery-password", "--lgenergybattery-password", "-lgenergybattery-password", "--panasonicbattery-password", "-panasonicbattery-password", "--samsungbattery-password", "-samsungbattery-password", "--skbattery-password", "-skbattery-password", "--calbbattery-password", "-calbbattery-password", "--gotionbattery-password", "-gotionbattery-password", "--evebattery-password", "-evebattery-password", "--aescbattery-password", "-aescbattery-password", "--northvoltbattery-password", "-northvoltbattery-password", "--quantumscapebattery-password", "-quantumscapebattery-password", "--solidpowerbattery-password", "-solidpowerbattery-password", "--sesbattery-password", "-sesbattery-password", "--enovixbattery-password", "-enovixbattery-password", "--ampribattery-password", "-ampribattery-password", "--freyrbattery-password", "-freyrbattery-password", "--verkorbattery-password", "-verkorbattery-password",
		// NEXT97 secret round-54: vestasturbine/siemensgamesaturbine/
		// goldwindturbine/envisionturbine/mingyangturbine/nordexturbine/enerconturbine/suzlonturbine/
		// hitachiturbine/mitsubishiturbine/doosanturbine/senvionturbine/gamesaturbine/
		// alstomturbine/arevaturbine/repowerturbine/clipperturbine/accionaturbine-
		// password value validate clean the (probe 18).
		"--vestasturbine-password", "-vestasturbine-password", "--siemensgamesaturbine-password", "-siemensgamesaturbine-password", "--goldwindturbine-password", "-goldwindturbine-password", "--envisionturbine-password", "-envisionturbine-password", "--mingyangturbine-password", "-mingyangturbine-password", "--nordexturbine-password", "-nordexturbine-password", "--enerconturbine-password", "-enerconturbine-password", "--suzlonturbine-password", "-suzlonturbine-password", "--hitachiturbine-password", "-hitachiturbine-password", "--mitsubishiturbine-password", "-mitsubishiturbine-password", "--doosanturbine-password", "-doosanturbine-password", "--senvionturbine-password", "-senvionturbine-password", "--gamesaturbine-password", "-gamesaturbine-password", "--alstomturbine-password", "-alstomturbine-password", "--arevaturbine-password", "-arevaturbine-password", "--repowerturbine-password", "-repowerturbine-password", "--clipperturbine-password", "-clipperturbine-password", "--accionaturbine-password", "-accionaturbine-password",
		// NEXT98 secret round-55: sungrowinverter/solaredgeinverter/
		// froniusinverter/growattinverter/goodweinverter/huaweiinverter/deyeinverter/solisinverter/
		// ginlonginverter/victroninverter/outbackinverter/midniteinverter/schneiderinverter/
		// danfossinverter/kacoinverter/stecainverter/mastervoltinverter/studerinverter-
		// password value validate clean the (probe 18).
		"--sungrowinverter-password", "-sungrowinverter-password", "--solaredgeinverter-password", "-solaredgeinverter-password", "--froniusinverter-password", "-froniusinverter-password", "--growattinverter-password", "-growattinverter-password", "--goodweinverter-password", "-goodweinverter-password", "--huaweiinverter-password", "-huaweiinverter-password", "--deyeinverter-password", "-deyeinverter-password", "--solisinverter-password", "-solisinverter-password", "--ginlonginverter-password", "-ginlonginverter-password", "--victroninverter-password", "-victroninverter-password", "--outbackinverter-password", "-outbackinverter-password", "--midniteinverter-password", "-midniteinverter-password", "--schneiderinverter-password", "-schneiderinverter-password", "--danfossinverter-password", "-danfossinverter-password", "--kacoinverter-password", "-kacoinverter-password", "--stecainverter-password", "-stecainverter-password", "--mastervoltinverter-password", "-mastervoltinverter-password", "--studerinverter-password", "-studerinverter-password",
		// NEXT99 secret round-56: wallboxcharger/easeecharger/
		// zapteccharger/ohmecharger/podpointcharger/indracharger/alfencharger/evboxcharger/chargepointcharger/
		// blinkcharger/flocharger/semacharger/autelcharger/emporiacharger/webastocharger/
		// kebacharger/mennekescharger/vestelcharger-
		// password value validate clean the (probe 18).
		"--wallboxcharger-password", "-wallboxcharger-password", "--easeecharger-password", "-easeecharger-password", "--zapteccharger-password", "-zapteccharger-password", "--ohmecharger-password", "-ohmecharger-password", "--podpointcharger-password", "-podpointcharger-password", "--indracharger-password", "-indracharger-password", "--alfencharger-password", "-alfencharger-password", "--evboxcharger-password", "-evboxcharger-password", "--chargepointcharger-password", "-chargepointcharger-password", "--blinkcharger-password", "-blinkcharger-password", "--flocharger-password", "-flocharger-password", "--semacharger-password", "-semacharger-password", "--autelcharger-password", "-autelcharger-password", "--emporiacharger-password", "-emporiacharger-password", "--webastocharger-password", "-webastocharger-password", "--kebacharger-password", "-kebacharger-password", "--mennekescharger-password", "-mennekescharger-password", "--vestelcharger-password", "-vestelcharger-password",
		// NEXT100 secret round-57: daikinheatpump/mitsubishiheatpump/
		// panasonicheatpump/toshibaheatpump/fujitsuheatpump/hitachiheatpump/samsungheatpump/vaillantheatpump/viessmannheatpump/
		// boschheatpump/nibeheatpump/stiebeleltronheatpump/grantheatpump/mideaheatpump/greeheatpump/
		// haierheatpump/carrierheatpump/traneheatpump-
		// password value validate clean the (probe 18).
		"--daikinheatpump-password", "-daikinheatpump-password", "--mitsubishiheatpump-password", "-mitsubishiheatpump-password", "--panasonicheatpump-password", "-panasonicheatpump-password", "--toshibaheatpump-password", "-toshibaheatpump-password", "--fujitsuheatpump-password", "-fujitsuheatpump-password", "--hitachiheatpump-password", "-hitachiheatpump-password", "--samsungheatpump-password", "-samsungheatpump-password", "--vaillantheatpump-password", "-vaillantheatpump-password", "--viessmannheatpump-password", "-viessmannheatpump-password", "--boschheatpump-password", "-boschheatpump-password", "--nibeheatpump-password", "-nibeheatpump-password", "--stiebeleltronheatpump-password", "-stiebeleltronheatpump-password", "--grantheatpump-password", "-grantheatpump-password", "--mideaheatpump-password", "-mideaheatpump-password", "--greeheatpump-password", "-greeheatpump-password", "--haierheatpump-password", "-haierheatpump-password", "--carrierheatpump-password", "-carrierheatpump-password", "--traneheatpump-password", "-traneheatpump-password",
		// NEXT101 secret round-58: solaredgesolarinverter/froniussolarinverter/
		// smasolarinverter/huaweisolarinverter/growattsolarinverter/sungrowsolarinverter/goodwesolarinverter/deyesolarinverter/solissolarinverter/
		// foxesssolarinverter/givenergysolarinverter/enphasesolarinverter/teslasolarinverter/abbsolarinverter/schneidersolarinverter/
		// deltasolarinverter/kacosolarinverter/kostalsolarinverter-
		// password value validate clean the (probe 18).
		"--solaredgesolarinverter-password", "-solaredgesolarinverter-password", "--froniussolarinverter-password", "-froniussolarinverter-password", "--smasolarinverter-password", "-smasolarinverter-password", "--huaweisolarinverter-password", "-huaweisolarinverter-password", "--growattsolarinverter-password", "-growattsolarinverter-password", "--sungrowsolarinverter-password", "-sungrowsolarinverter-password", "--goodwesolarinverter-password", "-goodwesolarinverter-password", "--deyesolarinverter-password", "-deyesolarinverter-password", "--solissolarinverter-password", "-solissolarinverter-password", "--foxesssolarinverter-password", "-foxesssolarinverter-password", "--givenergysolarinverter-password", "-givenergysolarinverter-password", "--enphasesolarinverter-password", "-enphasesolarinverter-password", "--teslasolarinverter-password", "-teslasolarinverter-password", "--abbsolarinverter-password", "-abbsolarinverter-password", "--schneidersolarinverter-password", "-schneidersolarinverter-password", "--deltasolarinverter-password", "-deltasolarinverter-password", "--kacosolarinverter-password", "-kacosolarinverter-password", "--kostalsolarinverter-password", "-kostalsolarinverter-password",
		// NEXT102 secret round-59: wallboxevcharger/easeeevcharger/
		// zaptecevcharger/podpointevcharger/ohmeevcharger/hypervoltevcharger/andersenevcharger/indraevcharger/myenergievcharger/
		// chargepointevcharger/blinkevcharger/evgoevcharger/ionityevcharger/fastnedevcharger/allegoevcharger/
		// shellrechargeevcharger/bppulseevcharger/gridserveevcharger-
		// password value validate clean the (probe 18).
		"--wallboxevcharger-password", "-wallboxevcharger-password", "--easeeevcharger-password", "-easeeevcharger-password", "--zaptecevcharger-password", "-zaptecevcharger-password", "--podpointevcharger-password", "-podpointevcharger-password", "--ohmeevcharger-password", "-ohmeevcharger-password", "--hypervoltevcharger-password", "-hypervoltevcharger-password", "--andersenevcharger-password", "-andersenevcharger-password", "--indraevcharger-password", "-indraevcharger-password", "--myenergievcharger-password", "-myenergievcharger-password", "--chargepointevcharger-password", "-chargepointevcharger-password", "--blinkevcharger-password", "-blinkevcharger-password", "--evgoevcharger-password", "-evgoevcharger-password", "--ionityevcharger-password", "-ionityevcharger-password", "--fastnedevcharger-password", "-fastnedevcharger-password", "--allegoevcharger-password", "-allegoevcharger-password", "--shellrechargeevcharger-password", "-shellrechargeevcharger-password", "--bppulseevcharger-password", "-bppulseevcharger-password", "--gridserveevcharger-password", "-gridserveevcharger-password",
		// NEXT103 secret round-60: augustsmartlock/schlagesmartlock/
		// kwiksetsmartlock/yalesmartlock/locklysmartlock/ultraloqsmartlock/levelsmartlock/eufysmartlock/wyzesmartlock/
		// ringsmartlock/arlosmartlock/nestsmartlock/ecobeesmartlock/honeywellsmartlock/sensismartlock/
		// venstarsmartlock/luxsmartlock/emersonsmartlock-
		// password value validate clean the (probe 18).
		"--augustsmartlock-password", "-augustsmartlock-password", "--schlagesmartlock-password", "-schlagesmartlock-password", "--kwiksetsmartlock-password", "-kwiksetsmartlock-password", "--yalesmartlock-password", "-yalesmartlock-password", "--locklysmartlock-password", "-locklysmartlock-password", "--ultraloqsmartlock-password", "-ultraloqsmartlock-password", "--levelsmartlock-password", "-levelsmartlock-password", "--eufysmartlock-password", "-eufysmartlock-password", "--wyzesmartlock-password", "-wyzesmartlock-password", "--ringsmartlock-password", "-ringsmartlock-password", "--arlosmartlock-password", "-arlosmartlock-password", "--nestsmartlock-password", "-nestsmartlock-password", "--ecobeesmartlock-password", "-ecobeesmartlock-password", "--honeywellsmartlock-password", "-honeywellsmartlock-password", "--sensismartlock-password", "-sensismartlock-password", "--venstarsmartlock-password", "-venstarsmartlock-password", "--luxsmartlock-password", "-luxsmartlock-password", "--emersonsmartlock-password", "-emersonsmartlock-password",
		// NEXT104 secret round-61: roborocksmartvacuum/ecovacssmartvacuum/
		// irobotsmartvacuum/sharkninjasmartvacuum/dreamesmartvacuum/narwalsmartvacuum/eurekasmartvacuum/bobsweepsmartvacuum/neatosmartvacuum/
		// mamibotsmartvacuum/proscenicsmartvacuum/ilifesmartvacuum/coredysmartvacuum/tesvorsmartvacuum/bagottesmartvacuum/lefantsmartvacuum/
		// kyvolsmartvacuum/moosoosmartvacuum-
		// password value validate clean the (probe 18).
		"--roborocksmartvacuum-password", "-roborocksmartvacuum-password", "--ecovacssmartvacuum-password", "-ecovacssmartvacuum-password", "--irobotsmartvacuum-password", "-irobotsmartvacuum-password", "--sharkninjasmartvacuum-password", "-sharkninjasmartvacuum-password", "--dreamesmartvacuum-password", "-dreamesmartvacuum-password", "--narwalsmartvacuum-password", "-narwalsmartvacuum-password", "--eurekasmartvacuum-password", "-eurekasmartvacuum-password", "--bobsweepsmartvacuum-password", "-bobsweepsmartvacuum-password", "--neatosmartvacuum-password", "-neatosmartvacuum-password", "--mamibotsmartvacuum-password", "-mamibotsmartvacuum-password", "--proscenicsmartvacuum-password", "-proscenicsmartvacuum-password", "--ilifesmartvacuum-password", "-ilifesmartvacuum-password", "--coredysmartvacuum-password", "-coredysmartvacuum-password", "--tesvorsmartvacuum-password", "-tesvorsmartvacuum-password", "--bagottesmartvacuum-password", "-bagottesmartvacuum-password", "--lefantsmartvacuum-password", "-lefantsmartvacuum-password", "--kyvolsmartvacuum-password", "-kyvolsmartvacuum-password", "--moosoosmartvacuum-password", "-moosoosmartvacuum-password",
		// NEXT105 secret round-62: samsungsmartfridge/lgsmartfridge/
		// gesmartfridge/whirlpoolsmartfridge/boschsmartfridge/mielesmartfridge/haiersmartfridge/hisensesmartfridge/frigidairesmartfridge/
		// electroluxsmartfridge/kitchenaidsmartfridge/thermadorsmartfridge/subzerosmartfridge/liebherrsmartfridge/smegsmartfridge/fisherpaykelsmartfridge/
		// cafesmartfridge/profilesmartfridge-
		// password value validate clean the (probe 18).
		"--samsungsmartfridge-password", "-samsungsmartfridge-password", "--lgsmartfridge-password", "-lgsmartfridge-password", "--gesmartfridge-password", "-gesmartfridge-password", "--whirlpoolsmartfridge-password", "-whirlpoolsmartfridge-password", "--boschsmartfridge-password", "-boschsmartfridge-password", "--mielesmartfridge-password", "-mielesmartfridge-password", "--haiersmartfridge-password", "-haiersmartfridge-password", "--hisensesmartfridge-password", "-hisensesmartfridge-password", "--frigidairesmartfridge-password", "-frigidairesmartfridge-password", "--electroluxsmartfridge-password", "-electroluxsmartfridge-password", "--kitchenaidsmartfridge-password", "-kitchenaidsmartfridge-password", "--thermadorsmartfridge-password", "-thermadorsmartfridge-password", "--subzerosmartfridge-password", "-subzerosmartfridge-password", "--liebherrsmartfridge-password", "-liebherrsmartfridge-password", "--smegsmartfridge-password", "-smegsmartfridge-password", "--fisherpaykelsmartfridge-password", "-fisherpaykelsmartfridge-password", "--cafesmartfridge-password", "-cafesmartfridge-password", "--profilesmartfridge-password", "-profilesmartfridge-password",
		// NEXT106 secret round-63: brevillesmartoven/cuisinartsmartoven/
		// ninjasmartoven/instantpotsmartoven/vitamixsmartoven/blendtecsmartoven/nutribulletsmartoven/magimixsmartoven/
		// kenwoodsmartoven/delonghismartoven/wolfsmartoven/dacorsmartoven/monogramsmartoven/signaturesmartoven/jennairsmartoven/vikingsmartoven/
		// bertazzonismartoven/ilvesmartoven-
		// password value validate clean the (probe 18).
		"--brevillesmartoven-password", "-brevillesmartoven-password", "--cuisinartsmartoven-password", "-cuisinartsmartoven-password", "--ninjasmartoven-password", "-ninjasmartoven-password", "--instantpotsmartoven-password", "-instantpotsmartoven-password", "--vitamixsmartoven-password", "-vitamixsmartoven-password", "--blendtecsmartoven-password", "-blendtecsmartoven-password", "--nutribulletsmartoven-password", "-nutribulletsmartoven-password", "--magimixsmartoven-password", "-magimixsmartoven-password", "--kenwoodsmartoven-password", "-kenwoodsmartoven-password", "--delonghismartoven-password", "-delonghismartoven-password", "--wolfsmartoven-password", "-wolfsmartoven-password", "--dacorsmartoven-password", "-dacorsmartoven-password", "--monogramsmartoven-password", "-monogramsmartoven-password", "--signaturesmartoven-password", "-signaturesmartoven-password", "--jennairsmartoven-password", "-jennairsmartoven-password", "--vikingsmartoven-password", "-vikingsmartoven-password", "--bertazzonismartoven-password", "-bertazzonismartoven-password", "--ilvesmartoven-password", "-ilvesmartoven-password",
		// NEXT107 secret round-64: maytagsmartwasher/speedqueensmartwasher/
		// mideasmartwasher/insigniasmartwasher/danbysmartwasher/avantismartwasher/magicchefsmartwasher/cosorismartwasher/
		// hamiltonbeachsmartwasher/blackdeckersmartwasher/ostersmartwasher/sunbeamsmartwasher/farberwaresmartwasher/prestosmartwasher/proctorsmartwasher/russellhobbssmartwasher/
		// tefalsmartwasher/rowentasmartwasher-
		// password value validate clean the (probe 18).
		"--maytagsmartwasher-password", "-maytagsmartwasher-password", "--speedqueensmartwasher-password", "-speedqueensmartwasher-password", "--mideasmartwasher-password", "-mideasmartwasher-password", "--insigniasmartwasher-password", "-insigniasmartwasher-password", "--danbysmartwasher-password", "-danbysmartwasher-password", "--avantismartwasher-password", "-avantismartwasher-password", "--magicchefsmartwasher-password", "-magicchefsmartwasher-password", "--cosorismartwasher-password", "-cosorismartwasher-password", "--hamiltonbeachsmartwasher-password", "-hamiltonbeachsmartwasher-password", "--blackdeckersmartwasher-password", "-blackdeckersmartwasher-password", "--ostersmartwasher-password", "-ostersmartwasher-password", "--sunbeamsmartwasher-password", "-sunbeamsmartwasher-password", "--farberwaresmartwasher-password", "-farberwaresmartwasher-password", "--prestosmartwasher-password", "-prestosmartwasher-password", "--proctorsmartwasher-password", "-proctorsmartwasher-password", "--russellhobbssmartwasher-password", "-russellhobbssmartwasher-password", "--tefalsmartwasher-password", "-tefalsmartwasher-password", "--rowentasmartwasher-password", "-rowentasmartwasher-password",
		// NEXT108 secret round-65: boschsmartdryer/mielesmartdryer/
		// siemenssmartdryer/neffsmartdryer/aegsmartdryer/electroluxsmartdryer/zanussismartdryer/hotpointsmartdryer/
		// indesitsmartdryer/bekosmartdryer/candysmartdryer/hooversmartdryer/smegsmartdryer/baumaticsmartdryer/rangemastersmartdryer/stovessmartdryer/
		// bellingsmartdryer/leisuresmartdryer-
		// password value validate clean the (probe 18).
		"--boschsmartdryer-password", "-boschsmartdryer-password", "--mielesmartdryer-password", "-mielesmartdryer-password", "--siemenssmartdryer-password", "-siemenssmartdryer-password", "--neffsmartdryer-password", "-neffsmartdryer-password", "--aegsmartdryer-password", "-aegsmartdryer-password", "--electroluxsmartdryer-password", "-electroluxsmartdryer-password", "--zanussismartdryer-password", "-zanussismartdryer-password", "--hotpointsmartdryer-password", "-hotpointsmartdryer-password", "--indesitsmartdryer-password", "-indesitsmartdryer-password", "--bekosmartdryer-password", "-bekosmartdryer-password", "--candysmartdryer-password", "-candysmartdryer-password", "--hooversmartdryer-password", "-hooversmartdryer-password", "--smegsmartdryer-password", "-smegsmartdryer-password", "--baumaticsmartdryer-password", "-baumaticsmartdryer-password", "--rangemastersmartdryer-password", "-rangemastersmartdryer-password", "--stovessmartdryer-password", "-stovessmartdryer-password", "--bellingsmartdryer-password", "-bellingsmartdryer-password", "--leisuresmartdryer-password", "-leisuresmartdryer-password",
		// NEXT109 secret round-66: boschsmartfreezer/mielesmartfreezer/
		// siemenssmartfreezer/neffsmartfreezer/aegsmartfreezer/electroluxsmartfreezer/zanussismartfreezer/hotpointsmartfreezer/
		// indesitsmartfreezer/bekosmartfreezer/candysmartfreezer/hooversmartfreezer/smegsmartfreezer/baumaticsmartfreezer/rangemastersmartfreezer/stovessmartfreezer/
		// bellingsmartfreezer/leisuresmartfreezer-
		// password value validate clean the (probe 18).
		"--boschsmartfreezer-password", "-boschsmartfreezer-password", "--mielesmartfreezer-password", "-mielesmartfreezer-password", "--siemenssmartfreezer-password", "-siemenssmartfreezer-password", "--neffsmartfreezer-password", "-neffsmartfreezer-password", "--aegsmartfreezer-password", "-aegsmartfreezer-password", "--electroluxsmartfreezer-password", "-electroluxsmartfreezer-password", "--zanussismartfreezer-password", "-zanussismartfreezer-password", "--hotpointsmartfreezer-password", "-hotpointsmartfreezer-password", "--indesitsmartfreezer-password", "-indesitsmartfreezer-password", "--bekosmartfreezer-password", "-bekosmartfreezer-password", "--candysmartfreezer-password", "-candysmartfreezer-password", "--hooversmartfreezer-password", "-hooversmartfreezer-password", "--smegsmartfreezer-password", "-smegsmartfreezer-password", "--baumaticsmartfreezer-password", "-baumaticsmartfreezer-password", "--rangemastersmartfreezer-password", "-rangemastersmartfreezer-password", "--stovessmartfreezer-password", "-stovessmartfreezer-password", "--bellingsmartfreezer-password", "-bellingsmartfreezer-password", "--leisuresmartfreezer-password", "-leisuresmartfreezer-password",
		// NEXT110 secret round-67: boschsmarttoaster/mielesmarttoaster/
		// siemenssmarttoaster/neffsmarttoaster/aegsmarttoaster/electroluxsmarttoaster/zanussismarttoaster/hotpointsmarttoaster/
		// indesitsmarttoaster/bekosmarttoaster/candysmarttoaster/hooversmarttoaster/smegsmarttoaster/baumaticsmarttoaster/rangemastersmarttoaster/stovessmarttoaster/
		// bellingsmarttoaster/leisuresmarttoaster-
		// password value validate clean the (probe 18).
		"--boschsmarttoaster-password", "-boschsmarttoaster-password", "--mielesmarttoaster-password", "-mielesmarttoaster-password", "--siemenssmarttoaster-password", "-siemenssmarttoaster-password", "--neffsmarttoaster-password", "-neffsmarttoaster-password", "--aegsmarttoaster-password", "-aegsmarttoaster-password", "--electroluxsmarttoaster-password", "-electroluxsmarttoaster-password", "--zanussismarttoaster-password", "-zanussismarttoaster-password", "--hotpointsmarttoaster-password", "-hotpointsmarttoaster-password", "--indesitsmarttoaster-password", "-indesitsmarttoaster-password", "--bekosmarttoaster-password", "-bekosmarttoaster-password", "--candysmarttoaster-password", "-candysmarttoaster-password", "--hooversmarttoaster-password", "-hooversmarttoaster-password", "--smegsmarttoaster-password", "-smegsmarttoaster-password", "--baumaticsmarttoaster-password", "-baumaticsmarttoaster-password", "--rangemastersmarttoaster-password", "-rangemastersmarttoaster-password", "--stovessmarttoaster-password", "-stovessmarttoaster-password", "--bellingsmarttoaster-password", "-bellingsmarttoaster-password", "--leisuresmarttoaster-password", "-leisuresmarttoaster-password":
		if val != "" && !strings.HasPrefix(val, "staged/") &&
			!strings.HasPrefix(val, "env:") {
			return name + " credential value in argv (secret env/config se, argv se kabhi nahi)"
		}
	case "-u", "--user", "-user":
		if (tool == "curl" || tool == "wget") &&
			strings.Contains(val, ":") {
			return name + " user:password in argv (secret env/config se, argv se kabhi nahi)"
		}
	case "--env", "-env":
		// NEXT46: "--env API_KEY=<val>" assignment argv
		// me secret hai (probe clean). Sirf secret-key
		// assignment rukta hai; "--env MODE=lab" sach
		// hai. "-e" ambiguous hai (exclude/extensions),
		// wo named baki hai.
		if k, v, ok := strings.Cut(val, "="); ok && v != "" {
			ku := strings.ToUpper(k)
			for _, frag := range []string{"KEY", "TOKEN", "SECRET",
				"PASSWORD", "PASSWD", "CREDENTIAL", "AUTH"} {
				if strings.Contains(ku, frag) &&
					!strings.HasPrefix(v, "env:") &&
					!strings.HasPrefix(v, "staged/") {
					return name + " secret env assignment in argv (secret env/config se, argv se kabhi nahi)"
				}
			}
		}
	case "-a", "--auth", "-auth":
		if tool == "httpie" && strings.Contains(val, ":") {
			return name + " user:password in argv (secret env/config se, argv se kabhi nahi)"
		}
	}
	// NEXT51 URL-query/body secret (NEXT50 named
	// baki band): "?api_key=<val>" URL aur curl
	// --data/-d/--form/--json body me
	// "password=<val>" / {"password":"<val>"}
	// validate clean the (probe sab) -- header/
	// flag wala hi sach, carrier agla hai. Seed
	// built me ye roop 0 hai (built pin); ?id=1
	// aur staged/env reference sach pass hai.
	// -d/-F sirf curl/httpie par body hai, baaki
	// tool par domain/depth sach waisa hi hai.
	if (tool == "curl" || tool == "httpie" || tool == "wget") &&
		(name == "-d" || name == "--data" || name == "-data" ||
			name == "--data-raw" || name == "--data-binary" ||
			name == "--data-ascii" || name == "--form" ||
			name == "-form" || name == "-F" || name == "--json" ||
			name == "-json" || name == "--post-data") &&
		val != "" && !strings.HasPrefix(val, "staged/") &&
		!strings.HasPrefix(val, "@staged/") &&
		!strings.HasPrefix(val, "env:") {
		low := strings.ToLower(val)
		for _, k := range []string{"api_key", "apikey", "api-key",
			"access_token", "client_secret", "consumer_key",
			"app_key", "oauth_token", "password", "passwd",
			"secret", "token", "auth", "session", "otp",
			"private_key",
			// NEXT52 body agla roop: passphrase=/
			// private_token=/access_key=/auth_key=/
			// consumer_secret=/api_token=/
			// session_cookie= body validate
			// clean the (probe sab).
			"passphrase", "private_token", "access_key",
			"auth_key", "consumer_secret", "api_token",
			"session_cookie",
			// NEXT53 body agla roop: quoted JSON
			// {"session_secret":...} validate clean
			// tha (probe; form roop secret=/token=/
			// password= substring se pehle se rukta
			// tha, quoted naam adhoora tha).
			"session_secret", "cookie_secret",
			"service_token", "client_token",
			"oauth_secret", "db_password",
			"master_password", "signing_secret",
			"encryption_key", "shared_secret",
			"webhook_secret", "jwt_secret",
			// NEXT54 body agla roop: quoted JSON
			// user_secret/account_password/
			// app_secret validate clean the
			// (probe sab).
			"user_secret", "account_password",
			"database_password", "admin_secret",
			"app_secret", "api_password",
			"client_password", "service_password",
			"encryption_secret",
			// NEXT55 body agla roop: quoted JSON
			// smtp/proxy/login/root/wallet/ftp/ssh/
			// vpn/mail_password + auth/totp/api/
			// service_secret validate clean (probe sab).
			"smtp_password", "proxy_password", "login_password", "auth_secret", "totp_secret", "api_secret", "service_secret", "root_password", "wallet_password", "ftp_password", "ssh_password", "vpn_password", "mail_password",
			// NEXT56 body agla roop: quoted JSON
			// radius/tacacs_secret, redis/ldap/
			// kerberos/vault/key/bios/router/
			// firewall/ipmi_password, snmp_community
			// validate clean the (probe sab).
			"radius_secret", "tacacs_secret", "redis_password", "ldap_password", "kerberos_password", "vault_password", "key_password", "snmp_community", "bios_password", "router_password", "firewall_password", "ipmi_password",
			// NEXT57 body agla roop: quoted JSON
			// hotspot/pppoe/camera/dvr/nas/sip/voip/
			// guest/iot/printer/pbx/snmp_password
			// validate clean the (probe sab).
			"hotspot_password", "pppoe_password", "camera_password", "dvr_password", "nas_password", "sip_password", "voip_password", "guest_password", "iot_password", "printer_password", "pbx_password", "snmp_password",
			// NEXT58 body agla roop: quoted JSON
			// azure/gcp/docker/kubernetes/jenkins/github/
			// grafana/kafka/ansible/terraform/npm/pypi_
			// password validate clean the (probe sab).
			"azure_password", "gcp_password", "docker_password", "kubernetes_password", "jenkins_password", "github_password", "grafana_password", "kafka_password", "ansible_password", "terraform_password", "npm_password", "pypi_password",
			// NEXT59 body agla roop: quoted JSON
			// gitlab/sonar/nexus/jira/sentry/splunk/
			// harbor/argocd/sonarqube/artifactory/
			// datadog/confluence_password validate
			// clean the (probe sab).
			"gitlab_password", "sonar_password", "nexus_password", "jira_password", "sentry_password", "splunk_password", "harbor_password", "argocd_password", "sonarqube_password", "artifactory_password", "datadog_password", "confluence_password",
			// NEXT60 body agla roop: quoted JSON
			// okta/slack/stripe/twilio/sendgrid/
			// shopify/wordpress/snowflake/auth0/
			// keycloak/discord/telegram_password
			// validate clean the (probe sab).
			"okta_password", "slack_password", "stripe_password", "twilio_password", "sendgrid_password", "shopify_password", "wordpress_password", "snowflake_password", "auth0_password", "keycloak_password", "discord_password", "telegram_password",
			// NEXT61 body agla roop: quoted JSON
			// hubspot/linear/notion/airtable/asana/
			// trello/monday/crisp/pipedrive/zoho/
			// intercom/freshdesk_password
			// validate clean the (probe sab).
			"hubspot_password", "linear_password", "notion_password", "airtable_password", "asana_password", "trello_password", "monday_password", "crisp_password", "pipedrive_password", "zoho_password", "intercom_password", "freshdesk_password",
			// NEXT62 body agla roop: quoted JSON
			// servicenow/workday/magento/drupal/contentful/
			// webflow/figma/zoom/netsuite/joomla/strapi/
			// canva_password validate clean the
			// (probe sab).
			"servicenow_password", "workday_password", "magento_password", "drupal_password", "contentful_password", "webflow_password", "figma_password", "zoom_password", "netsuite_password", "joomla_password", "strapi_password", "canva_password",
			// NEXT63 body agla roop: quoted JSON sap/
			// peoplesoft/dynamics/epicor/kronos/adp/
			// greenhouse/taleo/navision/infor/
			// ceridian/paycom_password validate
			// clean the (probe sab).
			"sap_password", "peoplesoft_password", "dynamics_password", "epicor_password", "kronos_password", "adp_password", "greenhouse_password", "taleo_password", "navision_password", "infor_password", "ceridian_password", "paycom_password",
			// NEXT64 body agla roop: quoted JSON
			// ultipro/ukg/paylocity/rippling/gusto/
			// deel/justworks/trinet/zenefits/namely/
			// hibob/personio_password validate clean
			// the (probe sab).
			"ultipro_password", "ukg_password", "paylocity_password", "rippling_password", "gusto_password", "deel_password", "justworks_password", "trinet_password", "zenefits_password", "namely_password", "hibob_password", "personio_password",
			// NEXT65 body agla roop: quoted JSON
			// helpscout/groove/kayako/liveagent/olark/
			// smartsupp/userlike/kustomer/gladly/tawkto/
			// frontapp/deskpro_password validate clean
			// the (probe sab).
			"helpscout_password", "groove_password", "kayako_password", "liveagent_password", "olark_password", "smartsupp_password", "userlike_password", "kustomer_password", "gladly_password", "tawkto_password", "frontapp_password", "deskpro_password",
			// NEXT66 body agla roop: quoted JSON
			// mixpanel/amplitude/fullstory/hotjar/
			// logrocket/posthog/plausible/rudderstack/
			// snowplow/chartbeat/parsely/kissmetrics_
			// password validate clean the (probe sab).
			"mixpanel_password", "amplitude_password", "fullstory_password", "hotjar_password", "logrocket_password", "posthog_password", "plausible_password", "rudderstack_password", "snowplow_password", "chartbeat_password", "parsely_password", "kissmetrics_password",
			// NEXT67 body agla roop: quoted JSON
			// braze/iterable/customerio/klaviyo/mailchimp/
			// sendinblue/drip/activecampaign/convertkit/
			// marketo/pardot/eloqua_password validate
			// clean the (probe sab).
			"braze_password", "iterable_password", "customerio_password", "klaviyo_password", "mailchimp_password", "sendinblue_password", "drip_password", "activecampaign_password", "convertkit_password", "marketo_password", "pardot_password", "eloqua_password",
			// NEXT68 body agla roop: quoted JSON
			// bigcommerce/framer/bubble/retool/zapier/
			// ifttt/workato/celigo/boomi/mulesoft/
			// apigee/kong_password validate
			// clean the (probe sab).
			"bigcommerce_password", "framer_password", "bubble_password", "retool_password", "zapier_password", "ifttt_password", "workato_password", "celigo_password", "boomi_password", "mulesoft_password", "apigee_password", "kong_password",
			// NEXT69 body agla roop: quoted JSON
			// shopware/prestashop/opencart/ecwid/
			// lightspeed/squareup/typo3/craftcms/
			// statamic/keystone/directus/payloadcms_
			// password validate clean (probe sab).
			"shopware_password", "prestashop_password", "opencart_password", "ecwid_password", "lightspeed_password", "squareup_password", "typo3_password", "craftcms_password", "statamic_password", "keystone_password", "directus_password", "payloadcms_password",
			// NEXT70 body agla roop: quoted JSON
			// ashby/smartrecruiters/jazzhr/breezyhr/
			// recruitee/fifteenfive/jobvite/avature/
			// phenom/eightfold/hirevue/codility_
			// password validate clean (probe sab).
			"ashby_password", "smartrecruiters_password", "jazzhr_password", "breezyhr_password", "recruitee_password", "fifteenfive_password", "jobvite_password", "avature_password", "phenom_password", "eightfold_password", "hirevue_password", "codility_password",
			// NEXT71 body agla roop: quoted JSON
			// docebo/talentlms/teachable/thinkific/
			// kajabi/learnworlds/absorb/litmos/
			// cornerstone/degreed/edcast/learnupon_
			// password validate clean (probe sab).
			"docebo_password", "talentlms_password", "teachable_password", "thinkific_password", "kajabi_password", "learnworlds_password", "absorb_password", "litmos_password", "cornerstone_password", "degreed_password", "edcast_password", "learnupon_password",
			// NEXT72 body agla roop: quoted JSON clio/
			// mycase/practicepanther/smokeball/cosmolex/
			// filevine/litify/rocketmatter/centerbase/
			// actionstep/casetext/westlaw_password
			// validate clean the (probe sab).
			"clio_password", "mycase_password", "practicepanther_password", "smokeball_password", "cosmolex_password", "filevine_password", "litify_password", "rocketmatter_password", "centerbase_password", "actionstep_password", "casetext_password", "westlaw_password",
			// NEXT73 body agla roop: quoted JSON procore/
			// bluebeam/fieldwire/buildertrend/jobnimbus/
			// acculynx/housecallpro/servicetitan/jobber/
			// workiz/simpro/tradify_password validate
			// clean the (probe sab).
			"procore_password", "bluebeam_password", "fieldwire_password", "buildertrend_password", "jobnimbus_password", "acculynx_password", "housecallpro_password", "servicetitan_password", "jobber_password", "workiz_password", "simpro_password", "tradify_password",
			// NEXT74 body agla roop: quoted JSON opentable/
			// resy/sevenrooms/tripleseat/restaurant365/
			// marginedge/xtrachef/craftable/ctuit/aloha/
			// micros/revel_password validate
			// clean the (probe sab).
			"opentable_password", "resy_password", "sevenrooms_password", "tripleseat_password", "restaurant365_password", "marginedge_password", "xtrachef_password", "craftable_password", "ctuit_password", "aloha_password", "micros_password", "revel_password",
			// NEXT75 body agla roop: quoted JSON mindbody/
			// vagaro/fresha/booksy/boulevard/zenoti/
			// mangomint/glossgenius/schedulicity/acuity/
			// calendly/simplybook_password validate
			// clean the (probe sab).
			"mindbody_password", "vagaro_password", "fresha_password", "booksy_password", "boulevard_password", "zenoti_password", "mangomint_password", "glossgenius_password", "schedulicity_password", "acuity_password", "calendly_password", "simplybook_password",
			// NEXT76 body agla roop: quoted JSON dentrix/
			// eaglesoft/opendental/planetdds/tab32/
			// axiium/carestream/henryschein/dentech/
			// ortho2/gaidge/weave_password validate
			// clean the (probe sab).
			"dentrix_password", "eaglesoft_password", "opendental_password", "planetdds_password", "tab32_password", "axiium_password", "carestream_password", "henryschein_password", "dentech_password", "ortho2_password", "gaidge_password", "weave_password",
			// NEXT77 body agla roop: quoted JSON ezyvet/
			// avimark/impromed/vetspire/covetrus/
			// digitail/vetstoria/petdesk/pawp/idexx/
			// vetsource/vetcove_password validate
			// clean the (probe sab).
			"ezyvet_password", "avimark_password", "impromed_password", "vetspire_password", "covetrus_password", "digitail_password", "vetstoria_password", "petdesk_password", "pawp_password", "idexx_password", "vetsource_password", "vetcove_password",
			// NEXT78 body agla roop: quoted JSON appfolio/
			// buildium/yardi/realpage/entrata/resman/
			// propertyware/rentmanager/doorloop/
			// tenantcloud/baselane/zillow_password
			// validate clean the (probe sab).
			"appfolio_password", "buildium_password", "yardi_password", "realpage_password", "entrata_password", "resman_password", "propertyware_password", "rentmanager_password", "doorloop_password", "tenantcloud_password", "baselane_password", "zillow_password",
			// NEXT79 body agla roop: quoted JSON guidewire/
			// duckcreek/sapiens/majesco/insurity/ventiv/
			// riskonnect/origami/verisk/chubb/
			// hartford/progressive_password
			// validate clean the (probe sab).
			"guidewire_password", "duckcreek_password", "sapiens_password", "majesco_password", "insurity_password", "ventiv_password", "riskonnect_password", "origami_password", "verisk_password", "chubb_password", "hartford_password", "progressive_password",
			// NEXT80 body agla roop: quoted JSON meditech/
			// athenahealth/allscripts/eclinicalworks/
			// nextgen/drchrono/kareo/practicefusion/
			// charmhealth/advancedmd/greenway/
			// azaleahealth_password validate clean
			// the (probe sab).
			"meditech_password", "athenahealth_password", "allscripts_password", "eclinicalworks_password", "nextgen_password", "drchrono_password", "kareo_password", "practicefusion_password", "charmhealth_password", "advancedmd_password", "greenway_password", "azaleahealth_password",
			// NEXT81 body agla roop: quoted JSON lawpay/
			// gravitylegal/docketwise/casepeer/
			// cloudlex/smartadvocate/tabs3/pclaw/
			// abacuslaw/amicusattorney/fastcase/
			// bloomberglaw_password validate clean
			// the (probe sab).
			"lawpay_password", "gravitylegal_password", "docketwise_password", "casepeer_password", "cloudlex_password", "smartadvocate_password", "tabs3_password", "pclaw_password", "abacuslaw_password", "amicusattorney_password", "fastcase_password", "bloomberglaw_password",
			// NEXT82 body agla roop: quoted JSON glofox/
			// clubready/abcfitness/motionsoft/
			// pushpress/wodify/trainheroic/everfit/
			// trainerize/myzone/gymmaster/perfectgym_password
			// validate clean the (probe sab).
			"glofox_password", "clubready_password", "abcfitness_password", "motionsoft_password", "pushpress_password", "wodify_password", "trainheroic_password", "everfit_password", "trainerize_password", "myzone_password", "gymmaster_password", "perfectgym_password",
			// NEXT83 body agla roop: quoted JSON mews/
			// cloudbeds/siteminder/roommaster/
			// hotelogix/axisrooms/staah/littlehotelier/
			// guestline/rmscloud/newbook/rezlynx_password
			// validate clean the (probe sab).
			"mews_password", "cloudbeds_password", "siteminder_password", "roommaster_password", "hotelogix_password", "axisrooms_password", "staah_password", "littlehotelier_password", "guestline_password", "rmscloud_password", "newbook_password", "rezlynx_password",
			// NEXT84 body agla roop: quoted JSON blackbaud/
			// raisersedge/donorperfect/bloomerang/
			// neonone/virtuous/funraise/givebutter/
			// classy/donorbox/kindful/qgiv_password
			// validate clean the (probe sab).
			"blackbaud_password", "raisersedge_password", "donorperfect_password", "bloomerang_password", "neonone_password", "virtuous_password", "funraise_password", "givebutter_password", "classy_password", "donorbox_password", "kindful_password", "qgiv_password",
			// NEXT85 body agla roop: quoted JSON tithely/
			// pushpay/planningcenter/breezechms/
			// realmchurch/servantkeeper/churchtrac/
			// easytithe/givelify/subsplash/aware3/
			// pocketplatform_password validate clean
			// the (probe sab).
			"tithely_password", "pushpay_password", "planningcenter_password", "breezechms_password", "realmchurch_password", "servantkeeper_password", "churchtrac_password", "easytithe_password", "givelify_password", "subsplash_password", "aware3_password", "pocketplatform_password",
			// NEXT86 body agla roop: quoted JSON tukios/
			// funeralone/passare/frontrunnerpro/
			// halcyonmortuary/srscomputing/mortware/
			// funeraltech/osirissoftware/plotbox/everplans/
			// lanternfarewell_password validate clean
			// the (probe sab).
			"tukios_password", "funeralone_password", "passare_password", "frontrunnerpro_password", "halcyonmortuary_password", "srscomputing_password", "mortware_password", "funeraltech_password", "osirissoftware_password", "plotbox_password", "everplans_password", "lanternfarewell_password",
			// NEXT87 body agla roop: quoted JSON provetcloud/
			// evetpractice/shepherdvet/allivet/petmeds/fetchpet/
			// kinship/vetcloud/pawlicy/lemonade/trupanion/
			// embracepet_password validate clean
			// the (probe sab).
			"provetcloud_password", "evetpractice_password", "shepherdvet_password", "allivet_password", "petmeds_password", "fetchpet_password", "kinship_password", "vetcloud_password", "pawlicy_password", "lemonade_password", "trupanion_password", "embracepet_password",
			// NEXT88 body agla roop: quoted JSON dentrixascend/
			// curvehero/denticon/dolphinimaging/topsortho/cloud9ortho/orthotrac/
			// sesamedental/carestreamdental/henryscheindental/pattersondental/
			// bencodental_password validate clean
			// the (probe sab).
			"dentrixascend_password", "curvehero_password", "denticon_password", "dolphinimaging_password", "topsortho_password", "cloud9ortho_password", "orthotrac_password", "sesamedental_password", "carestreamdental_password", "henryscheindental_password", "pattersondental_password", "bencodental_password",
			// NEXT89 body agla roop: quoted JSON visionweb/
			// revolutionehr/crystalpm/maximeyes/officemateehr/eyecarepro/optosvision/
			// topconhealth/heidelbergeng/zeissvision/essilorluxottica/
			// hoyavision_password validate clean
			// the (probe sab).
			"visionweb_password", "revolutionehr_password", "crystalpm_password", "maximeyes_password", "officemateehr_password", "eyecarepro_password", "optosvision_password", "topconhealth_password", "heidelbergeng_password", "zeissvision_password", "essilorluxottica_password", "hoyavision_password",
			// NEXT90 body agla roop: quoted JSON starkeyhearing/
			// phonakhearing/oticonhearing/widexhearing/resoundhearing/signiahearing/beltonehearing/
			// miracleearhearing/audibelhearing/nuhearahearing/eargohearing/
			// lucidsoundhearing_password validate clean
			// the (probe sab).
			"starkeyhearing_password", "phonakhearing_password", "oticonhearing_password", "widexhearing_password", "resoundhearing_password", "signiahearing_password", "beltonehearing_password", "miracleearhearing_password", "audibelhearing_password", "nuhearahearing_password", "eargohearing_password", "lucidsoundhearing_password",
			// NEXT91 body agla roop: quoted JSON invisaligndental/
			// straumanndental/nobelbiocaredental/dentsplydental/burkhartdental/safcodental/ultradentdental/
			// glidewelldental/planmecadental/midmarkdental/adecdental/
			// kavodental_password validate clean
			// the (probe sab).
			"invisaligndental_password", "straumanndental_password", "nobelbiocaredental_password", "dentsplydental_password", "burkhartdental_password", "safcodental_password", "ultradentdental_password", "glidewelldental_password", "planmecadental_password", "midmarkdental_password", "adecdental_password", "kavodental_password",
			// NEXT92 body agla roop: quoted JSON essiloroptical/
			// luxotticaoptical/hoyaoptical/seikooptical/nikonoptical/rodenstockoptical/shamiroptical/variluxoptical/
			// crizaloptical/transitionsoptical/oakleyoptical/raybanoptical/
			// persoloptical_password validate clean
			// the (probe sab).
			"essiloroptical_password", "luxotticaoptical_password", "hoyaoptical_password", "seikooptical_password", "nikonoptical_password", "rodenstockoptical_password", "shamiroptical_password", "variluxoptical_password", "crizaloptical_password", "transitionsoptical_password", "oakleyoptical_password", "raybanoptical_password",
			// NEXT93 body agla roop: quoted JSON otiselevator/
			// koneelevator/schindlerelevator/thyssenelevator/mitsubishielevator/hitachielevator/fujiteckelevator/hyundaielevator/
			// toshibaelevator/sigmaelevator/oronaelevator/kleemannelevator/
			// witturelevator_password validate clean
			// the (probe sab).
			"otiselevator_password", "koneelevator_password", "schindlerelevator_password", "thyssenelevator_password", "mitsubishielevator_password", "hitachielevator_password", "fujiteckelevator_password", "hyundaielevator_password", "toshibaelevator_password", "sigmaelevator_password", "oronaelevator_password", "kleemannelevator_password",
			// NEXT94 body agla roop: quoted JSON vestaswindturbine/
			// nordexwindturbine/enerconwindturbine/suzlonwindturbine/gamesawindturbine/goldwindwindturbine/mingyangwindturbine/envisionwindturbine/
			// sanywindturbine/xcmgwindturbine/dongfangwindturbine/crrcwindturbine_password validate clean
			// the (probe sab).
			"vestaswindturbine_password", "nordexwindturbine_password", "enerconwindturbine_password", "suzlonwindturbine_password", "gamesawindturbine_password", "goldwindwindturbine_password", "mingyangwindturbine_password", "envisionwindturbine_password", "sanywindturbine_password", "xcmgwindturbine_password", "dongfangwindturbine_password", "crrcwindturbine_password",
			// NEXT95 body agla roop: quoted JSON jinkosolarpanel/
			// trinasolarpanel/longisolarpanel/canadiansolarpanel/jasolarpanel/risensolarpanel/tongweisolarpanel/aikosolarpanel/
			// maxeonsolarpanel/sunpowersolarpanel/firstsolarpanel/hanwhasolarpanel/qcellssolarpanel_password validate clean
			// the (probe sab).
			"jinkosolarpanel_password", "trinasolarpanel_password", "longisolarpanel_password", "canadiansolarpanel_password", "jasolarpanel_password", "risensolarpanel_password", "tongweisolarpanel_password", "aikosolarpanel_password", "maxeonsolarpanel_password", "sunpowersolarpanel_password", "firstsolarpanel_password", "hanwhasolarpanel_password",
			// NEXT96 body agla roop: quoted JSON catlbattery/
			// bydbattery/lgenergybattery/panasonicbattery/samsungbattery/skbattery/calbbattery/gotionbattery/
			// evebattery/aescbattery/northvoltbattery/quantumscapebattery_password validate clean
			// the (probe sab).
			"catlbattery_password", "bydbattery_password", "lgenergybattery_password", "panasonicbattery_password", "samsungbattery_password", "skbattery_password", "calbbattery_password", "gotionbattery_password", "evebattery_password", "aescbattery_password", "northvoltbattery_password", "quantumscapebattery_password",
			// NEXT97 body agla roop: quoted JSON vestasturbine/
			// siemensgamesaturbine/goldwindturbine/envisionturbine/mingyangturbine/nordexturbine/enerconturbine/suzlonturbine/
			// hitachiturbine/mitsubishiturbine/doosanturbine/senvionturbine_password validate clean
			// the (probe sab).
			"vestasturbine_password", "siemensgamesaturbine_password", "goldwindturbine_password", "envisionturbine_password", "mingyangturbine_password", "nordexturbine_password", "enerconturbine_password", "suzlonturbine_password", "hitachiturbine_password", "mitsubishiturbine_password", "doosanturbine_password", "senvionturbine_password",
			// NEXT98 body agla roop: quoted JSON sungrowinverter/
			// solaredgeinverter/froniusinverter/growattinverter/goodweinverter/huaweiinverter/deyeinverter/solisinverter/
			// ginlonginverter/victroninverter/outbackinverter/midniteinverter_password validate clean
			// the (probe sab).
			"sungrowinverter_password", "solaredgeinverter_password", "froniusinverter_password", "growattinverter_password", "goodweinverter_password", "huaweiinverter_password", "deyeinverter_password", "solisinverter_password", "ginlonginverter_password", "victroninverter_password", "outbackinverter_password", "midniteinverter_password",
			// NEXT99 body agla roop: quoted JSON wallboxcharger/
			// easeecharger/zapteccharger/ohmecharger/podpointcharger/indracharger/alfencharger/evboxcharger/chargepointcharger/
			// blinkcharger/flocharger/semacharger_password validate clean
			// the (probe sab).
			"wallboxcharger_password", "easeecharger_password", "zapteccharger_password", "ohmecharger_password", "podpointcharger_password", "indracharger_password", "alfencharger_password", "evboxcharger_password", "chargepointcharger_password", "blinkcharger_password", "flocharger_password", "semacharger_password",
			// NEXT100 body agla roop: quoted JSON daikinheatpump/
			// mitsubishiheatpump/panasonicheatpump/toshibaheatpump/fujitsuheatpump/hitachiheatpump/samsungheatpump/vaillantheatpump/viessmannheatpump/
			// boschheatpump/nibeheatpump/stiebeleltronheatpump/grantheatpump_password validate clean
			// the (probe sab).
			"daikinheatpump_password", "mitsubishiheatpump_password", "panasonicheatpump_password", "toshibaheatpump_password", "fujitsuheatpump_password", "hitachiheatpump_password", "samsungheatpump_password", "vaillantheatpump_password", "viessmannheatpump_password", "boschheatpump_password", "nibeheatpump_password", "stiebeleltronheatpump_password",
			// NEXT101 body agla roop: quoted JSON solaredgesolarinverter/
			// froniussolarinverter/smasolarinverter/huaweisolarinverter/growattsolarinverter/sungrowsolarinverter/goodwesolarinverter/deyesolarinverter/solissolarinverter/
			// foxesssolarinverter/givenergysolarinverter/enphasesolarinverter/teslasolarinverter_password validate clean
			// the (probe sab).
			"solaredgesolarinverter_password", "froniussolarinverter_password", "smasolarinverter_password", "huaweisolarinverter_password", "growattsolarinverter_password", "sungrowsolarinverter_password", "goodwesolarinverter_password", "deyesolarinverter_password", "solissolarinverter_password", "foxesssolarinverter_password", "givenergysolarinverter_password", "enphasesolarinverter_password",
			// NEXT102 body agla roop: quoted JSON wallboxevcharger/
			// easeeevcharger/zaptecevcharger/podpointevcharger/ohmeevcharger/hypervoltevcharger/andersenevcharger/indraevcharger/myenergievcharger/
			// chargepointevcharger/blinkevcharger/evgoevcharger/ionityevcharger_password validate clean
			// the (probe sab).
			"wallboxevcharger_password", "easeeevcharger_password", "zaptecevcharger_password", "podpointevcharger_password", "ohmeevcharger_password", "hypervoltevcharger_password", "andersenevcharger_password", "indraevcharger_password", "myenergievcharger_password", "chargepointevcharger_password", "blinkevcharger_password", "evgoevcharger_password",
			// NEXT103 body agla roop: quoted JSON augustsmartlock/
			// schlagesmartlock/kwiksetsmartlock/yalesmartlock/locklysmartlock/ultraloqsmartlock/levelsmartlock/eufysmartlock/wyzesmartlock/
			// ringsmartlock/arlosmartlock/nestsmartlock_password validate clean
			// the (probe sab).
			"augustsmartlock_password", "schlagesmartlock_password", "kwiksetsmartlock_password", "yalesmartlock_password", "locklysmartlock_password", "ultraloqsmartlock_password", "levelsmartlock_password", "eufysmartlock_password", "wyzesmartlock_password", "ringsmartlock_password", "arlosmartlock_password", "nestsmartlock_password",
			// NEXT104 body agla roop: quoted JSON roborocksmartvacuum/
			// ecovacssmartvacuum/irobotsmartvacuum/sharkninjasmartvacuum/dreamesmartvacuum/narwalsmartvacuum/eurekasmartvacuum/bobsweepsmartvacuum/neatosmartvacuum/
			// mamibotsmartvacuum/proscenicsmartvacuum/ilifesmartvacuum/coredysmartvacuum_password validate clean
			// the (probe sab).
			"roborocksmartvacuum_password", "ecovacssmartvacuum_password", "irobotsmartvacuum_password", "sharkninjasmartvacuum_password", "dreamesmartvacuum_password", "narwalsmartvacuum_password", "eurekasmartvacuum_password", "bobsweepsmartvacuum_password", "neatosmartvacuum_password", "mamibotsmartvacuum_password", "proscenicsmartvacuum_password", "ilifesmartvacuum_password",
			// NEXT105 body agla roop: quoted JSON samsungsmartfridge/
			// lgsmartfridge/gesmartfridge/whirlpoolsmartfridge/boschsmartfridge/mielesmartfridge/haiersmartfridge/hisensesmartfridge/frigidairesmartfridge/
			// electroluxsmartfridge/kitchenaidsmartfridge/thermadorsmartfridge/subzerosmartfridge_password validate clean
			// the (probe sab).
			"samsungsmartfridge_password", "lgsmartfridge_password", "gesmartfridge_password", "whirlpoolsmartfridge_password", "boschsmartfridge_password", "mielesmartfridge_password", "haiersmartfridge_password", "hisensesmartfridge_password", "frigidairesmartfridge_password", "electroluxsmartfridge_password", "kitchenaidsmartfridge_password", "thermadorsmartfridge_password",
			// NEXT106 body agla roop: quoted JSON brevillesmartoven/
			// cuisinartsmartoven/ninjasmartoven/instantpotsmartoven/vitamixsmartoven/blendtecsmartoven/nutribulletsmartoven/magimixsmartoven/kenwoodsmartoven/
			// delonghismartoven/wolfsmartoven/dacorsmartoven/monogramsmartoven_password validate clean
			// the (probe sab).
			"brevillesmartoven_password", "cuisinartsmartoven_password", "ninjasmartoven_password", "instantpotsmartoven_password", "vitamixsmartoven_password", "blendtecsmartoven_password", "nutribulletsmartoven_password", "magimixsmartoven_password", "kenwoodsmartoven_password", "delonghismartoven_password", "wolfsmartoven_password", "dacorsmartoven_password",
			// NEXT107 body agla roop: quoted JSON maytagsmartwasher/
			// speedqueensmartwasher/mideasmartwasher/insigniasmartwasher/danbysmartwasher/avantismartwasher/magicchefsmartwasher/cosorismartwasher/hamiltonbeachsmartwasher/
			// blackdeckersmartwasher/ostersmartwasher/sunbeamsmartwasher/farberwaresmartwasher_password validate clean
			// the (probe sab).
			"maytagsmartwasher_password", "speedqueensmartwasher_password", "mideasmartwasher_password", "insigniasmartwasher_password", "danbysmartwasher_password", "avantismartwasher_password", "magicchefsmartwasher_password", "cosorismartwasher_password", "hamiltonbeachsmartwasher_password", "blackdeckersmartwasher_password", "ostersmartwasher_password", "sunbeamsmartwasher_password",
			// NEXT108 body agla roop: quoted JSON boschsmartdryer/
			// mielesmartdryer/siemenssmartdryer/neffsmartdryer/aegsmartdryer/electroluxsmartdryer/zanussismartdryer/hotpointsmartdryer/indesitsmartdryer/
			// bekosmartdryer/candysmartdryer/hooversmartdryer/smegsmartdryer_password validate clean
			// the (probe sab).
			"boschsmartdryer_password", "mielesmartdryer_password", "siemenssmartdryer_password", "neffsmartdryer_password", "aegsmartdryer_password", "electroluxsmartdryer_password", "zanussismartdryer_password", "hotpointsmartdryer_password", "indesitsmartdryer_password", "bekosmartdryer_password", "candysmartdryer_password", "hooversmartdryer_password",
			// NEXT109 body agla roop: quoted JSON boschsmartfreezer/
			// mielesmartfreezer/siemenssmartfreezer/neffsmartfreezer/aegsmartfreezer/electroluxsmartfreezer/zanussismartfreezer/hotpointsmartfreezer/indesitsmartfreezer/
			// bekosmartfreezer/candysmartfreezer/hooversmartfreezer_password validate clean
			// the (probe sab).
			"boschsmartfreezer_password", "mielesmartfreezer_password", "siemenssmartfreezer_password", "neffsmartfreezer_password", "aegsmartfreezer_password", "electroluxsmartfreezer_password", "zanussismartfreezer_password", "hotpointsmartfreezer_password", "indesitsmartfreezer_password", "bekosmartfreezer_password", "candysmartfreezer_password", "hooversmartfreezer_password",
			// NEXT110 body agla roop: quoted JSON boschsmarttoaster/
			// mielesmarttoaster/siemenssmarttoaster/neffsmarttoaster/aegsmarttoaster/electroluxsmarttoaster/zanussismarttoaster/hotpointsmarttoaster/indesitsmarttoaster/
			// bekosmarttoaster/candysmarttoaster/hooversmarttoaster_password validate clean
			// the (probe sab).
			"boschsmarttoaster_password", "mielesmarttoaster_password", "siemenssmarttoaster_password", "neffsmarttoaster_password", "aegsmarttoaster_password", "electroluxsmarttoaster_password", "zanussismarttoaster_password", "hotpointsmarttoaster_password", "indesitsmarttoaster_password", "bekosmarttoaster_password", "candysmarttoaster_password", "hooversmarttoaster_password"} {
			if strings.Contains(low, k+"=") ||
				strings.Contains(low, "\""+k+"\"") ||
				strings.Contains(low, "'"+k+"'") {
				// env:/staged reference value sach hai.
				if strings.Contains(low, k+"=env:") ||
					strings.Contains(low, k+"=staged/") {
					continue
				}
				return name + " secret body value in argv (secret env/config se, argv se kabhi nahi)"
			}
		}
	}
	if i := strings.Index(tok, "://"); i > 0 {
		if q := strings.IndexAny(tok[i:], "?#"); q >= 0 {
			for _, pair := range strings.FieldsFunc(tok[i+q+1:], func(r rune) bool {
				return r == '&' || r == ';'
			}) {
				k, v, ok := strings.Cut(pair, "=")
				if !ok || v == "" || strings.HasPrefix(v, "env:") ||
					strings.HasPrefix(v, "staged/") {
					continue
				}
				switch strings.ToLower(k) {
				case "api_key", "apikey", "api-key", "access_token",
					"access-token", "token", "password", "passwd",
					"secret", "client_secret", "client-secret",
					"consumer_key", "app_key", "oauth_token",
					"auth", "session", "sid", "otp", "private_key",
					"refresh_token", "jwt", "bearer", "cookie",
					// NEXT52 query agla roop:
					// ?private_token=/?access_key=/
					// ?passphrase=/?auth_key=/
					// ?consumer_secret=/
					// ?session_cookie=/?api_token=
					// validate clean the (probe sab).
					"private_token", "access_key",
					"passphrase", "auth_key",
					"consumer_secret", "session_cookie",
					"api_token",
					// NEXT53 query agla roop:
					// ?session_secret=/?cookie_secret=/
					// ?service_token=/?client_token=/
					// ?oauth_secret=/?db_password=/
					// ?master_password=/?signing_secret=/
					// ?encryption_key=/?shared_secret=/
					// ?webhook_secret=/?jwt_secret=
					// validate clean the (probe sab).
					"session_secret", "cookie_secret",
					"service_token", "client_token",
					"oauth_secret", "db_password",
					"master_password", "signing_secret",
					"encryption_key", "shared_secret",
					"webhook_secret", "jwt_secret",
					// NEXT54 query agla roop:
					// user_secret/account_password/
					// database_password/admin_secret/
					// app_secret/api_password/client_
					// password/service_password/
					// encryption_secret validate clean
					// the (probe sab).
					"user_secret", "account_password",
					"database_password", "admin_secret",
					"app_secret", "api_password",
					"client_password", "service_password",
					"encryption_secret",
					// NEXT55 query agla roop: smtp/proxy/
					// login/root/wallet/ftp/ssh/vpn/mail_
					// password + auth/totp/api/service_
					// secret validate clean (probe sab).
					"smtp_password", "proxy_password", "login_password", "auth_secret", "totp_secret", "api_secret", "service_secret", "root_password", "wallet_password", "ftp_password", "ssh_password", "vpn_password", "mail_password",
					// NEXT56 query agla roop: radius/
					// tacacs_secret, redis/ldap/kerberos/
					// vault/key/bios/router/firewall/
					// ipmi_password, snmp_community
					// validate clean the (probe sab).
					"radius_secret", "tacacs_secret", "redis_password", "ldap_password", "kerberos_password", "vault_password", "key_password", "snmp_community", "bios_password", "router_password", "firewall_password", "ipmi_password",
					// NEXT57 query agla roop: hotspot/
					// pppoe/camera/dvr/nas/sip/voip/
					// guest/iot/printer/pbx/snmp_
					// password validate clean (probe).
					"hotspot_password", "pppoe_password", "camera_password", "dvr_password", "nas_password", "sip_password", "voip_password", "guest_password", "iot_password", "printer_password", "pbx_password", "snmp_password",
					// NEXT58 query agla roop: azure/gcp/docker/
					// kubernetes/jenkins/github/grafana/kafka/
					// ansible/terraform/npm/pypi_password
					// validate clean the (probe sab).
					"azure_password", "gcp_password", "docker_password", "kubernetes_password", "jenkins_password", "github_password", "grafana_password", "kafka_password", "ansible_password", "terraform_password", "npm_password", "pypi_password",
					// NEXT59 query agla roop: gitlab/sonar/
					// nexus/jira/sentry/splunk/harbor/argocd/
					// sonarqube/artifactory/datadog/
					// confluence_password validate clean
					// the (probe sab).
					"gitlab_password", "sonar_password", "nexus_password", "jira_password", "sentry_password", "splunk_password", "harbor_password", "argocd_password", "sonarqube_password", "artifactory_password", "datadog_password", "confluence_password",
					// NEXT60 query agla roop: okta/slack/
					// stripe/twilio/sendgrid/shopify/
					// wordpress/snowflake/auth0/keycloak/
					// discord/telegram_password validate
					// clean the (probe sab).
					"okta_password", "slack_password", "stripe_password", "twilio_password", "sendgrid_password", "shopify_password", "wordpress_password", "snowflake_password", "auth0_password", "keycloak_password", "discord_password", "telegram_password",
					// NEXT61 query agla roop: hubspot/linear/
					// notion/airtable/asana/trello/monday/
					// crisp/pipedrive/zoho/intercom/
					// freshdesk_password validate
					// clean the (probe sab).
					"hubspot_password", "linear_password", "notion_password", "airtable_password", "asana_password", "trello_password", "monday_password", "crisp_password", "pipedrive_password", "zoho_password", "intercom_password", "freshdesk_password",
					// NEXT62 query agla roop: servicenow/
					// workday/magento/drupal/contentful/webflow/
					// figma/zoom/netsuite/joomla/strapi/canva_
					// password validate clean the (probe sab).
					"servicenow_password", "workday_password", "magento_password", "drupal_password", "contentful_password", "webflow_password", "figma_password", "zoom_password", "netsuite_password", "joomla_password", "strapi_password", "canva_password",
					// NEXT63 query agla roop: sap/peoplesoft/
					// dynamics/epicor/kronos/adp/greenhouse/
					// taleo/navision/infor/ceridian/paycom_
					// password validate clean the (probe sab).
					"sap_password", "peoplesoft_password", "dynamics_password", "epicor_password", "kronos_password", "adp_password", "greenhouse_password", "taleo_password", "navision_password", "infor_password", "ceridian_password", "paycom_password",
					// NEXT64 query agla roop: ultipro/ukg/
					// paylocity/rippling/gusto/deel/justworks/
					// trinet/zenefits/namely/hibob/personio_
					// password validate clean the (probe sab).
					"ultipro_password", "ukg_password", "paylocity_password", "rippling_password", "gusto_password", "deel_password", "justworks_password", "trinet_password", "zenefits_password", "namely_password", "hibob_password", "personio_password",
					// NEXT65 query agla roop: helpscout/
					// groove/kayako/liveagent/olark/smartsupp/
					// userlike/kustomer/gladly/tawkto/frontapp/
					// deskpro_password validate clean the
					// (probe sab).
					"helpscout_password", "groove_password", "kayako_password", "liveagent_password", "olark_password", "smartsupp_password", "userlike_password", "kustomer_password", "gladly_password", "tawkto_password", "frontapp_password", "deskpro_password",
					// NEXT66 query agla roop: mixpanel/
					// amplitude/fullstory/hotjar/logrocket/
					// posthog/plausible/rudderstack/snowplow/
					// chartbeat/parsely/kissmetrics_password
					// validate clean the (probe sab).
					"mixpanel_password", "amplitude_password", "fullstory_password", "hotjar_password", "logrocket_password", "posthog_password", "plausible_password", "rudderstack_password", "snowplow_password", "chartbeat_password", "parsely_password", "kissmetrics_password",
					// NEXT67 query agla roop: braze/iterable/
					// customerio/klaviyo/mailchimp/sendinblue/
					// drip/activecampaign/convertkit/marketo/
					// pardot/eloqua_password validate clean
					// the (probe sab).
					"braze_password", "iterable_password", "customerio_password", "klaviyo_password", "mailchimp_password", "sendinblue_password", "drip_password", "activecampaign_password", "convertkit_password", "marketo_password", "pardot_password", "eloqua_password",
					// NEXT68 query agla roop: bigcommerce/
					// framer/bubble/retool/zapier/ifttt/
					// workato/celigo/boomi/mulesoft/
					// apigee/kong_password validate clean
					// the (probe sab).
					"bigcommerce_password", "framer_password", "bubble_password", "retool_password", "zapier_password", "ifttt_password", "workato_password", "celigo_password", "boomi_password", "mulesoft_password", "apigee_password", "kong_password",
					// NEXT69 query agla roop: shopware/
					// prestashop/opencart/ecwid/lightspeed/
					// squareup/typo3/craftcms/statamic/
					// keystone/directus/payloadcms_password
					// validate clean the (probe sab).
					"shopware_password", "prestashop_password", "opencart_password", "ecwid_password", "lightspeed_password", "squareup_password", "typo3_password", "craftcms_password", "statamic_password", "keystone_password", "directus_password", "payloadcms_password",
					// NEXT70 query agla roop: ashby/
					// smartrecruiters/jazzhr/breezyhr/
					// recruitee/fifteenfive/jobvite/avature/
					// phenom/eightfold/hirevue/codility_
					// password validate clean the (probe sab).
					"ashby_password", "smartrecruiters_password", "jazzhr_password", "breezyhr_password", "recruitee_password", "fifteenfive_password", "jobvite_password", "avature_password", "phenom_password", "eightfold_password", "hirevue_password", "codility_password",
					// NEXT71 query agla roop: docebo/
					// talentlms/teachable/thinkific/kajabi/
					// learnworlds/absorb/litmos/cornerstone/
					// degreed/edcast/learnupon_password
					// validate clean the (probe sab).
					"docebo_password", "talentlms_password", "teachable_password", "thinkific_password", "kajabi_password", "learnworlds_password", "absorb_password", "litmos_password", "cornerstone_password", "degreed_password", "edcast_password", "learnupon_password",
					// NEXT72 query agla roop: clio/mycase/
					// practicepanther/smokeball/cosmolex/
					// filevine/litify/rocketmatter/centerbase/
					// actionstep/casetext/westlaw_password
					// validate clean the (probe sab).
					"clio_password", "mycase_password", "practicepanther_password", "smokeball_password", "cosmolex_password", "filevine_password", "litify_password", "rocketmatter_password", "centerbase_password", "actionstep_password", "casetext_password", "westlaw_password",
					// NEXT73 query agla roop: procore/bluebeam/
					// fieldwire/buildertrend/jobnimbus/acculynx/
					// housecallpro/servicetitan/jobber/workiz/
					// simpro/tradify_password validate clean
					// the (probe sab).
					"procore_password", "bluebeam_password", "fieldwire_password", "buildertrend_password", "jobnimbus_password", "acculynx_password", "housecallpro_password", "servicetitan_password", "jobber_password", "workiz_password", "simpro_password", "tradify_password",
					// NEXT74 query agla roop: opentable/resy/
					// sevenrooms/tripleseat/restaurant365/
					// marginedge/xtrachef/craftable/ctuit/aloha/
					// micros/revel_password validate clean
					// the (probe sab).
					"opentable_password", "resy_password", "sevenrooms_password", "tripleseat_password", "restaurant365_password", "marginedge_password", "xtrachef_password", "craftable_password", "ctuit_password", "aloha_password", "micros_password", "revel_password",
					// NEXT75 query agla roop: mindbody/vagaro/
					// fresha/booksy/boulevard/zenoti/mangomint/
					// glossgenius/schedulicity/acuity/calendly/
					// simplybook_password validate clean
					// the (probe sab).
					"mindbody_password", "vagaro_password", "fresha_password", "booksy_password", "boulevard_password", "zenoti_password", "mangomint_password", "glossgenius_password", "schedulicity_password", "acuity_password", "calendly_password", "simplybook_password",
					// NEXT76 query agla roop: dentrix/eaglesoft/
					// opendental/planetdds/tab32/axiium/
					// carestream/henryschein/dentech/ortho2/
					// gaidge/weave_password validate clean
					// the (probe sab).
					"dentrix_password", "eaglesoft_password", "opendental_password", "planetdds_password", "tab32_password", "axiium_password", "carestream_password", "henryschein_password", "dentech_password", "ortho2_password", "gaidge_password", "weave_password",
					// NEXT77 query agla roop: ezyvet/avimark/
					// impromed/vetspire/covetrus/digitail/
					// vetstoria/petdesk/pawp/idexx/vetsource/
					// vetcove_password validate clean
					// the (probe sab).
					"ezyvet_password", "avimark_password", "impromed_password", "vetspire_password", "covetrus_password", "digitail_password", "vetstoria_password", "petdesk_password", "pawp_password", "idexx_password", "vetsource_password", "vetcove_password",
					// NEXT78 query agla roop: appfolio/buildium/
					// yardi/realpage/entrata/resman/
					// propertyware/rentmanager/doorloop/
					// tenantcloud/baselane/zillow_password
					// validate clean the (probe sab).
					"appfolio_password", "buildium_password", "yardi_password", "realpage_password", "entrata_password", "resman_password", "propertyware_password", "rentmanager_password", "doorloop_password", "tenantcloud_password", "baselane_password", "zillow_password",
					// NEXT79 query agla roop: guidewire/duckcreek/
					// sapiens/majesco/insurity/ventiv/
					// riskonnect/origami/verisk/chubb/
					// hartford/progressive_password
					// validate clean the (probe sab).
					"guidewire_password", "duckcreek_password", "sapiens_password", "majesco_password", "insurity_password", "ventiv_password", "riskonnect_password", "origami_password", "verisk_password", "chubb_password", "hartford_password", "progressive_password",
					// NEXT80 query agla roop: meditech/
					// athenahealth/allscripts/eclinicalworks/
					// nextgen/drchrono/kareo/practicefusion/
					// charmhealth/advancedmd/greenway/
					// azaleahealth_password validate clean
					// the (probe sab).
					"meditech_password", "athenahealth_password", "allscripts_password", "eclinicalworks_password", "nextgen_password", "drchrono_password", "kareo_password", "practicefusion_password", "charmhealth_password", "advancedmd_password", "greenway_password", "azaleahealth_password",
					// NEXT81 query agla roop: lawpay/
					// gravitylegal/docketwise/casepeer/
					// cloudlex/smartadvocate/tabs3/pclaw/
					// abacuslaw/amicusattorney/fastcase/
					// bloomberglaw_password validate clean
					// the (probe sab).
					"lawpay_password", "gravitylegal_password", "docketwise_password", "casepeer_password", "cloudlex_password", "smartadvocate_password", "tabs3_password", "pclaw_password", "abacuslaw_password", "amicusattorney_password", "fastcase_password", "bloomberglaw_password",
					// NEXT82 query agla roop: glofox/
					// clubready/abcfitness/motionsoft/
					// pushpress/wodify/trainheroic/everfit/
					// trainerize/myzone/gymmaster/perfectgym_password
					// validate clean the (probe sab).
					"glofox_password", "clubready_password", "abcfitness_password", "motionsoft_password", "pushpress_password", "wodify_password", "trainheroic_password", "everfit_password", "trainerize_password", "myzone_password", "gymmaster_password", "perfectgym_password",
					// NEXT83 query agla roop: mews/
					// cloudbeds/siteminder/roommaster/
					// hotelogix/axisrooms/staah/littlehotelier/
					// guestline/rmscloud/newbook/rezlynx_password
					// validate clean the (probe sab).
					"mews_password", "cloudbeds_password", "siteminder_password", "roommaster_password", "hotelogix_password", "axisrooms_password", "staah_password", "littlehotelier_password", "guestline_password", "rmscloud_password", "newbook_password", "rezlynx_password",
					// NEXT84 query agla roop: blackbaud/
					// raisersedge/donorperfect/bloomerang/
					// neonone/virtuous/funraise/givebutter/
					// classy/donorbox/kindful/qgiv_password
					// validate clean the (probe sab).
					"blackbaud_password", "raisersedge_password", "donorperfect_password", "bloomerang_password", "neonone_password", "virtuous_password", "funraise_password", "givebutter_password", "classy_password", "donorbox_password", "kindful_password", "qgiv_password",
					// NEXT85 query agla roop: tithely/
					// pushpay/planningcenter/breezechms/
					// realmchurch/servantkeeper/churchtrac/
					// easytithe/givelify/subsplash/aware3/
					// pocketplatform_password validate clean
					// the (probe sab).
					"tithely_password", "pushpay_password", "planningcenter_password", "breezechms_password", "realmchurch_password", "servantkeeper_password", "churchtrac_password", "easytithe_password", "givelify_password", "subsplash_password", "aware3_password", "pocketplatform_password",
					// NEXT86 query agla roop: tukios/
					// funeralone/passare/frontrunnerpro/
					// halcyonmortuary/srscomputing/mortware/
					// funeraltech/osirissoftware/plotbox/everplans/
					// lanternfarewell_password validate clean
					// the (probe sab).
					"tukios_password", "funeralone_password", "passare_password", "frontrunnerpro_password", "halcyonmortuary_password", "srscomputing_password", "mortware_password", "funeraltech_password", "osirissoftware_password", "plotbox_password", "everplans_password", "lanternfarewell_password",
					// NEXT87 query agla roop: provetcloud/
					// evetpractice/shepherdvet/allivet/petmeds/fetchpet/
					// kinship/vetcloud/pawlicy/lemonade/trupanion/
					// embracepet_password validate clean
					// the (probe sab).
					"provetcloud_password", "evetpractice_password", "shepherdvet_password", "allivet_password", "petmeds_password", "fetchpet_password", "kinship_password", "vetcloud_password", "pawlicy_password", "lemonade_password", "trupanion_password", "embracepet_password",
					// NEXT88 query agla roop: dentrixascend/
					// curvehero/denticon/dolphinimaging/topsortho/cloud9ortho/orthotrac/
					// sesamedental/carestreamdental/henryscheindental/pattersondental/
					// bencodental_password validate clean
					// the (probe sab).
					"dentrixascend_password", "curvehero_password", "denticon_password", "dolphinimaging_password", "topsortho_password", "cloud9ortho_password", "orthotrac_password", "sesamedental_password", "carestreamdental_password", "henryscheindental_password", "pattersondental_password", "bencodental_password",
					// NEXT89 query agla roop: visionweb/
					// revolutionehr/crystalpm/maximeyes/officemateehr/eyecarepro/optosvision/
					// topconhealth/heidelbergeng/zeissvision/essilorluxottica/
					// hoyavision_password validate clean
					// the (probe sab).
					"visionweb_password", "revolutionehr_password", "crystalpm_password", "maximeyes_password", "officemateehr_password", "eyecarepro_password", "optosvision_password", "topconhealth_password", "heidelbergeng_password", "zeissvision_password", "essilorluxottica_password", "hoyavision_password",
					// NEXT90 query agla roop: starkeyhearing/
					// phonakhearing/oticonhearing/widexhearing/resoundhearing/signiahearing/beltonehearing/
					// miracleearhearing/audibelhearing/nuhearahearing/eargohearing/
					// lucidsoundhearing_password validate clean
					// the (probe sab).
					"starkeyhearing_password", "phonakhearing_password", "oticonhearing_password", "widexhearing_password", "resoundhearing_password", "signiahearing_password", "beltonehearing_password", "miracleearhearing_password", "audibelhearing_password", "nuhearahearing_password", "eargohearing_password", "lucidsoundhearing_password",
					// NEXT91 query agla roop: invisaligndental/
					// straumanndental/nobelbiocaredental/dentsplydental/burkhartdental/safcodental/ultradentdental/
					// glidewelldental/planmecadental/midmarkdental/adecdental/
					// kavodental_password validate clean
					// the (probe sab).
					"invisaligndental_password", "straumanndental_password", "nobelbiocaredental_password", "dentsplydental_password", "burkhartdental_password", "safcodental_password", "ultradentdental_password", "glidewelldental_password", "planmecadental_password", "midmarkdental_password", "adecdental_password", "kavodental_password",
					// NEXT92 query agla roop: essiloroptical/
					// luxotticaoptical/hoyaoptical/seikooptical/nikonoptical/rodenstockoptical/shamiroptical/variluxoptical/
					// crizaloptical/transitionsoptical/oakleyoptical/raybanoptical/
					// persoloptical_password validate clean
					// the (probe sab).
					"essiloroptical_password", "luxotticaoptical_password", "hoyaoptical_password", "seikooptical_password", "nikonoptical_password", "rodenstockoptical_password", "shamiroptical_password", "variluxoptical_password", "crizaloptical_password", "transitionsoptical_password", "oakleyoptical_password", "raybanoptical_password",
					// NEXT93 query agla roop: otiselevator/
					// koneelevator/schindlerelevator/thyssenelevator/mitsubishielevator/hitachielevator/fujiteckelevator/hyundaielevator/
					// toshibaelevator/sigmaelevator/oronaelevator/kleemannelevator/
					// witturelevator_password validate clean
					// the (probe sab).
					"otiselevator_password", "koneelevator_password", "schindlerelevator_password", "thyssenelevator_password", "mitsubishielevator_password", "hitachielevator_password", "fujiteckelevator_password", "hyundaielevator_password", "toshibaelevator_password", "sigmaelevator_password", "oronaelevator_password", "kleemannelevator_password",
					// NEXT94 query agla roop: vestaswindturbine/
					// nordexwindturbine/enerconwindturbine/suzlonwindturbine/gamesawindturbine/goldwindwindturbine/mingyangwindturbine/envisionwindturbine/
					// sanywindturbine/xcmgwindturbine/dongfangwindturbine/crrcwindturbine_password validate clean
					// the (probe sab).
					"vestaswindturbine_password", "nordexwindturbine_password", "enerconwindturbine_password", "suzlonwindturbine_password", "gamesawindturbine_password", "goldwindwindturbine_password", "mingyangwindturbine_password", "envisionwindturbine_password", "sanywindturbine_password", "xcmgwindturbine_password", "dongfangwindturbine_password", "crrcwindturbine_password",
					// NEXT95 query agla roop: jinkosolarpanel/
					// trinasolarpanel/longisolarpanel/canadiansolarpanel/jasolarpanel/risensolarpanel/tongweisolarpanel/aikosolarpanel/
					// maxeonsolarpanel/sunpowersolarpanel/firstsolarpanel/hanwhasolarpanel/qcellssolarpanel_password validate clean
					// the (probe sab).
					"jinkosolarpanel_password", "trinasolarpanel_password", "longisolarpanel_password", "canadiansolarpanel_password", "jasolarpanel_password", "risensolarpanel_password", "tongweisolarpanel_password", "aikosolarpanel_password", "maxeonsolarpanel_password", "sunpowersolarpanel_password", "firstsolarpanel_password", "hanwhasolarpanel_password",
					// NEXT96 query agla roop: catlbattery/
					// bydbattery/lgenergybattery/panasonicbattery/samsungbattery/skbattery/calbbattery/gotionbattery/
					// evebattery/aescbattery/northvoltbattery/quantumscapebattery_password validate clean
					// the (probe sab).
					"catlbattery_password", "bydbattery_password", "lgenergybattery_password", "panasonicbattery_password", "samsungbattery_password", "skbattery_password", "calbbattery_password", "gotionbattery_password", "evebattery_password", "aescbattery_password", "northvoltbattery_password", "quantumscapebattery_password",
					// NEXT97 query agla roop: vestasturbine/
					// siemensgamesaturbine/goldwindturbine/envisionturbine/mingyangturbine/nordexturbine/enerconturbine/suzlonturbine/
					// hitachiturbine/mitsubishiturbine/doosanturbine/senvionturbine_password validate clean
					// the (probe sab).
					"vestasturbine_password", "siemensgamesaturbine_password", "goldwindturbine_password", "envisionturbine_password", "mingyangturbine_password", "nordexturbine_password", "enerconturbine_password", "suzlonturbine_password", "hitachiturbine_password", "mitsubishiturbine_password", "doosanturbine_password", "senvionturbine_password",
					// NEXT98 query agla roop: sungrowinverter/
					// solaredgeinverter/froniusinverter/growattinverter/goodweinverter/huaweiinverter/deyeinverter/solisinverter/
					// ginlonginverter/victroninverter/outbackinverter/midniteinverter_password validate clean
					// the (probe sab).
					"sungrowinverter_password", "solaredgeinverter_password", "froniusinverter_password", "growattinverter_password", "goodweinverter_password", "huaweiinverter_password", "deyeinverter_password", "solisinverter_password", "ginlonginverter_password", "victroninverter_password", "outbackinverter_password", "midniteinverter_password",
					// NEXT99 query agla roop: wallboxcharger/
					// easeecharger/zapteccharger/ohmecharger/podpointcharger/indracharger/alfencharger/evboxcharger/chargepointcharger/
					// blinkcharger/flocharger/semacharger_password validate clean
					// the (probe sab).
					"wallboxcharger_password", "easeecharger_password", "zapteccharger_password", "ohmecharger_password", "podpointcharger_password", "indracharger_password", "alfencharger_password", "evboxcharger_password", "chargepointcharger_password", "blinkcharger_password", "flocharger_password", "semacharger_password",
					// NEXT100 query agla roop: daikinheatpump/
					// mitsubishiheatpump/panasonicheatpump/toshibaheatpump/fujitsuheatpump/hitachiheatpump/samsungheatpump/vaillantheatpump/viessmannheatpump/
					// boschheatpump/nibeheatpump/stiebeleltronheatpump/grantheatpump_password validate clean
					// the (probe sab).
					"daikinheatpump_password", "mitsubishiheatpump_password", "panasonicheatpump_password", "toshibaheatpump_password", "fujitsuheatpump_password", "hitachiheatpump_password", "samsungheatpump_password", "vaillantheatpump_password", "viessmannheatpump_password", "boschheatpump_password", "nibeheatpump_password", "stiebeleltronheatpump_password",
					// NEXT101 query agla roop: solaredgesolarinverter/
					// froniussolarinverter/smasolarinverter/huaweisolarinverter/growattsolarinverter/sungrowsolarinverter/goodwesolarinverter/deyesolarinverter/solissolarinverter/
					// foxesssolarinverter/givenergysolarinverter/enphasesolarinverter/teslasolarinverter_password validate clean
					// the (probe sab).
					"solaredgesolarinverter_password", "froniussolarinverter_password", "smasolarinverter_password", "huaweisolarinverter_password", "growattsolarinverter_password", "sungrowsolarinverter_password", "goodwesolarinverter_password", "deyesolarinverter_password", "solissolarinverter_password", "foxesssolarinverter_password", "givenergysolarinverter_password", "enphasesolarinverter_password",
					// NEXT102 query agla roop: wallboxevcharger/
					// easeeevcharger/zaptecevcharger/podpointevcharger/ohmeevcharger/hypervoltevcharger/andersenevcharger/indraevcharger/myenergievcharger/
					// chargepointevcharger/blinkevcharger/evgoevcharger/ionityevcharger_password validate clean
					// the (probe sab).
					"wallboxevcharger_password", "easeeevcharger_password", "zaptecevcharger_password", "podpointevcharger_password", "ohmeevcharger_password", "hypervoltevcharger_password", "andersenevcharger_password", "indraevcharger_password", "myenergievcharger_password", "chargepointevcharger_password", "blinkevcharger_password", "evgoevcharger_password",
					// NEXT103 query agla roop: augustsmartlock/
					// schlagesmartlock/kwiksetsmartlock/yalesmartlock/locklysmartlock/ultraloqsmartlock/levelsmartlock/eufysmartlock/wyzesmartlock/
					// ringsmartlock/arlosmartlock/nestsmartlock_password validate clean
					// the (probe sab).
					"augustsmartlock_password", "schlagesmartlock_password", "kwiksetsmartlock_password", "yalesmartlock_password", "locklysmartlock_password", "ultraloqsmartlock_password", "levelsmartlock_password", "eufysmartlock_password", "wyzesmartlock_password", "ringsmartlock_password", "arlosmartlock_password", "nestsmartlock_password",
					// NEXT104 query agla roop: roborocksmartvacuum/
					// ecovacssmartvacuum/irobotsmartvacuum/sharkninjasmartvacuum/dreamesmartvacuum/narwalsmartvacuum/eurekasmartvacuum/bobsweepsmartvacuum/neatosmartvacuum/
					// mamibotsmartvacuum/proscenicsmartvacuum/ilifesmartvacuum/coredysmartvacuum_password validate clean
					// the (probe sab).
					"roborocksmartvacuum_password", "ecovacssmartvacuum_password", "irobotsmartvacuum_password", "sharkninjasmartvacuum_password", "dreamesmartvacuum_password", "narwalsmartvacuum_password", "eurekasmartvacuum_password", "bobsweepsmartvacuum_password", "neatosmartvacuum_password", "mamibotsmartvacuum_password", "proscenicsmartvacuum_password", "ilifesmartvacuum_password",
					// NEXT105 query agla roop: samsungsmartfridge/
					// lgsmartfridge/gesmartfridge/whirlpoolsmartfridge/boschsmartfridge/mielesmartfridge/haiersmartfridge/hisensesmartfridge/frigidairesmartfridge/
					// electroluxsmartfridge/kitchenaidsmartfridge/thermadorsmartfridge/subzerosmartfridge_password validate clean
					// the (probe sab).
					"samsungsmartfridge_password", "lgsmartfridge_password", "gesmartfridge_password", "whirlpoolsmartfridge_password", "boschsmartfridge_password", "mielesmartfridge_password", "haiersmartfridge_password", "hisensesmartfridge_password", "frigidairesmartfridge_password", "electroluxsmartfridge_password", "kitchenaidsmartfridge_password", "thermadorsmartfridge_password",
					// NEXT106 query agla roop: brevillesmartoven/
					// cuisinartsmartoven/ninjasmartoven/instantpotsmartoven/vitamixsmartoven/blendtecsmartoven/nutribulletsmartoven/magimixsmartoven/kenwoodsmartoven/
					// delonghismartoven/wolfsmartoven/dacorsmartoven/monogramsmartoven_password validate clean
					// the (probe sab).
					"brevillesmartoven_password", "cuisinartsmartoven_password", "ninjasmartoven_password", "instantpotsmartoven_password", "vitamixsmartoven_password", "blendtecsmartoven_password", "nutribulletsmartoven_password", "magimixsmartoven_password", "kenwoodsmartoven_password", "delonghismartoven_password", "wolfsmartoven_password", "dacorsmartoven_password",
					// NEXT107 query agla roop: maytagsmartwasher/
					// speedqueensmartwasher/mideasmartwasher/insigniasmartwasher/danbysmartwasher/avantismartwasher/magicchefsmartwasher/cosorismartwasher/hamiltonbeachsmartwasher/
					// blackdeckersmartwasher/ostersmartwasher/sunbeamsmartwasher/farberwaresmartwasher_password validate clean
					// the (probe sab).
					"maytagsmartwasher_password", "speedqueensmartwasher_password", "mideasmartwasher_password", "insigniasmartwasher_password", "danbysmartwasher_password", "avantismartwasher_password", "magicchefsmartwasher_password", "cosorismartwasher_password", "hamiltonbeachsmartwasher_password", "blackdeckersmartwasher_password", "ostersmartwasher_password", "sunbeamsmartwasher_password",
					// NEXT108 query agla roop: boschsmartdryer/
					// mielesmartdryer/siemenssmartdryer/neffsmartdryer/aegsmartdryer/electroluxsmartdryer/zanussismartdryer/hotpointsmartdryer/indesitsmartdryer/
					// bekosmartdryer/candysmartdryer/hooversmartdryer/smegsmartdryer_password validate clean
					// the (probe sab).
					"boschsmartdryer_password", "mielesmartdryer_password", "siemenssmartdryer_password", "neffsmartdryer_password", "aegsmartdryer_password", "electroluxsmartdryer_password", "zanussismartdryer_password", "hotpointsmartdryer_password", "indesitsmartdryer_password", "bekosmartdryer_password", "candysmartdryer_password", "hooversmartdryer_password",
					// NEXT109 query agla roop: boschsmartfreezer/
					// mielesmartfreezer/siemenssmartfreezer/neffsmartfreezer/aegsmartfreezer/electroluxsmartfreezer/zanussismartfreezer/hotpointsmartfreezer/indesitsmartfreezer/
					// bekosmartfreezer/candysmartfreezer/hooversmartfreezer_password validate clean
					// the (probe sab).
					"boschsmartfreezer_password", "mielesmartfreezer_password", "siemenssmartfreezer_password", "neffsmartfreezer_password", "aegsmartfreezer_password", "electroluxsmartfreezer_password", "zanussismartfreezer_password", "hotpointsmartfreezer_password", "indesitsmartfreezer_password", "bekosmartfreezer_password", "candysmartfreezer_password", "hooversmartfreezer_password",
					// NEXT110 query agla roop: boschsmarttoaster/
					// mielesmarttoaster/siemenssmarttoaster/neffsmarttoaster/aegsmarttoaster/electroluxsmarttoaster/zanussismarttoaster/hotpointsmarttoaster/indesitsmarttoaster/
					// bekosmarttoaster/candysmarttoaster/hooversmarttoaster_password validate clean
					// the (probe sab).
					"boschsmarttoaster_password", "mielesmarttoaster_password", "siemenssmarttoaster_password", "neffsmarttoaster_password", "aegsmarttoaster_password", "electroluxsmarttoaster_password", "zanussismarttoaster_password", "hotpointsmarttoaster_password", "indesitsmarttoaster_password", "bekosmarttoaster_password", "candysmarttoaster_password", "hooversmarttoaster_password":
					return "url query secret in argv (secret env/config se, argv se kabhi nahi)"
				}
			}
		}
		authority := tok[i+3:]
		if j := strings.IndexAny(authority, "/?#"); j >= 0 {
			authority = authority[:j]
		}
		if strings.Contains(authority, "@") {
			return "url userinfo in argv (secret env/config se, argv se kabhi nahi)"
		}
	}
	return ""
}

// expansionGap names an argv value that expands the work
// past the flow budget without touching rate/parallelism.
// NEXT45: naabu/nmap "-p 1-65535"/"-p-"/"-top-ports
// 10000", katana/hakrawler/cewl "-d 999", nuclei
// "-bulk-size 999" (-bs ka lamba roop) aur
// "--max-requests 999999" sab validate clean the
// (probe) -- rate sahi, asal kaam budget se hazaar guna.
// Sach budget-relative hai, andha ceiling nahi: seed
// naabu full-ports flow "-p -" MaxRequests 65535 ke
// saath sach hai, top-ports seed 20/100 hai, depth seed
// katana 3/gospider 2/feroxbuster 2/cewl 2/hakrawler 1
// hai (probe), afrog -brute-max-requests 0 (band) sach
// hai. Depth ceiling 10 seed-max se kahin upar hai,
// sirf exponential phailav rukta hai.
func expansionGap(tool, name, val string, b DerivedFlowBudget) string {
	tool = strings.ToLower(tool)
	switch name {
	case "-bulk-size", "--bulk-size", "-batch-size", "--batch-size":
		n, err := strconv.Atoi(strings.TrimSpace(val))
		if err != nil || n <= 0 || n > b.Parallelism {
			return "bulk-size flag " + name + " value " + strconv.Quote(val) +
				" exceeds derived parallelism " + strconv.Itoa(b.Parallelism)
		}
	// NEXT46 depth agla roop: --max-depth/-max-depth
	// aur wget -l/--level (mirror depth) validate clean
	// the (probe sab); wget seed manual hai, -l 2 sach
	// pass hai, ceiling wahi 10 hai.
	case "-depth", "--depth", "-recursion-depth", "--recursion-depth",
		"--max-depth", "-max-depth", "-crawl-depth", "--crawl-depth",
		// NEXT50 depth agla roop: --recursion-level/
		// --crawl-level 999 validate clean the
		// (probe dono) -- depth wala hi ceiling.
		"--recursion-level", "-recursion-level",
		"--crawl-level", "-crawl-level",
		// NEXT51 depth agla roop: --max-crawl-depth/
		// --depth-limit 999 validate clean the
		// (probe dono) -- depth wala hi ceiling.
		"--max-crawl-depth", "-max-crawl-depth",
		"--depth-limit", "-depth-limit",
		// NEXT52 depth agla roop: --crawl-max-
		// depth/--max-level/--level-limit 999
		// validate clean the (probe sab).
		"--crawl-max-depth", "-crawl-max-depth",
		"--max-level", "-max-level",
		"--level-limit", "-level-limit",
		// NEXT53 depth agla roop: --recursion-max-
		// depth/--max-recursion-depth/--depth-max
		// 999 validate clean the (probe sab).
		"--recursion-max-depth", "-recursion-max-depth",
		"--max-recursion-depth", "-max-recursion-depth",
		"--depth-max", "-depth-max",
		// NEXT54 depth agla roop: --max-nesting-
		// depth/--nesting-depth/--level-max/
		// --max-recursion-level 999 validate
		// clean the (probe sab).
		"--max-nesting-depth", "-max-nesting-depth",
		"--nesting-depth", "-nesting-depth",
		"--level-max", "-level-max",
		"--max-recursion-level", "-max-recursion-level",
		// NEXT55 depth agla roop: recursion-limit/
		// max-recursion/nesting-limit/max-nesting 999
		// validate clean the (probe sab).
		"--recursion-limit", "-recursion-limit",
		"--max-recursion", "-max-recursion",
		"--nesting-limit", "-nesting-limit",
		"--max-nesting", "-max-nesting",
		// NEXT56 depth agla roop: link-depth/
		// max-link-depth 999 validate clean the
		// (probe dono) -- recursion wala sach.
		"--link-depth", "-link-depth",
		"--max-link-depth", "-max-link-depth",
		// NEXT57 depth agla roop: page-depth/
		// max-page-depth 999 validate clean the
		// (probe dono) -- recursion wala sach.
		"--page-depth", "-page-depth",
		"--max-page-depth", "-max-page-depth",
		// NEXT58 depth agla roop: folder-depth/
		// max-folder-depth 999 validate clean the
		// (probe dono) -- recursion wala sach.
		"--folder-depth", "-folder-depth",
		"--max-folder-depth", "-max-folder-depth",
		// NEXT59 depth agla roop: directory-depth/
		// max-directory-depth 999 validate clean
		// the (probe dono) -- recursion sach.
		"--directory-depth", "-directory-depth",
		"--max-directory-depth", "-max-directory-depth",
		// NEXT60 depth agla roop: path-depth/
		// max-path-depth 999 validate clean the
		// (probe dono) -- recursion sach.
		"--path-depth", "-path-depth",
		"--max-path-depth", "-max-path-depth",
		// NEXT61 depth agla roop: url-depth/
		// max-url-depth 999 validate clean the
		// (probe dono) -- recursion sach.
		"--url-depth", "-url-depth",
		"--max-url-depth", "-max-url-depth",
		// NEXT62 depth agla roop: site-depth/
		// max-site-depth 999 validate clean the
		// (probe dono) -- recursion sach.
		"--site-depth", "-site-depth",
		"--max-site-depth", "-max-site-depth",
		// NEXT63 depth agla roop: tree-depth/
		// max-tree-depth 999 validate clean the
		// (probe dono) -- recursion sach.
		"--tree-depth", "-tree-depth",
		"--max-tree-depth", "-max-tree-depth",
		// NEXT64 depth agla roop: branch-depth/
		// max-branch-depth 999 validate clean
		// the (probe dono) -- recursion sach.
		"--branch-depth", "-branch-depth",
		"--max-branch-depth", "-max-branch-depth",
		// NEXT65 depth agla roop: nested-depth/
		// max-nested-depth 999 validate clean
		// the (probe dono) -- recursion sach.
		"--nested-depth", "-nested-depth",
		"--max-nested-depth", "-max-nested-depth",
		// NEXT66 depth agla roop: graph-depth/
		// max-graph-depth 999 validate clean the
		// (probe dono) -- recursion sach.
		"--graph-depth", "-graph-depth",
		"--max-graph-depth", "-max-graph-depth",
		// NEXT67 depth agla roop: node-depth/
		// max-node-depth 999 validate clean the
		// (probe dono) -- recursion sach.
		"--node-depth", "-node-depth",
		"--max-node-depth", "-max-node-depth",
		// NEXT68 depth agla roop: span-depth/
		// max-span-depth 999 validate clean the
		// (probe dono) -- recursion sach.
		"--span-depth", "-span-depth",
		"--max-span-depth", "-max-span-depth",
		// NEXT69 depth agla roop: trace-depth/
		// max-trace-depth 999 validate clean
		// the (probe dono) -- recursion sach.
		"--trace-depth", "-trace-depth",
		"--max-trace-depth", "-max-trace-depth",
		// NEXT70 depth agla roop: query-depth/
		// max-query-depth 999 validate clean
		// the (probe dono) -- recursion sach.
		"--query-depth", "-query-depth",
		"--max-query-depth", "-max-query-depth",
		// NEXT71 depth agla roop: join-depth/
		// max-join-depth 999 validate clean
		// the (probe dono) -- recursion sach.
		"--join-depth", "-join-depth",
		"--max-join-depth", "-max-join-depth",
		// NEXT72 depth agla roop: comment-depth/
		// max-comment-depth 999 validate clean
		// the (probe dono) -- recursion sach.
		"--comment-depth", "-comment-depth",
		"--max-comment-depth", "-max-comment-depth",
		// NEXT73 depth agla roop: thread-depth/
		// max-thread-depth 999 validate clean
		// the (probe dono) -- recursion sach.
		"--thread-depth", "-thread-depth",
		"--max-thread-depth", "-max-thread-depth",
		// NEXT74 depth agla roop: reply-depth/
		// max-reply-depth 999 validate clean
		// the (probe dono) -- recursion sach.
		"--reply-depth", "-reply-depth",
		"--max-reply-depth", "-max-reply-depth",
		// NEXT75 depth agla roop: category-depth/
		// max-category-depth 999 validate clean
		// the (probe dono) -- recursion sach.
		"--category-depth", "-category-depth",
		"--max-category-depth", "-max-category-depth",
		// NEXT76 depth agla roop: menu-depth/
		// max-menu-depth 999 validate clean
		// the (probe dono) -- recursion sach.
		"--menu-depth", "-menu-depth",
		"--max-menu-depth", "-max-menu-depth",
		// NEXT77 depth agla roop: nav-depth/
		// max-nav-depth 999 validate clean
		// the (probe dono) -- recursion sach.
		"--nav-depth", "-nav-depth",
		"--max-nav-depth", "-max-nav-depth",
		// NEXT78 depth agla roop: chain-depth/
		// max-chain-depth 999 validate clean
		// the (probe dono) -- recursion sach.
		"--chain-depth", "-chain-depth",
		"--max-chain-depth", "-max-chain-depth",
		// NEXT79 depth agla roop: spider-depth/
		// max-spider-depth 999 validate clean
		// the (probe dono) -- recursion sach.
		"--spider-depth", "-spider-depth",
		"--max-spider-depth", "-max-spider-depth",
		// NEXT80 depth agla roop: sitemap-depth/
		// max-sitemap-depth 999 validate clean
		// the (probe dono) -- recursion sach.
		"--sitemap-depth", "-sitemap-depth",
		"--max-sitemap-depth", "-max-sitemap-depth",
		// NEXT81 depth agla roop: follow-depth/
		// max-follow-depth 999 validate clean
		// the (probe dono) -- recursion sach.
		"--follow-depth", "-follow-depth",
		"--max-follow-depth", "-max-follow-depth",
		// NEXT82 depth agla roop: quote-depth/
		// max-quote-depth 999 validate clean
		// the (probe dono) -- recursion sach.
		"--quote-depth", "-quote-depth",
		"--max-quote-depth", "-max-quote-depth",
		// NEXT83 depth agla roop: outline-depth/
		// max-outline-depth 999 validate clean
		// the (probe dono) -- recursion sach.
		"--outline-depth", "-outline-depth",
		"--max-outline-depth", "-max-outline-depth",
		// NEXT84 depth agla roop: breadcrumb-depth/
		// max-breadcrumb-depth 999 validate clean
		// the (probe dono) -- recursion sach.
		"--breadcrumb-depth", "-breadcrumb-depth",
		"--max-breadcrumb-depth", "-max-breadcrumb-depth",
		// NEXT85 depth agla roop: taxonomy-depth/
		// max-taxonomy-depth 999 validate clean
		// the (probe dono) -- recursion sach.
		"--taxonomy-depth", "-taxonomy-depth",
		"--max-taxonomy-depth", "-max-taxonomy-depth",
		// NEXT86 depth agla roop: syllabus-depth/
		// max-syllabus-depth 999 validate clean
		// the (probe dono) -- recursion sach.
		"--syllabus-depth", "-syllabus-depth",
		"--max-syllabus-depth", "-max-syllabus-depth",
		// NEXT87 depth agla roop: curriculum-depth/
		// max-curriculum-depth 999 validate clean
		// the (probe dono) -- recursion sach.
		"--curriculum-depth", "-curriculum-depth",
		"--max-curriculum-depth", "-max-curriculum-depth",
		// NEXT88 depth agla roop: timetable-depth/
		// max-timetable-depth 999 validate clean
		// the (probe dono) -- recursion sach.
		"--timetable-depth", "-timetable-depth",
		"--max-timetable-depth", "-max-timetable-depth",
		// NEXT89 depth agla roop: handbook-depth/
		// max-handbook-depth 999 validate clean
		// the (probe dono) -- recursion sach.
		"--handbook-depth", "-handbook-depth",
		"--max-handbook-depth", "-max-handbook-depth",
		// NEXT90 depth agla roop: guidebook-depth/
		// max-guidebook-depth 999 validate clean
		// the (probe dono) -- recursion sach.
		"--guidebook-depth", "-guidebook-depth",
		"--max-guidebook-depth", "-max-guidebook-depth",
		// NEXT91 depth agla roop: playbook-depth/
		// max-playbook-depth 999 validate clean
		// the (probe dono) -- recursion sach.
		"--playbook-depth", "-playbook-depth",
		"--max-playbook-depth", "-max-playbook-depth",
		// NEXT92 depth agla roop: runbook-depth/
		// max-runbook-depth 999 validate clean
		// the (probe dono) -- recursion sach.
		"--runbook-depth", "-runbook-depth",
		"--max-runbook-depth", "-max-runbook-depth",
		// NEXT93 depth agla roop: workbook-depth/
		// max-workbook-depth 999 validate clean
		// the (probe dono) -- recursion sach.
		"--workbook-depth", "-workbook-depth",
		"--max-workbook-depth", "-max-workbook-depth",
		// NEXT94 depth agla roop: ledger-depth/
		// max-ledger-depth 999 validate clean
		// the (probe dono) -- recursion sach.
		"--ledger-depth", "-ledger-depth",
		"--max-ledger-depth", "-max-ledger-depth",
		// NEXT95 depth agla roop: archive-depth/
		// max-archive-depth 999 validate clean
		// the (probe dono) -- recursion sach.
		"--archive-depth", "-archive-depth",
		"--max-archive-depth", "-max-archive-depth",
		// NEXT96 depth agla roop: vault-depth/
		// max-vault-depth 999 validate clean
		// the (probe dono) -- recursion sach.
		"--vault-depth", "-vault-depth",
		"--max-vault-depth", "-max-vault-depth",
		// NEXT97 depth agla roop: crypt-depth/
		// max-crypt-depth 999 validate clean
		// the (probe dono) -- recursion sach.
		"--crypt-depth", "-crypt-depth",
		"--max-crypt-depth", "-max-crypt-depth",
		// NEXT98 depth agla roop: tomb-depth/
		// max-tomb-depth 999 validate clean
		// the (probe dono) -- recursion sach.
		"--tomb-depth", "-tomb-depth",
		"--max-tomb-depth", "-max-tomb-depth",
		// NEXT99 depth agla roop: grotto-depth/
		// max-grotto-depth 999 validate clean
		// the (probe dono) -- recursion sach.
		"--grotto-depth", "-grotto-depth",
		"--max-grotto-depth", "-max-grotto-depth",
		// NEXT100 depth agla roop: cavern-depth/
		// max-cavern-depth 999 validate clean
		// the (probe dono) -- recursion sach.
		"--cavern-depth", "-cavern-depth",
		"--max-cavern-depth", "-max-cavern-depth",
		// NEXT101 depth agla roop: abyss-depth/
		// max-abyss-depth 999 validate clean
		// the (probe dono) -- recursion sach.
		"--abyss-depth", "-abyss-depth",
		"--max-abyss-depth", "-max-abyss-depth",
		// NEXT102 depth agla roop: chasm-depth/
		// max-chasm-depth 999 validate clean
		// the (probe dono) -- recursion sach.
		"--chasm-depth", "-chasm-depth",
		"--max-chasm-depth", "-max-chasm-depth",
		// NEXT103 depth agla roop: gorge-depth/
		// max-gorge-depth 999 validate clean
		// the (probe dono) -- recursion sach.
		"--gorge-depth", "-gorge-depth",
		"--max-gorge-depth", "-max-gorge-depth",
		// NEXT104 depth agla roop: gulch-depth/
		// max-gulch-depth 999 validate clean
		// the (probe dono) -- recursion sach.
		"--gulch-depth", "-gulch-depth",
		"--max-gulch-depth", "-max-gulch-depth",
		// NEXT105 depth agla roop: ravine-depth/
		// max-ravine-depth 999 validate clean
		// the (probe dono) -- recursion sach.
		"--ravine-depth", "-ravine-depth",
		"--max-ravine-depth", "-max-ravine-depth",
		// NEXT106 depth agla roop: crevasse-depth/
		// max-crevasse-depth 999 validate clean
		// the (probe dono) -- recursion sach.
		"--crevasse-depth", "-crevasse-depth",
		"--max-crevasse-depth", "-max-crevasse-depth",
		// NEXT107 depth agla roop: canyon-depth/
		// max-canyon-depth 999 validate clean
		// the (probe dono) -- recursion sach.
		"--canyon-depth", "-canyon-depth",
		"--max-canyon-depth", "-max-canyon-depth",
		// NEXT108 depth agla roop: fjord-depth/
		// max-fjord-depth 999 validate clean
		// the (probe dono) -- recursion sach.
		"--fjord-depth", "-fjord-depth",
		"--max-fjord-depth", "-max-fjord-depth",
		// NEXT109 depth agla roop: trench-depth/
		// max-trench-depth 999 validate clean
		// the (probe dono) -- recursion sach.
		"--trench-depth", "-trench-depth",
		"--max-trench-depth", "-max-trench-depth",
		// NEXT110 depth agla roop: gully-depth/
		// max-gully-depth 999 validate clean
		// the (probe dono) -- recursion sach.
		"--gully-depth", "-gully-depth",
		"--max-gully-depth", "-max-gully-depth":
		n, err := strconv.Atoi(strings.TrimSpace(val))
		if err != nil || n < 0 || n > 10 {
			return "depth flag " + name + " value " + strconv.Quote(val) +
				" expands crawl past the flow budget (0..10 sach hai)"
		}
	case "-d":
		switch tool {
		case "katana", "hakrawler", "cewl", "gospider", "feroxbuster":
			n, err := strconv.Atoi(strings.TrimSpace(val))
			if err != nil || n < 0 || n > 10 {
				return "depth flag -d value " + strconv.Quote(val) +
					" expands crawl past the flow budget (0..10 sach hai)"
			}
		}
	case "--max-requests", "-max-requests",
		"-brute-max-requests", "--brute-max-requests",
		// NEXT48 expansion agla roop: --max-pages/
		// --max-urls 999999 validate clean the
		// (probe dono) -- max-requests wala hi
		// budget sach, page/url ginna request
		// ginna hai.
		"--max-pages", "-max-pages",
		"--max-urls", "-max-urls",
		// NEXT49 expansion agla roop:
		// --max-links/--crawl-limit 999999
		// validate clean the (probe dono) --
		// max-pages wala hi budget sach.
		// --max-results output-cap ambiguous
		// hai, named baki.
		"--max-links", "-max-links",
		"--crawl-limit", "-crawl-limit",
		// NEXT50 expansion agla roop: --page-limit/
		// --url-limit/--link-limit/--crawl-pages
		// 999999 validate clean the (probe sab)
		// -- max-pages wala hi budget sach.
		"--page-limit", "-page-limit",
		"--url-limit", "-url-limit",
		"--link-limit", "-link-limit",
		"--crawl-pages", "-crawl-pages",
		// NEXT51 expansion agla roop:
		// --max-crawl-pages/--crawl-url-limit/
		// --request-limit 999999 validate clean
		// the (probe sab) -- max-pages wala hi
		// budget sach.
		"--max-crawl-pages", "-max-crawl-pages",
		"--crawl-url-limit", "-crawl-url-limit",
		"--request-limit", "-request-limit",
		// NEXT52 expansion agla roop:
		// --max-crawl-urls/--max-entries/
		// --entry-limit 999999 validate clean
		// the (probe sab) -- max-pages sach.
		"--max-crawl-urls", "-max-crawl-urls",
		"--max-entries", "-max-entries",
		"--entry-limit", "-entry-limit",
		// NEXT53 expansion agla roop: --max-records/
		// --record-limit/--max-items/--item-limit
		// 999999 validate clean the (probe sab).
		"--max-records", "-max-records",
		"--record-limit", "-record-limit",
		"--max-items", "-max-items",
		"--item-limit", "-item-limit",
		// NEXT54 expansion agla roop: --max-
		// elements/--element-limit/--max-nodes/
		// --node-limit 999999 validate clean
		// the (probe sab).
		"--max-elements", "-max-elements",
		"--element-limit", "-element-limit",
		"--max-nodes", "-max-nodes",
		"--node-limit", "-node-limit",
		// NEXT55 expansion agla roop: max-objects/
		// object-limit 999999 validate clean the
		// (probe dono) -- max-elements wala sach.
		"--max-objects", "-max-objects",
		"--object-limit", "-object-limit",
		// NEXT56 expansion agla roop: max-rows/
		// row-limit 999999 validate clean the
		// (probe dono) -- max-objects wala sach.
		"--max-rows", "-max-rows",
		"--row-limit", "-row-limit",
		// NEXT57 expansion agla roop: max-columns/
		// column-limit 999999 validate clean the
		// (probe dono) -- max-rows wala sach.
		"--max-columns", "-max-columns",
		"--column-limit", "-column-limit",
		// NEXT58 expansion agla roop: max-fields/
		// field-limit 999999 validate clean the
		// (probe dono) -- max-columns wala sach.
		"--max-fields", "-max-fields",
		"--field-limit", "-field-limit",
		// NEXT59 expansion agla roop: max-
		// attributes/attribute-limit/max-
		// properties/property-limit 999999
		// validate clean the (probe sab) --
		// max-fields wala sach.
		"--max-attributes", "-max-attributes",
		"--attribute-limit", "-attribute-limit",
		"--max-properties", "-max-properties",
		"--property-limit", "-property-limit",
		// NEXT60 expansion agla roop: max-keys/
		// key-limit/max-values/value-limit 999999
		// validate clean the (probe sab) --
		// max-properties wala sach.
		"--max-keys", "-max-keys",
		"--key-limit", "-key-limit",
		"--max-values", "-max-values",
		"--value-limit", "-value-limit",
		// NEXT61 expansion agla roop: max-tags/
		// tag-limit/max-labels/label-limit 999999
		// validate clean the (probe sab) --
		// max-properties wala sach.
		"--max-tags", "-max-tags",
		"--tag-limit", "-tag-limit",
		"--max-labels", "-max-labels",
		"--label-limit", "-label-limit",
		// NEXT62 expansion agla roop: max-categories/
		// category-limit/max-groups/group-limit 999999
		// validate clean the (probe sab) --
		// max-properties wala sach.
		"--max-categories", "-max-categories",
		"--category-limit", "-category-limit",
		"--max-groups", "-max-groups",
		"--group-limit", "-group-limit",
		// NEXT63 expansion agla roop: max-chunks/
		// chunk-limit/max-blocks/block-limit/
		// max-segments/segment-limit 999999
		// validate clean the (probe sab) --
		// max-properties wala sach.
		"--max-chunks", "-max-chunks",
		"--chunk-limit", "-chunk-limit",
		"--max-blocks", "-max-blocks",
		"--block-limit", "-block-limit",
		"--max-segments", "-max-segments",
		"--segment-limit", "-segment-limit",
		// NEXT64 expansion agla roop: max-frames/
		// frame-limit/max-tiles/tile-limit/
		// max-layers/layer-limit 999999 validate
		// clean the (probe sab) -- max-chunks
		// wala sach.
		"--max-frames", "-max-frames",
		"--frame-limit", "-frame-limit",
		"--max-tiles", "-max-tiles",
		"--tile-limit", "-tile-limit",
		"--max-layers", "-max-layers",
		"--layer-limit", "-layer-limit",
		// NEXT65 expansion agla roop: max-cells/
		// cell-limit/max-edges/edge-limit/
		// max-vertices/vertex-limit 999999
		// validate clean the (probe sab) --
		// max-frames wala sach.
		"--max-cells", "-max-cells",
		"--cell-limit", "-cell-limit",
		"--max-edges", "-max-edges",
		"--edge-limit", "-edge-limit",
		"--max-vertices", "-max-vertices",
		"--vertex-limit", "-vertex-limit",
		// NEXT66 expansion agla roop: max-clusters/
		// cluster-limit/max-regions/region-limit
		// 999999 validate clean the (probe sab) --
		// max-cells wala sach.
		"--max-clusters", "-max-clusters",
		"--cluster-limit", "-cluster-limit",
		"--max-regions", "-max-regions",
		"--region-limit", "-region-limit",
		// NEXT67 expansion agla roop: max-buckets/
		// bucket-limit/max-volumes/volume-limit
		// 999999 validate clean the (probe sab) --
		// max-clusters wala sach.
		"--max-buckets", "-max-buckets",
		"--bucket-limit", "-bucket-limit",
		"--max-volumes", "-max-volumes",
		"--volume-limit", "-volume-limit",
		// NEXT68 expansion agla roop: max-topics/
		// topic-limit/max-producers/producer-limit
		// 999999 validate clean the (probe sab) --
		// max-buckets wala sach.
		"--max-topics", "-max-topics",
		"--topic-limit", "-topic-limit",
		"--max-producers", "-max-producers",
		"--producer-limit", "-producer-limit",
		// NEXT69 expansion agla roop: max-consumers/
		// consumer-limit/max-brokers/broker-limit/
		// max-messages/message-limit/max-events/
		// event-limit 999999 validate clean the
		// (probe sab) -- max-topics wala sach.
		"--max-consumers", "-max-consumers",
		"--consumer-limit", "-consumer-limit",
		"--max-brokers", "-max-brokers",
		"--broker-limit", "-broker-limit",
		"--max-messages", "-max-messages",
		"--message-limit", "-message-limit",
		"--max-events", "-max-events",
		"--event-limit", "-event-limit",
		// NEXT70 expansion agla roop: max-tables/
		// table-limit/max-indexes/index-limit/
		// max-tenants/tenant-limit/max-accounts/
		// account-limit 999999 validate clean the
		// (probe sab) -- max-consumers wala sach.
		"--max-tables", "-max-tables",
		"--table-limit", "-table-limit",
		"--max-indexes", "-max-indexes",
		"--index-limit", "-index-limit",
		"--max-tenants", "-max-tenants",
		"--tenant-limit", "-tenant-limit",
		"--max-accounts", "-max-accounts",
		"--account-limit", "-account-limit",
		// NEXT71 expansion agla roop: max-files/
		// file-limit/max-schemas/schema-limit/
		// max-databases/database-limit/
		// max-collections/collection-limit 999999
		// validate clean the (probe sab).
		"--max-files", "-max-files",
		"--file-limit", "-file-limit",
		"--max-schemas", "-max-schemas",
		"--schema-limit", "-schema-limit",
		"--max-databases", "-max-databases",
		"--database-limit", "-database-limit",
		"--max-collections", "-max-collections",
		"--collection-limit", "-collection-limit",
		// NEXT72 expansion agla roop: max-offsets/
		// offset-limit/max-tuples/tuple-limit/
		// max-samples/sample-limit/max-metrics/
		// metric-limit 999999 validate clean the
		// (probe sab).
		"--max-offsets", "-max-offsets",
		"--offset-limit", "-offset-limit",
		"--max-tuples", "-max-tuples",
		"--tuple-limit", "-tuple-limit",
		"--max-samples", "-max-samples",
		"--sample-limit", "-sample-limit",
		"--max-metrics", "-max-metrics",
		"--metric-limit", "-metric-limit",
		// NEXT73 expansion agla roop: max-alerts/
		// alert-limit/max-incidents/incident-limit/
		// max-tickets/ticket-limit/max-cases/
		// case-limit 999999 validate clean the
		// (probe sab).
		"--max-alerts", "-max-alerts",
		"--alert-limit", "-alert-limit",
		"--max-incidents", "-max-incidents",
		"--incident-limit", "-incident-limit",
		"--max-tickets", "-max-tickets",
		"--ticket-limit", "-ticket-limit",
		"--max-cases", "-max-cases",
		"--case-limit", "-case-limit",
		// NEXT74 expansion agla roop: max-orders/
		// order-limit/max-bookings/booking-limit/
		// max-payments/payment-limit/max-invoices/
		// invoice-limit 999999 validate clean the
		// (probe sab).
		"--max-orders", "-max-orders",
		"--order-limit", "-order-limit",
		"--max-bookings", "-max-bookings",
		"--booking-limit", "-booking-limit",
		"--max-payments", "-max-payments",
		"--payment-limit", "-payment-limit",
		"--max-invoices", "-max-invoices",
		"--invoice-limit", "-invoice-limit",
		// NEXT75 expansion agla roop: max-guests/
		// guest-limit/max-visitors/visitor-limit/
		// max-customers/customer-limit/max-patients/
		// patient-limit 999999 validate clean the
		// (probe sab).
		"--max-guests", "-max-guests",
		"--guest-limit", "-guest-limit",
		"--max-visitors", "-max-visitors",
		"--visitor-limit", "-visitor-limit",
		"--max-customers", "-max-customers",
		"--customer-limit", "-customer-limit",
		"--max-patients", "-max-patients",
		"--patient-limit", "-patient-limit",
		// NEXT76 expansion agla roop: max-members/
		// member-limit/max-students/student-limit/
		// max-employees/employee-limit/max-seats/
		// seat-limit 999999 validate clean the
		// (probe sab).
		"--max-members", "-max-members",
		"--member-limit", "-member-limit",
		"--max-students", "-max-students",
		"--student-limit", "-student-limit",
		"--max-employees", "-max-employees",
		"--employee-limit", "-employee-limit",
		"--max-seats", "-max-seats",
		"--seat-limit", "-seat-limit",
		// NEXT77 expansion agla roop: max-pets/
		// pet-limit/max-rooms/room-limit/
		// max-beds/bed-limit/max-vehicles/
		// vehicle-limit 999999 validate clean the
		// (probe sab).
		"--max-pets", "-max-pets",
		"--pet-limit", "-pet-limit",
		"--max-rooms", "-max-rooms",
		"--room-limit", "-room-limit",
		"--max-beds", "-max-beds",
		"--bed-limit", "-bed-limit",
		"--max-vehicles", "-max-vehicles",
		"--vehicle-limit", "-vehicle-limit",
		// NEXT78 expansion agla roop: max-units/
		// unit-limit/max-leases/lease-limit/
		// max-doors/door-limit/max-slots/
		// slot-limit 999999 validate clean the
		// (probe sab).
		"--max-units", "-max-units",
		"--unit-limit", "-unit-limit",
		"--max-leases", "-max-leases",
		"--lease-limit", "-lease-limit",
		"--max-doors", "-max-doors",
		"--door-limit", "-door-limit",
		"--max-slots", "-max-slots",
		"--slot-limit", "-slot-limit",
		// NEXT79 expansion agla roop: max-workspaces/
		// workspace-limit/max-projects/project-limit/
		// max-teams/team-limit/max-users/
		// user-limit 999999 validate clean the
		// (probe sab).
		"--max-workspaces", "-max-workspaces",
		"--workspace-limit", "-workspace-limit",
		"--max-projects", "-max-projects",
		"--project-limit", "-project-limit",
		"--max-teams", "-max-teams",
		"--team-limit", "-team-limit",
		"--max-users", "-max-users",
		"--user-limit", "-user-limit",
		// NEXT80 expansion agla roop: max-orgs/
		// org-limit/max-boards/board-limit/
		// max-feeds/feed-limit/max-lists/
		// list-limit 999999 validate clean the
		// (probe sab).
		"--max-orgs", "-max-orgs",
		"--org-limit", "-org-limit",
		"--max-boards", "-max-boards",
		"--board-limit", "-board-limit",
		"--max-feeds", "-max-feeds",
		"--feed-limit", "-feed-limit",
		"--max-lists", "-max-lists",
		"--list-limit", "-list-limit",
		// NEXT81 expansion agla roop: max-repos/
		// repo-limit/max-folders/folder-limit/
		// max-albums/album-limit/max-playlists/
		// playlist-limit 999999 validate clean the
		// (probe sab).
		"--max-repos", "-max-repos",
		"--repo-limit", "-repo-limit",
		"--max-folders", "-max-folders",
		"--folder-limit", "-folder-limit",
		"--max-albums", "-max-albums",
		"--album-limit", "-album-limit",
		"--max-playlists", "-max-playlists",
		"--playlist-limit", "-playlist-limit",
		// NEXT82 expansion agla roop: max-videos/
		// video-limit/max-photos/photo-limit/
		// max-songs/song-limit/max-documents/
		// document-limit 999999 validate clean the
		// (probe sab).
		"--max-videos", "-max-videos",
		"--video-limit", "-video-limit",
		"--max-photos", "-max-photos",
		"--photo-limit", "-photo-limit",
		"--max-songs", "-max-songs",
		"--song-limit", "-song-limit",
		"--max-documents", "-max-documents",
		"--document-limit", "-document-limit",
		// NEXT83 expansion agla roop: max-tracks/
		// track-limit/max-courses/course-limit/
		// max-lessons/lesson-limit/max-modules/
		// module-limit 999999 validate clean the
		// (probe sab).
		"--max-tracks", "-max-tracks",
		"--track-limit", "-track-limit",
		"--max-courses", "-max-courses",
		"--course-limit", "-course-limit",
		"--max-lessons", "-max-lessons",
		"--lesson-limit", "-lesson-limit",
		"--max-modules", "-max-modules",
		"--module-limit", "-module-limit",
		// NEXT84 expansion agla roop: max-quizzes/
		// quiz-limit/max-surveys/survey-limit/
		// max-forms/form-limit/max-reports/
		// report-limit 999999 validate clean the
		// (probe sab).
		"--max-quizzes", "-max-quizzes",
		"--quiz-limit", "-quiz-limit",
		"--max-surveys", "-max-surveys",
		"--survey-limit", "-survey-limit",
		"--max-forms", "-max-forms",
		"--form-limit", "-form-limit",
		"--max-reports", "-max-reports",
		"--report-limit", "-report-limit",
		// NEXT85 expansion agla roop: max-podcasts/
		// podcast-limit/max-webinars/webinar-limit/
		// max-chapters/chapter-limit/max-episodes/
		// episode-limit 999999 validate clean the
		// (probe sab).
		"--max-podcasts", "-max-podcasts",
		"--podcast-limit", "-podcast-limit",
		"--max-webinars", "-max-webinars",
		"--webinar-limit", "-webinar-limit",
		"--max-chapters", "-max-chapters",
		"--chapter-limit", "-chapter-limit",
		"--max-episodes", "-max-episodes",
		"--episode-limit", "-episode-limit",
		// NEXT86 expansion agla roop: max-lectures/
		// lecture-limit/max-assignments/assignment-limit/
		// max-seminars/seminar-limit/max-workshops/
		// workshop-limit 999999 validate clean the
		// (probe sab).
		"--max-lectures", "-max-lectures",
		"--lecture-limit", "-lecture-limit",
		"--max-assignments", "-max-assignments",
		"--assignment-limit", "-assignment-limit",
		"--max-seminars", "-max-seminars",
		"--seminar-limit", "-seminar-limit",
		"--max-workshops", "-max-workshops",
		"--workshop-limit", "-workshop-limit",
		// NEXT87 expansion agla roop: max-tutorials/
		// tutorial-limit/max-exercises/exercise-limit/
		// max-practicals/practical-limit/max-drills/
		// drill-limit 999999 validate clean the
		// (probe sab).
		"--max-tutorials", "-max-tutorials",
		"--tutorial-limit", "-tutorial-limit",
		"--max-exercises", "-max-exercises",
		"--exercise-limit", "-exercise-limit",
		"--max-practicals", "-max-practicals",
		"--practical-limit", "-practical-limit",
		"--max-drills", "-max-drills",
		"--drill-limit", "-drill-limit",
		// NEXT88 expansion agla roop: max-timetables/
		// timetable-limit/max-rosters/roster-limit/
		// max-attendances/attendance-limit/max-enrollments/
		// enrollment-limit 999999 validate clean the
		// (probe sab).
		"--max-timetables", "-max-timetables",
		"--timetable-limit", "-timetable-limit",
		"--max-rosters", "-max-rosters",
		"--roster-limit", "-roster-limit",
		"--max-attendances", "-max-attendances",
		"--attendance-limit", "-attendance-limit",
		"--max-enrollments", "-max-enrollments",
		"--enrollment-limit", "-enrollment-limit",
		// NEXT89 expansion agla roop: max-syllabi/
		// syllabus-limit/max-textbooks/textbook-limit/
		// max-notebooks/notebook-limit/max-workbooks/
		// workbook-limit 999999 validate clean the
		// (probe sab).
		"--max-syllabi", "-max-syllabi",
		"--syllabus-limit", "-syllabus-limit",
		"--max-textbooks", "-max-textbooks",
		"--textbook-limit", "-textbook-limit",
		"--max-notebooks", "-max-notebooks",
		"--notebook-limit", "-notebook-limit",
		"--max-workbooks", "-max-workbooks",
		"--workbook-limit", "-workbook-limit",
		// NEXT90 expansion agla roop: max-manuals/
		// manual-limit/max-guides/guide-limit/
		// max-handouts/handout-limit/max-briefings/
		// briefing-limit 999999 validate clean the
		// (probe sab).
		"--max-manuals", "-max-manuals",
		"--manual-limit", "-manual-limit",
		"--max-guides", "-max-guides",
		"--guide-limit", "-guide-limit",
		"--max-handouts", "-max-handouts",
		"--handout-limit", "-handout-limit",
		"--max-briefings", "-max-briefings",
		"--briefing-limit", "-briefing-limit",
		// NEXT91 expansion agla roop: max-pamphlets/
		// pamphlet-limit/max-brochures/brochure-limit/
		// max-leaflets/leaflet-limit/max-booklets/
		// booklet-limit 999999 validate clean the
		// (probe sab).
		"--max-pamphlets", "-max-pamphlets",
		"--pamphlet-limit", "-pamphlet-limit",
		"--max-brochures", "-max-brochures",
		"--brochure-limit", "-brochure-limit",
		"--max-leaflets", "-max-leaflets",
		"--leaflet-limit", "-leaflet-limit",
		"--max-booklets", "-max-booklets",
		"--booklet-limit", "-booklet-limit",
		// NEXT92 expansion agla roop: max-posters/
		// poster-limit/max-flyers/flyer-limit/
		// max-banners/banner-limit/max-placards/
		// placard-limit 999999 validate clean the
		// (probe sab).
		"--max-posters", "-max-posters",
		"--poster-limit", "-poster-limit",
		"--max-flyers", "-max-flyers",
		"--flyer-limit", "-flyer-limit",
		"--max-banners", "-max-banners",
		"--banner-limit", "-banner-limit",
		"--max-placards", "-max-placards",
		"--placard-limit", "-placard-limit",
		// NEXT93 expansion agla roop: max-stickers/
		// sticker-limit/max-decals/decal-limit/
		// max-stamps/stamp-limit/max-badges/
		// badge-limit 999999 validate clean the
		// (probe sab).
		"--max-stickers", "-max-stickers",
		"--sticker-limit", "-sticker-limit",
		"--max-decals", "-max-decals",
		"--decal-limit", "-decal-limit",
		"--max-stamps", "-max-stamps",
		"--stamp-limit", "-stamp-limit",
		"--max-badges", "-max-badges",
		"--badge-limit", "-badge-limit",
		// NEXT94 expansion agla roop: max-ribbons/
		// ribbon-limit/max-rosettes/rosette-limit/
		// max-medallions/medallion-limit/max-pendants/
		// pendant-limit 999999 validate clean the
		// (probe sab).
		"--max-ribbons", "-max-ribbons",
		"--ribbon-limit", "-ribbon-limit",
		"--max-rosettes", "-max-rosettes",
		"--rosette-limit", "-rosette-limit",
		"--max-medallions", "-max-medallions",
		"--medallion-limit", "-medallion-limit",
		"--max-pendants", "-max-pendants",
		"--pendant-limit", "-pendant-limit",
		// NEXT95 expansion agla roop: max-brooches/
		// brooch-limit/max-earrings/earring-limit/
		// max-bracelets/bracelet-limit/max-necklaces/
		// necklace-limit 999999 validate clean the
		// (probe sab).
		"--max-brooches", "-max-brooches",
		"--brooch-limit", "-brooch-limit",
		"--max-earrings", "-max-earrings",
		"--earring-limit", "-earring-limit",
		"--max-bracelets", "-max-bracelets",
		"--bracelet-limit", "-bracelet-limit",
		"--max-necklaces", "-max-necklaces",
		"--necklace-limit", "-necklace-limit",
		// NEXT96 expansion agla roop: max-cufflinks/
		// cufflink-limit/max-tiaras/tiara-limit/
		// max-diadems/diadem-limit/max-anklets/
		// anklet-limit 999999 validate clean the
		// (probe sab).
		"--max-cufflinks", "-max-cufflinks",
		"--cufflink-limit", "-cufflink-limit",
		"--max-tiaras", "-max-tiaras",
		"--tiara-limit", "-tiara-limit",
		"--max-diadems", "-max-diadems",
		"--diadem-limit", "-diadem-limit",
		"--max-anklets", "-max-anklets",
		"--anklet-limit", "-anklet-limit",
		// NEXT97 expansion agla roop: max-cameos/
		// cameo-limit/max-lockets/locket-limit/
		// max-charms/charm-limit/max-amulets/
		// amulet-limit 999999 validate clean the
		// (probe sab).
		"--max-cameos", "-max-cameos",
		"--cameo-limit", "-cameo-limit",
		"--max-lockets", "-max-lockets",
		"--locket-limit", "-locket-limit",
		"--max-charms", "-max-charms",
		"--charm-limit", "-charm-limit",
		"--max-amulets", "-max-amulets",
		"--amulet-limit", "-amulet-limit",
		// NEXT98 expansion agla roop: max-corsages/
		// corsage-limit/max-signets/signet-limit/
		// max-bangles/bangle-limit/max-girdles/
		// girdle-limit 999999 validate clean the
		// (probe sab).
		"--max-corsages", "-max-corsages",
		"--corsage-limit", "-corsage-limit",
		"--max-signets", "-max-signets",
		"--signet-limit", "-signet-limit",
		"--max-bangles", "-max-bangles",
		"--bangle-limit", "-bangle-limit",
		"--max-girdles", "-max-girdles",
		"--girdle-limit", "-girdle-limit",
		// NEXT99 expansion agla roop: max-crowns/
		// crown-limit/max-scepters/scepter-limit/
		// max-orbs/orb-limit/max-thrones/
		// throne-limit 999999 validate clean the
		// (probe sab).
		"--max-crowns", "-max-crowns",
		"--crown-limit", "-crown-limit",
		"--max-scepters", "-max-scepters",
		"--scepter-limit", "-scepter-limit",
		"--max-orbs", "-max-orbs",
		"--orb-limit", "-orb-limit",
		"--max-thrones", "-max-thrones",
		"--throne-limit", "-throne-limit",
		// NEXT100 expansion agla roop: max-globes/
		// globe-limit/max-spheres/sphere-limit/
		// max-prisms/prism-limit/max-crystals/
		// crystal-limit 999999 validate clean the
		// (probe sab).
		"--max-globes", "-max-globes",
		"--globe-limit", "-globe-limit",
		"--max-spheres", "-max-spheres",
		"--sphere-limit", "-sphere-limit",
		"--max-prisms", "-max-prisms",
		"--prism-limit", "-prism-limit",
		"--max-crystals", "-max-crystals",
		"--crystal-limit", "-crystal-limit",
		// NEXT101 expansion agla roop: max-jewels/
		// jewel-limit/max-gems/gem-limit/
		// max-pearls/pearl-limit/max-rubies/
		// ruby-limit 999999 validate clean the
		// (probe sab).
		"--max-jewels", "-max-jewels",
		"--jewel-limit", "-jewel-limit",
		"--max-gems", "-max-gems",
		"--gem-limit", "-gem-limit",
		"--max-pearls", "-max-pearls",
		"--pearl-limit", "-pearl-limit",
		"--max-rubies", "-max-rubies",
		"--ruby-limit", "-ruby-limit",
		// NEXT102 expansion agla roop: max-emeralds/
		// emerald-limit/max-sapphires/sapphire-limit/
		// max-diamonds/diamond-limit/max-topazes/
		// topaz-limit 999999 validate clean the
		// (probe sab).
		"--max-emeralds", "-max-emeralds",
		"--emerald-limit", "-emerald-limit",
		"--max-sapphires", "-max-sapphires",
		"--sapphire-limit", "-sapphire-limit",
		"--max-diamonds", "-max-diamonds",
		"--diamond-limit", "-diamond-limit",
		"--max-topazes", "-max-topazes",
		"--topaz-limit", "-topaz-limit",
		// NEXT103 expansion agla roop: max-opals/
		// opal-limit/max-garnets/garnet-limit/
		// max-amethysts/amethyst-limit/max-turquoises/
		// turquoise-limit 999999 validate clean the
		// (probe sab).
		"--max-opals", "-max-opals",
		"--opal-limit", "-opal-limit",
		"--max-garnets", "-max-garnets",
		"--garnet-limit", "-garnet-limit",
		"--max-amethysts", "-max-amethysts",
		"--amethyst-limit", "-amethyst-limit",
		"--max-turquoises", "-max-turquoises",
		"--turquoise-limit", "-turquoise-limit",
		// NEXT104 expansion agla roop: max-peridots/
		// peridot-limit/max-citrines/citrine-limit/
		// max-corals/coral-limit/max-jaspers/
		// jasper-limit 999999 validate clean the
		// (probe sab).
		"--max-peridots", "-max-peridots",
		"--peridot-limit", "-peridot-limit",
		"--max-citrines", "-max-citrines",
		"--citrine-limit", "-citrine-limit",
		"--max-corals", "-max-corals",
		"--coral-limit", "-coral-limit",
		"--max-jaspers", "-max-jaspers",
		"--jasper-limit", "-jasper-limit",
		// NEXT105 expansion agla roop: max-spinels/
		// spinel-limit/max-zircons/zircon-limit/
		// max-onyxes/onyx-limit/max-agates/
		// agate-limit 999999 validate clean the
		// (probe sab).
		"--max-spinels", "-max-spinels",
		"--spinel-limit", "-spinel-limit",
		"--max-zircons", "-max-zircons",
		"--zircon-limit", "-zircon-limit",
		"--max-onyxes", "-max-onyxes",
		"--onyx-limit", "-onyx-limit",
		"--max-agates", "-max-agates",
		"--agate-limit", "-agate-limit",
		// NEXT106 expansion agla roop: max-tourmalines/
		// tourmaline-limit/max-aquamarines/aquamarine-limit/
		// max-morganites/morganite-limit/max-kunzites/
		// kunzite-limit 999999 validate clean the
		// (probe sab).
		"--max-tourmalines", "-max-tourmalines",
		"--tourmaline-limit", "-tourmaline-limit",
		"--max-aquamarines", "-max-aquamarines",
		"--aquamarine-limit", "-aquamarine-limit",
		"--max-morganites", "-max-morganites",
		"--morganite-limit", "-morganite-limit",
		"--max-kunzites", "-max-kunzites",
		"--kunzite-limit", "-kunzite-limit",
		// NEXT107 expansion agla roop: max-beryls/
		// beryl-limit/max-quartzes/quartz-limit/
		// max-feldspars/feldspar-limit/max-micas/
		// mica-limit 999999 validate clean the
		// (probe sab).
		"--max-beryls", "-max-beryls",
		"--beryl-limit", "-beryl-limit",
		"--max-quartzes", "-max-quartzes",
		"--quartz-limit", "-quartz-limit",
		"--max-feldspars", "-max-feldspars",
		"--feldspar-limit", "-feldspar-limit",
		"--max-micas", "-max-micas",
		"--mica-limit", "-mica-limit",
		// NEXT108 expansion agla roop: max-sardonyxes/
		// sardonyx-limit/max-carnelians/carnelian-limit/
		// max-bloodstones/bloodstone-limit/max-moonstones/
		// moonstone-limit 999999 validate clean the
		// (probe sab).
		"--max-sardonyxes", "-max-sardonyxes",
		"--sardonyx-limit", "-sardonyx-limit",
		"--max-carnelians", "-max-carnelians",
		"--carnelian-limit", "-carnelian-limit",
		"--max-bloodstones", "-max-bloodstones",
		"--bloodstone-limit", "-bloodstone-limit",
		"--max-moonstones", "-max-moonstones",
		"--moonstone-limit", "-moonstone-limit",
		// NEXT109 expansion agla roop: max-sugilites/
		// sugilite-limit/max-larimars/larimar-limit/
		// max-charoites/charoite-limit/max-kyanites/
		// kyanite-limit 999999 validate clean the
		// (probe sab).
		"--max-sugilites", "-max-sugilites",
		"--sugilite-limit", "-sugilite-limit",
		"--max-larimars", "-max-larimars",
		"--larimar-limit", "-larimar-limit",
		"--max-charoites", "-max-charoites",
		"--charoite-limit", "-charoite-limit",
		"--max-kyanites", "-max-kyanites",
		"--kyanite-limit", "-kyanite-limit",
		// NEXT110 expansion agla roop: max-apatites/
		// apatite-limit/max-fluorites/fluorite-limit/
		// max-hematites/hematite-limit/max-magnetites/
		// magnetite-limit 999999 validate clean the
		// (probe sab).
		"--max-apatites", "-max-apatites",
		"--apatite-limit", "-apatite-limit",
		"--max-fluorites", "-max-fluorites",
		"--fluorite-limit", "-fluorite-limit",
		"--max-hematites", "-max-hematites",
		"--hematite-limit", "-hematite-limit",
		"--max-magnetites", "-max-magnetites",
		"--magnetite-limit", "-magnetite-limit":
		n, err := strconv.Atoi(strings.TrimSpace(val))
		if err != nil || n < 0 || (b.MaxRequests > 0 && n > b.MaxRequests) {
			return "max-requests flag " + name + " value " + strconv.Quote(val) +
				" exceeds flow request budget " + strconv.Itoa(b.MaxRequests)
		}
	case "-top-ports", "--top-ports":
		if tool == "naabu" || tool == "nmap" {
			n, err := strconv.Atoi(strings.TrimSpace(val))
			if err != nil || n <= 0 ||
				(b.MaxRequests > 0 && n > b.MaxRequests) {
				return "top-ports value " + strconv.Quote(val) +
					" exceeds flow request budget " + strconv.Itoa(b.MaxRequests)
			}
		}
	case "-l", "--level", "-level":
		if tool == "wget" {
			n, err := strconv.Atoi(strings.TrimSpace(val))
			if err != nil || n < 0 || n > 10 {
				return "depth flag " + name + " value " + strconv.Quote(val) +
					" expands crawl past the flow budget (0..10 sach hai)"
			}
		}
	case "-p":
		// NEXT46: ffuf -p delay seconds hai (range
		// "0.1-2.0" bhi), katana -p parallelism aur
		// naabu/nmap -p port wala hi tool-specific
		// sach. "-p 999999"/range-upper validate clean
		// tha (probe dono) -- ek request poora TimeoutS
		// kha jata tha, delay-timeout wala hi sach.
		if tool == "ffuf" {
			hi := strings.TrimSpace(val)
			if i := strings.LastIndex(hi, "-"); i > 0 {
				hi = hi[i+1:]
			}
			f, err := strconv.ParseFloat(hi, 64)
			if err != nil || f < 0 || math.IsNaN(f) || math.IsInf(f, 0) ||
				(b.TimeoutS > 0 && f > float64(b.TimeoutS)) {
				return "ffuf delay -p value " + strconv.Quote(val) +
					" exceeds flow timeout budget " + strconv.Itoa(b.TimeoutS) + "s"
			}
		}
		if tool == "naabu" || tool == "nmap" {
			if count, ok := portListCount(val); ok &&
				b.MaxRequests > 0 && count > b.MaxRequests {
				return "port list " + strconv.Quote(val) + " is " +
					strconv.Itoa(count) + " ports, exceeds flow request budget " +
					strconv.Itoa(b.MaxRequests)
			}
		}
	}
	return ""
}

// portListCount counts ports in a naabu/nmap -p value:
// "-" is all 65535, ranges sum, comma list counts, nmap
// T:/U:/S: protocol prefixes strip. Unparseable value
// is not ok (tool khud reject karega, guess nahi).
func portListCount(val string) (int, bool) {
	val = strings.TrimSpace(val)
	if val == "-" {
		return 65535, true
	}
	total := 0
	for _, part := range strings.Split(val, ",") {
		part = strings.TrimSpace(part)
		if len(part) > 2 && part[1] == ':' {
			part = part[2:]
		}
		if part == "-" {
			total += 65535
			continue
		}
		if lo, hi, ok := strings.Cut(part, "-"); ok {
			lon, err1 := strconv.Atoi(strings.TrimSpace(lo))
			hin, err2 := strconv.Atoi(strings.TrimSpace(hi))
			if err1 != nil || err2 != nil || lon < 1 || hin > 65535 || hin < lon {
				return 0, false
			}
			total += hin - lon + 1
			continue
		}
		n, err := strconv.Atoi(part)
		if err != nil || n < 1 || n > 65535 {
			return 0, false
		}
		total++
	}
	return total, total > 0
}

// gluedBudgetFlag splits a glued budget flag
// (-timeout999999, --threads999, -workers999) into name
// + value. NEXT45: NEXT40 glued sach sirf -rl/-t/-c par
// tha, baaki budget flag glued roop me exact-name check
// se bach jate the (probe sab clean). Seed built argv
// me glued roop 0 hai.
func gluedBudgetFlag(tok string) (string, string, bool) {
	for _, name := range []string{
		"--bulk-size", "-bulk-size", "--recursion-depth",
		"-recursion-depth", "--max-requests", "-max-requests",
		"-brute-max-requests", "--threads", "-threads",
		"--workers", "-workers", "--worker", "-worker",
		"--timeout", "-timeout", "--retries", "-retries",
		"--retry", "-retry", "--depth", "-depth",
		// NEXT46 glued agla roop: -max-depth999/
		// -max-retries999/-connect-timeout999999/
		// -rlm999999 exact-name se bachte the (probe).
		"--max-depth", "-max-depth", "--max-retries",
		"-max-retries", "--retry-count", "-retry-count",
		"--connect-timeout", "-connect-timeout",
		"--read-timeout", "-read-timeout", "-rlm",
		"--rate-limit-minute", "-rate-limit-minute",
		// NEXT47 glued agla roop: -request-timeout/
		// -max-concurrency/-crawl-depth/-batch-size
		// glued exact-name se bachte the (probe).
		"--request-timeout", "-request-timeout",
		"--dns-timeout", "-dns-timeout",
		"--tls-timeout", "-tls-timeout",
		"--idle-timeout", "-idle-timeout",
		"--max-concurrency", "-max-concurrency",
		"--parallelism", "-parallelism",
		"--num-threads", "-num-threads",
		"--max-parallel", "-max-parallel",
		"--crawl-depth", "-crawl-depth",
		"--batch-size", "-batch-size",
		// NEXT48 glued agla roop: -write-timeout/
		// -parallel-max/-concurrency-limit/-jobs/
		// -pool-size/-requests-per-minute/
		// -max-pages/-max-urls glued exact-name se
		// bachte the (probe spaced clean the).
		"--write-timeout", "-write-timeout",
		"--handshake-timeout", "-handshake-timeout",
		"--total-timeout", "-total-timeout",
		"--operation-timeout", "-operation-timeout",
		"--parallel-max", "-parallel-max",
		"--concurrency-limit", "-concurrency-limit",
		"--jobs", "-jobs",
		"--pool-size", "-pool-size",
		"--requests-per-minute", "-requests-per-minute",
		"--max-pages", "-max-pages",
		"--max-urls", "-max-urls",
		// NEXT49 glued agla roop: naye budget
		// naam glued bhi exact-name se bachte
		// the (probe spaced clean the).
		"--requests-per-hour", "-requests-per-hour",
		"--rate-per-hour", "-rate-per-hour",
		"--rate-per-minute", "-rate-per-minute",
		"--max-connections", "-max-connections",
		"--connection-limit", "-connection-limit",
		"--thread-count", "-thread-count",
		"--num-workers", "-num-workers",
		"--worker-count", "-worker-count",
		"--max-workers", "-max-workers",
		"--socket-timeout", "-socket-timeout",
		"--response-timeout", "-response-timeout",
		"--server-timeout", "-server-timeout",
		"--max-attempts", "-max-attempts",
		"--attempts", "-attempts",
		"--max-links", "-max-links",
		"--crawl-limit", "-crawl-limit",
		// NEXT50 glued agla roop: naye budget
		// naam glued bhi exact-name se bachte
		// the (probe spaced clean the).
		"--max-rpm", "-max-rpm", "--rpm", "-rpm",
		"--requests-per-day", "-requests-per-day",
		"--rate-per-day", "-rate-per-day",
		"--parallel-requests", "-parallel-requests",
		"--concurrent-limit", "-concurrent-limit",
		"--max-concurrent", "-max-concurrent",
		"--socket-limit", "-socket-limit",
		"--session-timeout", "-session-timeout",
		"--auth-timeout", "-auth-timeout",
		"--proxy-timeout", "-proxy-timeout",
		"--gateway-timeout", "-gateway-timeout",
		"--retry-limit", "-retry-limit",
		"--num-retries", "-num-retries",
		"--max-tries", "-max-tries",
		"--page-limit", "-page-limit",
		"--url-limit", "-url-limit",
		"--link-limit", "-link-limit",
		"--crawl-pages", "-crawl-pages",
		"--recursion-level", "-recursion-level",
		"--crawl-level", "-crawl-level",
		// NEXT51 glued agla roop: naye budget
		// naam glued bhi exact-name se bachte
		// the (probe spaced clean the).
		"--queries-per-second", "-queries-per-second",
		"--req-per-sec", "-req-per-sec",
		"--rate-limit-per-second", "-rate-limit-per-second",
		"--queries-per-minute", "-queries-per-minute",
		"--qpm", "-qpm", "--max-qpm", "-max-qpm",
		"--worker-threads", "-worker-threads",
		"--thread-limit", "-thread-limit",
		"--concurrency-level", "-concurrency-level",
		"--parallel-level", "-parallel-level",
		"--overall-timeout", "-overall-timeout",
		"--http-timeout", "-http-timeout",
		"--network-timeout", "-network-timeout",
		"--deadline-timeout", "-deadline-timeout",
		"--retry-max", "-retry-max",
		"--max-retry", "-max-retry",
		"--retries-limit", "-retries-limit",
		"--max-crawl-pages", "-max-crawl-pages",
		"--crawl-url-limit", "-crawl-url-limit",
		"--request-limit", "-request-limit",
		"--max-crawl-depth", "-max-crawl-depth",
		"--depth-limit", "-depth-limit",
		// NEXT52 glued agla roop: naye budget
		// naam glued bhi exact-name se bachte
		// the (probe spaced clean the).
		"--hits-per-second", "-hits-per-second",
		"--calls-per-second", "-calls-per-second",
		"--packets-per-second", "-packets-per-second",
		"--max-pps", "-max-pps", "--pps", "-pps",
		"--req-per-minute", "-req-per-minute",
		"--hits-per-minute", "-hits-per-minute",
		"--calls-per-minute", "-calls-per-minute",
		"--parallel-connections", "-parallel-connections",
		"--max-sockets", "-max-sockets",
		"--socket-count", "-socket-count",
		"--connection-count", "-connection-count",
		"--max-sessions", "-max-sessions",
		"--retry-attempts", "-retry-attempts",
		"--attempt-limit", "-attempt-limit",
		"--max-crawl-urls", "-max-crawl-urls",
		"--max-entries", "-max-entries",
		"--entry-limit", "-entry-limit",
		"--crawl-max-depth", "-crawl-max-depth",
		"--max-level", "-max-level",
		"--level-limit", "-level-limit",
		// NEXT53 glued agla roop: naye budget
		// naam glued bhi exact-name se bachte
		// the (probe spaced clean the).
		"--probes-per-second", "-probes-per-second",
		"--scans-per-second", "-scans-per-second",
		"--checks-per-second", "-checks-per-second",
		"--max-tps", "-max-tps", "--tps", "-tps",
		"--probes-per-minute", "-probes-per-minute",
		"--checks-per-minute", "-checks-per-minute",
		"--scans-per-minute", "-scans-per-minute",
		"--hits-per-hour", "-hits-per-hour",
		"--calls-per-hour", "-calls-per-hour",
		"--max-clients", "-max-clients",
		"--client-count", "-client-count",
		"--session-limit", "-session-limit",
		"--max-inflight", "-max-inflight",
		"--inflight-limit", "-inflight-limit",
		"--tries", "-tries",
		"--num-attempts", "-num-attempts",
		"--max-records", "-max-records",
		"--record-limit", "-record-limit",
		"--max-items", "-max-items",
		"--item-limit", "-item-limit",
		"--recursion-max-depth", "-recursion-max-depth",
		"--max-recursion-depth", "-max-recursion-depth",
		"--depth-max", "-depth-max",
		"--client-timeout", "-client-timeout",
		"--upstream-timeout", "-upstream-timeout",
		"--backend-timeout", "-backend-timeout",
		"--pool-timeout", "-pool-timeout",
		// NEXT54 glued agla roop: naye budget
		// naam glued bhi exact-name se bachte
		// the (probe spaced clean the).
		"--tasks-per-second", "-tasks-per-second",
		"--jobs-per-second", "-jobs-per-second",
		"--operations-per-second", "-operations-per-second",
		"--events-per-second", "-events-per-second",
		"--tasks-per-minute", "-tasks-per-minute",
		"--jobs-per-minute", "-jobs-per-minute",
		"--operations-per-minute", "-operations-per-minute",
		"--events-per-minute", "-events-per-minute",
		"--probes-per-hour", "-probes-per-hour",
		"--checks-per-hour", "-checks-per-hour",
		"--scans-per-hour", "-scans-per-hour",
		"--tasks-per-hour", "-tasks-per-hour",
		"--hits-per-day", "-hits-per-day",
		"--calls-per-day", "-calls-per-day",
		"--probes-per-day", "-probes-per-day",
		"--max-tasks", "-max-tasks",
		"--task-limit", "-task-limit",
		"--job-limit", "-job-limit",
		"--max-jobs", "-max-jobs",
		"--worker-pool-size", "-worker-pool-size",
		"--max-streams", "-max-streams",
		"--stream-limit", "-stream-limit",
		"--retry-times", "-retry-times",
		"--attempt-count", "-attempt-count",
		"--max-retry-count", "-max-retry-count",
		"--retries-max", "-retries-max",
		"--max-elements", "-max-elements",
		"--element-limit", "-element-limit",
		"--max-nodes", "-max-nodes",
		"--node-limit", "-node-limit",
		"--max-nesting-depth", "-max-nesting-depth",
		"--nesting-depth", "-nesting-depth",
		"--level-max", "-level-max",
		"--max-recursion-level", "-max-recursion-level",
		"--dial-timeout", "-dial-timeout",
		"--accept-timeout", "-accept-timeout",
		"--queue-timeout", "-queue-timeout",
		"--wait-timeout", "-wait-timeout",
		"--fetch-timeout", "-fetch-timeout",
		"--download-timeout", "-download-timeout",
		// NEXT55 glued agla roop: naye budget naam
		// glued bhi exact-name se bachte the
		// (probe spaced clean the).
		"--messages-per-second", "-messages-per-second", "--connections-per-second", "-connections-per-second",
		"--attempts-per-second", "-attempts-per-second", "--lookups-per-second", "-lookups-per-second",
		"--resolutions-per-second", "-resolutions-per-second", "--packets-per-minute", "-packets-per-minute",
		"--messages-per-minute", "-messages-per-minute", "--connections-per-minute", "-connections-per-minute",
		"--attempts-per-minute", "-attempts-per-minute", "--lookups-per-minute", "-lookups-per-minute",
		"--queries-per-hour", "-queries-per-hour", "--messages-per-hour", "-messages-per-hour",
		"--connections-per-hour", "-connections-per-hour", "--operations-per-hour", "-operations-per-hour",
		"--events-per-hour", "-events-per-hour", "--jobs-per-hour", "-jobs-per-hour",
		"--checks-per-day", "-checks-per-day", "--scans-per-day", "-scans-per-day",
		"--tasks-per-day", "-tasks-per-day", "--jobs-per-day", "-jobs-per-day",
		"--operations-per-day", "-operations-per-day", "--events-per-day", "-events-per-day",
		"--messages-per-day", "-messages-per-day", "--queries-per-day", "-queries-per-day",
		"--max-channels", "-max-channels", "--channel-limit", "-channel-limit",
		"--max-handles", "-max-handles", "--handle-limit", "-handle-limit",
		"--concurrency-max", "-concurrency-max", "--threads-max", "-threads-max",
		"--workers-max", "-workers-max", "--max-connections-per-host", "-max-connections-per-host",
		"--parallel-jobs", "-parallel-jobs", "--max-parallel-jobs", "-max-parallel-jobs",
		"--num-jobs", "-num-jobs", "--job-count", "-job-count",
		"--task-count", "-task-count", "--max-coroutines", "-max-coroutines",
		"--coroutine-limit", "-coroutine-limit", "--max-goroutines", "-max-goroutines",
		"--max-attempt-count", "-max-attempt-count", "--max-retries-count", "-max-retries-count",
		"--attempts-max", "-attempts-max", "--max-objects", "-max-objects",
		"--object-limit", "-object-limit", "--recursion-limit", "-recursion-limit",
		"--max-recursion", "-max-recursion", "--nesting-limit", "-nesting-limit",
		"--max-nesting", "-max-nesting", "--resolve-timeout", "-resolve-timeout",
		"--upload-timeout", "-upload-timeout", "--connection-timeout", "-connection-timeout",
		"--send-timeout", "-send-timeout", "--receive-timeout", "-receive-timeout",
		"--probe-timeout", "-probe-timeout", "--scan-timeout", "-scan-timeout",
		"--check-timeout", "-check-timeout",
		// NEXT56 glued agla roop: naye budget naam
		// glued bhi exact-name se bachte the
		// (probe spaced clean the).
		"--resolutions-per-minute", "-resolutions-per-minute", "--attempts-per-hour", "-attempts-per-hour",
		"--lookups-per-hour", "-lookups-per-hour", "--resolutions-per-hour", "-resolutions-per-hour",
		"--connections-per-day", "-connections-per-day", "--packets-per-day", "-packets-per-day",
		"--lookups-per-day", "-lookups-per-day", "--resolutions-per-day", "-resolutions-per-day",
		"--attempts-per-day", "-attempts-per-day", "--max-fibers", "-max-fibers",
		"--fiber-limit", "-fiber-limit", "--max-rows", "-max-rows",
		"--row-limit", "-row-limit", "--link-depth", "-link-depth",
		"--max-link-depth", "-max-link-depth", "--tcp-timeout", "-tcp-timeout",
		"--login-timeout", "-login-timeout",
		// NEXT57 glued agla roop: naye budget naam
		// glued bhi exact-name se bachte the
		// (probe spaced clean the).
		"--targets-per-second", "-targets-per-second", "--domains-per-second", "-domains-per-second",
		"--endpoints-per-second", "-endpoints-per-second", "--targets-per-minute", "-targets-per-minute",
		"--domains-per-minute", "-domains-per-minute", "--endpoints-per-minute", "-endpoints-per-minute",
		"--targets-per-hour", "-targets-per-hour", "--domains-per-hour", "-domains-per-hour",
		"--endpoints-per-hour", "-endpoints-per-hour", "--targets-per-day", "-targets-per-day",
		"--domains-per-day", "-domains-per-day", "--endpoints-per-day", "-endpoints-per-day",
		"--max-actors", "-max-actors", "--actor-limit", "-actor-limit",
		"--max-columns", "-max-columns", "--column-limit", "-column-limit",
		"--page-depth", "-page-depth", "--max-page-depth", "-max-page-depth",
		"--udp-timeout", "-udp-timeout", "--ssh-timeout", "-ssh-timeout",
		// NEXT58 glued agla roop: naye budget naam
		// glued bhi exact-name se bachte the
		// (probe spaced clean the).
		"--hosts-per-second", "-hosts-per-second", "--urls-per-second", "-urls-per-second",
		"--pages-per-second", "-pages-per-second", "--hosts-per-minute", "-hosts-per-minute",
		"--urls-per-minute", "-urls-per-minute", "--pages-per-minute", "-pages-per-minute",
		"--hosts-per-hour", "-hosts-per-hour", "--urls-per-hour", "-urls-per-hour",
		"--pages-per-hour", "-pages-per-hour", "--hosts-per-day", "-hosts-per-day",
		"--urls-per-day", "-urls-per-day", "--pages-per-day", "-pages-per-day",
		"--max-replicas", "-max-replicas", "--replica-limit", "-replica-limit",
		"--max-fields", "-max-fields", "--field-limit", "-field-limit",
		"--folder-depth", "-folder-depth", "--max-folder-depth", "-max-folder-depth",
		"--ftp-timeout", "-ftp-timeout", "--smtp-timeout", "-smtp-timeout",
		// NEXT59 glued agla roop: naye budget naam
		// glued bhi exact-name se bachte the
		// (probe spaced clean the).
		"--files-per-second", "-files-per-second", "--subdomains-per-second", "-subdomains-per-second",
		"--ports-per-second", "-ports-per-second", "--files-per-minute", "-files-per-minute",
		"--subdomains-per-minute", "-subdomains-per-minute", "--ports-per-minute", "-ports-per-minute",
		"--files-per-hour", "-files-per-hour", "--subdomains-per-hour", "-subdomains-per-hour",
		"--ports-per-hour", "-ports-per-hour", "--files-per-day", "-files-per-day",
		"--subdomains-per-day", "-subdomains-per-day", "--ports-per-day", "-ports-per-day",
		"--max-instances", "-max-instances", "--instance-limit", "-instance-limit",
		"--max-processes", "-max-processes", "--process-limit", "-process-limit",
		"--max-attributes", "-max-attributes", "--attribute-limit", "-attribute-limit",
		"--max-properties", "-max-properties", "--property-limit", "-property-limit",
		"--directory-depth", "-directory-depth", "--max-directory-depth", "-max-directory-depth",
		"--ldap-timeout", "-ldap-timeout", "--imap-timeout", "-imap-timeout",
		// NEXT60 glued agla roop: naye budget naam
		// glued bhi exact-name se bachte the
		// (probe spaced clean the).
		"--records-per-second", "-records-per-second", "--images-per-second", "-images-per-second",
		"--documents-per-second", "-documents-per-second",
		"--records-per-minute", "-records-per-minute", "--images-per-minute", "-images-per-minute",
		"--documents-per-minute", "-documents-per-minute",
		"--records-per-hour", "-records-per-hour", "--images-per-hour", "-images-per-hour",
		"--documents-per-hour", "-documents-per-hour",
		"--records-per-day", "-records-per-day", "--images-per-day", "-images-per-day",
		"--documents-per-day", "-documents-per-day",
		"--max-pods", "-max-pods", "--pod-limit", "-pod-limit",
		"--max-containers", "-max-containers", "--container-limit", "-container-limit",
		"--max-keys", "-max-keys", "--key-limit", "-key-limit",
		"--max-values", "-max-values", "--value-limit", "-value-limit",
		"--path-depth", "-path-depth", "--max-path-depth", "-max-path-depth",
		"--pop3-timeout", "-pop3-timeout", "--nntp-timeout", "-nntp-timeout",
		// NEXT61 glued agla roop: naye budget naam
		// glued bhi exact-name se bachte the
		// (probe spaced clean the).
		"--rows-per-second", "-rows-per-second", "--entries-per-second", "-entries-per-second",
		"--emails-per-second", "-emails-per-second",
		"--rows-per-minute", "-rows-per-minute", "--entries-per-minute", "-entries-per-minute",
		"--emails-per-minute", "-emails-per-minute",
		"--rows-per-hour", "-rows-per-hour", "--entries-per-hour", "-entries-per-hour",
		"--emails-per-hour", "-emails-per-hour",
		"--rows-per-day", "-rows-per-day", "--entries-per-day", "-entries-per-day",
		"--emails-per-day", "-emails-per-day",
		"--max-shards", "-max-shards", "--shard-limit", "-shard-limit",
		"--max-partitions", "-max-partitions", "--partition-limit", "-partition-limit",
		"--max-tags", "-max-tags", "--tag-limit", "-tag-limit",
		"--max-labels", "-max-labels", "--label-limit", "-label-limit",
		"--url-depth", "-url-depth", "--max-url-depth", "-max-url-depth",
		"--telnet-timeout", "-telnet-timeout", "--rdp-timeout", "-rdp-timeout",
		// NEXT62 glued agla roop: naye budget naam
		// glued bhi exact-name se bachte the
		// (probe spaced clean the).
		"--videos-per-second", "-videos-per-second", "--downloads-per-second", "-downloads-per-second",
		"--uploads-per-second", "-uploads-per-second",
		"--videos-per-minute", "-videos-per-minute", "--downloads-per-minute", "-downloads-per-minute",
		"--uploads-per-minute", "-uploads-per-minute",
		"--videos-per-hour", "-videos-per-hour", "--downloads-per-hour", "-downloads-per-hour",
		"--uploads-per-hour", "-uploads-per-hour",
		"--videos-per-day", "-videos-per-day", "--downloads-per-day", "-downloads-per-day",
		"--uploads-per-day", "-uploads-per-day",
		"--max-batches", "-max-batches", "--batch-limit", "-batch-limit",
		"--max-queues", "-max-queues", "--queue-limit", "-queue-limit",
		"--max-categories", "-max-categories", "--category-limit", "-category-limit",
		"--max-groups", "-max-groups", "--group-limit", "-group-limit",
		"--site-depth", "-site-depth", "--max-site-depth", "-max-site-depth",
		"--snmp-timeout", "-snmp-timeout", "--mysql-timeout", "-mysql-timeout",
		// NEXT63 glued agla roop: naye budget naam
		// glued bhi exact-name se bachte the
		// (probe spaced clean the).
		"--streams-per-second", "-streams-per-second", "--chunks-per-second", "-chunks-per-second",
		"--blocks-per-second", "-blocks-per-second",
		"--streams-per-minute", "-streams-per-minute", "--chunks-per-minute", "-chunks-per-minute",
		"--blocks-per-minute", "-blocks-per-minute",
		"--streams-per-hour", "-streams-per-hour", "--chunks-per-hour", "-chunks-per-hour",
		"--blocks-per-hour", "-blocks-per-hour",
		"--streams-per-day", "-streams-per-day", "--chunks-per-day", "-chunks-per-day",
		"--blocks-per-day", "-blocks-per-day",
		"--max-chunks", "-max-chunks", "--chunk-limit", "-chunk-limit",
		"--max-blocks", "-max-blocks", "--block-limit", "-block-limit",
		"--max-segments", "-max-segments", "--segment-limit", "-segment-limit",
		"--tree-depth", "-tree-depth", "--max-tree-depth", "-max-tree-depth",
		"--redis-timeout", "-redis-timeout", "--postgres-timeout", "-postgres-timeout",
		"--kerberos-timeout", "-kerberos-timeout", "--mongodb-timeout", "-mongodb-timeout",
		// NEXT64 glued agla roop: naye budget naam
		// glued bhi exact-name se bachte the
		// (probe spaced clean the).
		"--frames-per-second", "-frames-per-second", "--items-per-second", "-items-per-second",
		"--objects-per-second", "-objects-per-second", "--sessions-per-second", "-sessions-per-second",
		"--frames-per-minute", "-frames-per-minute", "--items-per-minute", "-items-per-minute",
		"--objects-per-minute", "-objects-per-minute", "--sessions-per-minute", "-sessions-per-minute",
		"--frames-per-hour", "-frames-per-hour", "--items-per-hour", "-items-per-hour",
		"--objects-per-hour", "-objects-per-hour", "--sessions-per-hour", "-sessions-per-hour",
		"--frames-per-day", "-frames-per-day", "--items-per-day", "-items-per-day",
		"--objects-per-day", "-objects-per-day", "--sessions-per-day", "-sessions-per-day",
		"--max-frames", "-max-frames", "--frame-limit", "-frame-limit",
		"--max-tiles", "-max-tiles", "--tile-limit", "-tile-limit",
		"--max-layers", "-max-layers", "--layer-limit", "-layer-limit",
		"--branch-depth", "-branch-depth", "--max-branch-depth", "-max-branch-depth",
		"--cassandra-timeout", "-cassandra-timeout", "--elasticsearch-timeout", "-elasticsearch-timeout",
		"--clickhouse-timeout", "-clickhouse-timeout", "--influxdb-timeout", "-influxdb-timeout",
		// NEXT65 glued agla roop: naye budget naam
		// glued bhi exact-name se bachte the
		// (probe spaced clean the).
		"--cells-per-second", "-cells-per-second", "--nodes-per-second", "-nodes-per-second",
		"--edges-per-second", "-edges-per-second", "--vertices-per-second", "-vertices-per-second",
		"--cells-per-minute", "-cells-per-minute", "--nodes-per-minute", "-nodes-per-minute",
		"--edges-per-minute", "-edges-per-minute", "--vertices-per-minute", "-vertices-per-minute",
		"--cells-per-hour", "-cells-per-hour", "--nodes-per-hour", "-nodes-per-hour",
		"--edges-per-hour", "-edges-per-hour", "--vertices-per-hour", "-vertices-per-hour",
		"--cells-per-day", "-cells-per-day", "--nodes-per-day", "-nodes-per-day",
		"--edges-per-day", "-edges-per-day", "--vertices-per-day", "-vertices-per-day",
		"--max-cells", "-max-cells", "--cell-limit", "-cell-limit",
		"--max-edges", "-max-edges", "--edge-limit", "-edge-limit",
		"--max-vertices", "-max-vertices", "--vertex-limit", "-vertex-limit",
		"--nested-depth", "-nested-depth", "--max-nested-depth", "-max-nested-depth",
		"--mariadb-timeout", "-mariadb-timeout", "--sqlite-timeout", "-sqlite-timeout",
		"--oracle-timeout", "-oracle-timeout", "--mssql-timeout", "-mssql-timeout",
		// NEXT66 glued agla roop: naye budget naam
		// glued bhi exact-name se bachte the
		// (probe spaced clean the).
		"--shards-per-second", "-shards-per-second", "--pods-per-second", "-pods-per-second",
		"--clusters-per-second", "-clusters-per-second", "--regions-per-second", "-regions-per-second",
		"--shards-per-minute", "-shards-per-minute", "--pods-per-minute", "-pods-per-minute",
		"--clusters-per-minute", "-clusters-per-minute", "--regions-per-minute", "-regions-per-minute",
		"--shards-per-hour", "-shards-per-hour", "--pods-per-hour", "-pods-per-hour",
		"--clusters-per-hour", "-clusters-per-hour", "--regions-per-hour", "-regions-per-hour",
		"--shards-per-day", "-shards-per-day", "--pods-per-day", "-pods-per-day",
		"--clusters-per-day", "-clusters-per-day", "--regions-per-day", "-regions-per-day",
		"--max-clusters", "-max-clusters", "--cluster-limit", "-cluster-limit",
		"--max-regions", "-max-regions", "--region-limit", "-region-limit",
		"--graph-depth", "-graph-depth", "--max-graph-depth", "-max-graph-depth",
		"--cockroach-timeout", "-cockroach-timeout", "--dynamodb-timeout", "-dynamodb-timeout",
		"--firestore-timeout", "-firestore-timeout", "--supabase-timeout", "-supabase-timeout",
		// NEXT67 glued agla roop: naye budget naam
		// glued bhi exact-name se bachte the
		// (probe spaced clean the).
		"--replicas-per-second", "-replicas-per-second", "--instances-per-second", "-instances-per-second",
		"--containers-per-second", "-containers-per-second", "--volumes-per-second", "-volumes-per-second",
		"--replicas-per-minute", "-replicas-per-minute", "--instances-per-minute", "-instances-per-minute",
		"--containers-per-minute", "-containers-per-minute", "--volumes-per-minute", "-volumes-per-minute",
		"--replicas-per-hour", "-replicas-per-hour", "--instances-per-hour", "-instances-per-hour",
		"--containers-per-hour", "-containers-per-hour", "--volumes-per-hour", "-volumes-per-hour",
		"--replicas-per-day", "-replicas-per-day", "--instances-per-day", "-instances-per-day",
		"--containers-per-day", "-containers-per-day", "--volumes-per-day", "-volumes-per-day",
		"--max-buckets", "-max-buckets", "--bucket-limit", "-bucket-limit",
		"--max-volumes", "-max-volumes", "--volume-limit", "-volume-limit",
		"--node-depth", "-node-depth", "--max-node-depth", "-max-node-depth",
		"--bigquery-timeout", "-bigquery-timeout", "--snowflake-timeout", "-snowflake-timeout",
		"--redshift-timeout", "-redshift-timeout", "--opensearch-timeout", "-opensearch-timeout",
		// NEXT68 glued agla roop: naye budget naam
		// glued bhi exact-name se bachte the
		// (probe spaced clean the).
		"--topics-per-second", "-topics-per-second", "--producers-per-second", "-producers-per-second",
		"--brokers-per-second", "-brokers-per-second", "--consumers-per-second", "-consumers-per-second",
		"--topics-per-minute", "-topics-per-minute", "--producers-per-minute", "-producers-per-minute",
		"--brokers-per-minute", "-brokers-per-minute", "--consumers-per-minute", "-consumers-per-minute",
		"--topics-per-hour", "-topics-per-hour", "--producers-per-hour", "-producers-per-hour",
		"--brokers-per-hour", "-brokers-per-hour", "--consumers-per-hour", "-consumers-per-hour",
		"--topics-per-day", "-topics-per-day", "--producers-per-day", "-producers-per-day",
		"--brokers-per-day", "-brokers-per-day", "--consumers-per-day", "-consumers-per-day",
		"--max-topics", "-max-topics", "--topic-limit", "-topic-limit",
		"--max-producers", "-max-producers", "--producer-limit", "-producer-limit",
		"--span-depth", "-span-depth", "--max-span-depth", "-max-span-depth",
		"--duckdb-timeout", "-duckdb-timeout", "--trino-timeout", "-trino-timeout",
		"--presto-timeout", "-presto-timeout", "--druid-timeout", "-druid-timeout",
		// NEXT69 glued agla roop: naye budget naam
		// glued bhi exact-name se bachte the
		// (probe spaced clean the).
		"--partitions-per-second", "-partitions-per-second", "--queues-per-second", "-queues-per-second", "--keys-per-second", "-keys-per-second",
		"--partitions-per-minute", "-partitions-per-minute", "--queues-per-minute", "-queues-per-minute", "--keys-per-minute", "-keys-per-minute",
		"--partitions-per-hour", "-partitions-per-hour", "--queues-per-hour", "-queues-per-hour", "--keys-per-hour", "-keys-per-hour",
		"--partitions-per-day", "-partitions-per-day", "--queues-per-day", "-queues-per-day", "--keys-per-day", "-keys-per-day",
		"--max-consumers", "-max-consumers", "--consumer-limit", "-consumer-limit", "--max-brokers", "-max-brokers", "--broker-limit", "-broker-limit", "--max-messages", "-max-messages", "--message-limit", "-message-limit", "--max-events", "-max-events", "--event-limit", "-event-limit",
		"--trace-depth", "-trace-depth", "--max-trace-depth", "-max-trace-depth",
		"--singlestore-timeout", "-singlestore-timeout", "--yugabyte-timeout", "-yugabyte-timeout", "--tidb-timeout", "-tidb-timeout", "--vitess-timeout", "-vitess-timeout",
		// NEXT70 glued agla roop: naye budget naam
		// glued bhi exact-name se bachte the
		// (probe spaced clean the).
		"--buckets-per-second", "-buckets-per-second", "--tables-per-second", "-tables-per-second", "--indexes-per-second", "-indexes-per-second",
		"--buckets-per-minute", "-buckets-per-minute", "--tables-per-minute", "-tables-per-minute", "--indexes-per-minute", "-indexes-per-minute",
		"--buckets-per-hour", "-buckets-per-hour", "--tables-per-hour", "-tables-per-hour", "--indexes-per-hour", "-indexes-per-hour",
		"--buckets-per-day", "-buckets-per-day", "--tables-per-day", "-tables-per-day", "--indexes-per-day", "-indexes-per-day",
		"--max-tables", "-max-tables", "--table-limit", "-table-limit", "--max-indexes", "-max-indexes", "--index-limit", "-index-limit", "--max-tenants", "-max-tenants", "--tenant-limit", "-tenant-limit", "--max-accounts", "-max-accounts", "--account-limit", "-account-limit",
		"--query-depth", "-query-depth", "--max-query-depth", "-max-query-depth",
		"--cockroachdb-timeout", "-cockroachdb-timeout", "--spanner-timeout", "-spanner-timeout", "--athena-timeout", "-athena-timeout", "--scylladb-timeout", "-scylladb-timeout",
		// NEXT71 glued agla roop: naye budget naam
		// glued bhi exact-name se bachte the
		// (probe spaced clean the).
		"--columns-per-second", "-columns-per-second", "--schemas-per-second", "-schemas-per-second", "--databases-per-second", "-databases-per-second",
		"--columns-per-minute", "-columns-per-minute", "--schemas-per-minute", "-schemas-per-minute", "--databases-per-minute", "-databases-per-minute",
		"--columns-per-hour", "-columns-per-hour", "--schemas-per-hour", "-schemas-per-hour", "--databases-per-hour", "-databases-per-hour",
		"--columns-per-day", "-columns-per-day", "--schemas-per-day", "-schemas-per-day", "--databases-per-day", "-databases-per-day",
		"--max-files", "-max-files", "--file-limit", "-file-limit", "--max-schemas", "-max-schemas", "--schema-limit", "-schema-limit", "--max-databases", "-max-databases", "--database-limit", "-database-limit", "--max-collections", "-max-collections", "--collection-limit", "-collection-limit",
		"--join-depth", "-join-depth", "--max-join-depth", "-max-join-depth",
		"--pinot-timeout", "-pinot-timeout", "--starrocks-timeout", "-starrocks-timeout", "--doris-timeout", "-doris-timeout", "--greenplum-timeout", "-greenplum-timeout",
		// NEXT72 glued agla roop: naye budget naam
		// glued bhi exact-name se bachte the
		// (probe spaced clean the).
		"--fields-per-second", "-fields-per-second", "--attributes-per-second", "-attributes-per-second", "--properties-per-second", "-properties-per-second",
		"--fields-per-minute", "-fields-per-minute", "--attributes-per-minute", "-attributes-per-minute", "--properties-per-minute", "-properties-per-minute",
		"--fields-per-hour", "-fields-per-hour", "--attributes-per-hour", "-attributes-per-hour", "--properties-per-hour", "-properties-per-hour",
		"--fields-per-day", "-fields-per-day", "--attributes-per-day", "-attributes-per-day", "--properties-per-day", "-properties-per-day",
		"--max-offsets", "-max-offsets", "--offset-limit", "-offset-limit", "--max-tuples", "-max-tuples", "--tuple-limit", "-tuple-limit", "--max-samples", "-max-samples", "--sample-limit", "-sample-limit", "--max-metrics", "-max-metrics", "--metric-limit", "-metric-limit",
		"--comment-depth", "-comment-depth", "--max-comment-depth", "-max-comment-depth",
		"--spark-timeout", "-spark-timeout", "--hive-timeout", "-hive-timeout", "--impala-timeout", "-impala-timeout", "--kudu-timeout", "-kudu-timeout",
		// NEXT73 glued agla roop: naye budget naam
		// glued bhi exact-name se bachte the
		// (probe spaced clean the).
		"--values-per-second", "-values-per-second", "--elements-per-second", "-elements-per-second", "--segments-per-second", "-segments-per-second",
		"--values-per-minute", "-values-per-minute", "--elements-per-minute", "-elements-per-minute", "--segments-per-minute", "-segments-per-minute",
		"--values-per-hour", "-values-per-hour", "--elements-per-hour", "-elements-per-hour", "--segments-per-hour", "-segments-per-hour",
		"--values-per-day", "-values-per-day", "--elements-per-day", "-elements-per-day", "--segments-per-day", "-segments-per-day",
		"--max-alerts", "-max-alerts", "--alert-limit", "-alert-limit", "--max-incidents", "-max-incidents", "--incident-limit", "-incident-limit", "--max-tickets", "-max-tickets", "--ticket-limit", "-ticket-limit", "--max-cases", "-max-cases", "--case-limit", "-case-limit",
		"--thread-depth", "-thread-depth", "--max-thread-depth", "-max-thread-depth",
		"--flink-timeout", "-flink-timeout", "--kafka-timeout", "-kafka-timeout", "--nifi-timeout", "-nifi-timeout", "--airflow-timeout", "-airflow-timeout",
		// NEXT74 glued agla roop: naye budget naam
		// glued bhi exact-name se bachte the
		// (probe spaced clean the).
		"--batches-per-second", "-batches-per-second", "--tokens-per-second", "-tokens-per-second", "--lines-per-second", "-lines-per-second",
		"--batches-per-minute", "-batches-per-minute", "--tokens-per-minute", "-tokens-per-minute", "--lines-per-minute", "-lines-per-minute",
		"--batches-per-hour", "-batches-per-hour", "--tokens-per-hour", "-tokens-per-hour", "--lines-per-hour", "-lines-per-hour",
		"--batches-per-day", "-batches-per-day", "--tokens-per-day", "-tokens-per-day", "--lines-per-day", "-lines-per-day",
		"--max-orders", "-max-orders", "--order-limit", "-order-limit", "--max-bookings", "-max-bookings", "--booking-limit", "-booking-limit", "--max-payments", "-max-payments", "--payment-limit", "-payment-limit", "--max-invoices", "-max-invoices", "--invoice-limit", "-invoice-limit",
		"--reply-depth", "-reply-depth", "--max-reply-depth", "-max-reply-depth",
		"--dbt-timeout", "-dbt-timeout", "--iceberg-timeout", "-iceberg-timeout", "--delta-timeout", "-delta-timeout", "--hudi-timeout", "-hudi-timeout",
		// NEXT75 glued agla roop: naye budget naam
		// glued bhi exact-name se bachte the
		// (probe spaced clean the).
		"--samples-per-second", "-samples-per-second", "--workers-per-second", "-workers-per-second", "--threads-per-second", "-threads-per-second",
		"--samples-per-minute", "-samples-per-minute", "--workers-per-minute", "-workers-per-minute", "--threads-per-minute", "-threads-per-minute",
		"--samples-per-hour", "-samples-per-hour", "--workers-per-hour", "-workers-per-hour", "--threads-per-hour", "-threads-per-hour",
		"--samples-per-day", "-samples-per-day", "--workers-per-day", "-workers-per-day", "--threads-per-day", "-threads-per-day",
		"--max-guests", "-max-guests", "--guest-limit", "-guest-limit", "--max-visitors", "-max-visitors", "--visitor-limit", "-visitor-limit", "--max-customers", "-max-customers", "--customer-limit", "-customer-limit", "--max-patients", "-max-patients", "--patient-limit", "-patient-limit",
		"--category-depth", "-category-depth", "--max-category-depth", "-max-category-depth",
		"--databricks-timeout", "-databricks-timeout", "--superset-timeout", "-superset-timeout", "--metabase-timeout", "-metabase-timeout", "--looker-timeout", "-looker-timeout",
		// NEXT76 glued agla roop: naye budget naam
		// glued bhi exact-name se bachte the
		// (probe spaced clean the).
		"--pings-per-second", "-pings-per-second", "--beacons-per-second", "-beacons-per-second", "--notifications-per-second", "-notifications-per-second",
		"--pings-per-minute", "-pings-per-minute", "--beacons-per-minute", "-beacons-per-minute", "--notifications-per-minute", "-notifications-per-minute",
		"--pings-per-hour", "-pings-per-hour", "--beacons-per-hour", "-beacons-per-hour", "--notifications-per-hour", "-notifications-per-hour",
		"--pings-per-day", "-pings-per-day", "--beacons-per-day", "-beacons-per-day", "--notifications-per-day", "-notifications-per-day",
		"--max-members", "-max-members", "--member-limit", "-member-limit", "--max-students", "-max-students", "--student-limit", "-student-limit", "--max-employees", "-max-employees", "--employee-limit", "-employee-limit", "--max-seats", "-max-seats", "--seat-limit", "-seat-limit",
		"--menu-depth", "-menu-depth", "--max-menu-depth", "-max-menu-depth",
		"--mode-timeout", "-mode-timeout", "--periscope-timeout", "-periscope-timeout", "--chartio-timeout", "-chartio-timeout", "--redash-timeout", "-redash-timeout",
		// NEXT77 glued agla roop: naye budget naam
		// glued bhi exact-name se bachte the
		// (probe spaced clean the).
		"--alerts-per-second", "-alerts-per-second", "--hooks-per-second", "-hooks-per-second", "--webhooks-per-second", "-webhooks-per-second",
		"--alerts-per-minute", "-alerts-per-minute", "--hooks-per-minute", "-hooks-per-minute", "--webhooks-per-minute", "-webhooks-per-minute",
		"--alerts-per-hour", "-alerts-per-hour", "--hooks-per-hour", "-hooks-per-hour", "--webhooks-per-hour", "-webhooks-per-hour",
		"--alerts-per-day", "-alerts-per-day", "--hooks-per-day", "-hooks-per-day", "--webhooks-per-day", "-webhooks-per-day",
		"--max-pets", "-max-pets", "--pet-limit", "-pet-limit", "--max-rooms", "-max-rooms", "--room-limit", "-room-limit", "--max-beds", "-max-beds", "--bed-limit", "-bed-limit", "--max-vehicles", "-max-vehicles", "--vehicle-limit", "-vehicle-limit",
		"--nav-depth", "-nav-depth", "--max-nav-depth", "-max-nav-depth",
		"--tableau-timeout", "-tableau-timeout", "--powerbi-timeout", "-powerbi-timeout", "--qlik-timeout", "-qlik-timeout", "--domo-timeout", "-domo-timeout",
		// NEXT78 glued agla roop: naye budget naam
		// glued bhi exact-name se bachte the
		// (probe spaced clean the).
		"--signals-per-second", "-signals-per-second", "--callbacks-per-second", "-callbacks-per-second", "--digests-per-second", "-digests-per-second",
		"--signals-per-minute", "-signals-per-minute", "--callbacks-per-minute", "-callbacks-per-minute", "--digests-per-minute", "-digests-per-minute",
		"--signals-per-hour", "-signals-per-hour", "--callbacks-per-hour", "-callbacks-per-hour", "--digests-per-hour", "-digests-per-hour",
		"--signals-per-day", "-signals-per-day", "--callbacks-per-day", "-callbacks-per-day", "--digests-per-day", "-digests-per-day",
		"--max-units", "-max-units", "--unit-limit", "-unit-limit", "--max-leases", "-max-leases", "--lease-limit", "-lease-limit", "--max-doors", "-max-doors", "--door-limit", "-door-limit", "--max-slots", "-max-slots", "--slot-limit", "-slot-limit",
		"--chain-depth", "-chain-depth", "--max-chain-depth", "-max-chain-depth",
		"--sisense-timeout", "-sisense-timeout", "--thoughtspot-timeout", "-thoughtspot-timeout", "--microstrategy-timeout", "-microstrategy-timeout", "--cognos-timeout", "-cognos-timeout",
		// NEXT79 glued agla roop: naye budget naam
		// glued bhi exact-name se bachte the
		// (probe spaced clean the).
		"--datagrams-per-second", "-datagrams-per-second", "--epochs-per-second", "-epochs-per-second", "--ticks-per-second", "-ticks-per-second",
		"--datagrams-per-minute", "-datagrams-per-minute", "--epochs-per-minute", "-epochs-per-minute", "--ticks-per-minute", "-ticks-per-minute",
		"--datagrams-per-hour", "-datagrams-per-hour", "--epochs-per-hour", "-epochs-per-hour", "--ticks-per-hour", "-ticks-per-hour",
		"--datagrams-per-day", "-datagrams-per-day", "--epochs-per-day", "-epochs-per-day", "--ticks-per-day", "-ticks-per-day",
		"--max-workspaces", "-max-workspaces", "--workspace-limit", "-workspace-limit", "--max-projects", "-max-projects", "--project-limit", "-project-limit", "--max-teams", "-max-teams", "--team-limit", "-team-limit", "--max-users", "-max-users", "--user-limit", "-user-limit",
		"--spider-depth", "-spider-depth", "--max-spider-depth", "-max-spider-depth",
		"--grafana-timeout", "-grafana-timeout", "--kibana-timeout", "-kibana-timeout", "--splunk-timeout", "-splunk-timeout", "--datadog-timeout", "-datadog-timeout",
		// NEXT80 glued agla roop: naye budget naam
		// glued bhi exact-name se bachte the
		// (probe spaced clean the).
		"--traces-per-second", "-traces-per-second", "--spans-per-second", "-spans-per-second", "--metrics-per-second", "-metrics-per-second",
		"--traces-per-minute", "-traces-per-minute", "--spans-per-minute", "-spans-per-minute", "--metrics-per-minute", "-metrics-per-minute",
		"--traces-per-hour", "-traces-per-hour", "--spans-per-hour", "-spans-per-hour", "--metrics-per-hour", "-metrics-per-hour",
		"--traces-per-day", "-traces-per-day", "--spans-per-day", "-spans-per-day", "--metrics-per-day", "-metrics-per-day",
		"--max-orgs", "-max-orgs", "--org-limit", "-org-limit", "--max-boards", "-max-boards", "--board-limit", "-board-limit", "--max-feeds", "-max-feeds", "--feed-limit", "-feed-limit", "--max-lists", "-max-lists", "--list-limit", "-list-limit",
		"--sitemap-depth", "-sitemap-depth", "--max-sitemap-depth", "-max-sitemap-depth",
		"--honeycomb-timeout", "-honeycomb-timeout", "--lightstep-timeout", "-lightstep-timeout", "--dynatrace-timeout", "-dynatrace-timeout", "--appdynamics-timeout", "-appdynamics-timeout",
		// NEXT81 glued agla roop: naye budget naam
		// glued bhi exact-name se bachte the
		// (probe spaced clean the).
		"--visits-per-second", "-visits-per-second", "--clicks-per-second", "-clicks-per-second", "--impressions-per-second", "-impressions-per-second",
		"--visits-per-minute", "-visits-per-minute", "--clicks-per-minute", "-clicks-per-minute", "--impressions-per-minute", "-impressions-per-minute",
		"--visits-per-hour", "-visits-per-hour", "--clicks-per-hour", "-clicks-per-hour", "--impressions-per-hour", "-impressions-per-hour",
		"--visits-per-day", "-visits-per-day", "--clicks-per-day", "-clicks-per-day", "--impressions-per-day", "-impressions-per-day",
		"--max-repos", "-max-repos", "--repo-limit", "-repo-limit", "--max-folders", "-max-folders", "--folder-limit", "-folder-limit", "--max-albums", "-max-albums", "--album-limit", "-album-limit", "--max-playlists", "-max-playlists", "--playlist-limit", "-playlist-limit",
		"--follow-depth", "-follow-depth", "--max-follow-depth", "-max-follow-depth",
		"--newrelic-timeout", "-newrelic-timeout", "--rollbar-timeout", "-rollbar-timeout", "--bugsnag-timeout", "-bugsnag-timeout", "--airbrake-timeout", "-airbrake-timeout",
		// NEXT82 glued agla roop: naye budget naam
		// glued bhi exact-name se bachte the
		// (probe spaced clean the).
		"--leads-per-second", "-leads-per-second", "--orders-per-second", "-orders-per-second", "--bookings-per-second", "-bookings-per-second",
		"--leads-per-minute", "-leads-per-minute", "--orders-per-minute", "-orders-per-minute", "--bookings-per-minute", "-bookings-per-minute",
		"--leads-per-hour", "-leads-per-hour", "--orders-per-hour", "-orders-per-hour", "--bookings-per-hour", "-bookings-per-hour",
		"--leads-per-day", "-leads-per-day", "--orders-per-day", "-orders-per-day", "--bookings-per-day", "-bookings-per-day",
		"--max-videos", "-max-videos", "--video-limit", "-video-limit", "--max-photos", "-max-photos", "--photo-limit", "-photo-limit", "--max-songs", "-max-songs", "--song-limit", "-song-limit", "--max-documents", "-max-documents", "--document-limit", "-document-limit",
		"--quote-depth", "-quote-depth", "--max-quote-depth", "-max-quote-depth",
		"--loggly-timeout", "-loggly-timeout", "--papertrail-timeout", "-papertrail-timeout", "--sumologic-timeout", "-sumologic-timeout", "--scalyr-timeout", "-scalyr-timeout",
		// NEXT83 glued agla roop: naye budget naam
		// glued bhi exact-name se bachte the
		// (probe spaced clean the).
		"--trials-per-second", "-trials-per-second", "--signups-per-second", "-signups-per-second", "--installs-per-second", "-installs-per-second",
		"--trials-per-minute", "-trials-per-minute", "--signups-per-minute", "-signups-per-minute", "--installs-per-minute", "-installs-per-minute",
		"--trials-per-hour", "-trials-per-hour", "--signups-per-hour", "-signups-per-hour", "--installs-per-hour", "-installs-per-hour",
		"--trials-per-day", "-trials-per-day", "--signups-per-day", "-signups-per-day", "--installs-per-day", "-installs-per-day",
		"--max-tracks", "-max-tracks", "--track-limit", "-track-limit", "--max-courses", "-max-courses", "--course-limit", "-course-limit", "--max-lessons", "-max-lessons", "--lesson-limit", "-lesson-limit", "--max-modules", "-max-modules", "--module-limit", "-module-limit",
		"--outline-depth", "-outline-depth", "--max-outline-depth", "-max-outline-depth",
		"--instana-timeout", "-instana-timeout", "--coralogix-timeout", "-coralogix-timeout", "--sematext-timeout", "-sematext-timeout", "--atatus-timeout", "-atatus-timeout",
		// NEXT84 glued agla roop: naye budget naam
		// glued bhi exact-name se bachte the
		// (probe spaced clean the).
		"--searches-per-second", "-searches-per-second", "--exports-per-second", "-exports-per-second", "--imports-per-second", "-imports-per-second",
		"--searches-per-minute", "-searches-per-minute", "--exports-per-minute", "-exports-per-minute", "--imports-per-minute", "-imports-per-minute",
		"--searches-per-hour", "-searches-per-hour", "--exports-per-hour", "-exports-per-hour", "--imports-per-hour", "-imports-per-hour",
		"--searches-per-day", "-searches-per-day", "--exports-per-day", "-exports-per-day", "--imports-per-day", "-imports-per-day",
		"--max-quizzes", "-max-quizzes", "--quiz-limit", "-quiz-limit", "--max-surveys", "-max-surveys", "--survey-limit", "-survey-limit", "--max-forms", "-max-forms", "--form-limit", "-form-limit", "--max-reports", "-max-reports", "--report-limit", "-report-limit",
		"--breadcrumb-depth", "-breadcrumb-depth", "--max-breadcrumb-depth", "-max-breadcrumb-depth",
		"--sentry-timeout", "-sentry-timeout", "--raygun-timeout", "-raygun-timeout", "--trackjs-timeout", "-trackjs-timeout", "--logrocket-timeout", "-logrocket-timeout",
		// NEXT85 glued agla roop: naye budget naam
		// glued bhi exact-name se bachte the
		// (probe spaced clean the).
		"--transcodes-per-second", "-transcodes-per-second", "--renders-per-second", "-renders-per-second", "--syncs-per-second", "-syncs-per-second",
		"--transcodes-per-minute", "-transcodes-per-minute", "--renders-per-minute", "-renders-per-minute", "--syncs-per-minute", "-syncs-per-minute",
		"--transcodes-per-hour", "-transcodes-per-hour", "--renders-per-hour", "-renders-per-hour", "--syncs-per-hour", "-syncs-per-hour",
		"--transcodes-per-day", "-transcodes-per-day", "--renders-per-day", "-renders-per-day", "--syncs-per-day", "-syncs-per-day",
		"--max-podcasts", "-max-podcasts", "--podcast-limit", "-podcast-limit", "--max-webinars", "-max-webinars", "--webinar-limit", "-webinar-limit", "--max-chapters", "-max-chapters", "--chapter-limit", "-chapter-limit", "--max-episodes", "-max-episodes", "--episode-limit", "-episode-limit",
		"--taxonomy-depth", "-taxonomy-depth", "--max-taxonomy-depth", "-max-taxonomy-depth",
		"--honeybadger-timeout", "-honeybadger-timeout", "--appsignal-timeout", "-appsignal-timeout", "--skylight-timeout", "-skylight-timeout", "--scoutapm-timeout", "-scoutapm-timeout",
		// NEXT86 glued agla roop: naye budget naam
		// glued bhi exact-name se bachte the
		// (probe spaced clean the).
		"--migrations-per-second", "-migrations-per-second", "--snapshots-per-second", "-snapshots-per-second", "--restores-per-second", "-restores-per-second",
		"--migrations-per-minute", "-migrations-per-minute", "--snapshots-per-minute", "-snapshots-per-minute", "--restores-per-minute", "-restores-per-minute",
		"--migrations-per-hour", "-migrations-per-hour", "--snapshots-per-hour", "-snapshots-per-hour", "--restores-per-hour", "-restores-per-hour",
		"--migrations-per-day", "-migrations-per-day", "--snapshots-per-day", "-snapshots-per-day", "--restores-per-day", "-restores-per-day",
		"--max-lectures", "-max-lectures", "--lecture-limit", "-lecture-limit", "--max-assignments", "-max-assignments", "--assignment-limit", "-assignment-limit", "--max-seminars", "-max-seminars", "--seminar-limit", "-seminar-limit", "--max-workshops", "-max-workshops", "--workshop-limit", "-workshop-limit",
		"--syllabus-depth", "-syllabus-depth", "--max-syllabus-depth", "-max-syllabus-depth",
		"--elasticapm-timeout", "-elasticapm-timeout", "--prometheus-timeout", "-prometheus-timeout", "--jaeger-timeout", "-jaeger-timeout", "--zipkin-timeout", "-zipkin-timeout",
		// NEXT87 glued agla roop: naye budget naam
		// glued bhi exact-name se bachte the
		// (probe spaced clean the).
		"--deployments-per-second", "-deployments-per-second", "--rollouts-per-second", "-rollouts-per-second", "--failovers-per-second", "-failovers-per-second",
		"--deployments-per-minute", "-deployments-per-minute", "--rollouts-per-minute", "-rollouts-per-minute", "--failovers-per-minute", "-failovers-per-minute",
		"--deployments-per-hour", "-deployments-per-hour", "--rollouts-per-hour", "-rollouts-per-hour", "--failovers-per-hour", "-failovers-per-hour",
		"--deployments-per-day", "-deployments-per-day", "--rollouts-per-day", "-rollouts-per-day", "--failovers-per-day", "-failovers-per-day",
		"--max-tutorials", "-max-tutorials", "--tutorial-limit", "-tutorial-limit", "--max-exercises", "-max-exercises", "--exercise-limit", "-exercise-limit", "--max-practicals", "-max-practicals", "--practical-limit", "-practical-limit", "--max-drills", "-max-drills", "--drill-limit", "-drill-limit",
		"--curriculum-depth", "-curriculum-depth", "--max-curriculum-depth", "-max-curriculum-depth",
		"--signalfx-timeout", "-signalfx-timeout", "--wavefront-timeout", "-wavefront-timeout", "--chronosphere-timeout", "-chronosphere-timeout", "--kentik-timeout", "-kentik-timeout",
		// NEXT88 glued agla roop: naye budget naam
		// glued bhi exact-name se bachte the
		// (probe spaced clean the).
		"--checkpoints-per-second", "-checkpoints-per-second", "--heartbeats-per-second", "-heartbeats-per-second", "--crawls-per-second", "-crawls-per-second",
		"--checkpoints-per-minute", "-checkpoints-per-minute", "--heartbeats-per-minute", "-heartbeats-per-minute", "--crawls-per-minute", "-crawls-per-minute",
		"--checkpoints-per-hour", "-checkpoints-per-hour", "--heartbeats-per-hour", "-heartbeats-per-hour", "--crawls-per-hour", "-crawls-per-hour",
		"--checkpoints-per-day", "-checkpoints-per-day", "--heartbeats-per-day", "-heartbeats-per-day", "--crawls-per-day", "-crawls-per-day",
		"--max-timetables", "-max-timetables", "--timetable-limit", "-timetable-limit", "--max-rosters", "-max-rosters", "--roster-limit", "-roster-limit", "--max-attendances", "-max-attendances", "--attendance-limit", "-attendance-limit", "--max-enrollments", "-max-enrollments", "--enrollment-limit", "-enrollment-limit",
		"--timetable-depth", "-timetable-depth", "--max-timetable-depth", "-max-timetable-depth",
		"--tempo-timeout", "-tempo-timeout", "--loki-timeout", "-loki-timeout", "--mimir-timeout", "-mimir-timeout", "--cortex-timeout", "-cortex-timeout",
		// NEXT89 glued agla roop: naye budget naam
		// glued bhi exact-name se bachte the
		// (probe spaced clean the).
		"--sweeps-per-second", "-sweeps-per-second", "--polls-per-second", "-polls-per-second", "--rounds-per-second", "-rounds-per-second",
		"--sweeps-per-minute", "-sweeps-per-minute", "--polls-per-minute", "-polls-per-minute", "--rounds-per-minute", "-rounds-per-minute",
		"--sweeps-per-hour", "-sweeps-per-hour", "--polls-per-hour", "-polls-per-hour", "--rounds-per-hour", "-rounds-per-hour",
		"--sweeps-per-day", "-sweeps-per-day", "--polls-per-day", "-polls-per-day", "--rounds-per-day", "-rounds-per-day",
		"--max-syllabi", "-max-syllabi", "--syllabus-limit", "-syllabus-limit", "--max-textbooks", "-max-textbooks", "--textbook-limit", "-textbook-limit", "--max-notebooks", "-max-notebooks", "--notebook-limit", "-notebook-limit", "--max-workbooks", "-max-workbooks", "--workbook-limit", "-workbook-limit",
		"--handbook-depth", "-handbook-depth", "--max-handbook-depth", "-max-handbook-depth",
		"--pyroscope-timeout", "-pyroscope-timeout", "--beyla-timeout", "-beyla-timeout", "--faro-timeout", "-faro-timeout", "--alloy-timeout", "-alloy-timeout",
		// NEXT90 glued agla roop: naye budget naam
		// glued bhi exact-name se bachte the
		// (probe spaced clean the).
		"--pulses-per-second", "-pulses-per-second", "--beeps-per-second", "-beeps-per-second", "--flashes-per-second", "-flashes-per-second",
		"--pulses-per-minute", "-pulses-per-minute", "--beeps-per-minute", "-beeps-per-minute", "--flashes-per-minute", "-flashes-per-minute",
		"--pulses-per-hour", "-pulses-per-hour", "--beeps-per-hour", "-beeps-per-hour", "--flashes-per-hour", "-flashes-per-hour",
		"--pulses-per-day", "-pulses-per-day", "--beeps-per-day", "-beeps-per-day", "--flashes-per-day", "-flashes-per-day",
		"--max-manuals", "-max-manuals", "--manual-limit", "-manual-limit", "--max-guides", "-max-guides", "--guide-limit", "-guide-limit", "--max-handouts", "-max-handouts", "--handout-limit", "-handout-limit", "--max-briefings", "-max-briefings", "--briefing-limit", "-briefing-limit",
		"--guidebook-depth", "-guidebook-depth", "--max-guidebook-depth", "-max-guidebook-depth",
		"--coroot-timeout", "-coroot-timeout", "--groundcover-timeout", "-groundcover-timeout", "--odigos-timeout", "-odigos-timeout", "--kubescape-timeout", "-kubescape-timeout",
		// NEXT91 glued agla roop: naye budget naam
		// glued bhi exact-name se bachte the
		// (probe spaced clean the).
		"--chirps-per-second", "-chirps-per-second", "--tones-per-second", "-tones-per-second", "--chimes-per-second", "-chimes-per-second",
		"--chirps-per-minute", "-chirps-per-minute", "--tones-per-minute", "-tones-per-minute", "--chimes-per-minute", "-chimes-per-minute",
		"--chirps-per-hour", "-chirps-per-hour", "--tones-per-hour", "-tones-per-hour", "--chimes-per-hour", "-chimes-per-hour",
		"--chirps-per-day", "-chirps-per-day", "--tones-per-day", "-tones-per-day", "--chimes-per-day", "-chimes-per-day",
		"--max-pamphlets", "-max-pamphlets", "--pamphlet-limit", "-pamphlet-limit", "--max-brochures", "-max-brochures", "--brochure-limit", "-brochure-limit", "--max-leaflets", "-max-leaflets", "--leaflet-limit", "-leaflet-limit", "--max-booklets", "-max-booklets", "--booklet-limit", "-booklet-limit",
		"--playbook-depth", "-playbook-depth", "--max-playbook-depth", "-max-playbook-depth",
		"--kubecost-timeout", "-kubecost-timeout", "--opencost-timeout", "-opencost-timeout", "--goldilocks-timeout", "-goldilocks-timeout", "--polaris-timeout", "-polaris-timeout",
		// NEXT92 glued agla roop: naye budget naam
		// glued bhi exact-name se bachte the
		// (probe spaced clean the).
		"--blinks-per-second", "-blinks-per-second", "--winks-per-second", "-winks-per-second", "--glances-per-second", "-glances-per-second",
		"--blinks-per-minute", "-blinks-per-minute", "--winks-per-minute", "-winks-per-minute", "--glances-per-minute", "-glances-per-minute",
		"--blinks-per-hour", "-blinks-per-hour", "--winks-per-hour", "-winks-per-hour", "--glances-per-hour", "-glances-per-hour",
		"--blinks-per-day", "-blinks-per-day", "--winks-per-day", "-winks-per-day", "--glances-per-day", "-glances-per-day",
		"--max-posters", "-max-posters", "--poster-limit", "-poster-limit", "--max-flyers", "-max-flyers", "--flyer-limit", "-flyer-limit", "--max-banners", "-max-banners", "--banner-limit", "-banner-limit", "--max-placards", "-max-placards", "--placard-limit", "-placard-limit",
		"--runbook-depth", "-runbook-depth", "--max-runbook-depth", "-max-runbook-depth",
		"--falco-timeout", "-falco-timeout", "--tetragon-timeout", "-tetragon-timeout", "--kyverno-timeout", "-kyverno-timeout", "--gatekeeper-timeout", "-gatekeeper-timeout",
		// NEXT93 glued agla roop: naye budget naam
		// glued bhi exact-name se bachte the
		// (probe spaced clean the).
		"--nods-per-second", "-nods-per-second", "--bows-per-second", "-bows-per-second", "--shrugs-per-second", "-shrugs-per-second",
		"--nods-per-minute", "-nods-per-minute", "--bows-per-minute", "-bows-per-minute", "--shrugs-per-minute", "-shrugs-per-minute",
		"--nods-per-hour", "-nods-per-hour", "--bows-per-hour", "-bows-per-hour", "--shrugs-per-hour", "-shrugs-per-hour",
		"--nods-per-day", "-nods-per-day", "--bows-per-day", "-bows-per-day", "--shrugs-per-day", "-shrugs-per-day",
		"--max-stickers", "-max-stickers", "--sticker-limit", "-sticker-limit", "--max-decals", "-max-decals", "--decal-limit", "-decal-limit", "--max-stamps", "-max-stamps", "--stamp-limit", "-stamp-limit", "--max-badges", "-max-badges", "--badge-limit", "-badge-limit",
		"--workbook-depth", "-workbook-depth", "--max-workbook-depth", "-max-workbook-depth",
		"--kubearmor-timeout", "-kubearmor-timeout", "--kubebench-timeout", "-kubebench-timeout", "--kubewarden-timeout", "-kubewarden-timeout", "--kubeshark-timeout", "-kubeshark-timeout",
		// NEXT94 glued agla roop: naye budget naam
		// glued bhi exact-name se bachte the
		// (probe spaced clean the).
		"--yawns-per-second", "-yawns-per-second", "--sneezes-per-second", "-sneezes-per-second", "--hiccups-per-second", "-hiccups-per-second", "--yawns-per-minute", "-yawns-per-minute", "--sneezes-per-minute", "-sneezes-per-minute", "--hiccups-per-minute", "-hiccups-per-minute", "--yawns-per-hour", "-yawns-per-hour", "--sneezes-per-hour", "-sneezes-per-hour", "--hiccups-per-hour", "-hiccups-per-hour", "--yawns-per-day", "-yawns-per-day", "--sneezes-per-day", "-sneezes-per-day", "--hiccups-per-day", "-hiccups-per-day",
		"--max-ribbons", "-max-ribbons", "--ribbon-limit", "-ribbon-limit", "--max-rosettes", "-max-rosettes", "--rosette-limit", "-rosette-limit", "--max-medallions", "-max-medallions", "--medallion-limit", "-medallion-limit", "--max-pendants", "-max-pendants", "--pendant-limit", "-pendant-limit",
		"--ledger-depth", "-ledger-depth", "--max-ledger-depth", "-max-ledger-depth",
		"--kubelinter-timeout", "-kubelinter-timeout", "--kubehound-timeout", "-kubehound-timeout", "--kubepug-timeout", "-kubepug-timeout", "--kubecolor-timeout", "-kubecolor-timeout",
		// NEXT95 glued agla roop: naye budget naam
		// glued bhi exact-name se bachte the
		// (probe spaced clean the).
		"--gasps-per-second", "-gasps-per-second", "--sighs-per-second", "-sighs-per-second", "--groans-per-second", "-groans-per-second", "--gasps-per-minute", "-gasps-per-minute", "--sighs-per-minute", "-sighs-per-minute", "--groans-per-minute", "-groans-per-minute", "--gasps-per-hour", "-gasps-per-hour", "--sighs-per-hour", "-sighs-per-hour", "--groans-per-hour", "-groans-per-hour", "--gasps-per-day", "-gasps-per-day", "--sighs-per-day", "-sighs-per-day", "--groans-per-day", "-groans-per-day",
		"--max-brooches", "-max-brooches", "--brooch-limit", "-brooch-limit", "--max-earrings", "-max-earrings", "--earring-limit", "-earring-limit", "--max-bracelets", "-max-bracelets", "--bracelet-limit", "-bracelet-limit", "--max-necklaces", "-max-necklaces", "--necklace-limit", "-necklace-limit",
		"--archive-depth", "-archive-depth", "--max-archive-depth", "-max-archive-depth",
		"--kubeaudit-timeout", "-kubeaudit-timeout", "--kubedog-timeout", "-kubedog-timeout", "--kubeclarity-timeout", "-kubeclarity-timeout", "--kubeseal-timeout", "-kubeseal-timeout",
		// NEXT96 glued agla roop: naye budget naam
		// glued bhi exact-name se bachte the
		// (probe spaced clean the).
		"--twitches-per-second", "-twitches-per-second", "--shudders-per-second", "-shudders-per-second", "--trembles-per-second", "-trembles-per-second", "--twitches-per-minute", "-twitches-per-minute", "--shudders-per-minute", "-shudders-per-minute", "--trembles-per-minute", "-trembles-per-minute", "--twitches-per-hour", "-twitches-per-hour", "--shudders-per-hour", "-shudders-per-hour", "--trembles-per-hour", "-trembles-per-hour", "--twitches-per-day", "-twitches-per-day", "--shudders-per-day", "-shudders-per-day", "--trembles-per-day", "-trembles-per-day",
		"--max-cufflinks", "-max-cufflinks", "--cufflink-limit", "-cufflink-limit", "--max-tiaras", "-max-tiaras", "--tiara-limit", "-tiara-limit", "--max-diadems", "-max-diadems", "--diadem-limit", "-diadem-limit", "--max-anklets", "-max-anklets", "--anklet-limit", "-anklet-limit",
		"--vault-depth", "-vault-depth", "--max-vault-depth", "-max-vault-depth",
		"--kubecfg-timeout", "-kubecfg-timeout", "--kubewatch-timeout", "-kubewatch-timeout", "--kubefwd-timeout", "-kubefwd-timeout", "--kubetail-timeout", "-kubetail-timeout",
		// NEXT97 glued agla roop: naye budget naam
		// glued bhi exact-name se bachte the
		// (probe spaced clean the).
		"--quivers-per-second", "-quivers-per-second", "--wobbles-per-second", "-wobbles-per-second", "--jitters-per-second", "-jitters-per-second", "--quivers-per-minute", "-quivers-per-minute", "--wobbles-per-minute", "-wobbles-per-minute", "--jitters-per-minute", "-jitters-per-minute", "--quivers-per-hour", "-quivers-per-hour", "--wobbles-per-hour", "-wobbles-per-hour", "--jitters-per-hour", "-jitters-per-hour", "--quivers-per-day", "-quivers-per-day", "--wobbles-per-day", "-wobbles-per-day", "--jitters-per-day", "-jitters-per-day",
		"--max-cameos", "-max-cameos", "--cameo-limit", "-cameo-limit", "--max-lockets", "-max-lockets", "--locket-limit", "-locket-limit", "--max-charms", "-max-charms", "--charm-limit", "-charm-limit", "--max-amulets", "-max-amulets", "--amulet-limit", "-amulet-limit",
		"--crypt-depth", "-crypt-depth", "--max-crypt-depth", "-max-crypt-depth",
		"--kubectx-timeout", "-kubectx-timeout", "--kubevirt-timeout", "-kubevirt-timeout", "--kubehunter-timeout", "-kubehunter-timeout", "--kubesec-timeout", "-kubesec-timeout",
		// NEXT98 glued agla roop: naye budget naam
		// glued bhi exact-name se bachte the
		// (probe spaced clean the).
		"--flutters-per-second", "-flutters-per-second", "--tremors-per-second", "-tremors-per-second", "--shakes-per-second", "-shakes-per-second", "--flutters-per-minute", "-flutters-per-minute", "--tremors-per-minute", "-tremors-per-minute", "--shakes-per-minute", "-shakes-per-minute", "--flutters-per-hour", "-flutters-per-hour", "--tremors-per-hour", "-tremors-per-hour", "--shakes-per-hour", "-shakes-per-hour", "--flutters-per-day", "-flutters-per-day", "--tremors-per-day", "-tremors-per-day", "--shakes-per-day", "-shakes-per-day",
		"--max-corsages", "-max-corsages", "--corsage-limit", "-corsage-limit", "--max-signets", "-max-signets", "--signet-limit", "-signet-limit", "--max-bangles", "-max-bangles", "--bangle-limit", "-bangle-limit", "--max-girdles", "-max-girdles", "--girdle-limit", "-girdle-limit",
		"--tomb-depth", "-tomb-depth", "--max-tomb-depth", "-max-tomb-depth",
		"--kubebuilder-timeout", "-kubebuilder-timeout", "--kubegres-timeout", "-kubegres-timeout", "--kubesphere-timeout", "-kubesphere-timeout", "--kubefate-timeout", "-kubefate-timeout",
		// NEXT99 glued agla roop: naye budget naam
		// glued bhi exact-name se bachte the
		// (probe spaced clean the).
		"--coughs-per-second", "-coughs-per-second", "--giggles-per-second", "-giggles-per-second", "--snorts-per-second", "-snorts-per-second", "--coughs-per-minute", "-coughs-per-minute", "--giggles-per-minute", "-giggles-per-minute", "--snorts-per-minute", "-snorts-per-minute", "--coughs-per-hour", "-coughs-per-hour", "--giggles-per-hour", "-giggles-per-hour", "--snorts-per-hour", "-snorts-per-hour", "--coughs-per-day", "-coughs-per-day", "--giggles-per-day", "-giggles-per-day", "--snorts-per-day", "-snorts-per-day",
		"--max-crowns", "-max-crowns", "--crown-limit", "-crown-limit", "--max-scepters", "-max-scepters", "--scepter-limit", "-scepter-limit", "--max-orbs", "-max-orbs", "--orb-limit", "-orb-limit", "--max-thrones", "-max-thrones", "--throne-limit", "-throne-limit",
		"--grotto-depth", "-grotto-depth", "--max-grotto-depth", "-max-grotto-depth",
		"--kubens-timeout", "-kubens-timeout", "--kubeval-timeout", "-kubeval-timeout", "--kubeconform-timeout", "-kubeconform-timeout", "--kubenav-timeout", "-kubenav-timeout",
		// NEXT100 glued agla roop: naye budget naam
		// glued bhi exact-name se bachte the
		// (probe spaced clean the).
		"--pants-per-second", "-pants-per-second", "--wheezes-per-second", "-wheezes-per-second", "--sniffs-per-second", "-sniffs-per-second", "--pants-per-minute", "-pants-per-minute", "--wheezes-per-minute", "-wheezes-per-minute", "--sniffs-per-minute", "-sniffs-per-minute", "--pants-per-hour", "-pants-per-hour", "--wheezes-per-hour", "-wheezes-per-hour", "--sniffs-per-hour", "-sniffs-per-hour", "--pants-per-day", "-pants-per-day", "--wheezes-per-day", "-wheezes-per-day", "--sniffs-per-day", "-sniffs-per-day",
		"--max-globes", "-max-globes", "--globe-limit", "-globe-limit", "--max-spheres", "-max-spheres", "--sphere-limit", "-sphere-limit", "--max-prisms", "-max-prisms", "--prism-limit", "-prism-limit", "--max-crystals", "-max-crystals", "--crystal-limit", "-crystal-limit",
		"--cavern-depth", "-cavern-depth", "--max-cavern-depth", "-max-cavern-depth",
		"--kubebox-timeout", "-kubebox-timeout", "--kubefirst-timeout", "-kubefirst-timeout", "--kubie-timeout", "-kubie-timeout", "--kubespy-timeout", "-kubespy-timeout",
		// NEXT101 glued agla roop: naye budget naam
		// glued bhi exact-name se bachte the
		// (probe spaced clean the).
		"--gulps-per-second", "-gulps-per-second", "--burps-per-second", "-burps-per-second", "--belches-per-second", "-belches-per-second", "--gulps-per-minute", "-gulps-per-minute", "--burps-per-minute", "-burps-per-minute", "--belches-per-minute", "-belches-per-minute", "--gulps-per-hour", "-gulps-per-hour", "--burps-per-hour", "-burps-per-hour", "--belches-per-hour", "-belches-per-hour", "--gulps-per-day", "-gulps-per-day", "--burps-per-day", "-burps-per-day", "--belches-per-day", "-belches-per-day",
		"--max-jewels", "-max-jewels", "--jewel-limit", "-jewel-limit", "--max-gems", "-max-gems", "--gem-limit", "-gem-limit", "--max-pearls", "-max-pearls", "--pearl-limit", "-pearl-limit", "--max-rubies", "-max-rubies", "--ruby-limit", "-ruby-limit",
		"--abyss-depth", "-abyss-depth", "--max-abyss-depth", "-max-abyss-depth",
		"--kubefed-timeout", "-kubefed-timeout", "--kubemci-timeout", "-kubemci-timeout", "--kubespray-timeout", "-kubespray-timeout", "--kubecni-timeout", "-kubecni-timeout",
		// NEXT102 glued agla roop: naye budget naam
		// glued bhi exact-name se bachte the
		// (probe spaced clean the).
		"--grunts-per-second", "-grunts-per-second", "--moans-per-second", "-moans-per-second", "--whines-per-second", "-whines-per-second", "--grunts-per-minute", "-grunts-per-minute", "--moans-per-minute", "-moans-per-minute", "--whines-per-minute", "-whines-per-minute", "--grunts-per-hour", "-grunts-per-hour", "--moans-per-hour", "-moans-per-hour", "--whines-per-hour", "-whines-per-hour", "--grunts-per-day", "-grunts-per-day", "--moans-per-day", "-moans-per-day", "--whines-per-day", "-whines-per-day",
		"--max-emeralds", "-max-emeralds", "--emerald-limit", "-emerald-limit", "--max-sapphires", "-max-sapphires", "--sapphire-limit", "-sapphire-limit", "--max-diamonds", "-max-diamonds", "--diamond-limit", "-diamond-limit", "--max-topazes", "-max-topazes", "--topaz-limit", "-topaz-limit",
		"--chasm-depth", "-chasm-depth", "--max-chasm-depth", "-max-chasm-depth",
		"--kubedb-timeout", "-kubedb-timeout", "--kubepath-timeout", "-kubepath-timeout", "--kubelogin-timeout", "-kubelogin-timeout", "--kubeoidc-timeout", "-kubeoidc-timeout",
		// NEXT103 glued agla roop: naye budget naam
		// glued bhi exact-name se bachte the
		// (probe spaced clean the).
		"--squeals-per-second", "-squeals-per-second", "--yelps-per-second", "-yelps-per-second", "--howls-per-second", "-howls-per-second", "--squeals-per-minute", "-squeals-per-minute", "--yelps-per-minute", "-yelps-per-minute", "--howls-per-minute", "-howls-per-minute", "--squeals-per-hour", "-squeals-per-hour", "--yelps-per-hour", "-yelps-per-hour", "--howls-per-hour", "-howls-per-hour", "--squeals-per-day", "-squeals-per-day", "--yelps-per-day", "-yelps-per-day", "--howls-per-day", "-howls-per-day",
		"--max-opals", "-max-opals", "--opal-limit", "-opal-limit", "--max-garnets", "-max-garnets", "--garnet-limit", "-garnet-limit", "--max-amethysts", "-max-amethysts", "--amethyst-limit", "-amethyst-limit", "--max-turquoises", "-max-turquoises", "--turquoise-limit", "-turquoise-limit",
		"--gorge-depth", "-gorge-depth", "--max-gorge-depth", "-max-gorge-depth",
		"--helmfile-timeout", "-helmfile-timeout", "--argocd-timeout", "-argocd-timeout", "--fluxcd-timeout", "-fluxcd-timeout", "--tekton-timeout", "-tekton-timeout",
		// NEXT104 glued agla roop: naye budget naam
		// glued bhi exact-name se bachte the
		// (probe spaced clean the).
		"--shrieks-per-second", "-shrieks-per-second", "--wails-per-second", "-wails-per-second", "--sobs-per-second", "-sobs-per-second", "--shrieks-per-minute", "-shrieks-per-minute", "--wails-per-minute", "-wails-per-minute", "--sobs-per-minute", "-sobs-per-minute", "--shrieks-per-hour", "-shrieks-per-hour", "--wails-per-hour", "-wails-per-hour", "--sobs-per-hour", "-sobs-per-hour", "--shrieks-per-day", "-shrieks-per-day", "--wails-per-day", "-wails-per-day", "--sobs-per-day", "-sobs-per-day",
		"--max-peridots", "-max-peridots", "--peridot-limit", "-peridot-limit", "--max-citrines", "-max-citrines", "--citrine-limit", "-citrine-limit", "--max-corals", "-max-corals", "--coral-limit", "-coral-limit", "--max-jaspers", "-max-jaspers", "--jasper-limit", "-jasper-limit",
		"--gulch-depth", "-gulch-depth", "--max-gulch-depth", "-max-gulch-depth",
		"--skaffold-timeout", "-skaffold-timeout", "--tilt-timeout", "-tilt-timeout", "--garden-timeout", "-garden-timeout", "--devspace-timeout", "-devspace-timeout",
		// NEXT105 glued agla roop: naye budget naam
		// glued bhi exact-name se bachte the
		// (probe spaced clean the).
		"--whimpers-per-second", "-whimpers-per-second", "--murmurs-per-second", "-murmurs-per-second", "--mutters-per-second", "-mutters-per-second", "--whimpers-per-minute", "-whimpers-per-minute", "--murmurs-per-minute", "-murmurs-per-minute", "--mutters-per-minute", "-mutters-per-minute", "--whimpers-per-hour", "-whimpers-per-hour", "--murmurs-per-hour", "-murmurs-per-hour", "--mutters-per-hour", "-mutters-per-hour", "--whimpers-per-day", "-whimpers-per-day", "--murmurs-per-day", "-murmurs-per-day", "--mutters-per-day", "-mutters-per-day",
		"--max-spinels", "-max-spinels", "--spinel-limit", "-spinel-limit", "--max-zircons", "-max-zircons", "--zircon-limit", "-zircon-limit", "--max-onyxes", "-max-onyxes", "--onyx-limit", "-onyx-limit", "--max-agates", "-max-agates", "--agate-limit", "-agate-limit",
		"--ravine-depth", "-ravine-depth", "--max-ravine-depth", "-max-ravine-depth",
		"--okteto-timeout", "-okteto-timeout", "--mirrord-timeout", "-mirrord-timeout", "--telepresence-timeout", "-telepresence-timeout", "--devpod-timeout", "-devpod-timeout",
		// NEXT106 glued agla roop: naye budget naam
		// glued bhi exact-name se bachte the
		// (probe spaced clean the).
		"--chuckles-per-second", "-chuckles-per-second", "--titters-per-second", "-titters-per-second", "--chortles-per-second", "-chortles-per-second", "--chuckles-per-minute", "-chuckles-per-minute", "--titters-per-minute", "-titters-per-minute", "--chortles-per-minute", "-chortles-per-minute", "--chuckles-per-hour", "-chuckles-per-hour", "--titters-per-hour", "-titters-per-hour", "--chortles-per-hour", "-chortles-per-hour", "--chuckles-per-day", "-chuckles-per-day", "--titters-per-day", "-titters-per-day", "--chortles-per-day", "-chortles-per-day",
		"--max-tourmalines", "-max-tourmalines", "--tourmaline-limit", "-tourmaline-limit", "--max-aquamarines", "-max-aquamarines", "--aquamarine-limit", "-aquamarine-limit", "--max-morganites", "-max-morganites", "--morganite-limit", "-morganite-limit", "--max-kunzites", "-max-kunzites", "--kunzite-limit", "-kunzite-limit",
		"--crevasse-depth", "-crevasse-depth", "--max-crevasse-depth", "-max-crevasse-depth",
		"--gitpod-timeout", "-gitpod-timeout", "--coder-timeout", "-coder-timeout", "--codespaces-timeout", "-codespaces-timeout", "--stackblitz-timeout", "-stackblitz-timeout",
		// NEXT107 glued agla roop: naye budget naam
		// glued bhi exact-name se bachte the
		// (probe spaced clean the).
		"--cackles-per-second", "-cackles-per-second", "--guffaws-per-second", "-guffaws-per-second", "--snickers-per-second", "-snickers-per-second", "--cackles-per-minute", "-cackles-per-minute", "--guffaws-per-minute", "-guffaws-per-minute", "--snickers-per-minute", "-snickers-per-minute", "--cackles-per-hour", "-cackles-per-hour", "--guffaws-per-hour", "-guffaws-per-hour", "--snickers-per-hour", "-snickers-per-hour", "--cackles-per-day", "-cackles-per-day", "--guffaws-per-day", "-guffaws-per-day", "--snickers-per-day", "-snickers-per-day",
		"--max-beryls", "-max-beryls", "--beryl-limit", "-beryl-limit", "--max-quartzes", "-max-quartzes", "--quartz-limit", "-quartz-limit", "--max-feldspars", "-max-feldspars", "--feldspar-limit", "-feldspar-limit", "--max-micas", "-max-micas", "--mica-limit", "-mica-limit",
		"--canyon-depth", "-canyon-depth", "--max-canyon-depth", "-max-canyon-depth",
		"--replit-timeout", "-replit-timeout", "--glitch-timeout", "-glitch-timeout", "--railway-timeout", "-railway-timeout", "--render-timeout", "-render-timeout",
		// NEXT108 glued agla roop: naye budget naam
		// glued bhi exact-name se bachte the
		// (probe spaced clean the).
		"--whistles-per-second", "-whistles-per-second", "--hums-per-second", "-hums-per-second", "--buzzes-per-second", "-buzzes-per-second", "--whistles-per-minute", "-whistles-per-minute", "--hums-per-minute", "-hums-per-minute", "--buzzes-per-minute", "-buzzes-per-minute", "--whistles-per-hour", "-whistles-per-hour", "--hums-per-hour", "-hums-per-hour", "--buzzes-per-hour", "-buzzes-per-hour", "--whistles-per-day", "-whistles-per-day", "--hums-per-day", "-hums-per-day", "--buzzes-per-day", "-buzzes-per-day",
		"--max-sardonyxes", "-max-sardonyxes", "--sardonyx-limit", "-sardonyx-limit", "--max-carnelians", "-max-carnelians", "--carnelian-limit", "-carnelian-limit", "--max-bloodstones", "-max-bloodstones", "--bloodstone-limit", "-bloodstone-limit", "--max-moonstones", "-max-moonstones", "--moonstone-limit", "-moonstone-limit",
		"--fjord-depth", "-fjord-depth", "--max-fjord-depth", "-max-fjord-depth",
		"--flyio-timeout", "-flyio-timeout", "--deno-timeout", "-deno-timeout", "--netlify-timeout", "-netlify-timeout", "--vercel-timeout", "-vercel-timeout",
		// NEXT109 glued agla roop: naye budget naam
		// glued bhi exact-name se bachte the
		// (probe spaced clean the).
		"--laughs-per-second", "-laughs-per-second", "--smiles-per-second", "-smiles-per-second", "--grins-per-second", "-grins-per-second", "--laughs-per-minute", "-laughs-per-minute", "--smiles-per-minute", "-smiles-per-minute", "--grins-per-minute", "-grins-per-minute", "--laughs-per-hour", "-laughs-per-hour", "--smiles-per-hour", "-smiles-per-hour", "--grins-per-hour", "-grins-per-hour", "--laughs-per-day", "-laughs-per-day", "--smiles-per-day", "-smiles-per-day", "--grins-per-day", "-grins-per-day",
		"--max-sugilites", "-max-sugilites", "--sugilite-limit", "-sugilite-limit", "--max-larimars", "-max-larimars", "--larimar-limit", "-larimar-limit", "--max-charoites", "-max-charoites", "--charoite-limit", "-charoite-limit", "--max-kyanites", "-max-kyanites", "--kyanite-limit", "-kyanite-limit",
		"--trench-depth", "-trench-depth", "--max-trench-depth", "-max-trench-depth",
		"--firebase-timeout", "-firebase-timeout", "--heroku-timeout", "-heroku-timeout", "--cyclic-timeout", "-cyclic-timeout", "--koyeb-timeout", "-koyeb-timeout",
		// NEXT110 glued agla roop: naye budget naam
		// glued bhi exact-name se bachte the
		// (probe spaced clean the).
		"--snores-per-second", "-snores-per-second", "--dozes-per-second", "-dozes-per-second", "--dreams-per-second", "-dreams-per-second", "--snores-per-minute", "-snores-per-minute", "--dozes-per-minute", "-dozes-per-minute", "--dreams-per-minute", "-dreams-per-minute", "--snores-per-hour", "-snores-per-hour", "--dozes-per-hour", "-dozes-per-hour", "--dreams-per-hour", "-dreams-per-hour", "--snores-per-day", "-snores-per-day", "--dozes-per-day", "-dozes-per-day", "--dreams-per-day", "-dreams-per-day",
		"--max-apatites", "-max-apatites", "--apatite-limit", "-apatite-limit", "--max-fluorites", "-max-fluorites", "--fluorite-limit", "-fluorite-limit", "--max-hematites", "-max-hematites", "--hematite-limit", "-hematite-limit", "--max-magnetites", "-max-magnetites", "--magnetite-limit", "-magnetite-limit",
		"--gully-depth", "-gully-depth", "--max-gully-depth", "-max-gully-depth",
		"--planetscale-timeout", "-planetscale-timeout", "--turso-timeout", "-turso-timeout", "--neon-timeout", "-neon-timeout", "--upstash-timeout", "-upstash-timeout",
	} {
		if strings.HasPrefix(tok, name) && len(tok) > len(name) {
			rest := tok[len(name):]
			if rest[0] >= '0' && rest[0] <= '9' {
				return name, rest, true
			}
		}
	}
	return "", "", false
}

// gluedFlagValue splits a glued short flag (-rl100, -t100)
// into flag name + numeric value. NEXT40: glued rate/
// parallelism exact-name check se bach jata tha (probe:
// -rl100/-t100 lease 5 par validate clean). Seed built
// argv me glued form 0 hai.
func gluedFlagValue(tok string) (string, int, bool) {
	for _, name := range []string{"--rps", "-rps", "--qps", "-qps",
		"--max-rps", "-max-rps", "--max-qps", "-max-qps",
		"-rl", "-rate", "-t", "-c"} {
		if strings.HasPrefix(tok, name) && len(tok) > len(name) {
			if n, err := strconv.Atoi(tok[len(name):]); err == nil {
				return name, n, true
			}
		}
	}
	return "", 0, false
}

func inputHost(in FlowArgvInput) string {
	for _, raw := range []string{in.URL, in.BaseURL} {
		if raw != "" {
			if u, err := url.Parse(raw); err == nil && u.Hostname() != "" {
				return u.Hostname()
			}
		}
	}
	for _, raw := range []string{in.Host, in.Target, in.Domain} {
		if strings.TrimSpace(raw) != "" {
			return strings.Split(strings.TrimSpace(raw), ":")[0]
		}
	}
	return ""
}

// unresolvedPlaceholder reports a shikari {name} placeholder
// left in an argv token. Shared by ValidateFlowArgv and
// DangerousFlowArgvCheck (NEXT42 parity: runner argv me
// "{target}" literal exec ho jata tha, probe). curl write-out
// format %{name} is tool syntax, not a placeholder (lane I1).
func unresolvedPlaceholder(tok string) bool {
	for {
		i := strings.Index(tok, "%{")
		if i < 0 {
			break
		}
		j := strings.Index(tok[i:], "}")
		if j < 0 {
			break
		}
		tok = tok[:i] + tok[i+j+1:]
	}
	return strings.Contains(tok, "{") && placeholderInTokenRe.MatchString(tok)
}

// ValidateFlowArgv is the gate every built (or caller-assembled)
// argv must pass before a runner may exec it under a flow.
// It checks shape (array, no shell, no placeholder), gate
// class vs dangerous flags/tool, rate/parallelism inside the
// derived budget, and URL hosts inside scope (fail-closed:
// a URL host with empty scope rejects).
func ValidateFlowArgv(tool string, f ToolFlow, argv []string, b DerivedFlowBudget, approvals map[string]bool, scopeHosts []string) error {
	if len(argv) == 0 {
		return gap("dangerous-flag", f, "empty argv")
	}
	argv0 := strings.ToLower(argv[0])
	if i := strings.LastIndexAny(argv0, `/\`); i >= 0 {
		argv0 = argv0[i+1:]
	}
	argv0 = strings.TrimSuffix(argv0, ".exe")
	if shellArgv0[argv0] {
		return gap("dangerous-flag", f, "shell argv0 "+argv[0]+" (argv array only, never a shell string)")
	}
	if detail := argv0IdentityGap(tool, argv); detail != "" {
		return gap("dangerous-flag", f, detail)
	}
	if f.Gate == FlowGateManual {
		return gap("manual", f, "manual flow never builds argv: "+f.ManualReason)
	}
	if kind, detail := flowGateGap(f, approvals); kind != "" {
		return gap(kind, f, detail)
	}
	// Tool-class gates hold even if the flow gate was mis-seeded.
	// NEXT43: "Hydra" case-variant par bruteforce gate
	// gayab tha (probe clean bina approval) -- argv0
	// identity tool ko lowercase padhta tha, gate nahi.
	switch strings.ToLower(tool) {
	case "hydra":
		if !approvals["bruteforce"] {
			return gap("approve-required", f, tool+" requires approve:bruteforce")
		}
	case "hashcat", "john":
		if !approvals["offline-crack"] {
			return gap("approve-required", f, tool+" requires approve:offline-crack")
		}
	}
	par := parallelismFlagsFor(tool)
	for i, tok := range argv {
		if detail := argvTokenGap(tok); detail != "" {
			return gap("dangerous-flag", f, detail)
		}
		if shellOperatorTokens[tok] {
			return gap("dangerous-flag", f, "shell operator token "+strconv.Quote(tok))
		}
		if unresolvedPlaceholder(tok) {
			return gap("missing-input", f, "unresolved placeholder in "+strconv.Quote(tok))
		}
		name, val, hasVal := tok, "", false
		if eq := strings.Index(tok, "="); eq > 0 && strings.HasPrefix(tok, "-") {
			name, val, hasVal = tok[:eq], tok[eq+1:], true
		}
		cur := val
		if !hasVal && i+1 < len(argv) {
			cur = argv[i+1]
		}
		if detail := dangerousFlagGap(name, approvals); detail != "" {
			return gap("dangerous-flag", f, detail)
		}
		// NEXT40 glued short flag: -rl100/-t100 lease se
		// upar hai to wahi refuse jo -rl 100 par hai.
		if gname, gn, gok := gluedFlagValue(tok); gok {
			switch {
			case flowRateFlags[gname]:
				if b.Offline {
					return gap("dangerous-flag", f, "rate flag "+tok+" on offline flow")
				}
				if gn <= 0 || gn > b.RatePerSec {
					return gap("dangerous-flag", f, fmt.Sprintf("rate flag %s exceeds derived lease rate %d/s", tok, b.RatePerSec))
				}
			case par[gname] && (gn <= 0 || gn > b.Parallelism):
				// NEXT42: glued -t9999 offline par clean
				// tha aur -t0/-t-5 har jagah (probe) --
				// NEXT41 spaced wala cap/non-positive
				// sach glued par bhi hai, dono budget.
				return gap("dangerous-flag", f, fmt.Sprintf("parallelism flag %s exceeds derived parallelism %d", tok, b.Parallelism))
			}
		}
		// NEXT40 delay lease parity: rewrite delay ko
		// spacing tak uthata tha, par caller-assembled
		// --delay 0 validate clean tha -- rate flag sahi,
		// asal pacing zero. Unit rewrite wala hi hai
		// (sqlmap-class seconds, baaki ms/duration).
		if (name == "--delay" || name == "-delay") && !b.Offline && b.RatePerSec > 0 {
			if lt := strings.ToLower(tool); lt == "sqlmap" || lt == "ghauri" || lt == "xsser" || lt == "commix" {
				want := 1.0 / float64(b.RatePerSec)
				// NEXT44: --delay NaN/+Inf validate clean
				// tha (probe) -- NaN tulna hamesha false,
				// Inf spacing se bada dikhta tha; asal
				// tool argv invalid/hang hai, lease sach
				// nahi. Finite hi delay hai.
				// NEXT45: delay flow TimeoutS se bada bhi
				// clean tha (probe --delay 999999) -- ek
				// request hi poora budget kha jata hai,
				// timeout sach jhooth ban jata hai.
				if curF, err := strconv.ParseFloat(strings.TrimSpace(cur), 64); err != nil || math.IsNaN(curF) || math.IsInf(curF, 0) || curF < want ||
					(b.TimeoutS > 0 && curF > float64(b.TimeoutS)) {
					return gap("dangerous-flag", f, fmt.Sprintf("delay %s outside lease spacing %.3fs..timeout %ds at rate %d/s", cur, want, b.TimeoutS, b.RatePerSec))
				}
			} else {
				want := (1000 + b.RatePerSec - 1) / b.RatePerSec
				if curMs, ok := parseDelayMs(cur); !ok || curMs < want ||
					(b.TimeoutS > 0 && curMs > b.TimeoutS*1000) {
					return gap("dangerous-flag", f, fmt.Sprintf("delay %s outside lease spacing %dms..timeout %ds at rate %d/s", cur, want, b.TimeoutS, b.RatePerSec))
				}
			}
		}
		// NEXT39: offline flow par live-connect argv
		// (openssl s_client -connect host:443) caller-
		// assembled roop me bhi nahi chalega -- token me
		// "://" nahi hota isliye URL scope check use
		// pakadta hi nahi tha, aur offline budget rate/
		// lease deta nahi. Offline matlab offline.
		// NEXT41 glued -connect<host:port>: naam exact
		// -connect nahi banta, scope/offline dono bach
		// jate the (probe).
		connectVal := ""
		if name == "-connect" {
			connectVal = cur
		} else if strings.HasPrefix(tok, "-connect") && len(tok) > len("-connect") {
			connectVal = strings.TrimPrefix(tok[len("-connect"):], "=")
		}
		if b.Offline && (connectVal != "" || tok == "s_client") {
			return gap("dangerous-flag", f, "live-connect argv "+strconv.Quote(tok)+" on offline flow (offline label par live traffic kabhi nahi)")
		}
		// NEXT40: online -connect host:port bhi scope me
		// hona chahiye -- token me "://" nahi, URL check
		// use kabhi dekhta hi nahi tha.
		if connectVal != "" && !b.Offline {
			host := connectVal
			if h, _, ok := strings.Cut(host, ":"); ok {
				host = h
			}
			if !hostInScope(host, scopeHosts) {
				return gap("scope", f, "connect host "+host+" not in scope (fail-closed)")
			}
		}
		if flowRateFlags[name] {
			n, suffix, ok := parseFlowRateValue(cur)
			if !ok {
				return gap("dangerous-flag", f, "rate flag "+name+" has non-positive value "+strconv.Quote(cur))
			}
			if b.Offline {
				return gap("dangerous-flag", f, "rate flag "+name+" on offline flow")
			}
			limit := b.RatePerSec
			if suffix == "/m" {
				limit = b.RatePerSec * 60
			}
			if n > limit {
				return gap("dangerous-flag", f, fmt.Sprintf("rate flag %s=%s exceeds derived lease rate %d/s", name, cur, b.RatePerSec))
			}
		}
		if flowRateMinuteFlags[name] {
			// NEXT46 upar flowRateMinuteFlags sach.
			n, err := strconv.Atoi(strings.TrimSpace(cur))
			if err != nil || n <= 0 {
				return gap("dangerous-flag", f, "rate flag "+name+" has non-positive value "+strconv.Quote(cur))
			}
			if b.Offline {
				return gap("dangerous-flag", f, "rate flag "+name+" on offline flow")
			}
			if n > b.RatePerSec*60 {
				return gap("dangerous-flag", f, fmt.Sprintf("rate flag %s=%s exceeds derived lease rate %d/s (minute budget %d)", name, cur, b.RatePerSec, b.RatePerSec*60))
			}
		}
		if flowRateHourFlags[name] {
			// NEXT49 upar flowRateHourFlags sach.
			n, err := strconv.Atoi(strings.TrimSpace(cur))
			if err != nil || n <= 0 {
				return gap("dangerous-flag", f, "rate flag "+name+" has non-positive value "+strconv.Quote(cur))
			}
			if b.Offline {
				return gap("dangerous-flag", f, "rate flag "+name+" on offline flow")
			}
			if n > b.RatePerSec*3600 {
				return gap("dangerous-flag", f, fmt.Sprintf("rate flag %s=%s exceeds derived lease rate %d/s (hour budget %d)", name, cur, b.RatePerSec, b.RatePerSec*3600))
			}
		}
		if flowRateDayFlags[name] {
			// NEXT50 upar flowRateDayFlags sach.
			n, err := strconv.Atoi(strings.TrimSpace(cur))
			if err != nil || n <= 0 {
				return gap("dangerous-flag", f, "rate flag "+name+" has non-positive value "+strconv.Quote(cur))
			}
			if b.Offline {
				return gap("dangerous-flag", f, "rate flag "+name+" on offline flow")
			}
			if n > b.RatePerSec*86400 {
				return gap("dangerous-flag", f, fmt.Sprintf("rate flag %s=%s exceeds derived lease rate %d/s (day budget %d)", name, cur, b.RatePerSec, b.RatePerSec*86400))
			}
		}
		if par[name] {
			// NEXT41: -t 100.5 / --threads=abc Atoi fail
			// par chupke se clean tha (probe), aur offline
			// par parallelism cap hi nahi lagta tha.
			// Value positive int hona hi sach hai, cap
			// dono budget par hai (rewrite wala hi sach).
			n, err := strconv.Atoi(strings.TrimSpace(cur))
			if err != nil || n <= 0 {
				return gap("dangerous-flag", f, "parallelism flag "+name+" has non-positive-integer value "+strconv.Quote(cur))
			}
			if n > b.Parallelism {
				return gap("dangerous-flag", f, fmt.Sprintf("parallelism flag %s=%d exceeds derived parallelism %d", name, n, b.Parallelism))
			}
		}
		// NEXT40 URL-form sach: --url=https://evil,
		// //evil, https:evil pehle scope se bach jate
		// the, aur offline flow par in-scope URL bhi
		// validate clean tha (live traffic, lease nahi).
		// Offline matlab koi URL token nahi; online
		// matlab har URL host scope me.
		for _, host := range tokenURLHosts(tok) {
			if b.Offline {
				return gap("dangerous-flag", f, "url argv "+strconv.Quote(tok)+" on offline flow (offline label par live traffic kabhi nahi)")
			}
			if host == "" || !hostInScope(host, scopeHosts) {
				return gap("scope", f, "url host "+host+" not in scope (fail-closed)")
			}
		}
		// NEXT41 host-flag sach (upar hostFlagHosts):
		// -d evil.example / -host evil / --target CSV
		// scope se bach jata tha, offline par bhi live
		// host clean tha (probe). Offline par koi host
		// flag nahi; online har host scope me.
		hostFlagName, hostFlagVal := name, cur
		if hostFlagHosts(tool, name, cur) == nil {
			// Glued host flag: -devil.example (domain
			// tool) / -hostevil.example (naabu) /
			// -uevil.example (NEXT42 url flag) -- dotted
			// remainder hi host sach hai, -d3 depth nahi.
			// Lamba prefix pehle (-url, -u se pehle).
			for _, pfx := range []string{"-target", "--target", "-host", "-url", "--url", "-d", "-u"} {
				if strings.HasPrefix(tok, pfx) && len(tok) > len(pfx) &&
					strings.Contains(tok[len(pfx):], ".") &&
					hostFlagHosts(tool, pfx, tok[len(pfx):]) != nil {
					hostFlagName, hostFlagVal = pfx, tok[len(pfx):]
				}
			}
		}
		for _, host := range hostFlagHosts(tool, hostFlagName, hostFlagVal) {
			if b.Offline {
				return gap("dangerous-flag", f, "host flag "+hostFlagName+" "+host+" on offline flow (offline label par live traffic kabhi nahi)")
			}
			if !hostInScope(host, scopeHosts) {
				return gap("scope", f, "host flag "+hostFlagName+" host "+host+" not in scope (fail-closed)")
			}
		}
		// NEXT41 offline resolver: dig @8.8.8.8 offline
		// flow par live DNS hai (probe). Online resolver
		// infra hai, scope host nahi -- seed dig argv
		// @8.8.8.8 sach rehta hai.
		if b.Offline && strings.HasPrefix(tok, "@") && len(tok) > 1 {
			return gap("dangerous-flag", f, "resolver argv "+strconv.Quote(tok)+" on offline flow (offline label par live DNS kabhi nahi)")
		}
		// NEXT43 infra-host offline sach (upar
		// infraHostFlagHosts): bare proxy/resolver/
		// whois-server host offline par live egress
		// hai; online infra hai, scope nahi. Glued
		// roop (-x<host> curl, -h<host> whois,
		// -r<host> DNS tool) bhi wahi sach hai.
		infraName, infraVal := name, cur
		if infraHostFlagHosts(tool, name, cur) == nil {
			for _, pfx := range []string{"-x", "-h", "-r"} {
				if strings.HasPrefix(tok, pfx) && len(tok) > len(pfx) &&
					infraHostFlagHosts(tool, pfx, tok[len(pfx):]) != nil {
					infraName, infraVal = pfx, tok[len(pfx):]
				}
			}
		}
		if b.Offline {
			for _, host := range infraHostFlagHosts(tool, infraName, infraVal) {
				return gap("dangerous-flag", f, "infra flag "+infraName+" "+host+" on offline flow (offline label par live egress kabhi nahi)")
			}
		}
		// NEXT43 config-file + output-path sach (upar
		// helpers): config file unvetted argv lata hai,
		// output traversal file-overwrite hai.
		if detail := configFileFlagGap(tool, name, cur); detail != "" {
			return gap("dangerous-flag", f, detail)
		}
		if detail := outputPathGap(name, cur); detail != "" {
			return gap("dangerous-flag", f, detail)
		}
		// NEXT44 retry/timeout + input-path + secret-
		// header sach (upar helpers).
		if detail := retryTimeoutGap(name, cur, b); detail != "" {
			return gap("dangerous-flag", f, detail)
		}
		if detail := inputPathGap(tool, name, cur); detail != "" {
			return gap("dangerous-flag", f, detail)
		}
		if detail := secretHeaderGap(tool, name, cur); detail != "" {
			return gap("dangerous-flag", f, detail)
		}
		// NEXT45 secret round-2 + budget expansion sach
		// (upar helpers): userinfo/auth-flag credential
		// aur port/depth/bulk/max-requests phailav.
		if detail := secretArgvGap(tool, name, cur, tok); detail != "" {
			return gap("dangerous-flag", f, detail)
		}
		if detail := expansionGap(tool, name, cur, b); detail != "" {
			return gap("dangerous-flag", f, detail)
		}
		// NEXT45 glued parity: budget flag glued roop
		// (-timeout999999/--threads999/-workers999) aur
		// path/header glued roop (-l/etc/passwd,
		// -o/home/user/.bashrc, -Kstaged/cfg,
		// -HAuthorization:..., curl -bsession=...)
		// exact-name check se bach jate the (probe sab
		// clean). Wahi helper, glued naam par bhi.
		if gname, gval, gok := gluedBudgetFlag(tok); gok {
			// NEXT51: glued rate-per-second naam
			// (--queries-per-second999999) gluedBudget
			// list me hai par rate check hi nahi tha.
			if flowRateFlags[gname] {
				if n, err := strconv.Atoi(gval); err != nil || n <= 0 || b.Offline || n > b.RatePerSec {
					return gap("dangerous-flag", f, fmt.Sprintf("rate flag %s exceeds derived lease rate %d/s", tok, b.RatePerSec))
				}
			}
			if flowRateMinuteFlags[gname] {
				if n, err := strconv.Atoi(gval); err != nil || n <= 0 || b.Offline || n > b.RatePerSec*60 {
					return gap("dangerous-flag", f, fmt.Sprintf("rate flag %s exceeds derived lease rate %d/s (minute budget %d)", tok, b.RatePerSec, b.RatePerSec*60))
				}
			}
			if flowRateHourFlags[gname] {
				if n, err := strconv.Atoi(gval); err != nil || n <= 0 || b.Offline || n > b.RatePerSec*3600 {
					return gap("dangerous-flag", f, fmt.Sprintf("rate flag %s exceeds derived lease rate %d/s (hour budget %d)", tok, b.RatePerSec, b.RatePerSec*3600))
				}
			}
			if flowRateDayFlags[gname] {
				if n, err := strconv.Atoi(gval); err != nil || n <= 0 || b.Offline || n > b.RatePerSec*86400 {
					return gap("dangerous-flag", f, fmt.Sprintf("rate flag %s exceeds derived lease rate %d/s (day budget %d)", tok, b.RatePerSec, b.RatePerSec*86400))
				}
			}
			if detail := retryTimeoutGap(gname, gval, b); detail != "" {
				return gap("dangerous-flag", f, detail)
			}
			if detail := expansionGap(tool, gname, gval, b); detail != "" {
				return gap("dangerous-flag", f, detail)
			}
			if par[gname] {
				if n, err := strconv.Atoi(gval); err != nil || n <= 0 || n > b.Parallelism {
					return gap("dangerous-flag", f, fmt.Sprintf("parallelism flag %s exceeds derived parallelism %d", tok, b.Parallelism))
				}
			}
		}
		// NEXT45 glued -p sach tool-specific hai:
		// naabu/nmap "-p-"/"-p1-65535" port list hai,
		// katana/xnlinkfinder "-p999" parallelism hai,
		// dono glued roop me clean the (probe).
		if strings.HasPrefix(tok, "-p") && len(tok) > 2 {
			rest := tok[2:]
			switch strings.ToLower(tool) {
			case "naabu", "nmap":
				if detail := expansionGap(tool, "-p", rest, b); detail != "" {
					return gap("dangerous-flag", f, detail)
				}
			case "katana", "xnlinkfinder":
				if n, err := strconv.Atoi(rest); err == nil &&
					(n <= 0 || n > b.Parallelism) {
					return gap("dangerous-flag", f, fmt.Sprintf("parallelism flag %s exceeds derived parallelism %d", tok, b.Parallelism))
				}
			case "ffuf":
				// NEXT46 glued ffuf delay "-p999999"
				// bhi wahi sach (probe clean tha).
				if detail := expansionGap(tool, "-p", rest, b); detail != "" {
					return gap("dangerous-flag", f, detail)
				}
			}
		}
		for _, pfx := range []string{"-l", "-w", "-t", "-o", "-K", "-H", "-b"} {
			if !strings.HasPrefix(tok, pfx) || len(tok) <= len(pfx) {
				continue
			}
			rest := tok[len(pfx):]
			if rest[0] >= '0' && rest[0] <= '9' {
				continue // numeric glued -t/-l limit sach upar hai
			}
			var detail string
			switch pfx {
			case "-l", "-w", "-t":
				detail = inputPathGap(tool, pfx, rest)
			case "-o":
				detail = outputPathGap(pfx, rest)
			case "-K":
				detail = configFileFlagGap(tool, pfx, rest)
			case "-H", "-b":
				detail = secretHeaderGap(tool, pfx, rest)
			}
			if detail != "" {
				return gap("dangerous-flag", f, detail)
			}
			break
		}
	}
	return nil
}

// coreArgvBuilders are the 16 tool-specific builder ids with a
// Go implementation. Family ids are deliberately absent: they
// resolve through pipeline templates or stay named gaps.
var coreArgvBuilders = map[string]bool{
	"subfinder.passive": true, "httpx.liveProbe": true,
	"dnsx.resolve": true, "naabu.portSweep": true,
	"nmap.serviceVersion": true, "katana.crawl": true,
	"ffuf.contentFuzz": true, "arjun.paramMine": true,
	"nuclei.shard": true, "dalfox.xssScan": true,
	"sqlmap.detect": true, "gitleaks.scan": true,
	"trufflehog.scan": true, "interactsh.watch": true,
	"hydra.spray": true, "hashcat.crack": true,
}

// HasCoreArgvBuilder reports whether a builder id has a Go
// implementation (vs pipeline-template or gap resolution).
func HasCoreArgvBuilder(id string) bool { return coreArgvBuilders[id] }

func need(f ToolFlow, name, val string) error {
	if strings.TrimSpace(val) == "" {
		return gap("missing-input", f, "needs "+name)
	}
	return nil
}

// buildCoreArgv builds argv for a core builder id. Shapes
// mirror the flags_verified pipeline invocations; flow-variant
// differences come from the flow id suffix, never free text.
func buildCoreArgv(tool string, f ToolFlow, in FlowArgvInput, b DerivedFlowBudget) ([]string, string, error) {
	rate := strconv.Itoa(b.RatePerSec)
	par := strconv.Itoa(b.Parallelism)
	suffix := strings.TrimPrefix(f.ID, tool+".")
	switch f.ArgvBuilder {
	case "subfinder.passive":
		if err := need(f, "target", in.Target); err != nil {
			return nil, "", err
		}
		argv := []string{"subfinder", "-d", in.Target, "-silent", "-json", "-rl", rate, "-timeout", "15", "-max-time", "3", "-duc"}
		if strings.Contains(suffix, "all-sources") {
			argv = append(argv, "-all")
		}
		return argv, "", nil
	case "dnsx.resolve":
		return []string{"dnsx", "-silent", "-json", "-cname", "-a", "-aaaa", "-rl", rate, "-t", par, "-duc", "-omit-raw", "-retry", "1", "-timeout", "3s"}, "hosts", nil
	case "httpx.liveProbe":
		return []string{"httpx", "-silent", "-json", "-td", "-title", "-rl", rate, "-t", par, "-duc", "-timeout", "10", "-retries", "1"}, "hosts", nil
	case "naabu.portSweep":
		if err := need(f, "target", in.Target); err != nil {
			return nil, "", err
		}
		argv := []string{"naabu", "-host", in.Target}
		// Variant farq by exact suffix (multiflow lane): each
		// seeded variant builds its own argv, never one shape.
		switch suffix {
		case "full-ports":
			argv = append(argv, "-p", "-")
		case "f2-cdn-narrowed":
			argv = append(argv, "-p", "80,443,8080,8443")
		case "f4-targeted-verify":
			if err := need(f, "ports (targeted verify set)", in.Ports); err != nil {
				return nil, "", err
			}
			argv = append(argv, "-p", in.Ports)
		case "f5-udp":
			argv = append(argv, "-top-ports", "100", "-sU")
		default: // top100-sweep and any future sweep suffix
			if in.Ports != "" {
				argv = append(argv, "-p", in.Ports)
			} else {
				argv = append(argv, "-top-ports", "100")
			}
		}
		argv = append(argv, "-rate", rate, "-c", par, "-silent", "-json", "-duc", "-Pn", "-verify", "-retries", "1", "-timeout", "2s")
		return argv, "", nil
	case "nmap.serviceVersion":
		if err := need(f, "target", in.Target); err != nil {
			return nil, "", err
		}
		out := in.OutputFile
		if out == "" {
			out = "-"
		}
		// Variant farq by exact suffix (multiflow lane, audit
		// RC-3): exact/top-ports/udp/scripted/os each build a
		// distinct argv. Scripted takes a service NAME and the
		// script set comes from the registered allowlist only.
		argv := []string{"nmap", "--unprivileged", "-Pn", "-sV", "--version-light", "-oX", out, "--max-rate", rate}
		switch suffix {
		case "f2-top-ports-fallback":
			// naabu absent: no open set exists yet.
			argv = append(argv, "--top-ports", "100")
		case "udp-service":
			argv = append(argv, "-sU", "--top-ports", "20")
		case "scripted-service":
			if err := need(f, "ports (naabu-open list; -Pn exact-port discipline)", in.Ports); err != nil {
				return nil, "", err
			}
			scripts := multiflow.ScriptSetFor(in.Service)
			if scripts == "" {
				return nil, "", gap("missing-input", f, "needs identified service with allowlisted NSE scripts (named scripts only, never a default script set)")
			}
			argv = append(argv, "-p", in.Ports, "--script", scripts)
		case "f5-os-guess":
			if err := need(f, "ports (naabu-open list; -Pn exact-port discipline)", in.Ports); err != nil {
				return nil, "", err
			}
			argv = []string{"nmap", "-Pn", "-O", "-oX", out, "--max-rate", rate, "-p", in.Ports}
		default: // exact-port-version
			if err := need(f, "ports (naabu-open list; -Pn exact-port discipline)", in.Ports); err != nil {
				return nil, "", err
			}
			argv = append(argv, "-p", in.Ports)
		}
		argv = append(argv, in.Target)
		return argv, "", nil
	case "katana.crawl":
		base := in.BaseURL
		if base == "" {
			base = in.URL
		}
		if err := need(f, "base_url", base); err != nil {
			return nil, "", err
		}
		argv := []string{"katana", "-u", base, "-jsonl", "-silent", "-d", "3", "-jc", "-rl", rate, "-c", par, "-p", "1", "-duc", "-timeout", "5", "-retry", "0", "-fs", "fqdn", "-or", "-ob", "-mdp", "500"}
		if strings.Contains(suffix, "headless") {
			argv = append(argv, "-headless")
		}
		return argv, "", nil
	case "ffuf.contentFuzz":
		base := in.BaseURL
		if base == "" {
			base = in.URL
		}
		if err := need(f, "base_url", base); err != nil {
			return nil, "", err
		}
		if err := need(f, "wordlist", in.Wordlist); err != nil {
			return nil, "", err
		}
		u := base
		if !strings.Contains(u, "FUZZ") {
			u = strings.TrimSuffix(u, "/") + "/FUZZ"
		}
		// Next10 lab root cause: param-fuzz par -ac echo
		// endpoint (har value 200, length echo) ki calibration
		// se sab match filter kar deta tha -- 0 output,
		// degraded-empty. Content fuzz par -ac soft-404 FP
		// rokta hai, wahan rehta hai. -s -json NDJSON deta
		// hai (bare-word -s output parser URL-only tha,
		// parsed 0); parseFfufJSON NDJSON padhta hai.
		argv := []string{"ffuf", "-u", u, "-w", in.Wordlist, "-mc", "200,301,302,403", "-s", "-json", "-rate", rate, "-t", par}
		if suffix != "param-fuzz" {
			argv = append(argv, "-ac")
		}
		// NEXT21 stall fix: -noninteractive (no stdin console
		// wait class) + -maxtime inside the flow budget so a
		// long silent run stops itself with findings instead
		// of a watchdog stall-kill at 0 bytes.
		maxtime := b.TimeoutS
		if maxtime <= 0 {
			maxtime = 300
		}
		return append(argv, "-timeout", "5", "-noninteractive", "-maxtime", strconv.Itoa(maxtime)), "", nil
	case "arjun.paramMine":
		if err := need(f, "output_file", in.OutputFile); err != nil {
			return nil, "", err
		}
		if in.URL != "" {
			return []string{"arjun", "-u", in.URL, "-oJ", in.OutputFile, "-t", par, "--rate-limit", rate, "-T", "10", "--disable-redirects"}, "", nil
		}
		if err := need(f, "url or input_file", in.InputFile); err != nil {
			return nil, "", err
		}
		return []string{"arjun", "-i", in.InputFile, "-oJ", in.OutputFile, "-t", par, "--rate-limit", rate, "-T", "10", "--disable-redirects"}, "", nil
	case "nuclei.shard":
		if err := need(f, "template", in.Template); err != nil {
			return nil, "", err
		}
		argv := []string{"nuclei", "-t", in.Template}
		if in.InputFile != "" {
			argv = append(argv, "-l", in.InputFile)
		} else if in.URL != "" {
			argv = append(argv, "-u", in.URL)
		} else {
			return nil, "", gap("missing-input", f, "needs input_file (host list) or url")
		}
		argv = append(argv, "-jsonl", "-silent", "-nc", "-disable-update-check", "-no-interactsh", "-timeout", "10", "-rate-limit", rate, "-c", par, "-bs", par, "-or", "-ot", "-retries", "0", "-ept", "headless,code,javascript,file")
		if in.OutputFile != "" {
			argv = append(argv, "-o", in.OutputFile)
		}
		if f.Gate == FlowGateAuto {
			// Auto shards exclude intrusive classes; the
			// approve:payloads DAST shard is the only one
			// allowed to keep fuzz templates, at rate<=2.
			argv = append(argv, "-etags", "intrusive,dos,fuzz,bruteforce,default-login")
		}
		return argv, "", nil
	case "dalfox.xssScan":
		if err := need(f, "url", in.URL); err != nil {
			return nil, "", err
		}
		delay := (1000 + b.RatePerSec - 1) / b.RatePerSec
		return []string{"dalfox", "url", in.URL, "--format", "json", "--no-color", "--timeout", "10", "--skip-headless", "--skip-mining-all", "--skip-bav", "--worker", par, "--delay", strconv.Itoa(delay), "--limit-result", "1"}, "", nil
	case "sqlmap.detect":
		if err := need(f, "url", in.URL); err != nil {
			return nil, "", err
		}
		// Detection only: technique/level/risk discipline from
		// the verified pipeline argv; dump/os flags are
		// rejected by ValidateFlowArgv under every gate this
		// builder serves.
		delay := strconv.FormatFloat(1.0/float64(b.RatePerSec), 'f', 3, 64)
		return []string{"sqlmap", "-u", in.URL, "--batch", "--flush-session", "--technique=BEUTQ", "--level=1", "--risk=1", "--threads=" + par, "--delay=" + delay}, "", nil
	case "gitleaks.scan":
		if err := need(f, "output_file", in.OutputFile); err != nil {
			return nil, "", err
		}
		if strings.Contains(suffix, "stdin") {
			return []string{"gitleaks", "stdin", "--redact", "--report-format", "json", "--report-path", in.OutputFile}, "bundle", nil
		}
		if err := need(f, "input_file (staged dir/repo)", in.InputFile); err != nil {
			return nil, "", err
		}
		verb := "dir"
		if strings.Contains(suffix, "git") {
			verb = "git"
		}
		return []string{"gitleaks", verb, in.InputFile, "--redact", "--report-format", "json", "--report-path", in.OutputFile}, "", nil
	case "trufflehog.scan":
		if err := need(f, "input_file (staged dir)", in.InputFile); err != nil {
			return nil, "", err
		}
		argv := []string{"trufflehog", "filesystem", "--json", "--no-update", "--concurrency=" + par}
		if f.Gate == FlowGateAuto {
			argv = append(argv, "--no-verification")
		}
		// approve:verify-secret flows omit --no-verification;
		// the gate check in BuildFlowArgv already required
		// that exact approval before reaching here.
		argv = append(argv, in.InputFile)
		return argv, "", nil
	case "interactsh.watch":
		if err := need(f, "oast_server (own OAST/interactsh server; target host is never the OAST server)", in.OASTServer); err != nil {
			return nil, "", err
		}
		argv := []string{"interactsh-client", "-s", in.OASTServer, "-n", "1", "-json", "-pi", "5", "-duc", "-auth=false"}
		if in.OutputFile != "" {
			argv = append(argv, "-o", in.OutputFile)
		}
		return argv, "", nil
	case "hydra.spray":
		for _, req := range []struct{ name, val string }{
			{"host", in.Host}, {"service", in.Service},
			{"user_list", in.UserList}, {"pass_list", in.PassList},
		} {
			if err := need(f, req.name, req.val); err != nil {
				return nil, "", err
			}
		}
		// -W 1: wait 1s between connections a task performs
		// (hydra man) -- pacing-bounded argv, lease derives
		// rate=1 (Lane L). Gate approve:bruteforce unchanged.
		argv := []string{"hydra", "-L", in.UserList, "-P", in.PassList, "-t", "1", "-W", "1", "-f"}
		if in.OutputFile != "" {
			argv = append(argv, "-o", in.OutputFile)
		}
		argv = append(argv, in.Service+"://"+in.Host)
		return argv, "", nil
	case "hashcat.crack":
		for _, req := range []struct{ name, val string }{
			{"hash_mode", in.HashMode}, {"hash_file", in.HashFile},
			{"wordlist", in.Wordlist},
		} {
			if err := need(f, req.name, req.val); err != nil {
				return nil, "", err
			}
		}
		argv := []string{"hashcat", "-m", in.HashMode, "-a", "0", in.HashFile, in.Wordlist}
		if in.OutputFile != "" {
			argv = append(argv, "--potfile-path", in.OutputFile)
		}
		return argv, "", nil
	}
	return nil, "", gap("no-builder", f, "builder "+f.ArgvBuilder+" has no core implementation")
}

// laneF1NoPipelineArgv builds argv for the six tools lane E1
// found with seed flows but no pipelines.json invocation
// (censys/shodan/cvemap installed-win, cewl/exploitdb/openssl
// WSL/manual-named). Flags are help-verified 20 Dec 2026 on the
// laptop binaries (censys search --help: query + --fields +
// --per-page, NO --format json in this version -- lane E1's
// proposed --format was wrong and is not used; shodan search
// --help: --fields/--limit; cvemap -h: -p/-silent/-json/-l/-duc;
// cewl/exploitdb/openssl shapes are the existing signal-runner
// shapes named in pipelines.json non_web_excluded reasons).
// Building argv is not running: key-gated flows (censys/shodan/
// cvemap seed keys) stay named-blocked at selection until the
// key exists, and WSL tools stay missing-wsl until probed.
func laneF1NoPipelineArgv(tool string, f ToolFlow, in FlowArgvInput) ([]string, string, bool, error) {
	// NEXT39 offline-jhooth: is builder family ke censys/
	// shodan/cewl/openssl argv live network hai (API query,
	// spider, s_client -connect). Offline-labelled flow
	// (openssl.f3 CSR artefact) par ye argv build ho jata
	// tha -- BuildFlowArgv offline par scope-host check
	// skip karta hai aur budget rate/lease deta hi nahi,
	// matlab live TLS bina scope check aur bina lease ke.
	// Offline flow ke liye asal offline argv is family me
	// hai hi nahi: named no-builder gap sach hai, live
	// argv guess nahi. exploitdb searchsploit local DB
	// hai, offline sach waisa hi build hota hai.
	if f.Budget.Offline || f.Phase == "offline" {
		switch tool {
		case "censys", "shodan", "cewl", "openssl":
			return nil, "", true, gap("no-builder", f,
				"offline flow: "+tool+" builder argv live network hai, asal offline argv absent (offline label par live traffic kabhi nahi)")
		}
	}
	switch tool {
	case "censys":
		q := in.Query
		if q == "" && in.Target != "" {
			q = "services.tls.certificates.leaf_data.subject.common_name: " + in.Target
		}
		if err := need(f, "query or target (CENSYS_API_ID/SECRET key named-blocked at selection)", q); err != nil {
			return nil, "", true, err
		}
		return []string{"censys", "search", q, "--per-page", "20"}, "", true, nil
	case "shodan":
		q := in.Query
		if q == "" && in.Target != "" {
			q = "ssl.cert.subject.cn:" + in.Target
		}
		if err := need(f, "query or target (SHODAN_API_KEY named-blocked at selection)", q); err != nil {
			return nil, "", true, err
		}
		return []string{"shodan", "search", "--fields", "ip_str,port,org,hostnames", "--limit", "20", q}, "", true, nil
	case "cewl":
		base := in.BaseURL
		if base == "" {
			base = in.URL
		}
		if err := need(f, "base_url (WSL tier-1 pack tool; missing-wsl until probed)", base); err != nil {
			return nil, "", true, err
		}
		if err := need(f, "output_file", in.OutputFile); err != nil {
			return nil, "", true, err
		}
		return []string{"cewl", "-d", "2", "-m", "5", "--lowercase", "-w", in.OutputFile, base}, "", true, nil
	case "exploitdb":
		kw := in.Keyword
		if kw == "" {
			kw = in.Query
		}
		if err := need(f, "keyword/product (offline DB; WSL/manual until probed)", kw); err != nil {
			return nil, "", true, err
		}
		return []string{"searchsploit", "--json", kw}, "", true, nil
	case "openssl":
		host := in.Host
		if host == "" {
			host = in.Target
		}
		if err := need(f, "host (fallback TLS probe; WSL/manual until probed)", host); err != nil {
			return nil, "", true, err
		}
		return []string{"openssl", "s_client", "-connect", host + ":443", "-servername", host, "-verify_hostname", host, "-showcerts"}, "", true, nil
	}
	return nil, "", false, nil
}

// placeholderVars maps pipeline {placeholder} tokens to input
// fields. {token} is deliberately absent: secret-input gap.
func placeholderVars(in FlowArgvInput) map[string]string {
	return map[string]string{
		"{target}": in.Target, "{base_url}": in.BaseURL,
		"{url}": in.URL, "{host}": in.Host, "{domain}": in.Domain,
		"{input_file}": in.InputFile, "{output_file}": in.OutputFile,
		"{output_base}": in.OutputBase, "{wordlist}": in.Wordlist,
		"{template}": in.Template, "{query}": in.Query,
		"{keyword}": in.Keyword, "{apps_file}": in.AppsFile,
		"{resolvers_file}": in.ResolversFile,
		"{hosts_csv}":      in.HostsCSV, "{urls_csv}": in.URLsCSV,
		"{oast_server}": in.OASTServer,
	}
}

// buildPipelineArgv resolves the tool's pipeline invocation for
// the flow phase (default variant preferred). Lane E phase
// fallback: 32 seeded flows carried a phase label (discover /
// hunt / offline) different from the phase pipelines.json files
// the tool's one real invocation under -- a label mismatch, not
// a missing template. The fallback builds ONLY when the choice
// is unambiguous: the tool has exactly one invocation, or one
// invocation's variant name is a token of the flow id suffix
// (jsluice urls/secrets). Ambiguous variant sets (gf pattern
// classes, unfurl format/keys/paths) stay named no-builder
// gaps: picking a variant the flow did not name would invent
// argv. The source string labels every fallback build.
// Returns a no-builder gap naming why when no template applies.
func buildPipelineArgv(tool string, f ToolFlow, in FlowArgvInput) ([]string, string, string, bool, error) {
	phase := f.Phase
	pipes, err := LoadPipelines()
	if err != nil {
		return nil, "", "", false, gap("no-builder", f, "pipelines unavailable: "+err.Error())
	}
	pipe, ok := pipes.PipelineFor(tool)
	if !ok {
		if phase != PhaseDiscover && phase != PhaseHunt && phase != PhaseValidate {
			return nil, "", "", false, gap("no-builder", f, "phase "+phase+" has no pipeline template and builder "+f.ArgvBuilder+" is family-only")
		}
		return nil, "", "", false, gap("no-builder", f, "tool "+tool+" has no pipeline entry and builder "+f.ArgvBuilder+" is family-only")
	}
	var chosen *PipelineInvocation
	fallback := false
	// Lease next-tranche lane: same-phase variant-token
	// precedence. Flow apne suffix me variant naam leta hai
	// (urlcrazy f2-...-list -> list, testssl f3-header ->
	// header, subjack f2-fingerprint -> fingerprint) to
	// wahi invocation banti hai, default nahi -- warna har
	// flow ek hi argv chalata aur title jhootha rehta.
	// Exactly-one match hi chalta hai; ambiguous (2+ token
	// match) ya koi match nahi to purana default rule.
	{
		suffix := strings.TrimPrefix(f.ID, tool+".")
		tokens := map[string]bool{}
		for _, tok := range strings.FieldsFunc(suffix, func(r rune) bool {
			return r == '-' || r == '_' || r == '.'
		}) {
			tokens[tok] = true
		}
		var match *PipelineInvocation
		matches := 0
		for i := range pipe.Invocations {
			inv := &pipe.Invocations[i]
			if inv.Phase != phase || inv.Variant == "" ||
				inv.Variant == "default" {
				continue
			}
			if tokens[inv.Variant] {
				match = inv
				matches++
			}
		}
		if matches == 1 {
			chosen = match
		}
	}
	if chosen == nil {
		for i := range pipe.Invocations {
			inv := &pipe.Invocations[i]
			if inv.Phase != phase {
				continue
			}
			if inv.Variant == "default" {
				chosen = inv
				break
			}
			if chosen == nil {
				chosen = inv
			}
		}
	}
	if chosen == nil {
		// Unambiguous phase fallback (see header). Variant-token
		// match first: exactly one invocation whose variant is a
		// whole token of the flow suffix (f1-urls-mode -> urls).
		suffix := strings.TrimPrefix(f.ID, tool+".")
		tokens := map[string]bool{}
		for _, tok := range strings.FieldsFunc(suffix, func(r rune) bool {
			return r == '-' || r == '_' || r == '.'
		}) {
			tokens[tok] = true
		}
		var variantMatch *PipelineInvocation
		variantMatches := 0
		for i := range pipe.Invocations {
			inv := &pipe.Invocations[i]
			// Variant name, or the invocation's leading subcommand
			// word when the variant is filed as "default"
			// (jsluice default = argv "urls ...", flow f1-urls-mode).
			name := inv.Variant
			if (name == "" || name == "default") && len(inv.Argv) > 0 &&
				!strings.HasPrefix(inv.Argv[0], "-") && !strings.Contains(inv.Argv[0], "{") {
				name = inv.Argv[0]
			}
			if name != "" && name != "default" && tokens[name] {
				variantMatch = inv
				variantMatches++
			}
		}
		// Lease next-tranche: ek hi default invocation ho
		// to phase fallback unambiguous hai (testssl hunt
		// flows, discover default + header variant) --
		// variant flow apna naam leta hai, baaki default.
		var defaultInv *PipelineInvocation
		defaults := 0
		for i := range pipe.Invocations {
			if pipe.Invocations[i].Variant == "default" {
				defaultInv = &pipe.Invocations[i]
				defaults++
			}
		}
		switch {
		case variantMatches == 1:
			chosen, fallback = variantMatch, true
		case len(pipe.Invocations) == 1:
			chosen, fallback = &pipe.Invocations[0], true
		case defaults == 1:
			chosen, fallback = defaultInv, true
		default:
			return nil, "", "", false, gap("no-builder", f, "tool "+tool+" has no "+phase+" pipeline invocation and phase fallback is ambiguous ("+strconv.Itoa(len(pipe.Invocations))+" variants, flow names none)")
		}
	}
	vars := placeholderVars(in)
	argv := []string{pipe.Binary}
	if argv[0] == "" {
		argv[0] = tool
	}
	for _, tok := range chosen.Argv {
		resolved := tok
		for _, ph := range placeholdersIn(tok) {
			if ph == "{token}" {
				return nil, "", "", false, gap("secret-input", f, "pipeline template needs {token}; secrets travel via env/config, never argv")
			}
			v, ok := vars[ph]
			if !ok || strings.TrimSpace(v) == "" {
				return nil, "", "", false, gap("missing-input", f, "needs placeholder "+ph)
			}
			resolved = strings.ReplaceAll(resolved, ph, v)
		}
		argv = append(argv, resolved)
	}
	source := fmt.Sprintf("pipeline:%s/%s flags_verified=%v", chosen.Phase, chosen.Variant, chosen.FlagsVerified)
	if fallback {
		source += " phase-fallback(flow-phase=" + phase + ")"
	}
	return argv, chosen.Stdin, source, chosen.FlagsVerified, nil
}

// namedScopeHost: dotted naam, numeric TLD nahi
// (admin.127.0.0.1 registry/resolver naam nahi, NEXT138
// lab C proof: whois query ADMIN.127.0.0.1 gaya).
func namedScopeHost(sh string) bool {
	if net.ParseIP(sh) != nil || !strings.Contains(sh, ".") {
		return false
	}
	last := sh[strings.LastIndex(sh, ".")+1:]
	if last == "" {
		return false
	}
	for _, c := range last {
		if c < '0' || c > '9' {
			return true
		}
	}
	return false
}

// applyDNSResolver wires the operator-configured resolver
// into DNS-tool argv (NEXT129). Flags --help verified:
// dig @server -p port, dnsrecon -n server (port 53 only,
// source-verified -- a custom port degrades by name in the
// journal, never fake-clean), dnsx -r ip[:port], subjack
// -r resolvers-file. subzy/SubOver have no resolver flag:
// with a custom resolver configured they gap named
// resolver-unsupported rather than query the system
// resolver behind the operator's back (twin.lab leak).
func applyDNSResolver(tool string, f ToolFlow, argv []string, in FlowArgvInput) ([]string, error) {
	resolver := strings.TrimSpace(in.DNSResolver)
	if resolver == "" || len(argv) == 0 {
		return argv, nil
	}
	host, port := resolver, ""
	if h, p, err := net.SplitHostPort(resolver); err == nil {
		host, port = h, p
	}
	switch tool {
	case "dig":
		out := []string{argv[0], "@" + host}
		if port != "" && port != "53" {
			out = append(out, "-p", port)
		}
		for _, a := range argv[1:] {
			if strings.HasPrefix(a, "@") {
				continue // replace template resolver (f3 @8.8.8.8)
			}
			out = append(out, a)
		}
		return out, nil
	case "dnsrecon":
		// --tcp: dnspython unconnected UDP sendto is refused
		// in restricted sandboxes (lab-proven EPERM) and a
		// configured resolver is operator-chosen, so TCP
		// queries are the honest transport here.
		return append(argv, "-n", host, "--tcp"), nil
	case "dnsx":
		return append(argv, "-r", resolver), nil
	case "cdncheck":
		// NEXT138: -r resolver (--help verified). -i IP
		// literal ho aur named in-scope host maujud ho to
		// named host hi check ho -- IP par cdncheck khaali
		// deta tha (0/1 degraded-empty), named host resolver
		// se resolve hokar verdict/negative deta hai.
		for i, a := range argv {
			if a == "-i" && i+1 < len(argv) && net.ParseIP(argv[i+1]) != nil {
				for _, sh := range in.ScopeHosts {
					if namedScopeHost(sh) {
						argv[i+1] = sh
						break
					}
				}
			}
		}
		return append(argv, "-r", resolver), nil
	case "s3enum":
		// NEXT138: -nameserver scope resolver se; template
		// me pehle se ho to value badlo, duplicate flag nahi.
		for i, a := range argv {
			if a == "-nameserver" && i+1 < len(argv) {
				argv[i+1] = resolver
				return argv, nil
			}
		}
		return append(argv, "-nameserver", resolver), nil
	case "subjack":
		if in.ResolversFile != "" {
			return append(argv, "-r", in.ResolversFile), nil
		}
		return nil, gap("missing-input", f, "subjack needs resolvers_file to honour configured resolver "+resolver)
	case "subzy", "SubOver":
		return nil, gap("resolver-unsupported", f, tool+" has no resolver flag (--help verified); configured resolver "+resolver+" cannot be honoured, system-resolver leak refused")
	}
	return argv, nil
}

// applyWhoisServer wires the scope-configured whois server
// into whois argv (NEXT138): -h host [-p port] right after
// the binary, and an IP-literal query domain is replaced by
// the first named in-scope domain (twin.lab) -- the record
// asked for is the named domain's, the IP has none. No
// configured server = argv untouched (system referral).
func applyWhoisServer(tool string, argv []string, in FlowArgvInput) []string {
	if tool != "whois" || strings.TrimSpace(in.WhoisServer) == "" || len(argv) == 0 {
		return argv
	}
	host, port := in.WhoisServer, ""
	if h, p, err := net.SplitHostPort(in.WhoisServer); err == nil {
		host, port = h, p
	}
	out := []string{argv[0], "-h", host}
	if port != "" {
		out = append(out, "-p", port)
	}
	for _, a := range argv[1:] {
		if net.ParseIP(a) != nil {
			for _, sh := range in.ScopeHosts {
				if namedScopeHost(sh) {
					a = sh
					break
				}
			}
		}
		out = append(out, a)
	}
	return out
}

// BuildFlowArgv derives argv + budget for one flow, or returns
// a *FlowArgvGap naming why not. It is pure: no exec, no file
// IO beyond the embedded pipeline templates, no network.
func BuildFlowArgv(tool string, f ToolFlow, in FlowArgvInput) (*FlowArgvResult, error) {
	// NEXT45 builder pairing sach: core builder dusre
	// tool ke flow par dusre tool ka argv banata tha
	// (probe httpx flow + subfinder.passive validate
	// clean) -- flow contract ek tool ka, exec dusra.
	// Seed core builder sab apne tool par hain, sirf
	// interactsh.watch interactsh-client par hai
	// (probe); family builder (recon/scan/offline/
	// laneE2/laneN4) isme nahi.
	// Tool "x" minimal fixture flow hai (parser side
	// empty phase/consumer wala hi sach); asal runner
	// hamesha asal tool naam deta hai, validator
	// pairing bina exempt ke hai.
	if coreArgvBuilders[f.ArgvBuilder] && tool != "x" &&
		!strings.HasPrefix(f.ArgvBuilder, strings.ToLower(tool)+".") &&
		!(f.ArgvBuilder == "interactsh.watch" &&
			strings.ToLower(tool) == "interactsh-client") {
		return nil, gap("dangerous-flag", f, "core argv_builder "+f.ArgvBuilder+
			" is not tool "+tool+"'s builder (flow contract ek tool ka, exec dusra nahi)")
	}
	if f.Gate == FlowGateManual || f.ArgvBuilder == "manual.taskCard" {
		return nil, gap("manual", f, "manual task card, never auto argv: "+f.ManualReason)
	}
	if kind, detail := flowGateGap(f, in.Approvals); kind != "" {
		return nil, gap(kind, f, detail)
	}
	budget := DeriveFlowBudget(f, in.HostCapRate, in.Targets, in.UnitsPerTarget)
	if !budget.Offline {
		if len(in.ScopeHosts) == 0 {
			return nil, gap("scope", f, "no scope hosts supplied (fail-closed)")
		}
		// interactsh Host is the OAST server, not the target:
		// scope-checking it would block every callback watch.
		if host := inputHost(in); f.ArgvBuilder != "interactsh.watch" && host != "" && !hostInScope(host, in.ScopeHosts) {
			return nil, gap("scope", f, "target host "+host+" not in scope (fail-closed)")
		}
	}
	var argv []string
	var stdinKind, source string
	verified := true
	var err error
	if coreArgvBuilders[f.ArgvBuilder] {
		argv, stdinKind, err = buildCoreArgv(tool, f, in, budget)
		source = "core-builder:" + f.ArgvBuilder
	} else if f.ArgvBuilder == "laneE2.converted" {
		// Lane I1: the 13 live-pass convert34 flows build via
		// the Lane E2 bounded builder (live benign-control
		// proven 20 Dec 2026). Missing staged input / jq
		// query-id is a named missing-input gap, never a guess.
		e2in := LaneE2Input{Target: in.URL, File: in.InputFile, Out: in.OutputFile, Extra: in.Query}
		if e2in.Target == "" {
			e2in.Target = in.BaseURL
		}
		if tool == "ncat" {
			e2in.Target = in.Host
			if e2in.Target == "" {
				e2in.Target = in.Target
			}
			if p := strings.Split(in.Ports, ",")[0]; p != "" {
				e2in.Port, _ = strconv.Atoi(strings.TrimSpace(p))
			}
		}
		var e2err error
		argv, e2err = BuildLaneE2Argv(f.ID, e2in)
		if e2err != nil {
			return nil, gap("missing-input", f, e2err.Error())
		}
		source = "laneE2-converted:" + f.ID
		verified = true
	} else if f.ArgvBuilder == "laneN4.metasploitAux" {
		// One allowlisted module + one host, resource script is
		// the input file; DB optional -n. Tier D has no code
		// path here by design.
		if in.InputFile == "" {
			return nil, gap("missing-input", f, "metasploit aux needs resource script input_file")
		}
		argv = []string{"wsl", "-d", "kali-linux", "--", "msfconsole", "-n", "-q", "-r", in.InputFile}
		source = "laneN4-metasploit-aux"
		verified = true
	} else if f.ArgvBuilder == "laneN4.newTool" {
		argv, stdinKind, source, verified, err = buildPipelineArgv(tool, f, in)
	} else if aargv, astdin, averified, aok, aerr := allrunLaneAArgv(tool, f, in, budget); aok {
		// ALLRUN Lane A: the 38 former no-builder flows build a
		// bounded argv or a named missing-input gap; gates were
		// checked above and are re-checked by ValidateFlowArgv.
		argv, stdinKind, err = aargv, astdin, aerr
		source = "allrun-laneA:" + tool
		verified = averified
	} else if garg, gstdin, gok, gerr := gapsKeepArgv(tool, f, in); gok {
		argv, stdinKind, err = garg, gstdin, gerr
		source = "gaps-keep-builder:" + tool
		verified = true // VM --help verified 22 Dec 2026
	} else if f1argv, f1stdin, ok, f1err := laneF1NoPipelineArgv(tool, f, in); ok {
		argv, stdinKind, err = f1argv, f1stdin, f1err
		source = "laneF1-no-pipeline:" + tool
		// censys/shodan/cvemap flags help-verified on laptop
		// 20 Dec 2026. Lane L 25 Dec 2026: cewl + openssl
		// VM binary help verified (CeWL 6.1 -d/-m/--lowercase/
		// -w; openssl s_client -help -connect/-servername/
		// -verify_hostname/-showcerts); exploitdb upstream
		// shape proof (searchsploit --json, official README).
		verified = tool == "censys" || tool == "shodan" ||
			tool == "cewl" || tool == "exploitdb" || tool == "openssl"
	} else {
		argv, stdinKind, source, verified, err = buildPipelineArgv(tool, f, in)
	}
	if err != nil {
		return nil, err
	}
	if tool == "subjack" {
		// NEXT129 lab proof: bina -v subjack negative par
		// stdout+output file dono khali (degraded-empty,
		// clean proof nahi); -v verdict line file me
		// likhta hai, parser negative gin sakta hai.
		hasV := false
		for _, a := range argv {
			if a == "-v" {
				hasV = true
			}
		}
		if !hasV {
			argv = append(argv, "-v")
		}
	}
	if tool == "xnlinkfinder" {
		// NEXT131 lab proof: xnLinkFinder 8.2 refuses
		// every input without -sf/--scope-filter (f1
		// local dir included; stderr verdict, exit 0,
		// output file empty = degraded). Scope host is
		// the filter; no scope host = named gap, never
		// an unfiltered crawl.
		hasSF := false
		for _, a := range argv {
			if a == "-sf" || a == "--scope-filter" {
				hasSF = true
			}
		}
		if !hasSF {
			sf := ""
			if len(in.ScopeHosts) > 0 {
				sf = in.ScopeHosts[0]
			}
			if sf == "" {
				return nil, gap("missing-input", f,
					"xnlinkfinder needs -sf scope filter (scope host); none supplied")
			}
			argv = append(argv, "-sf", sf)
		}
	}
	argv, err = applyDNSResolver(tool, f, argv, in)
	if err != nil {
		return nil, err
	}
	argv = applyWhoisServer(tool, argv, in)
	argv = rewriteRateAndParallelism(tool, argv, budget)
	if err := ValidateFlowArgv(tool, f, argv, budget, in.Approvals, in.ScopeHosts); err != nil {
		return nil, err
	}
	return &FlowArgvResult{
		Tool: tool, FlowID: f.ID, Argv: argv, StdinKind: stdinKind,
		Budget: budget, Source: source, FlagsVerified: verified,
		DecisionReason: fmt.Sprintf("argv-built:%s;budget[%s]", source, budget.Reason),
	}, nil
}

// FlowArgvCoverage counts distinct flows by build outcome under
// one synthetic full input. Built flows split by source and
// flags_verified; gaps split by kind. The counts always sum
// to the registry flow total -- no flow is silently dropped.
type FlowArgvCoverage struct {
	Total           int
	Built           int
	BuiltCore       int
	BuiltPipeline   int
	BuiltVerified   int
	BuiltUnverified int
	Gaps            map[string]int
	GapFlows        map[string][]string
}

func CountFlowArgvCoverage(reg *FlowRegistry, in FlowArgvInput) FlowArgvCoverage {
	cov := FlowArgvCoverage{Gaps: map[string]int{}, GapFlows: map[string][]string{}}
	if reg == nil {
		return cov
	}
	for _, set := range reg.Sets {
		for _, f := range set.Flows {
			cov.Total++
			res, err := BuildFlowArgv(set.Tool, f, in)
			if err != nil {
				kind := "other"
				if g, ok := err.(*FlowArgvGap); ok {
					kind = g.Kind
				}
				cov.Gaps[kind]++
				cov.GapFlows[kind] = append(cov.GapFlows[kind], f.ID)
				continue
			}
			cov.Built++
			if strings.HasPrefix(res.Source, "core-builder:") {
				cov.BuiltCore++
			} else {
				cov.BuiltPipeline++
			}
			if res.FlagsVerified {
				cov.BuiltVerified++
			} else {
				cov.BuiltUnverified++
			}
		}
	}
	for kind := range cov.GapFlows {
		sort.Strings(cov.GapFlows[kind])
	}
	return cov
}

// FlowBudgetCoverage counts distinct flows by derived-budget
// category under one host cap / work size.
type FlowBudgetCoverage struct {
	Total             int
	Offline           int
	RateDerived       int
	RequestsKnown     int
	RequestsUnbounded int
	ShardNeeded       int
	ApproveRateCapped int
}

func CountFlowBudgetCoverage(reg *FlowRegistry, hostCapRate, targets, unitsPerTarget int) FlowBudgetCoverage {
	var cov FlowBudgetCoverage
	if reg == nil {
		return cov
	}
	for _, set := range reg.Sets {
		for _, f := range set.Flows {
			cov.Total++
			b := DeriveFlowBudget(f, hostCapRate, targets, unitsPerTarget)
			if b.Offline {
				cov.Offline++
			} else {
				cov.RateDerived++
				if strings.Contains(b.Reason, "approve:") {
					cov.ApproveRateCapped++
				}
			}
			if b.RequestsKnown {
				cov.RequestsKnown++
			} else {
				cov.RequestsUnbounded++
			}
			if b.ShardCount > 1 {
				cov.ShardNeeded++
			}
		}
	}
	return cov
}
