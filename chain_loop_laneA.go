package main

// Lane A (17 Dec 2026): candidate -> hop production wiring.
//
// Before this file the chain engine (core/hunters.ExecuteChainsBound)
// had zero production callers: PlanChains rendered a plan in the CLI/TUI
// from predicates, but a real hunt candidate never became hop evidence
// and no next hop was ever queued from a hunt/validate run. This file
// is that caller. cmdHunt and cmdValidate both end by running the loop
// over the candidates/findings they just persisted, so every production
// entry point that hunts (CLI hunt, auto, TUI hunt) inherits it.
//
// Honesty rules, same as the engine:
//   - A hunt candidate evidences a hop (HopEvidenced), never confirms
//     it. Only a validate-confirmed finding confirms a hop.
//   - Labelled candidates (core.IsLabelledCandidate) evidence nothing.
//   - Execution is per host: a position granted on host A can never
//     unlock a hop on host B (ExecuteChainsBound bound tokens).
//   - The loop sends no requests. A next hop is queued (named, with
//     its stop guard) for validate / the next hunt generation; it is
//     not probed here, so no approve gate is bypassed.
//   - Impact is claimed only by the engine, only when every hop of a
//     chain is confirmed on the same host. In hunt phase that is
//     structurally impossible (evidenced != confirmed).
//   - Unknown candidate classes map to nothing and are counted as
//     unmapped, never guessed into a hop.

import (
	"fmt"
	"net/url"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"shikari/core"
	"shikari/core/hunters"
	"shikari/core/planner"
	"shikari/discovery"
)

// chainClassRule maps a candidate class to the exact chain hops it may
// evidence and the entry predicates its existence proves. The hop list
// is an allowlist: a candidate evidences only its own hop(s), so an
// SSRF candidate can never evidence the metadata hop behind it.
type chainClassRule struct {
	Class      string
	Fragments  []string // module/title fragments, lower-case
	Modules    []string // module prefixes
	Hops       []string // "chainID/stepID"
	Predicates []string // predicates a candidate of this class proves
}

// Ordered: specific classes before the generic ones they contain
// (stored-xss before xss, cache-xss before cache and xss, ...).
var chainClassRules = []chainClassRule{
	{Class: "stored-xss", Fragments: []string{"stored xss", "stored-xss", "stored cross-site"},
		Hops: []string{"chain.xss-admin/confirm-stored"}, Predicates: []string{"candidate:stored-xss", "endpoint:stored-input"}},
	{Class: "self-xss", Fragments: []string{"self-xss", "self xss"},
		Hops: []string{"chain.selfxss-logincsrf/confirm-selfxss"}, Predicates: []string{"candidate:self-xss", "endpoint:profile-input"}},
	{Class: "cache-xss", Fragments: []string{"cache poisoning xss", "cached xss", "cache-poisoned xss"},
		Hops: []string{"chain.cache-xss/poison-xss"}, Predicates: []string{"candidate:cache", "endpoint:cacheable"}},
	{Class: "dom-xss", Fragments: []string{"dom xss", "dom-xss", "dom-based xss"},
		Hops: []string{"chain.proto-pollution/dom-xss-shape"}, Predicates: []string{"candidate:xss", "endpoint:reflective-param"}},
	{Class: "prototype-pollution", Fragments: []string{"prototype pollution", "proto pollution"},
		Hops: []string{"chain.proto-pollution/confirm-pollution"}, Predicates: []string{"candidate:prototype-pollution", "endpoint:json-merge"}},
	{Class: "cloud-metadata", Fragments: []string{"cloud metadata", "metadata endpoint", "imds", "169.254.169.254"},
		Hops: []string{"chain.ssrf-cloud/metadata-shape", "chain.xxe-ssrf/metadata-shape"}, Predicates: []string{"tech:cloud-hosted"}},
	{Class: "open-redirect", Fragments: []string{"open redirect", "open-redirect", "unvalidated redirect"},
		Hops: []string{"chain.redirect-oauth/confirm-redirect"}, Predicates: []string{"candidate:open-redirect", "endpoint:redirect-param"}},
	{Class: "ssrf", Fragments: []string{"ssrf", "server-side request forgery", "server side request forgery"}, Modules: []string{"h07", "inj_ssrf", "post_inj_ssrf"},
		Hops: []string{"chain.ssrf-cloud/confirm-ssrf", "chain.ssrf-internal/confirm-ssrf"}, Predicates: []string{"candidate:ssrf", "endpoint:url-like-param"}},
	{Class: "xxe", Fragments: []string{"xxe", "xml external entity"}, Modules: []string{"inj_xxe", "post_inj_xxe"},
		Hops: []string{"chain.xxe-ssrf/confirm-xxe"}, Predicates: []string{"endpoint:xml"}},
	{Class: "graphql-idor", Fragments: []string{"graphql idor", "graphql bola", "node(id) idor"},
		Hops: []string{"chain.graphql-idor/node-idor"}, Predicates: []string{"candidate:idor", "endpoint:graphql", "tech:graphql"}},
	{Class: "graphql", Fragments: []string{"graphql introspection", "introspection enabled"}, Modules: []string{"h06"},
		Hops: []string{"chain.graphql-idor/introspection"}, Predicates: []string{"endpoint:graphql", "tech:graphql"}},
	{Class: "mass-assignment", Fragments: []string{"mass assignment", "mass-assignment"},
		Hops: []string{"chain.idor-authz/mass-assign"}, Predicates: []string{"endpoint:object-id"}},
	{Class: "idor", Fragments: []string{"idor", "bola", "broken access", "broken object", "object-level authorization", "object level authorization"}, Modules: []string{"a01", "h01"},
		Hops: []string{"chain.idor-authz/idor-read", "chain.idor-pii-reset/idor-pii"}, Predicates: []string{"candidate:idor", "endpoint:object-id"}},
	{Class: "reset-weakness", Fragments: []string{"password reset", "reset token", "reset-flow", "reset flow"},
		Hops: []string{"chain.idor-pii-reset/reset-weakness"}, Predicates: []string{"endpoint:reset"}},
	{Class: "xss", Fragments: []string{"xss", "cross-site scripting", "cross site scripting"}, Modules: []string{"h16", "inj_xss", "post_inj_xss", "tools_dalfox", "tools_bxss"},
		Hops: []string{"chain.xss-csrf/confirm-xss"}, Predicates: []string{"candidate:xss", "endpoint:reflective-param"}},
	{Class: "csrf", Fragments: []string{"csrf", "cross-site request forgery"},
		Hops: []string{"chain.xss-csrf/sensitive-action", "chain.selfxss-logincsrf/login-csrf"}, Predicates: []string{"endpoint:state-changing"}},
	{Class: "sqli", Fragments: []string{"sqli", "sql injection"}, Modules: []string{"inj_sqli", "post_inj_sqli", "tools_sqlmap"},
		Hops: []string{"chain.sqli-auth/confirm-sqli"}, Predicates: []string{"candidate:sqli", "endpoint:param"}},
	{Class: "cors", Fragments: []string{"cors", "cross-origin resource"},
		Hops: []string{"chain.cors-cred/confirm-cors"}, Predicates: []string{"candidate:cors", "endpoint:api"}},
	{Class: "cache", Fragments: []string{"cache poison", "web cache", "cache deception"}, Modules: []string{"h13"},
		Hops: []string{"chain.cache-xss/confirm-cache"}, Predicates: []string{"candidate:cache", "endpoint:cacheable"}},
	{Class: "smuggling", Fragments: []string{"smuggling", "desync"}, Modules: []string{"h14"},
		Hops: []string{"chain.smuggling-auth/confirm-smuggling"}, Predicates: []string{"candidate:smuggling", "host:front-end"}},
	{Class: "jwt", Fragments: []string{"jwt", "json web token"}, Modules: []string{"h09"},
		Hops: []string{"chain.jwt-session/jwt-weakness"}, Predicates: []string{"candidate:jwt", "token:jwt"}},
	{Class: "oauth", Fragments: []string{"oauth", "openid", "oidc"}, Modules: []string{"h15"},
		Hops: []string{"chain.oauth-session/oauth-weakness"}, Predicates: []string{"endpoint:oauth"}},
	{Class: "upload", Fragments: []string{"file upload", "upload bypass", "unrestricted upload"},
		Hops: []string{"chain.upload-xss/upload-bypass"}, Predicates: []string{"endpoint:upload"}},
	{Class: "secret", Fragments: []string{"secret", "api key leak", "credential leak", "leaked key", "hardcoded"}, Modules: []string{"h02", "tools_trufflehog", "tools_gitleaks"},
		Hops: []string{"chain.secret-api/secret-found"}, Predicates: []string{"candidate:secret", "endpoint:js"}},
	{Class: "takeover", Fragments: []string{"takeover", "dangling cname", "dangling-cname"}, Modules: []string{"h32", "tools_subjack", "tools_dnsx_cname"},
		Hops: []string{"chain.takeover-oauth/confirm-dangling", "chain.subdomain-cookie/dangling"}, Predicates: []string{"candidate:takeover", "host:dangling-cname"}},
	{Class: "cookie-scope", Fragments: []string{"cookie scope", "cookie-scope", "domain-scoped cookie", "cookie domain"},
		Hops: []string{"chain.subdomain-cookie/cookie-scope"}, Predicates: []string{"cookie:domain-scoped"}},
	{Class: "race", Fragments: []string{"race condition", "double-spend", "double spend", "coupon reuse"}, Modules: []string{"h08"},
		Hops: []string{"chain.race-financial/race"}, Predicates: []string{"endpoint:state-changing"}},
}

// chainCandidateClass classifies one candidate. Empty = unmapped.
func chainCandidateClass(cd core.Candidate) (chainClassRule, bool) {
	s := strings.ToLower(cd.Module + " " + cd.Title)
	mod := strings.ToLower(cd.Module)
	for _, r := range chainClassRules {
		for _, m := range r.Modules {
			if mod == m || strings.HasPrefix(mod, m+"_") || strings.HasPrefix(mod, m+"-") {
				return r, true
			}
		}
		for _, f := range r.Fragments {
			if strings.Contains(s, f) {
				return r, true
			}
		}
	}
	return chainClassRule{}, false
}

type chainNextHop struct {
	ChainID string   `json:"chain_id"`
	StepID  string   `json:"step_id"`
	Hunter  string   `json:"hunter"`
	State   string   `json:"state"` // hypothesised (unlocked) | blocked
	Blocked []string `json:"blocked,omitempty"`
	Stop    string   `json:"stop,omitempty"`
	// NEXT135 generation loop: hypothesis rank order + evidence
	// endpoint nishana. Blocked hop par bhi rank/endpoint named
	// hai, hypothesis journal sirf hypothesised ka banta hai.
	PayoffRank   int    `json:"payoff_rank,omitempty"`
	HypothesisID string `json:"hypothesis_id,omitempty"`
	Endpoint     string `json:"endpoint,omitempty"`
	Param        string `json:"param,omitempty"`
	// NEXT141 (d): restricted bind ka method hissa. Khaali =
	// fail-closed blocked:no-method-bind, spray 0.
	Method     string `json:"method,omitempty"`
	PrevStepID string `json:"prev_step_id,omitempty"`
}

type chainHostReport struct {
	Host       string                `json:"host"`
	Predicates map[string]int        `json:"predicates"`
	Results    []hunters.ChainResult `json:"results"`
	NextHops   []chainNextHop        `json:"next_hops_queued"`
	Feedback   []string              `json:"feedback,omitempty"`
	// FeedbackQueued is the bounded consumer queue for the feedback
	// events this host raised (validate consumers for
	// candidate-evidenced, session/object consumers for
	// position-granted). Queued, not run: stage-once + cap apply.
	FeedbackQueued []string       `json:"feedback_queued,omitempty"`
	LaneCounts     map[string]int `json:"lane_counts,omitempty"`
	// CellHops (NEXT130 C1): cell-ledger-derived hop verdicts
	// (evidenced/refuted/refuted-for-endpoint/blocked-gap) with
	// cell proof refs, distinct from candidate-derived evidence.
	CellHops []chainCellHopRecord `json:"cell_hops,omitempty"`
	// ChainHypothesisIDs (NEXT130 C2): chain-source hypotheses
	// planned in hypotheses.jsonl for hypothesised next hops.
	ChainHypothesisIDs []string `json:"chain_hypothesis_ids,omitempty"`
	// StarvedHunters (NEXT143 Seam B): contract-starved naam —
	// surface tha, hunter tak hop nahi pahuncha, router/parser
	// jaanch baki. Finding/candidate nahi, severity 0.
	// starved:no-surface accounting se alag gin-ti hai.
	StarvedHunters []string `json:"starved_hunters,omitempty"`
	// StarvedUnknown: jaanch hi nahi hui to wajah named,
	// khaali-clean soochi kabhi nahi.
	StarvedUnknown string `json:"starved_unknown,omitempty"`
}

type chainLoopReport struct {
	Generated string `json:"generated"`
	// EpochID (NEXT139): current hunt cycle ka epoch stamp;
	// re-hunt me purana chains.json is hunt ka bol kar nahi
	// chhapega. Epoch absent = khaali, legacy named.
	EpochID string            `json:"epoch_id,omitempty"`
	Phase   string            `json:"phase"` // hunt | validate
	Target  string            `json:"target"`
	Hosts   []chainHostReport `json:"hosts"`
	// Distinct counts (deduped by candidate ID / chain@host/step),
	// never raw row totals.
	DistinctCandidates     int `json:"distinct_candidates"`
	MappedCandidates       int `json:"mapped_candidates"`
	UnmappedCandidates     int `json:"unmapped_candidates"`
	LabelledDemoted        int `json:"labelled_demoted"`
	InfoExcluded           int `json:"info_excluded"`
	DistinctChainsTouched  int `json:"distinct_chains_touched"`
	DistinctHopsEvidenced  int `json:"distinct_hops_evidenced"`
	DistinctHopsConfirmed  int `json:"distinct_hops_confirmed"`
	DistinctNextHopsQueued int `json:"distinct_next_hops_queued"`
	ImpactClaimed          int `json:"impact_claimed"`
	// NEXT130 C1 cell accounting, distinct cells/hops only,
	// candidate-derived aur cell-derived mila kar headline nahi.
	DistinctCells         int            `json:"distinct_cells"`
	CellCandidateMapped   int            `json:"cell_candidate_mapped"`
	CellCandidateShapeOff int            `json:"cell_candidate_shape_off"`
	CellClean             int            `json:"cell_proven_clean"`
	CellGap               int            `json:"cell_gap"`
	CellUnmapped          int            `json:"cell_unmapped"`
	CellUnmappedByClass   map[string]int `json:"cell_unmapped_by_class,omitempty"`
	DistinctHopsCellEvid  int            `json:"distinct_hops_cell_evidenced"`
	DistinctHopsRefuted   int            `json:"distinct_hops_refuted"`
	// NEXT145 K2: ApplyValidateVerdicts production fold
	// ki report lines (confirmed/refuted/needs-review).
	ValidateVerdictLines []string `json:"validate_verdict_lines,omitempty"`
	// DistinctStarvedHunters (NEXT143): host|hunter dedup.
	DistinctStarvedHunters int `json:"distinct_starved_hunters"`
	ChainHypothesesPlanned int `json:"chain_hypotheses_planned"`
	ChainHypothesesDeduped int `json:"chain_hypotheses_deduped"`
	// NEXT135 generation loop hisaab (hunt phase; validate me 0).
	Generations              int `json:"generations,omitempty"`
	GenerationProbed         int `json:"generation_probed,omitempty"`
	GenerationBlockedApprove int `json:"generation_blocked_approve,omitempty"`
	GenerationBlockedOther   int `json:"generation_blocked_other,omitempty"`
	ReserveSpent             int `json:"reserve_spent,omitempty"`
	ReserveLeft              int `json:"reserve_left,omitempty"`
	// NEXT143 Seam A OAST late-hit gin-ti (distinct token).
	OASTLateResolved     int    `json:"oast_late_resolved,omitempty"`
	OASTLateMinted       int    `json:"oast_late_candidate_minted,omitempty"`
	OASTChainReopened    int    `json:"oast_chain_reopened,omitempty"`
	OASTReopenUnmatched  int    `json:"oast_reopen_unmatched,omitempty"`
	OASTLateUnattributed int    `json:"oast_late_unattributed,omitempty"`
	Note                 string `json:"note"`
}

type chainLoopInput struct {
	RunDir     string
	Target     string
	Phase      string
	Candidates []core.Candidate
	// Findings are validate-confirmed rows (validate phase only).
	Findings []core.Candidate
	// ExcludedIDs are rejected / needs-review candidate IDs: they
	// evidence nothing in the validate phase.
	ExcludedIDs []string
	// RefutedIDs are validate-REJECTED candidate IDs (NEXT130):
	// they refute their hop. Needs-review IDs stay in
	// ExcludedIDs only -- undecided is not refuted.
	RefutedIDs []string
	// Cells is the cell ledger (NEXT130 C1). Nil = read
	// runDir/cells.jsonl; empty non-nil = no cells this run.
	Cells     []core.CellRecord
	Inventory discovery.Inventory
	Sessions  int
	// AutoApprove is the run's recorded --auto-approve
	// state: chain planning then knows approve-gated hops
	// were granted instead of reporting them blocked.
	AutoApprove bool
	// OASTEvidence (NEXT143): late-hit se evidenced hue hop.
	// Ek OAST signal two-signal confirm nahi hai — hop
	// evidenced hi hoga, confirmed kabhi nahi.
	OASTEvidence []oastHopEvidence143
	OASTCounts   oastLateCounts
}

// oastHopEvidence143 ek registry-valid late hit ka hop hai.
type oastHopEvidence143 struct {
	Host     string
	ChainID  string
	StepID   string
	Endpoint string
	Param    string
}

func chainHostOf(rawURL, target string) string {
	if u, err := url.Parse(strings.TrimSpace(rawURL)); err == nil && u.Hostname() != "" {
		return strings.ToLower(u.Hostname())
	}
	t := strings.TrimSpace(target)
	if u, err := url.Parse(t); err == nil && u.Hostname() != "" {
		return strings.ToLower(u.Hostname())
	}
	t = strings.TrimPrefix(strings.TrimPrefix(t, "https://"), "http://")
	if i := strings.IndexAny(t, "/:"); i >= 0 {
		t = t[:i]
	}
	return strings.ToLower(t)
}

// chainInventoryPredicates derives endpoint predicates for one host
// from inventory rows on that host only. Distinct endpoint keys.
func chainInventoryPredicates(inv discovery.Inventory, host string, add func(pred, key string)) {
	redirectParams := map[string]bool{"url": true, "redirect": true, "redirect_uri": true,
		"next": true, "return": true, "returnurl": true, "callback": true,
		"continue": true, "dest": true, "destination": true, "target": true, "link": true}
	reflectiveParams := map[string]bool{"q": true, "query": true, "search": true,
		"keyword": true, "name": true, "comment": true, "title": true, "input": true}
	for _, ep := range inv.Endpoints {
		epHost := strings.ToLower(ep.Subdomain)
		if epHost == "" {
			epHost = chainHostOf(ep.URL, "")
		}
		if epHost != host {
			continue
		}
		key := epHost + " " + strings.ToUpper(ep.Method) + " " + ep.Path
		add("inventory", key)
		lp := strings.ToLower(ep.Path)
		kind := ep.Kind
		if kind == "" {
			kind = discovery.EndpointKind(ep.Path, ep.Protocol)
		}
		if kind == "api" || strings.Contains(lp, "/api/") {
			add("endpoint:api", key)
		}
		if ep.Protocol == "graphql" || strings.Contains(lp, "graphql") {
			add("endpoint:graphql", key)
			add("tech:graphql", key)
		}
		if strings.HasSuffix(lp, ".js") {
			add("endpoint:js", key)
		}
		if strings.HasSuffix(lp, ".xml") || strings.Contains(lp, "/xml") {
			add("endpoint:xml", key)
		}
		for _, frag := range []struct{ pred, frag string }{
			{"endpoint:upload", "upload"}, {"endpoint:oauth", "oauth"},
			{"endpoint:oauth", "authorize"}, {"endpoint:login", "login"},
			{"endpoint:login", "signin"}, {"endpoint:admin", "admin"},
			{"endpoint:reset", "reset"}, {"endpoint:reset", "forgot"},
			{"endpoint:profile-input", "profile"},
		} {
			if strings.Contains(lp, frag.frag) {
				add(frag.pred, key)
			}
		}
		switch strings.ToUpper(ep.Method) {
		case "POST", "PUT", "PATCH", "DELETE":
			add("endpoint:state-changing", key)
			if len(ep.Forms) > 0 || len(ep.JSONFields) > 0 {
				add("endpoint:stored-input", key)
			}
		}
		if len(ep.JSONFields) > 0 {
			add("endpoint:json-merge", key)
		}
		for _, seg := range strings.Split(lp, "/") {
			if seg != "" && strings.Trim(seg, "0123456789") == "" {
				add("endpoint:object-id", key)
			}
		}
		for _, param := range ep.Params {
			pl := strings.ToLower(param)
			add("endpoint:param", key+"?"+pl)
			if redirectParams[pl] {
				add("endpoint:redirect-param", key+"?"+pl)
				add("endpoint:url-like-param", key+"?"+pl)
			}
			if reflectiveParams[pl] {
				add("endpoint:reflective-param", key+"?"+pl)
			}
			if pl == "id" || strings.HasSuffix(pl, "_id") || (strings.HasSuffix(pl, "id") && len(pl) <= 8) {
				add("endpoint:object-id", key+"?"+pl)
			}
		}
	}
}

// chainAssetPredicates folds assets.json host tech/CNAME truth for one
// host (cloud / front-end / dangling), best-effort.
func chainAssetPredicates(runDir, host string, add func(pred, key string)) {
	// Next-wave A: canonical resolver -- discover writes
	// discovery/assets.json; this used to read <run>/assets.json
	// and silently see an empty store on every real run.
	assets, _, err := discovery.LoadAssetStore(runDir)
	if err != nil {
		return
	}
	claimable := []string{".github.io", ".herokuapp.com", ".s3.amazonaws.com",
		".azurewebsites.net", ".cloudfront.net", ".fastly.net", ".netlify.app",
		".surge.sh", ".bitbucket.io"}
	for _, h := range assets.Hosts {
		if strings.ToLower(h.Name) != host {
			continue
		}
		tech := strings.ToLower(strings.Join(h.Tech, " "))
		for _, cdn := range []string{"cloudflare", "akamai", "fastly", "cloudfront"} {
			if strings.Contains(tech, cdn) {
				add("host:front-end", h.Name)
			}
		}
		for _, cloud := range []string{"aws", "amazon", "azure", "gcp", "google cloud", "cloudfront", "s3"} {
			if strings.Contains(tech, cloud) {
				add("tech:cloud-hosted", h.Name)
			}
		}
		if strings.Contains(tech, "graphql") {
			add("tech:graphql", h.Name)
		}
		if h.InScope && !h.Live {
			for _, c := range h.CNAME {
				cl := strings.ToLower(strings.TrimSuffix(c, "."))
				for _, suf := range claimable {
					if strings.HasSuffix(cl, suf) {
						add("host:dangling-cname", h.Name)
					}
				}
			}
		}
	}
}

// runChainLoop is the production chain-engine caller. It builds
// per-host bound state from candidates/findings + inventory, executes
// the 22-chain DAG over that evidence, queues the unlocked next hops,
// and persists chains.json in the run dir. Best-effort by contract of
// its callers: a chain-loop failure must never fail a hunt/validate
// that already persisted its candidates/findings, so callers log the
// error and continue.
func runChainLoop(in chainLoopInput) (chainLoopReport, error) {
	rep := chainLoopReport{
		Generated: time.Now().Format(time.RFC3339),
		Phase:     in.Phase,
		Target:    in.Target,
		Note: "candidate evidences a hop, only validate-confirmed findings confirm a hop; " +
			"candidate cell evidences and proven-clean cell refutes its hop (NEXT130 C1), cell kabhi confirm nahi karta; " +
			"hypothesised next hop chain-source hypothesis banta hai (NEXT130 C2) aur generation loop use usi hunt me reserve budget se probe kar sakta hai (NEXT135, approve-gated class bina approve ran 0, journal chain-generations.jsonl); blocked hop queued named rehta hai; " +
			"impact claimed only when every hop is confirmed on the same host",
	}
	excluded := map[string]bool{}
	for _, id := range in.ExcludedIDs {
		excluded[id] = true
	}
	refutedIDs := map[string]bool{}
	for _, id := range in.RefutedIDs {
		refutedIDs[id] = true
	}
	confirmedIDs := map[string]bool{}
	for _, fd := range in.Findings {
		confirmedIDs[fd.ID] = true
	}
	// Distinct candidates by ID (fallback module|url|title).
	seenCand := map[string]bool{}
	type hostWork struct {
		predSeen  map[string]map[string]bool
		pred      map[string]int
		evidence  map[string]map[string]hunters.HopOutcome
		verdicts  map[string]string
		assetKeys []string
		cellFold  chainCellFold
		// evidencePoints: "chainID/stepID" -> where the position
		// was evidenced (cell first, candidate fallback).
		evidencePoints map[string]chainEvidencePoint
	}
	hosts := map[string]*hostWork{}
	work := func(host string) *hostWork {
		hw, ok := hosts[host]
		if !ok {
			hw = &hostWork{predSeen: map[string]map[string]bool{}, pred: map[string]int{},
				evidence:       map[string]map[string]hunters.HopOutcome{},
				verdicts:       map[string]string{},
				evidencePoints: map[string]chainEvidencePoint{}}
			hosts[host] = hw
		}
		return hw
	}
	addPred := func(hw *hostWork, pred, key string) {
		if hw.predSeen[pred] == nil {
			hw.predSeen[pred] = map[string]bool{}
		}
		if !hw.predSeen[pred][key] {
			hw.predSeen[pred][key] = true
			hw.pred[pred]++
		}
	}
	// Inventory/asset predicates first, for every host they name, so a
	// chain whose entry surface exists but has no candidate yet still
	// reports its blocked/hypothesised hops honestly.
	invHosts := map[string]bool{}
	for _, ep := range in.Inventory.Endpoints {
		h := strings.ToLower(ep.Subdomain)
		if h == "" {
			h = chainHostOf(ep.URL, "")
		}
		if h != "" {
			invHosts[h] = true
		}
	}
	if len(invHosts) == 0 {
		if h := chainHostOf("", in.Target); h != "" {
			invHosts[h] = true
		}
	}
	for h := range invHosts {
		hw := work(h)
		chainInventoryPredicates(in.Inventory, h, func(pred, key string) { addPred(hw, pred, key) })
		chainAssetPredicates(in.RunDir, h, func(pred, key string) { addPred(hw, pred, key) })
	}

	rows := append([]core.Candidate{}, in.Candidates...)
	// Findings not present in candidates (stale/merged) still confirm.
	for _, fd := range in.Findings {
		found := false
		for _, cd := range in.Candidates {
			if cd.ID == fd.ID {
				found = true
				break
			}
		}
		if !found {
			rows = append(rows, fd)
		}
	}
	for _, cd := range rows {
		key := cd.ID
		if key == "" {
			key = cd.Module + "|" + cd.URL + "|" + cd.Title
		}
		if seenCand[key] {
			continue
		}
		seenCand[key] = true
		rep.DistinctCandidates++
		if core.IsLabelledCandidate(cd) && !confirmedIDs[cd.ID] {
			rep.LabelledDemoted++
			continue
		}
		if cd.Severity == "Info" && !confirmedIDs[cd.ID] {
			rep.InfoExcluded++
			continue
		}
		if excluded[cd.ID] && !confirmedIDs[cd.ID] && !refutedIDs[cd.ID] {
			continue
		}
		rule, ok := chainCandidateClass(cd)
		if !ok {
			rep.UnmappedCandidates++
			continue
		}
		host := chainHostOf(cd.URL, in.Target)
		if host == "" {
			rep.UnmappedCandidates++
			continue
		}
		hw := work(host)
		if refutedIDs[cd.ID] && !confirmedIDs[cd.ID] {
			// Validate-rejected (NEXT130): hop refuted, chain
			// seekhti hai ye raasta band hai. Needs-review
			// kabhi yahan nahi aata (RefutedIDs alag hai).
			for _, hop := range rule.Hops {
				// NEXT145 K2: verdict ApplyValidateVerdicts
				// se fold hoga (candidate loop ke baad).
				// Confirmed verdict refuted se nahi girta.
				if hw.verdicts[hop] != "confirmed" {
					hw.verdicts[hop] = "refuted"
				}
			}
			continue
		}
		rep.MappedCandidates++
		// NEXT142 evidenced-shape candidate: full Grants
		// validate/own-pair proof tak roka -- hop evidence
		// nahi, predicate bhi nahi (jhootha ladder mana).
		shapeOnly := false
		for _, sig := range cd.Signals {
			if sig == "evidenced-shape" {
				shapeOnly = true
			}
		}
		if shapeOnly {
			continue
		}
		for _, pred := range rule.Predicates {
			addPred(hw, pred, key)
		}
		hw.assetKeys = append(hw.assetKeys, host+"|"+cd.URL+"|"+rule.Class)
		outcome := hunters.HopEvidenced
		if confirmedIDs[cd.ID] {
			outcome = hunters.HopConfirmed
			for _, hop := range rule.Hops {
				hw.verdicts[hop] = "confirmed"
			}
		}
		for _, hop := range rule.Hops {
			parts := strings.SplitN(hop, "/", 2)
			if len(parts) != 2 {
				continue
			}
			if hw.evidence[parts[0]] == nil {
				hw.evidence[parts[0]] = map[string]hunters.HopOutcome{}
			}
			// Confirmed wins over evidenced/refuted for the hop.
			cur := hw.evidence[parts[0]][parts[1]]
			if cur != hunters.HopConfirmed &&
				!(cur == hunters.HopEvidenced && outcome == hunters.HopRefuted) {
				hw.evidence[parts[0]][parts[1]] = outcome
			}
			if _, ok := hw.evidencePoints[hop]; !ok {
				hw.evidencePoints[hop] = chainEvidencePoint{
					Endpoint: cd.URL, ProofRef: "candidate:" + key}
			}
		}
	}

	// NEXT145 K2 band: validate verdicts production fold
	// ApplyValidateVerdicts se, har host par, lines report
	// me. Precedence confirmed > evidenced > refuted.
	for _, hw := range hosts {
		if len(hw.verdicts) == 0 {
			continue
		}
		var lines []string
		hw.evidence, lines = hunters.ApplyValidateVerdicts(hw.evidence, hw.verdicts)
		rep.ValidateVerdictLines = append(rep.ValidateVerdictLines, lines...)
	}
	sort.Strings(rep.ValidateVerdictLines)

	// NEXT130 C1: cell ledger fold. Nil Cells = read the run
	// dir ledger (hunt and validate dono wahi cells.jsonl
	// padhte hain); corrupt/absent ledger = 0 cells named in
	// counts, kabhi invented clean nahi.
	cells := in.Cells
	if cells == nil && in.RunDir != "" {
		if recs, _, _, rerr := core.ReadCellLedger(in.RunDir); rerr == nil {
			cells = recs
		}
	}
	if len(cells) > 0 {
		cellHosts := map[string]bool{}
		for _, c := range core.FoldCells(cells) {
			if h := chainHostOf(c.Endpoint, in.Target); h != "" {
				cellHosts[h] = true
			}
		}
		for h := range cellHosts {
			hw := work(h)
			fold := foldChainCells(cells, h, in.Target)
			hw.cellFold = fold
			rep.DistinctCells += fold.CellsDistinct
			rep.CellCandidateMapped += fold.CandidateMapped
			rep.CellCandidateShapeOff += fold.CandidateShapeOff
			rep.CellClean += fold.CleanCells
			rep.CellGap += fold.GapCells
			rep.CellUnmapped += fold.UnmappedCells
			for cl, n := range fold.UnmappedByClass {
				if rep.CellUnmappedByClass == nil {
					rep.CellUnmappedByClass = map[string]int{}
				}
				rep.CellUnmappedByClass[cl] += n
			}
			for pred, keys := range fold.Predicates {
				for _, k := range keys {
					addPred(hw, pred, k)
				}
			}
			hw.assetKeys = append(hw.assetKeys, fold.AssetKeys...)
			for hop, pt := range fold.EvidenceEndpoint {
				hw.evidencePoints[hop] = pt // cell proof candidate se saaf
			}
			for chainID, steps := range fold.Evidence {
				if hw.evidence[chainID] == nil {
					hw.evidence[chainID] = map[string]hunters.HopOutcome{}
				}
				for stepID, outcome := range steps {
					cur := hw.evidence[chainID][stepID]
					// Precedence: confirmed > evidenced > refuted.
					switch {
					case cur == hunters.HopConfirmed:
					case cur == hunters.HopEvidenced && outcome == hunters.HopRefuted:
					default:
						hw.evidence[chainID][stepID] = outcome
					}
				}
			}
		}
	}

	// NEXT143 OAST late-hit evidence fold: hop evidenced,
	// confirmed kabhi nahi; next hop queue generation/approve
	// gate se hi chalega, late hit khud probe nahi chalata.
	for _, ev := range in.OASTEvidence {
		if ev.Host == "" || ev.ChainID == "" || ev.StepID == "" {
			continue
		}
		hw := work(ev.Host)
		// Asal probe usi endpoint par chala tha — step ke
		// endpoint/candidate surface predicate asal hain.
		// position:/tech:/session: ghada nahi jayega.
		for _, ch := range hunters.Chains() {
			if ch.ID != ev.ChainID {
				continue
			}
			for _, st := range ch.Steps {
				if st.ID != ev.StepID {
					continue
				}
				for _, req := range st.Requires {
					if strings.HasPrefix(req, "endpoint:") || strings.HasPrefix(req, "candidate:") {
						addPred(hw, req, "oast-late|"+ev.Endpoint+"|"+ev.Param)
					}
				}
			}
		}
		if hw.evidence[ev.ChainID] == nil {
			hw.evidence[ev.ChainID] = map[string]hunters.HopOutcome{}
		}
		if hw.evidence[ev.ChainID][ev.StepID] != hunters.HopConfirmed {
			hw.evidence[ev.ChainID][ev.StepID] = hunters.HopEvidenced
		}
		if _, ok := hw.evidencePoints[ev.ChainID+"/"+ev.StepID]; !ok {
			hw.evidencePoints[ev.ChainID+"/"+ev.StepID] = chainEvidencePoint{Endpoint: ev.Endpoint, Param: ev.Param, ProofRef: "oast-late:" + ev.ChainID + "/" + ev.StepID}
		}
	}
	rep.OASTLateResolved = in.OASTCounts.Resolved
	rep.OASTLateMinted = in.OASTCounts.Minted
	rep.OASTChainReopened = in.OASTCounts.Reopened
	rep.OASTReopenUnmatched = in.OASTCounts.Unmatched
	rep.OASTLateUnattributed = in.OASTCounts.Unattributed

	chainByID := map[string]hunters.Chain{}
	for _, ch := range hunters.Chains() {
		chainByID[ch.ID] = ch
	}
	touched := map[string]bool{}
	evidencedHops := map[string]bool{}
	confirmedHops := map[string]bool{}
	queuedHops := map[string]bool{}
	refutedHops := map[string]bool{}
	cellEvidencedHops := map[string]bool{}
	starvedSet := map[string]bool{} // NEXT143 host|hunter dedup
	var chainHyps []planner.Hypothesis

	hostNames := make([]string, 0, len(hosts))
	for h := range hosts {
		hostNames = append(hostNames, h)
	}
	sort.Strings(hostNames)
	for _, host := range hostNames {
		hw := hosts[host]
		tech := map[string]bool{}
		if hw.pred["tech:cloud-hosted"] > 0 {
			tech["cloud-hosted"] = true
		}
		if hw.pred["tech:graphql"] > 0 {
			tech["graphql"] = true
		}
		account, role := "", ""
		if in.Sessions >= 1 {
			// Binding label only (own test account scope), never a
			// credential or identity claim. Without a session the
			// account-bound hops stay blocked, fail-closed.
			account, role = "own-test-account", "test-a"
		}
		approve := map[string]bool{}
		if in.AutoApprove {
			for _, class := range []string{"payload", "exploit", "write", "race", "graphql"} {
				approve[class] = true
			}
		}
		state := hunters.StoreState{
			Predicates: hw.pred, Tech: tech, Sessions: in.Sessions,
			Approve: approve, Entry: "candidate-import",
			Host: host, Account: account, Role: role,
		}
		results, laneCounts, feedback, received := hunters.ExecuteChainsBoundReceived(state, hw.evidence, 64, nil)
		starved, starvedUnknown := hunters.StarvedHuntersChecked(state, received)
		for _, name := range starved {
			starvedSet[host+"|"+name] = true
		}
		hr := chainHostReport{Host: host, Predicates: hw.pred, Results: results,
			Feedback: feedback, LaneCounts: laneCounts, CellHops: hw.cellFold.Records,
			StarvedHunters: starved, StarvedUnknown: starvedUnknown}
		for _, rec := range hw.cellFold.Records {
			if rec.State == "evidenced" {
				cellEvidencedHops[host+"|"+rec.ChainID+"/"+rec.StepID] = true
			}
		}
		// Next-hop queue: hops unlocked by an evidenced/confirmed
		// predecessor (hypothesised = ready to probe next generation,
		// blocked = named missing precondition). Hops with no
		// evidenced predecessor are not queued - no spray.
		for _, res := range results {
			ch := chainByID[res.ChainID]
			prevEvidenced := false
			prevRefuted := false
			var prevStep hunters.ChainStep
			for _, st := range ch.Steps {
				stState := res.HopStates[st.ID]
				hopKey := host + "|" + res.ChainID + "/" + st.ID
				switch stState {
				case "evidenced":
					evidencedHops[hopKey] = true
					touched[host+"|"+res.ChainID] = true
				case "confirmed":
					confirmedHops[hopKey] = true
					touched[host+"|"+res.ChainID] = true
				case "refuted":
					refutedHops[hopKey] = true
					touched[host+"|"+res.ChainID] = true
				}
				// Refuted hop ke peeche queue band (NEXT130):
				// band raaste par agla hop hypothesised nahi banta.
				if prevEvidenced && !prevRefuted && (stState == "hypothesised" || stState == "blocked") {
					pt := hw.evidencePoints[res.ChainID+"/"+prevStep.ID]
					hyp := chainHypothesisFor(host, ch, st, prevStep, pt)
					nh := chainNextHop{ChainID: res.ChainID, StepID: st.ID,
						Hunter: st.Hunter, State: stState, Stop: st.Stop,
						PayoffRank: hyp.PayoffRank, HypothesisID: hyp.ID,
						Endpoint: pt.Endpoint, Param: pt.Param, PrevStepID: prevStep.ID,
						Method: chainHopMethod(pt.Endpoint, hyp.Endpoint)}
					if stState == "blocked" {
						nh.Blocked = append([]string{}, res.Blocked...)
						sort.Strings(nh.Blocked)
					}
					hr.NextHops = append(hr.NextHops, nh)
					queuedHops[hopKey] = true
					touched[host+"|"+res.ChainID] = true
					// NEXT130 C2: hypothesised (ready) next hop
					// chain-source hypothesis banta hai; blocked
					// hop hypothesis nahi (precondition named
					// queue me hai, claim testable nahi abhi).
					if stState == "hypothesised" {
						chainHyps = append(chainHyps, hyp)
						hr.ChainHypothesisIDs = append(hr.ChainHypothesisIDs, hyp.ID)
					}
				}
				if stState == "evidenced" || stState == "confirmed" {
					prevEvidenced = true
					prevStep = st
				}
				if stState == "refuted" {
					prevRefuted = true
				}
			}
			if res.ImpactClaimed {
				rep.ImpactClaimed++
			}
		}
		// Feedback consumers, bounded + stage-once inside FeedbackQueue.
		if len(hw.assetKeys) > 0 {
			queuedSet := map[string]bool{}
			if q, _, _ := hunters.FeedbackQueue("candidate-evidenced", hw.assetKeys, map[string]bool{}, 1, 64); len(q) > 0 {
				for _, id := range q {
					queuedSet[id] = true
				}
			}
			positionGranted := false
			for _, f := range feedback {
				if strings.HasPrefix(f, "position-granted:") {
					positionGranted = true
				}
			}
			if positionGranted {
				if q, _, _ := hunters.FeedbackQueue("position-granted", hw.assetKeys, map[string]bool{}, 1, 64); len(q) > 0 {
					for _, id := range q {
						queuedSet[id] = true
					}
				}
			}
			for id := range queuedSet {
				hr.FeedbackQueued = append(hr.FeedbackQueued, id)
			}
			sort.Strings(hr.FeedbackQueued)
		}
		if hr.NextHops == nil {
			hr.NextHops = []chainNextHop{}
		}
		rep.Hosts = append(rep.Hosts, hr)
	}
	if rep.Hosts == nil {
		rep.Hosts = []chainHostReport{}
	}
	rep.DistinctChainsTouched = len(touched)
	rep.DistinctHopsEvidenced = len(evidencedHops)
	rep.DistinctHopsConfirmed = len(confirmedHops)
	rep.DistinctNextHopsQueued = len(queuedHops)
	rep.DistinctHopsRefuted = len(refutedHops)
	rep.DistinctStarvedHunters = len(starvedSet)
	rep.DistinctHopsCellEvid = len(cellEvidencedHops)
	// NEXT130 C2 journal: chain-source hypotheses planned,
	// deduped across hunt/validate re-runs. Journal failure
	// chain loop ko fail nahi karta, count 0 named rehta hai.
	if planned, deduped, herr := appendChainHypotheses(in.RunDir, chainHyps); herr == nil {
		rep.ChainHypothesesPlanned = planned
		rep.ChainHypothesesDeduped = deduped
	}
	if in.RunDir != "" {
		if w := resolveEpochWindow(in.RunDir); w != nil && w.Epoch != nil {
			rep.EpochID = w.Epoch.EpochID
		}
		if err := writeJSON(filepath.Join(in.RunDir, "chains.json"), rep); err != nil {
			return rep, err
		}
	}
	return rep, nil
}

// chainLoopSummaryLine is the one console line hunt/validate print.
func chainLoopSummaryLine(rep chainLoopReport) string {
	return fmt.Sprintf("chain loop (%s): %d distinct candidate(s), %d mapped / %d unmapped / %d labelled-demoted, "+
		"%d distinct chain(s) touched, %d hop(s) evidenced, %d hop(s) confirmed, %d next hop(s) queued, %d info-note(s) excluded, "+
		"cells %d distinct (candidate-mapped %d, shape-off %d, proven-clean %d, gap %d, unmapped %d), cell-evidenced hop(s) %d, refuted hop(s) %d, chain hypothesis planned %d (deduped %d), "+
		"impact claimed %d, contract-starved hunter(s) %d distinct (surface tha, hop nahi pahuncha — router/parser jaanch baki, finding nahi) -> chains.json (generation journal chain-generations.jsonl; candidates are not findings; cell kabhi confirm nahi karta)",
		rep.Phase, rep.DistinctCandidates, rep.MappedCandidates, rep.UnmappedCandidates,
		rep.LabelledDemoted, rep.DistinctChainsTouched, rep.DistinctHopsEvidenced,
		rep.DistinctHopsConfirmed, rep.DistinctNextHopsQueued, rep.InfoExcluded,
		rep.DistinctCells, rep.CellCandidateMapped, rep.CellCandidateShapeOff,
		rep.CellClean, rep.CellGap, rep.CellUnmapped,
		rep.DistinctHopsCellEvid, rep.DistinctHopsRefuted,
		rep.ChainHypothesesPlanned, rep.ChainHypothesesDeduped, rep.ImpactClaimed, rep.DistinctStarvedHunters)
}

// runChainLoopBestEffort is the hunt/validate end hook: log and move on.
func runChainLoopBestEffort(in chainLoopInput) {
	rep, err := runChainLoop(in)
	if err != nil {
		fmt.Println("chain loop unavailable:", core.Redact(err.Error()))
		return
	}
	fmt.Println(chainLoopSummaryLine(rep))
}

// chainLoopSessions counts stored sessions for the validate phase,
// where cmdValidate has no live-session variable. Best-effort: a
// missing sessions file is 0, never invented.
func chainLoopSessions() int {
	sessions, err := loadStoredSessions("config/sessions.json")
	if err != nil {
		return 0
	}
	return len(sessions)
}

// chainLoopInventory loads inventory.json for the validate phase.
func chainLoopInventory(runDir string) discovery.Inventory {
	inv, err := discovery.LoadInventory(runDir)
	if err != nil {
		return discovery.Inventory{}
	}
	return inv
}
