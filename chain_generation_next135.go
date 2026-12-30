package main

// Chain generation loop (NEXT135, chain-angle prep design C5,
// 29 Dec 2026): agla hop usi hunt me probe hota hai.
//
// Pehle chain loop hunt ke aakhir me next hop queue karke ruk
// jaata tha -- pehla hop subah mile, dusra hop agli hunt me,
// aur wahan bhi sirf module order badalta tha. Ab bounded
// generation loop hai:
//
//   - Generation 1: chain loop ke hypothesised (ready) next
//     hop, hypothesis payoff rank order me (rank 1 pehle).
//   - Probe sirf evidence endpoint par (position jahan mili
//     thi wahi nishana, spray nahi), budget allocator ke
//     chain/authz reserve se (NEXT133 reserve ka asal kharch
//     yahi hai; lease se bahar volume nahi badhta, kul
//     budget wahi), per-hop cap ke andar.
//   - Approve-gate andar: hunter contract ka approve class
//     (payloads/graphql/race/...) approved nahi to hop
//     queued named, ran 0. Budget approve ka badal nahi.
//   - Stop guard band: metadata-shape (credential shape)
//     kabhi probe nahi, internal-fingerprint ke liye
//     internal probing seam ke bahar hai -- dono named
//     blocked, jhootha probe nahi. Safe same-hunt probe
//     mapping seemit hai (dom-xss-shape -> xss-deep,
//     validate-data-position -> sqli-deep detection-only);
//     baki hop blocked:no-safe-probe named, baki named hai.
//   - Generation ke baad chain loop dobara (cell ledger +
//     naye candidate se): naya hypothesised hop khula to
//     agli generation, cap 3 generation. Refuted/blocked
//     hop dobara nahi chalta (attempted set).
//   - Impact sirf har hop confirmed par (engine rule waisa
//     hi): generation candidate hop evidenced karta hai,
//     confirm sirf validate se. Hunt me impact 0.
//   - Har hop journal row chain-generations.jsonl me wajah
//     ke saath; reserve kharch budget.jsonl me alag row.
//
// Seema: scope andar, apna test account, destructive/DoS
// kabhi nahi, dusre ka data kabhi nahi, credential shape
// par rukna -- use kabhi nahi.

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"shikari/core"
	"shikari/core/checkpoint"
	"shikari/core/hunters"
	"shikari/core/planner"
	"shikari/discovery"
	"shikari/modules/pack"
)

// chainGenerationHop ek ready next hop + host.
type chainGenerationHop struct {
	Host string
	Hop  chainNextHop
}

// chainGenerationProbe executor ka natija. Outcome
// "probed-*" asal probe, "blocked:*" named rukawat.
type chainGenerationProbe struct {
	Probes     int
	Candidates []core.Candidate
	Outcome    string
	Reason     string
	// NEXT142: A-hop candidate evidenced-shape token (full
	// Grants validate tak roka); purane hop par khaali.
	ShapeToken hunters.PositionToken
}

// chainGenerationRecord journal row (chain-generations.jsonl).
type chainGenerationRecord struct {
	TS           string `json:"ts"`
	Generation   int    `json:"generation"`
	Host         string `json:"host"`
	ChainID      string `json:"chain_id"`
	StepID       string `json:"step_id"`
	Hunter       string `json:"hunter"`
	PayoffRank   int    `json:"payoff_rank"`
	HypothesisID string `json:"hypothesis_id,omitempty"`
	Endpoint     string `json:"endpoint,omitempty"`
	Budget       int    `json:"budget"`
	ApproveClass string `json:"approve_class,omitempty"`
	Probes       int    `json:"probes"`
	Outcome      string `json:"outcome"`
	Reason       string `json:"reason"`
}

// chainGenerationInput loop ka saara saaman. Execute aur
// Recompute injected hain taaki loop testable rahe; production
// executor neeche hai.
type chainGenerationInput struct {
	RunDir  string
	Reserve int
	// NEXT146: ek ReserveLedger, chain class cap = Reserve.
	Ledger           *reserveLedger
	MaxGenerations   int
	PerHopCap        int
	Approved         map[string]bool
	Initial          chainLoopReport
	Candidates       []core.Candidate
	ReserveScaleNote string
	Execute          func(hop chainGenerationHop, budget int) chainGenerationProbe
	Recompute        func(cands []core.Candidate) chainLoopReport
}

// chainGenerationReport loop ka hisaab, distinct hop gin-ti.
type chainGenerationReport struct {
	Generations      int
	Reserve          int
	ReserveSpent     int
	ReserveLeft      int
	ReserveScaleNote string
	Probed           int
	BlockedApprove   int
	BlockedOther     int
	Records          []chainGenerationRecord
	NewCandidates    []core.Candidate
	Final            chainLoopReport
}

// chainApproveClass hunter contract ka approve class,
// approveHas wali shabdawali me (payload -> payloads).
func chainApproveClass(hunter string) string {
	contracts, err := hunters.HunterContracts()
	if err != nil {
		return "unknown" // fail-closed: contract nahi to approve nahi
	}
	for _, c := range contracts {
		if c.ID == hunter {
			switch c.Approve {
			case "", "none":
				return ""
			case "payload":
				return "payloads"
			default:
				return c.Approve
			}
		}
	}
	return "unknown"
}

// runChainGenerations bounded generation loop chalata hai.
func runChainGenerations(in chainGenerationInput) chainGenerationReport {
	maxGen := in.MaxGenerations
	if maxGen <= 0 {
		maxGen = 3
	}
	perHop := in.PerHopCap
	if perHop <= 0 {
		perHop = 24
	}
	rep := chainGenerationReport{Reserve: in.Reserve, ReserveLeft: in.Reserve,
		ReserveScaleNote: in.ReserveScaleNote, Final: in.Initial}
	allCands := append([]core.Candidate{}, in.Candidates...)
	attempted := map[string]bool{}
	current := in.Initial
	for gen := 1; gen <= maxGen; gen++ {
		var hops []chainGenerationHop
		for _, hr := range current.Hosts {
			for _, nh := range hr.NextHops {
				if nh.State != "hypothesised" {
					continue // blocked hop queue me named, probe nahi
				}
				key := hr.Host + "|" + nh.ChainID + "/" + nh.StepID
				if attempted[key] {
					continue
				}
				hops = append(hops, chainGenerationHop{Host: hr.Host, Hop: nh})
			}
		}
		if len(hops) == 0 {
			break
		}
		// Hypothesis rank order: payoff 1 pehle, fir chain/step
		// deterministic. Rank 0 (purana journal) sabse peeche.
		sort.Slice(hops, func(i, j int) bool {
			ri, rj := hops[i].Hop.PayoffRank, hops[j].Hop.PayoffRank
			if ri == 0 {
				ri = 99
			}
			if rj == 0 {
				rj = 99
			}
			if ri != rj {
				return ri < rj
			}
			if hops[i].Hop.ChainID != hops[j].Hop.ChainID {
				return hops[i].Hop.ChainID < hops[j].Hop.ChainID
			}
			return hops[i].Hop.StepID < hops[j].Hop.StepID
		})
		probedThisGen := 0
		overrunStop := false
		recordsBefore := len(rep.Records)
		for _, hop := range hops {
			attempted[hop.Host+"|"+hop.Hop.ChainID+"/"+hop.Hop.StepID] = true
			rec := chainGenerationRecord{
				TS: time.Now().Format(time.RFC3339), Generation: gen,
				Host: hop.Host, ChainID: hop.Hop.ChainID, StepID: hop.Hop.StepID,
				Hunter: hop.Hop.Hunter, PayoffRank: hop.Hop.PayoffRank,
				HypothesisID: hop.Hop.HypothesisID, Endpoint: hop.Hop.Endpoint,
			}
			// Precedence NEXT142: stop-guard -> per-hop named
			// blocked (B/never) -> approve-gate -> budget-
			// reserve -> evidence-endpoint -> probe. B-hop
			// galat wajah (approve-gate) nahi dikhayega.
			if hop.Hop.StepID == "metadata-shape" {
				rec.Outcome = "blocked:stop-guard"
				rec.Reason = "stop guard: credential-shape hop probe nahi hota, position evidenced hai wahi saboot hai, creds use kabhi nahi"
				rep.BlockedOther++
				rep.Records = append(rep.Records, rec)
				continue
			}
			if slot, ok := chainHopSlotFor(hop.Hop.ChainID, hop.Hop.StepID); ok && slot.Kind != "mapped" {
				rec.Outcome = slot.BlockedOutcome
				rec.Reason = slot.BlockedReason
				rep.BlockedOther++
				rep.Records = append(rep.Records, rec)
				continue
			}
			class, approveWhy := chainHopApprove142(hop.Hop)
			rec.ApproveClass = approveName142(class)
			if class != "" && !in.Approved[class] {
				rec.Outcome = "blocked:approve-gate"
				rec.Reason = fmt.Sprintf("approve-gated class %s approved nahi is run me; hop queued named, ran 0 (budget approve ka badal nahi); %s", class, approveWhy)
				rep.BlockedApprove++
				rep.Records = append(rep.Records, rec)
				continue
			}
			if rep.ReserveLeft <= 0 {
				rec.Outcome = "blocked:budget-reserve-empty"
				rec.Reason = "budget-reserve khaali hai (allocator reserve 0 ya kharch ho gaya); generic lease se kharch nahi, hop queued named; " + approveWhy
				rep.BlockedOther++
				rep.Records = append(rep.Records, rec)
				continue
			}
			// Budget = min(per-hop cap table, 24, ReserveLeft);
			// kharch asal bheje probe gin-ti.
			budget := perHop
			if capN := chainHopCap142(hop.Hop); budget > capN {
				budget = capN
			}
			if budget > rep.ReserveLeft {
				budget = rep.ReserveLeft
			}
			rec.Budget = budget
			probe := in.Execute(hop, budget)
			rec.Probes = probe.Probes
			rec.Outcome = probe.Outcome
			rec.Reason = probe.Reason
			if rec.Reason == "" {
				rec.Reason = "executor ne wajah nahi di -- named gap, daava nahi"
			}
			rec.Reason += "; " + approveWhy
			// Overrun fail-closed NEXT142 (e): candidate
			// discard, ReserveLeft floor 0, generation ruk.
			overrun := probe.Probes > budget
			spent := probe.Probes
			if spent > rep.ReserveLeft {
				spent = rep.ReserveLeft
			}
			if spent < 0 {
				spent = 0
			}
			rep.ReserveSpent += spent
			rep.ReserveLeft -= spent
			if in.Ledger != nil && spent > 0 {
				if ok, why := in.Ledger.TrySpend("chain", spent, "chain generation hop "+hop.Hop.ChainID+"/"+hop.Hop.StepID); !ok {
					rec.Reason += "; ledger " + why
				}
			}
			if rep.ReserveLeft < 0 {
				rep.ReserveLeft = 0
			}
			if overrun {
				rec.Outcome = "blocked:budget-overrun"
				rec.Reason += fmt.Sprintf("; BUDGET-OVERRUN probes %d > budget %d fail-closed: candidate discard append 0, ReserveLeft floor 0, generation ruki", probe.Probes, budget)
				rep.BlockedOther++
				rep.Records = append(rep.Records, rec)
				overrunStop = true
				break
			}
			if strings.HasPrefix(probe.Outcome, "blocked:") {
				rep.BlockedOther++
			} else if probe.Probes > 0 {
				rep.Probed++
				probedThisGen++
			} else {
				rep.BlockedOther++
				if !strings.HasPrefix(rec.Outcome, "blocked:") {
					rec.Outcome = "blocked:no-probe-sent"
				}
			}
			rep.NewCandidates = append(rep.NewCandidates, probe.Candidates...)
			allCands = append(allCands, probe.Candidates...)
			rep.Records = append(rep.Records, rec)
		}
		if len(rep.Records) > recordsBefore {
			// NEXT139: generation gin-ti journal record wali
			// hi -- bina record wali generation budget spend
			// me ghul kar cross-check jhootha fail karegi.
			rep.Generations = gen
		}
		if overrunStop {
			break
		}
		// Naya saboot aaya tabhi chain dobara hisaab kare; bina
		// probe ke naya hop khul hi nahi sakta.
		if probedThisGen == 0 || in.Recompute == nil {
			break
		}
		current = in.Recompute(allCands)
		rep.Final = current
	}
	appendChainGenerationJournal(in.RunDir, rep)
	return rep
}

// appendChainGenerationJournal generation rows +
// reserve-spend row journal karta hai. Fail hunt fail nahi
// karta, naam se bolta hai.
func appendChainGenerationJournal(runDir string, rep chainGenerationReport) {
	if runDir == "" || len(rep.Records) == 0 {
		return
	}
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		fmt.Println("chain generation journal unavailable:", core.Redact(err.Error()))
		return
	}
	f, err := os.OpenFile(filepath.Join(runDir, "chain-generations.jsonl"),
		os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		fmt.Println("chain generation journal unavailable:", core.Redact(err.Error()))
		return
	}
	enc := json.NewEncoder(f)
	for _, r := range rep.Records {
		_ = enc.Encode(r)
	}
	_ = f.Close()
	if bf, err := os.OpenFile(filepath.Join(runDir, "budget.jsonl"),
		os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err == nil {
		_ = json.NewEncoder(bf).Encode(map[string]any{
			"ts": time.Now().Format(time.RFC3339), "event": "chain-reserve-spend",
			"class": "chain", "reserve": rep.Reserve, "spent": rep.ReserveSpent, "left": rep.ReserveLeft,
			"generations": rep.Generations, "probed": rep.Probed,
			"blocked_approve": rep.BlockedApprove, "blocked_other": rep.BlockedOther,
			"reason": "generation loop ne chain/authz reserve kharch kiya evidence-endpoint probe par; kul budget wahi, lease se bahar volume 0; " + rep.ReserveScaleNote + "; reserve 354 (target 360) me 1-host mapped adhiktam 77, kam se kam 277 structurally unspendable named",
		})
		_ = bf.Close()
	}
}

// chainGenerationExecutor production probe mapping. Sirf wo
// hop probe hota hai jiska safe, read/detection-class,
// evidence-endpoint-restricted runner maujud hai. Baki named
// blocked -- mapping seemit hai, jhootha probe nahi.
type chainGenerationExecutor struct {
	runDir      string // NEXT143: OAST Record RunDir basename pehchan
	client      *core.Client
	scope       *core.Scope
	inv         discovery.Inventory
	opts        core.RunOptions
	payloadMode bool
	// NEXT141 (c1): asal own sessions cookie thread ke liye.
	sessions []core.Session
	// NEXT142 seam: own token/key/pair/upload/cookie evidence.
	// Value kabhi journal/log me nahi, sirf redacted named.
	ownJWT            string
	ownAPIKey         string
	sessionPair       bool
	ownUploadBound    bool
	setCookieEvidence string
}

// chainHopMethod evidence/hypothesis endpoint ("GET /path"
// shape) se method nikaalta hai; na mile to khaali
// (fail-closed bind).
func chainHopMethod(endpoints ...string) string {
	for _, ep := range endpoints {
		if m, _, ok := strings.Cut(strings.TrimSpace(ep), " "); ok {
			switch strings.ToUpper(m) {
			case "GET", "HEAD", "POST", "PUT", "PATCH", "DELETE":
				return strings.ToUpper(m)
			}
		}
	}
	return ""
}

// hopSessionCookie test-a (owner) pehle, warna pehla live
// session; cookie host-bound HeaderForURL se. Bearer-only
// (cookie khaali, Authorization hai) alag named hai.
func (e chainGenerationExecutor) hopSessionCookie(hopURL string) (cookie, role string, bearerOnly bool) {
	ordered := append([]core.Session{}, e.sessions...)
	sort.SliceStable(ordered, func(i, j int) bool {
		return ordered[i].Role == "test-a" && ordered[j].Role != "test-a"
	})
	for _, sess := range ordered {
		if c := sess.HeaderForURL(hopURL); c != "" {
			return c, core.ProfileRoleFor(sess.Role), false
		}
	}
	for _, sess := range ordered {
		for k := range sess.Headers {
			if strings.EqualFold(k, "Authorization") {
				return "", core.ProfileRoleFor(sess.Role), true
			}
		}
	}
	return "", "", false
}

func (e chainGenerationExecutor) execute(hop chainGenerationHop, budget int) chainGenerationProbe {
	// NEXT142 mapping table: A-batch 7 safe-probe, B/never
	// named blocked ran 0, generic default arm khatm.
	if slot, ok := chainHopSlotFor(hop.Hop.ChainID, hop.Hop.StepID); ok {
		if slot.Kind != "mapped" {
			return chainGenerationProbe{Outcome: slot.BlockedOutcome, Reason: slot.BlockedReason}
		}
		if slot.ChainID != "chain.proto-pollution" && slot.ChainID != "chain.sqli-auth" {
			return e.executeA142(slot, hop, budget)
		}
	}
	runner := ""
	switch hop.Hop.ChainID + "/" + hop.Hop.StepID {
	case "chain.proto-pollution/dom-xss-shape":
		runner = "xss-deep"
	case "chain.sqli-auth/validate-data-position":
		runner = "sqli-deep"
	default:
		return chainGenerationProbe{Outcome: "blocked:unmapped-hop",
			Reason: fmt.Sprintf("%s/%s 23-slot mapping table me nahi hai; hop queued named, ran 0 (generic wajah nahi)", hop.Hop.ChainID, hop.Hop.StepID)}
	}
	restricted, bindWhy := restrictedInventory(e.inv, hop.Hop)
	if bindWhy == "blocked:no-method-bind" {
		return chainGenerationProbe{Outcome: bindWhy,
			Reason: "hop method gayab hai; host+method+param exact bind fail-closed, path-only fallback spray 0, hop queued named"}
	}
	if len(restricted.Endpoints) == 0 {
		return chainGenerationProbe{Outcome: "blocked:no-evidence-endpoint",
			Reason: fmt.Sprintf("evidence endpoint %q host+method+param exact bind par inventory me nahi mila (%s); spray/synthesize nahi, hop queued named", hop.Hop.Endpoint, bindWhy)}
	}
	// NEXT141 (c1) cookie thread: own-session cookie host-bound.
	hopURL := restricted.Endpoints[0].URL
	cookie, role, bearerOnly := e.hopSessionCookie(hopURL)
	if bearerOnly {
		return chainGenerationProbe{Outcome: "blocked:no-cookie-session",
			Reason: "Bearer-only session hai, pack runner sirf sessionCookie leta hai; Bearer thread named baki, khaali cookie se auth-wall probe karke probed-clean mana, ran 0"}
	}
	opts := e.opts
	// NEXT143 Seam A mint threading: sirf chain-origin probe
	// ke Record me chain pehchan jayegi.
	opts.OASTChainID = hop.Hop.ChainID
	opts.OASTStepID = hop.Hop.StepID
	opts.OASTRunDir = filepath.Base(e.runDir)
	opts.BudgetLease = budget   // reserve lease, DeepCap isse upar nahi jayega
	opts.ProfileRole = role     // cookie response anon label nahi
	opts.SessionCookie = cookie // auth-wall par authenticated baseline
	// NEXT141 (c2): hop ke cell gin kar outcome sach; asli sink
	// ko forward waisa hi, ledger se saboot gayab mana.
	var hopCells []core.CellRecord
	inner := opts.OnCell
	opts.OnCell = func(rec core.CellRecord) {
		hopCells = append(hopCells, rec)
		if inner != nil {
			inner(rec)
		}
	}
	var cands []core.Candidate
	var probes int
	var skips []string
	if runner == "xss-deep" {
		var stats pack.XSSDeepStats
		cands, stats, skips = pack.RunXSSDeepOpts(e.client, restricted, e.scope, e.payloadMode, cookie, opts)
		probes = stats.Probes
	} else {
		var stats pack.SQLIDeepStats
		cands, stats, skips = pack.RunSQLIDeepOpts(e.client, restricted, e.scope, e.payloadMode, cookie, opts)
		probes = stats.Probes
	}
	return generationProbeResult(runner, hop, probes, cands, skips, hopCells, len(e.sessions) == 0)
}

func generationProbeResult(runner string, hop chainGenerationHop, probes int, cands []core.Candidate, skips []string, hopCells []core.CellRecord, sessionAbsent bool) chainGenerationProbe {
	if probes == 0 {
		return chainGenerationProbe{Outcome: "blocked:no-probe-point",
			Reason: fmt.Sprintf("%s evidence endpoint par probe point nahi mila (%s); ran 0 named", runner, strings.Join(skips, "; "))}
	}
	// NEXT141 (c2): probes>0 par probed-clean jhooth band.
	// Candidate cell = probed-candidate; proven-clean cell =
	// probed-clean; sirf degraded/not-tested ya cell 0 =
	// blocked:no-clean-cell wajah ke saath.
	candCells, cleanCells := 0, 0
	var cellWhy []string
	for _, c := range hopCells {
		switch c.Verdict {
		case core.CellCandidate:
			candCells++
		case core.CellProvenClean:
			cleanCells++
		default:
			if c.Reason != "" && len(cellWhy) < 2 {
				cellWhy = append(cellWhy, c.Class+"/"+c.Method+": "+c.Reason)
			}
		}
	}
	absentNote := ""
	if sessionAbsent {
		absentNote = "; session-absent: koi live own session nahi, hop anon chala"
	}
	switch {
	case candCells > 0 || len(cands) > 0:
		return chainGenerationProbe{Probes: probes, Candidates: cands, Outcome: "probed-candidate",
			Reason: fmt.Sprintf("%s evidence endpoint %s par reserve budget se chala, %d probe, %d candidate cell, %d candidate (candidate evidenced hi, confirm validate se)%s; stop guard: %s",
				runner, hop.Hop.Endpoint, probes, candCells, len(cands), absentNote, firstNonEmpty(hop.Hop.Stop, "scope andar, apna account"))}
	case cleanCells > 0:
		return chainGenerationProbe{Probes: probes, Candidates: cands, Outcome: "probed-clean",
			Reason: fmt.Sprintf("%s evidence endpoint %s par reserve budget se chala, %d probe, %d proven-clean cell (control-backed), candidate 0%s; stop guard: %s",
				runner, hop.Hop.Endpoint, probes, cleanCells, absentNote, firstNonEmpty(hop.Hop.Stop, "scope andar, apna account"))}
	default:
		return chainGenerationProbe{Probes: probes, Candidates: cands, Outcome: "blocked:no-clean-cell",
			Reason: fmt.Sprintf("%s %d probe chala par proven-clean cell 0 (degraded/not-tested hi: %s); auth-wall/baseline fail par probed-clean daava mana, reserve kharch budget.jsonl me named%s",
				runner, probes, strings.Join(cellWhy, "; "), absentNote)}
	}
}

// restrictedInventory NEXT141 (d): host+method+param exact
// bind, fallback spray khatm. Method khaali = fail-closed
// blocked:no-method-bind. Param diya ho to wahi param wala
// row hi; na mile to khaali wajah ke saath. Path template
// numeric/uuid {id} normalize, host/method phir bhi exact.
// Path-only hop endpoint ho to host bind inventory target se.
func restrictedInventory(inv discovery.Inventory, hop chainNextHop) (discovery.Inventory, string) {
	out := inv
	out.Endpoints = nil
	method := strings.ToUpper(strings.TrimSpace(hop.Method))
	if method == "" {
		// Evidence endpoint "GET /path" shape se bhi koshish.
		method = chainHopMethod(hop.Endpoint)
	}
	if method == "" {
		return out, "blocked:no-method-bind"
	}
	endpoint := hop.Endpoint
	if _, rest, ok := strings.Cut(endpoint, " "); ok && chainHopMethod(endpoint) != "" {
		endpoint = rest
	}
	hopHost, hopPath := "", endpoint
	if u, err := url.Parse(endpoint); err == nil && u.Path != "" {
		hopPath = u.Path
		hopHost = u.Host
	}
	hostNote := ""
	if hopHost == "" {
		hopHost = inv.Target
		hostNote = "path-only endpoint: host bind scope target se"
	}
	hopTemplate := normalizeHypPath(hopPath)
	for _, ep := range inv.Endpoints {
		epMethod := strings.ToUpper(strings.TrimSpace(ep.Method))
		if epMethod == "" {
			epMethod = "GET"
		}
		if epMethod != method {
			continue
		}
		if normalizeHypPath(ep.Path) != hopTemplate {
			continue
		}
		epHost := ep.Subdomain
		if u, err := url.Parse(ep.URL); err == nil && u.Host != "" {
			epHost = u.Host
		}
		if hopHost != "" && epHost != "" && !strings.EqualFold(epHost, hopHost) {
			continue
		}
		if hop.Param != "" {
			found := false
			for _, p := range ep.Params {
				if strings.EqualFold(p, hop.Param) {
					found = true
				}
			}
			for _, f := range ep.Forms {
				for _, in := range f.Inputs {
					if strings.EqualFold(in, hop.Param) {
						found = true
					}
				}
			}
			for _, jf := range ep.JSONFields {
				if strings.EqualFold(jf, hop.Param) {
					found = true
				}
			}
			if !found {
				continue
			}
		}
		out.Endpoints = append(out.Endpoints, ep)
	}
	if len(out.Endpoints) == 0 {
		why := fmt.Sprintf("host=%s method=%s param=%q exact bind par row 0", hopHost, method, hop.Param)
		if hostNote != "" {
			why += "; " + hostNote
		}
		return out, why
	}
	return out, hostNote
}

// reserveHuntContext146 hunt-end reserve consumer +
// release-back ka saaman main se aata hai (table closure
// wahi, executed hisaab journal wala).
type reserveHuntContext146 struct {
	Hyps       []planner.Hypothesis
	Table      []deepRunnerEntry
	Executed   []runnerExecutedRecord
	PayloadsOK bool
	Ckpt       *checkpoint.Log
}

// runChainGenerationHunt hunt-end wire: chain loop ->
// generation loop (reserve se) -> final chain loop. Naye
// candidate wapas deta hai taaki hunt candidates.json
// dobara likhe. Best-effort: fail hunt fail nahi karta.
func runChainGenerationHunt(runDir, target string, c *core.Client, scope *core.Scope,
	inv discovery.Inventory, cands []core.Candidate, sessions []core.Session,
	opts core.RunOptions, budget *planner.BudgetPlan, approved map[string]bool, payloadMode bool,
	rctx reserveHuntContext146) []core.Candidate {
	initial, err := runChainLoop(chainLoopInput{RunDir: runDir, Target: target, Phase: "hunt",
		Candidates: cands, Inventory: inv, Sessions: len(sessions), AutoApprove: opts.AutoApprove})
	if err != nil {
		fmt.Println("chain loop unavailable:", core.Redact(err.Error()))
		return nil
	}
	fmt.Println(chainLoopSummaryLine(initial))
	reserve := 0
	if budget != nil {
		reserve = budget.Reserve
	}
	exec := chainGenerationExecutor{runDir: runDir, client: c, scope: scope, inv: inv, opts: opts, payloadMode: payloadMode, sessions: sessions}
	// NEXT142 seam derivation own sessions/candidates se:
	// Bearer JWT + API key header, pair gin-ti, upload bind.
	roles := map[string]bool{}
	for _, sess := range sessions {
		if sess.Role != "" {
			roles[sess.Role] = true
		}
		for k, v := range sess.Headers {
			if strings.EqualFold(k, "Authorization") && strings.HasPrefix(strings.ToLower(v), "bearer ") && exec.ownJWT == "" {
				exec.ownJWT = strings.TrimSpace(v[len("bearer "):])
			}
			if (strings.EqualFold(k, "X-Api-Key") || strings.EqualFold(k, "Api-Key")) && exec.ownAPIKey == "" {
				exec.ownAPIKey = v
			}
		}
	}
	exec.sessionPair = len(roles) >= 2
	for _, cd := range cands {
		if rule, ok := chainCandidateClass(cd); ok && rule.Class == "upload" {
			exec.ownUploadBound = true
		}
	}
	// NEXT142 (d) aggressive reserve scale capped + named.
	scaleNote := "reserve-scale: normal (aggressive nahi)"
	if opts.Aggressive {
		readyCap := 0
		seenHop := map[string]bool{}
		for _, hr := range initial.Hosts {
			for _, nh := range hr.NextHops {
				if nh.State != "hypothesised" {
					continue
				}
				key := hr.Host + "|" + nh.ChainID + "/" + nh.StepID
				if seenHop[key] {
					continue
				}
				seenHop[key] = true
				if slot, ok := chainHopSlotFor(nh.ChainID, nh.StepID); ok && slot.Kind == "mapped" {
					readyCap += slot.Cap
				}
			}
		}
		// NEXT146: capped scale ka spendable cap ab chain
		// ready + authz-api-race cap + release kata hissa
		// hai -- sirf chain ready cap par authz/release
		// pool aggressive me bhooka marega. Kul volume
		// 18000 journal scale line se, per-hop 24 waisa hi.
		spendable := readyCap
		if budget != nil {
			spendable += budget.ReserveAuthzCap * 5
			for _, a := range budget.Allocations {
				if a.Lease < a.BaseCap {
					spendable += (a.BaseCap - a.Lease) * 5
				}
			}
		}
		reserve, scaleNote = aggressiveReserveScale142(reserve, spendable, len(initial.Hosts))
		scaleNote += fmt.Sprintf(" (spendable cap %d = chain ready %d + authz cap x5 + release kata x5; kul volume 18000)", spendable, readyCap)
		fmt.Printf("chain generation %s (ready mapped cap jod %d, hosts %d; per-hop cap table waisa hi)\n", scaleNote, readyCap, len(initial.Hosts))
	}
	// NEXT146 ek ReserveLedger teen class me. Chain
	// generation chain cap se kharch karta hai (per-hop 24,
	// max 3 generation waisa hi), fir authz-api-race
	// consumer, fir release-back asal dusri pass.
	ledger := newReserveLedger(budget, reserve, scaleNote, opts.Aggressive)
	ledger.OnSpend = func(class string, n int, reason string) {
		appendBudgetJournalRow(runDir, map[string]any{
			"event": "reserve-spend", "class": class, "spent": n,
			"left": ledger.Left(), "reason": reason + "; budget approve ka badal nahi",
		})
	}
	rep := runChainGenerations(chainGenerationInput{
		RunDir: runDir, Reserve: ledger.ChainCap, Ledger: ledger, MaxGenerations: 3, PerHopCap: 24,
		Approved: approved, Initial: initial, Candidates: cands, ReserveScaleNote: scaleNote,
		Execute: exec.execute,
		Recompute: func(all []core.Candidate) chainLoopReport {
			final, ferr := runChainLoop(chainLoopInput{RunDir: runDir, Target: target, Phase: "hunt",
				Candidates: all, Inventory: inv, Sessions: len(sessions), AutoApprove: opts.AutoApprove})
			if ferr != nil {
				fmt.Println("chain generation recompute unavailable:", core.Redact(ferr.Error()))
				return initial
			}
			return final
		},
	})
	for _, r := range rep.Records {
		fmt.Printf("chain generation %d: %s/%s hunter %s rank %d budget %d probes %d outcome %s -- %s\n",
			r.Generation, r.ChainID, r.StepID, r.Hunter, r.PayoffRank, r.Budget, r.Probes, r.Outcome, r.Reason)
	}
	fmt.Printf("chain generations: %d generation, %d hop probed usi hunt me, %d approve-blocked ran 0, %d other-blocked named, chain reserve %d/%d kharch (chain left %d), impact claimed %d (har hop confirmed bina 0) -> chain-generations.jsonl\n",
		rep.Generations, rep.Probed, rep.BlockedApprove, rep.BlockedOther,
		rep.ReserveSpent, rep.Reserve, rep.ReserveLeft, rep.Final.ImpactClaimed)
	// NEXT146 consumer + release-back: chain ke baad, ek hi
	// ledger se. Deadline par dono blocked named ran 0.
	cells146, _, _, _ := core.ReadCellLedger(runDir)
	consumerIn := reserveConsumerInput{
		RunDir: runDir, Plan: budget, Ledger: ledger, Hyps: rctx.Hyps,
		Cells: cells146, Inv: inv, Sessions: sessions, Approved: approved,
		Client: c, Table: rctx.Table, Executed: rctx.Executed,
		Existing:   append(append([]core.Candidate{}, cands...), rep.NewCandidates...),
		Aggressive: opts.Aggressive, Ckpt: rctx.Ckpt,
	}
	var reserveCands []core.Candidate
	if huntDeadlineExceeded() {
		appendBudgetJournalRow(runDir, map[string]any{
			"event": "reserve-blocked", "class": "authz-api-race",
			"outcome": "blocked:hunt-deadline", "probes": 0, "spent": 0,
			"reason": "hunt deadline par reserve consumer + release-back ran 0 named; bacha reserve left journal me hai",
		})
		fmt.Println("reserve consumer+release-back: blocked:hunt-deadline ran 0 named")
	} else {
		reserveCands = append(reserveCands, runAuthzAPIReserveConsumer(consumerIn)...)
		if !rctx.PayloadsOK {
			appendBudgetJournalRow(runDir, map[string]any{
				"event": "reserve-release", "class": "release-back", "probes": 0,
				"spent": 0, "pool": ledger.Left(), "outcome": "blocked:payloads-incomplete",
				"reason": "payloads step watchdog/deadline se adhoora raha -- release-back dusri pass spray rokne ke liye ran 0 named, bacha reserve left hai",
			})
			fmt.Println("reserve release-back: blocked:payloads-incomplete ran 0 named")
		} else {
			consumerIn.Existing = append(consumerIn.Existing, reserveCands...)
			reserveCands = append(reserveCands, runReleaseBack(consumerIn)...)
		}
	}
	writeReserveReconcileJournal(runDir, ledger)
	rep.NewCandidates = append(rep.NewCandidates, reserveCands...)
	// Final chains.json me generation hisaab jodo. Hypothesis
	// planned kul hai: initial planned + generation me naye;
	// recompute dedup planned ko 0 dikha deta tha.
	final := rep.Final
	final.ChainHypothesesPlanned = initial.ChainHypothesesPlanned + final.ChainHypothesesPlanned
	final.Generations = rep.Generations
	final.GenerationProbed = rep.Probed
	final.GenerationBlockedApprove = rep.BlockedApprove
	final.GenerationBlockedOther = rep.BlockedOther
	final.ReserveSpent = ledger.spentTotal()
	final.ReserveLeft = ledger.Left()
	if w := resolveEpochWindow(runDir); w != nil && w.Epoch != nil {
		final.EpochID = w.Epoch.EpochID
	}
	if err := writeJSON(filepath.Join(runDir, "chains.json"), final); err != nil {
		fmt.Println("chain generation chains.json rewrite unavailable:", core.Redact(err.Error()))
	}
	return rep.NewCandidates
}
