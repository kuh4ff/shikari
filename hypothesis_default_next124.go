package main

// Hypothesis loop, default driver -- first sach hissa
// (NEXT124, advanced-approach design 1).
//
// Before this lane the planner's hypothesis brain only entered
// a hunt when the operator handed over a --plan file; the
// default hunt ran fixed module order with no recorded
// per-endpoint claim, no rank wajah, and no falsification
// accounting. Now every hunt without a plan file generates
// ranked hypotheses from the inventory by default (paramroute
// class -> payoff rank), journals them planned in
// hypotheses.jsonl, and at hunt end closes what the cell
// ledger falsified. A candidate cell does NOT confirm a
// hypothesis (candidate != confirmed; validate decides) -- it
// stays open with the reason named. Authz/api/race hypotheses
// have no cell evidence yet this wave and stay open named,
// never silently dropped.
//
// NEXT127 (design 2 priority 2): wajah profile-aware hai --
// har claim offline profile score + named wajah + context
// (object/sensitivity/auth/verb) bolti hai, payoff band ke
// andar kram profile score se banta hai, surface ordering
// bhi wahi score padhti hai (modules/pack). Amount+pay-verb+
// auth combo par logic hypothesis (payoff 3) banti hai.
// Reflection/server-fetch live signal hai (charan B named
// baki): search/url wajah me unknown named, daava nahi.
// Named baki: poora budget allocator (design 4), cross-hunt
// memory default wire, ladder engine (priority 3).

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"shikari/core"
	"shikari/core/paramroute"
	"shikari/core/patterns"
	"shikari/core/planner"
	"shikari/discovery"
)

// lastPatternLoadErr (NEXT136): pattern library load fail
// ho to wajah yahan named rehti hai, headline me dikhti
// hai -- aadhi library par hypothesis kabhi nahi banti.
var lastPatternLoadErr string

// probeTargetName probe shape sach bolta hai (NEXT145):
// param/header ke alawa body/sequence/parallel/OAST shape
// bhi naam me aata hai, falsification me "param/header"
// jhootha nahi rehta.
func probeTargetName(p patterns.Pattern) string {
	var parts []string
	if len(p.Probe.Sequence) > 0 {
		parts = append(parts, "sequence")
	}
	if p.Probe.Parallel != nil {
		parts = append(parts, "parallel")
	}
	if p.Probe.Body != "" {
		parts = append(parts, "body")
	}
	if p.Probe.SignalKind == "oast-hit" {
		parts = append(parts, "oast-hit")
	}
	if p.Probe.Param != "" {
		parts = append(parts, "param:"+p.Probe.Param)
	}
	if p.Probe.HeaderName != "" {
		parts = append(parts, "header:"+p.Probe.HeaderName)
	}
	if len(parts) == 0 {
		return "endpoint"
	}
	return strings.Join(parts, "+")
}

// patternFalsifyNote145 NEXT145 falsification sach:
// late-hit still-open (P16/P18), merge/render unproven
// offline (P17/P19) -- hit/render na dikhna falsified
// nahi hai jab tak shart poori na ho.
func patternFalsifyNote145(p patterns.Pattern) string {
	note := ""
	if p.RequiresOAST {
		note += "; OAST hit na aaye to late-hit still-open hai falsified nahi (egress band ho sakta hai)"
	}
	for _, pre := range p.Preconditions {
		switch pre {
		case "endpoint:json-merge":
			note += "; merge-semantics-unproven-offline, verify naye object par marker na dikhe tabhi falsified"
		case "endpoint:stored-input":
			note += "; render-context-unproven-offline, dusri view encode ho tabhi falsified, edit-view gin-ti me nahi"
		}
	}
	if p.Probe.Parallel != nil {
		note += "; bina per-run --approve race ran 0 queued named, ledger invariant intact ho tabhi falsified"
	}
	return note
}

// patternAccountRow is one patterns.jsonl journal row
// (NEXT136, prep C7 point 6 seekhne ka loop pehla hissa):
// pattern kitni baar match hua, candidate aaya, falsified
// hua -- distinct gin-ti, headline count nahi.
type patternAccountRow struct {
	TS         string `json:"ts"`
	PatternID  string `json:"pattern_id"`
	Endpoint   string `json:"endpoint"`
	Param      string `json:"param,omitempty"`
	Outcome    string `json:"outcome"` // candidate|falsified|still-open
	Reason     string `json:"reason"`
	Hypothesis string `json:"hypothesis_id"`
}

// writePatternAccounting journals hunt-end pattern hisaab:
// candidate cell usi path+param par ho to candidate,
// hypothesis cell se falsified ho to falsified, baki
// still-open wajah ke saath. Pattern value ghataana/
// badhaana (memory re-rank) named baki hai -- hisaab
// pehle sach bane, re-rank usi par chalega.
func writePatternAccounting(runDir string, hyps []planner.Hypothesis, cells []core.CellRecord) (matched, candidate, falsified, stillOpen int, err error) {
	folded := core.FoldCells(cells)
	cand := map[string]int{}
	for _, c := range folded {
		if c.Verdict != core.CellCandidate {
			continue
		}
		path := c.Endpoint
		if u, perr := url.Parse(c.Endpoint); perr == nil && u.Path != "" {
			path = u.Path
		}
		cand[path+"|"+c.Param]++
	}
	var rows []patternAccountRow
	now := time.Now().Format(time.RFC3339)
	for _, h := range hyps {
		if h.PatternID == "" {
			continue
		}
		matched++
		path := h.Endpoint
		if _, p, ok := strings.Cut(h.Endpoint, " "); ok {
			path = p
		}
		row := patternAccountRow{
			TS: now, PatternID: h.PatternID, Endpoint: h.Endpoint,
			Param: h.Param, Hypothesis: h.ID,
		}
		switch {
		case cand[path+"|"+h.Param] > 0:
			row.Outcome = "candidate"
			row.Reason = fmt.Sprintf("%d candidate cell(s) usi path+param par; candidate != confirmed, validate decide karta hai", cand[path+"|"+h.Param])
			candidate++
		case h.Status == planner.StatusFalsified:
			row.Outcome = "falsified"
			row.Reason = h.CloseReason
			falsified++
		default:
			row.Outcome = "still-open"
			row.Reason = h.CloseReason
			if row.Reason == "" {
				row.Reason = "still-open: cell evidence is hunt me pattern ko band nahi kar paya, wajah named baki nahi chhupa"
			}
			stillOpen++
		}
		rows = append(rows, row)
	}
	if len(rows) == 0 {
		return matched, candidate, falsified, stillOpen, nil
	}
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		return matched, candidate, falsified, stillOpen, err
	}
	f, err := os.OpenFile(filepath.Join(runDir, "patterns.jsonl"),
		os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return matched, candidate, falsified, stillOpen, err
	}
	defer f.Close()
	enc := json.NewEncoder(f)
	for _, r := range rows {
		if err := enc.Encode(r); err != nil {
			return matched, candidate, falsified, stillOpen, err
		}
	}
	return matched, candidate, falsified, stillOpen, nil
}

// generateDefaultHypotheses builds the ranked hypothesis list
// from the inventory: one hypothesis per endpoint x param x
// class, deterministic (sorted params, planner.SortHypotheses
// rank order), every claim carrying its falsification
// condition and rank wajah. Secret params generate nothing
// (paramroute routes them to no injection family -- spraying
// credential fields is noise).
func generateDefaultHypotheses(inv discovery.Inventory) []planner.Hypothesis {
	profiles := discovery.ProfileIndex(inv)
	seen := map[string]bool{}
	var hyps []planner.Hypothesis
	add := func(h planner.Hypothesis) {
		if seen[h.ID] {
			return
		}
		seen[h.ID] = true
		h.Status = planner.StatusOpen
		hyps = append(hyps, h)
	}
	type surfaceRow struct {
		endpoint, method, path string
		names                  []string
		// NEXT145 location thread: JSON/form field naam
		// alag, taaki predicate derivation sakht rahe.
		// ContentTypes inventory me evidence nahi hai
		// (discovery.Endpoint me field nahi) -- khaali
		// jata hai, endpoint:xml path-only named baki.
		jsonFields []string
		formFields []string
	}
	var surfaces []surfaceRow
	for _, ep := range inv.Endpoints {
		method := strings.ToUpper(ep.Method)
		if method == "" {
			method = "GET"
		}
		path := ep.Path
		if path == "" {
			if u, err := url.Parse(ep.URL); err == nil {
				path = u.Path
			}
		}
		if path == "" {
			path = "/"
		}
		endpoint := method + " " + path
		prof, hasProf := profiles[discovery.ProfileKeyForEndpoint(ep)]
		// wajah ek param ke liye profile score + named wajah +
		// context deta hai. Profile na mile (static named-skip)
		// to woh bhi named -- jhootha profile kabhi nahi.
		wajah := func(param string) (int, []string, string) {
			if !hasProf {
				return 0, nil, "; profile absent named (static named-skip ya fold)"
			}
			score, reasons, ctx := discovery.ProfileParamContext(prof, param)
			return score, reasons, fmt.Sprintf("; profile-score %d (%s; %s)",
				score, strings.Join(reasons, ", "), ctx)
		}
		params := map[string]string{} // name -> location
		for _, p := range ep.Params {
			params[p] = "query"
		}
		for _, f := range ep.Forms {
			for _, in := range f.Inputs {
				if _, ok := params[in]; !ok {
					params[in] = "form"
				}
			}
		}
		for _, jf := range ep.JSONFields {
			if _, ok := params[jf]; !ok {
				params[jf] = "body"
			}
		}
		// NEXT127: profile ke path param ({id}) bhi surface
		// point hain -- /api/orders/123 par query param na ho
		// tab bhi BOLA hypothesis banti hai, warna sabse asal
		// object surface journal se gayab rehti thi.
		if hasProf {
			for _, pp := range prof.Params {
				if pp.Location == "path" {
					if _, ok := params[pp.Name]; !ok {
						params[pp.Name] = "path"
					}
				}
			}
		}
		names := make([]string, 0, len(params))
		for n := range params {
			names = append(names, n)
		}
		sort.Strings(names)
		var formFields []string
		for _, f := range ep.Forms {
			formFields = append(formFields, f.Inputs...)
		}
		surfaces = append(surfaces, surfaceRow{endpoint: endpoint, method: method, path: path, names: names,
			jsonFields: ep.JSONFields, formFields: formFields})
		// NEXT144 per-field pattern surface: surface row
		// per field {POST, asal path, Params: field.arg}
		// taaki pat.graphql-node-idor field se jude, attach
		// Param field.arg bane sirf arg nahi.
		for _, gf := range ep.GraphQLFields {
			var argNames []string
			for _, ga := range gf.Args {
				argNames = append(argNames, gf.Name+"."+ga.Name)
			}
			if len(argNames) > 0 {
				surfaces = append(surfaces, surfaceRow{endpoint: endpoint, method: "POST", path: path, names: argNames})
			}
		}
		for _, name := range names {
			route := paramroute.Classify(paramroute.Input{
				Name: name, Location: params[name], Path: path,
			})
			switch route.Class {
			case paramroute.ClassSecret:
				continue // no spray at credential fields
			case paramroute.ClassObjectID:
				score, reasons, suffix := wajah(name)
				add(planner.Hypothesis{
					ID:       planner.HypothesisID(endpoint, planner.ClassAuthz, name),
					Endpoint: endpoint, Class: planner.ClassAuthz, Param: name,
					Claim:         fmt.Sprintf("object-id param %q (%s) on %s: own test-b session can reach test-a's object (BOLA) -- rank wajah: authz payoff 1, paramroute object-id%s", name, params[name], endpoint, suffix),
					Falsification: "test-b and anon both denied while test-a owner control succeeds, two signals + benign control (swap matrix)",
					PayoffRank:    planner.PayoffAuthz, Engine: planner.EngineR2,
					ProfileScore: score, ProfileReasons: reasons, Families: route.Families,
				})
			case paramroute.ClassURLLike, paramroute.ClassRedirect:
				score, reasons, suffix := wajah(name)
				hyp := planner.Hypothesis{
					ID:       planner.HypothesisID(endpoint, planner.ClassInjection, name),
					Endpoint: endpoint, Class: planner.ClassInjection, Param: name,
					Claim:         fmt.Sprintf("url-like param %q (%s) on %s: server fetches or redirects to attacker-chosen URL (SSRF/open-redirect) -- rank wajah: injection payoff 2, paramroute %s, fetch-vs-redirect-unknown-offline (live signal charan B, SSRF daava nahi)%s", name, params[name], endpoint, route.Class, suffix),
					Falsification: "marker-fetch and redirect-chain cells proven-clean against answering benign control, no OAST callback, no off-scope redirect",
					PayoffRank:    planner.PayoffInjection, Engine: planner.EngineR4,
					ProfileScore: score, ProfileReasons: reasons, Families: route.Families,
				}
				// NEXT142 F3/I3 fix (generation marking raasta):
				// redirect surface oauth chain kholti hai --
				// chain-entry demand yahi bandhe, paramroute
				// naam (oauth-redirect) allocator tak nahi
				// jaata. URL-like SSRF surface mapped hop nahi
				// kholti (metadata never), marking 0 named.
				if route.Class == paramroute.ClassRedirect {
					markChainEntry142(&hyp, "oauth")
				}
				add(hyp)
			default:
				if len(route.Families) == 0 {
					continue
				}
				note := ""
				if route.Class == paramroute.ClassSearchText {
					// Reflection context live signal hai:
					// offline rank andaza hai, reflection
					// daava nahi (charan B named baki).
					note = ", search-text reflection-unknown-offline (XSS context live charan B se)"
				}
				score, reasons, suffix := wajah(name)
				hyp := planner.Hypothesis{
					ID:       planner.HypothesisID(endpoint, planner.ClassInjection, name),
					Endpoint: endpoint, Class: planner.ClassInjection, Param: name,
					Claim:         fmt.Sprintf("param %q (%s, paramroute %s) on %s is injectable (%s) -- rank wajah: injection payoff 2, families %s%s%s", name, params[name], route.Class, endpoint, strings.Join(route.Families, "/"), strings.Join(route.Families, ","), note, suffix),
					Falsification: "deep-runner cells for this param proven-clean against answering benign control across completed methods, no candidate signal",
					PayoffRank:    planner.PayoffInjection, Engine: planner.EngineR4,
					ProfileScore: score, ProfileReasons: reasons, Families: route.Families,
				}
				// NEXT142 F3/I3 fix: upload surface upload-xss
				// chain, auth surface jwt/cookie session chain
				// kholti hai -- demand generation par bandhe.
				// Secret param upar spray-0 hai, secret-api
				// demand hunt-start inventory se nahi banta
				// (chain-source flag raasta, named seema).
				switch route.Class {
				case paramroute.ClassUpload:
					markChainEntry142(&hyp, "upload")
				case paramroute.ClassAuth:
					markChainEntry142(&hyp, "session")
				}
				add(hyp)
			}
		}
		// NEXT144 GraphQL field-level hypotheses (design
		// §1.3 table): field hypothesis bane to generic
		// endpoint-level api-surface claim suppress hoga
		// (ek surface do baar ginna mana).
		gqlFieldHyps := 0
		if len(ep.GraphQLFields) > 0 {
			gqlFieldHyps = generateGraphQLFieldHypotheses(ep, endpoint, path, wajah, add)
		}
		// Endpoint-level hypotheses: logic combo (NEXT127),
		// API surface + race on state-changing methods.
		if hasProf && prof.AuthState == "auth-required" &&
			(prof.StateVerb == "pay" || prof.StateVerb == "transfer" ||
				prof.StateVerb == "checkout" || prof.StateVerb == "refund") {
			for _, pp := range prof.Params {
				if pp.Route.Class != paramroute.ClassAmount {
					continue
				}
				score, reasons, suffix := wajah(pp.Name)
				add(planner.Hypothesis{
					ID:       planner.HypothesisID(endpoint, planner.ClassLogic, pp.Name),
					Endpoint: endpoint, Class: planner.ClassLogic, Param: pp.Name,
					Claim:         fmt.Sprintf("amount param %q on %s: own-object amount/quantity manipulation breaks the %s invariant (negative/zero/rounding/coupon-stack class) -- rank wajah: logic payoff 3, combo:amount+pay-verb+auth%s", pp.Name, endpoint, prof.StateVerb, suffix),
					Falsification: "own-object manipulated amount rejected or invariant holds with before/after state recorded, benign control succeeds; cell engine named baki (design 5), hypothesis still-open named",
					PayoffRank:    planner.PayoffLogic, Engine: planner.EngineR3,
					ProfileScore: score, ProfileReasons: reasons, Families: pp.Route.Families,
				})
				break
			}
		}
		if (strings.Contains(path, "/api/") || strings.Contains(path, "/graphql") || ep.Protocol == "graphql") && gqlFieldHyps == 0 {
			score, reasons, suffix := wajah("")
			fieldNote := ""
			if ep.Protocol == "graphql" || strings.Contains(path, "graphql") {
				if len(ep.GraphQLFields) == 0 {
					fieldNote = "; field-unknown: introspection approve-gated / SDL nahi mila (named, andaza nahi)"
				} else {
					fieldNote = "; graphql fields known par field hypothesis 0 (secret/unclassified arg, named)"
				}
			}
			add(planner.Hypothesis{
				ID:       planner.HypothesisID(endpoint, planner.ClassAPISurface, ""),
				Endpoint: endpoint, Class: planner.ClassAPISurface,
				Claim:         fmt.Sprintf("API endpoint %s exposes schema/mass-assignment/BFLA surface -- rank wajah: api-surface payoff 4%s%s", endpoint, fieldNote, suffix),
				Falsification: "schema learned, extra-field persistence cell clean, sensitive operations denied for own low-privilege session",
				PayoffRank:    planner.PayoffAPISurface, Engine: planner.EngineR8,
				ProfileScore: score, ProfileReasons: reasons,
			})
		}
		if method == "POST" || method == "PUT" || method == "PATCH" || method == "DELETE" {
			score, reasons, suffix := wajah("")
			add(planner.Hypothesis{
				ID:       planner.HypothesisID(endpoint, planner.ClassRace, ""),
				Endpoint: endpoint, Class: planner.ClassRace,
				Claim:         fmt.Sprintf("state-changing %s can be raced/replayed on own object (invariant breaks) -- rank wajah: race payoff 5%s", endpoint, suffix),
				Falsification: "approve-gated burst on own object leaves state invariant intact, before/after state recorded",
				PayoffRank:    planner.PayoffRace, Engine: planner.EngineR5,
				ProfileScore: score, ProfileReasons: reasons,
			})
		}
	}

	// NEXT136 pattern library (prep C7): precondition poori
	// match ho to pattern usi endpoint+param+class wali
	// maujud hypothesis se judta hai (duplicate claim spray
	// nahi -- value/wajah badhti hai), warna nayi pattern
	// hypothesis banti hai. Claim me pattern id + root-cause
	// wajah + trap + chain link + severity ceiling,
	// falsification pattern ke benign control se judti hai.
	// Match andaza hai daava nahi; library load fail ho to
	// pattern hypothesis 0 aur wajah headline me named.
	if lib, err := patterns.Load(); err == nil {
		for _, sr := range surfaces {
			for _, m := range patterns.MatchPatterns(lib, patterns.Surface{
				Method: sr.method, Path: sr.path, Params: sr.names,
				JSONFields: sr.jsonFields, FormFields: sr.formFields,
				// ContentTypes: inventory evidence nahi,
				// khaali -- xml path-only named baki.
			}) {
				p := m.Pattern
				if m.Param != "" && paramroute.Classify(paramroute.Input{
					Name: m.Param, Path: sr.path,
				}).Class == paramroute.ClassSecret {
					continue // secret param par hypothesis 0 (spray rule, NEXT124)
				}
				attached := false
				for i := range hyps {
					h := &hyps[i]
					if h.Endpoint == sr.endpoint && h.Param == m.Param &&
						h.Class == p.HypothesisClass && h.PatternID == "" {
						h.PatternID = p.ID
						// NEXT142 F3/I3 fix: pattern chain link
						// asal hai -- judi hypothesis chain-entry
						// demand bane (injection pattern par bhi,
						// jahan Families khaali thi).
						markChainEntry142(h, chainFamily142(p.ChainID))
						h.Claim += fmt.Sprintf("; pattern %s (%s) judta hai: %s -- %s", p.ID, p.BugClass, p.RootCause, m.Wajah)
						h.Falsification += fmt.Sprintf("; pattern benign control: %s; probe shape %q signal %q (%s)%s", p.BenignControl, probeTargetName(p), p.Probe.Signal, p.Probe.SignalKind, patternFalsifyNote145(p))
						attached = true
						break
					}
				}
				if attached {
					continue
				}
				engine := planner.EngineR4
				switch p.PayoffRank {
				case planner.PayoffAuthz:
					engine = planner.EngineR2
				case planner.PayoffLogic:
					engine = planner.EngineR3
				case planner.PayoffAPISurface:
					engine = planner.EngineR8
				case planner.PayoffRace:
					engine = planner.EngineR5
				}
				patHyp := planner.Hypothesis{
					ID:       planner.HypothesisID(sr.endpoint, "pattern:"+p.ID, m.Param),
					Endpoint: sr.endpoint, Class: p.HypothesisClass, Param: m.Param,
					Claim: fmt.Sprintf("pattern %s (%s) on %s param %q: %s -- rank wajah: pattern payoff %d, %s",
						p.ID, p.BugClass, sr.endpoint, m.Param, p.RootCause, p.PayoffRank, m.Wajah),
					Falsification: fmt.Sprintf("benign control: %s; probe shape %q signal %q (%s) na dikhe aur owned cells proven-clean hon to falsified, candidate confirm nahi karta validate decide karta hai%s",
						p.BenignControl, probeTargetName(p), p.Probe.Signal, p.Probe.SignalKind, patternFalsifyNote145(p)),
					PayoffRank: p.PayoffRank, Engine: engine,
					PatternID: p.ID,
				}
				markChainEntry142(&patHyp, chainFamily142(p.ChainID))
				add(patHyp)
			}
		}
	} else {
		lastPatternLoadErr = err.Error()
	}
	planner.SortHypotheses(hyps)
	return hyps
}

// hypothesisEvent is one hypotheses.jsonl journal row.
type hypothesisEvent struct {
	TS     string `json:"ts"`
	Event  string `json:"event"`  // planned|closed|still-open
	Source string `json:"source"` // default-inventory|plan-file
	// MemoryNote (NEXT143): memory on/off + wajah, planned
	// rows par. Khaali = purana journal, matlab sabit nahi.
	MemoryNote string             `json:"memory_note,omitempty"`
	Hypothesis planner.Hypothesis `json:"hypothesis"`
}

// appendHypothesisEvents journals hypothesis lifecycle rows.
// Best-effort: journal failure never fails the hunt, but the
// caller prints the failure by name.
func appendHypothesisEvents(runDir, source string, hyps []planner.Hypothesis, event string) error {
	return appendHypothesisEventsNote(runDir, source, hyps, event, "")
}

func appendHypothesisEventsNote(runDir, source string, hyps []planner.Hypothesis, event, memoryNote string) error {
	if len(hyps) == 0 {
		return nil
	}
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(filepath.Join(runDir, "hypotheses.jsonl"),
		os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	enc := json.NewEncoder(f)
	now := time.Now().Format(time.RFC3339)
	for _, h := range hyps {
		if err := enc.Encode(hypothesisEvent{TS: now, Event: event, Source: source, Hypothesis: h}); err != nil {
			return err
		}
	}
	return nil
}

// cellClassFamily cell class ko hypothesis family se jodta
// hai (NEXT141). Injection list NEXT140 ke baad wale code se
// gin kar: wired cellTrack class crlf/hpp/ldap/nosql/
// open-redirect/sqli/ssi/ssrf/ssti/xpath/xss + smuggling/
// payload-probe (NEXT140(b) malik NEXT146, cell aane par yahi
// family). Unknown class gin-ti se bahar + wajah me named,
// chup-chaap injection me ghusana mana.
func cellClassFamily(class string) string {
	switch class {
	case "sqli", "xss", "nosql", "ldap", "xpath", "ssi", "ssti",
		"crlf", "hpp", "ssrf", "open-redirect", "smuggling", "payload-probe":
		return planner.ClassInjection
	case "authz":
		return planner.ClassAuthz
	case "api-surface":
		return planner.ClassAPISurface
	case "race":
		return planner.ClassRace
	case "business-logic":
		// NEXT163: h05 logic cell producer wired hai
		// (logic_cell_next163.go); pehle ye class unknown
		// gin-ti se bahar thi.
		return planner.ClassLogic
	default:
		return ""
	}
}

var hypNumericSegRe = regexp.MustCompile(`^([0-9]+|[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})$`)

// normalizeHypPath numeric/uuid segment ko {id} banata hai
// taaki evidence /api/deal/123 aur hypothesis /api/deal/{id}
// judein (dono disha).
func normalizeHypPath(path string) string {
	parts := strings.Split(path, "/")
	for i, seg := range parts {
		if hypNumericSegRe.MatchString(seg) {
			parts[i] = "{id}"
		}
	}
	return strings.Join(parts, "/")
}

// closeHypothesesFromCells falsifies hypotheses the cell
// ledger proved clean for that family + endpoint path-template
// + param, and names why the rest stay open. NEXT141: key me
// class-family hai — authz cell injection ko aur sqli cell
// authz ko falsify nahi karta (cross-class contamination
// band). Candidate cells never confirm (validate decides).
// Authz falsify swap-read/swap-body-id clean par; api/race/
// logic falsify is wave me 0, still-open wajah asal cell
// hisaab se. Returns (falsified, stillOpen); hyps in place.
func closeHypothesesFromCells(hyps []planner.Hypothesis, cells []core.CellRecord) (int, int) {
	folded := core.FoldCells(cells)
	type key struct{ family, path, param string }
	type tally struct {
		clean, cand, gap   int
		readClean, readGap int // authz swap-read/swap-body-id
		writeGap           int
		// NEXT164: race state-delta method alag gin-ti —
		// variance-clean invariant saboot nahi, state-delta
		// clean hai.
		sdClean, sdCand, sdGap int
		methods                map[string]bool
		gapReasons             []string
		unknownClasses         map[string]bool
	}
	byKey := map[key]*tally{}
	unknownByPathParam := map[string]map[string]bool{}
	get := func(k key) *tally {
		t, ok := byKey[k]
		if !ok {
			t = &tally{methods: map[string]bool{}, unknownClasses: map[string]bool{}}
			byKey[k] = t
		}
		return t
	}
	for _, c := range folded {
		path := c.Endpoint
		if u, err := url.Parse(c.Endpoint); err == nil && u.Path != "" {
			path = u.Path
		}
		path = normalizeHypPath(path)
		family := cellClassFamily(c.Class)
		if family == "" {
			pk := path + "\x00" + c.Param
			if unknownByPathParam[pk] == nil {
				unknownByPathParam[pk] = map[string]bool{}
			}
			unknownByPathParam[pk][c.Class] = true
			continue
		}
		t := get(key{family, path, c.Param})
		t.methods[c.Method] = true
		readFamily := c.Method == "swap-read" || c.Method == "swap-body-id"
		switch c.Verdict {
		case core.CellProvenClean:
			t.clean++
			if readFamily {
				t.readClean++
			}
			if c.Method == "state-delta" {
				t.sdClean++
			}
		case core.CellCandidate:
			t.cand++
			if c.Method == "state-delta" {
				t.sdCand++
			}
		default:
			t.gap++
			if c.Method == "state-delta" {
				t.sdGap++
			}
			if readFamily {
				t.readGap++
			}
			if strings.HasPrefix(c.Method, "swap-write") || c.Method == "template-write" {
				t.writeGap++
			}
			if c.Reason != "" && len(t.gapReasons) < 3 {
				t.gapReasons = append(t.gapReasons, c.Method+": "+c.Reason)
			}
		}
	}
	falsified, open := 0, 0
	for i := range hyps {
		h := &hyps[i]
		if h.Status != planner.StatusOpen {
			continue
		}
		path := h.Endpoint
		if _, p, ok := strings.Cut(h.Endpoint, " "); ok {
			path = p
		}
		path = normalizeHypPath(path)
		t := byKey[key{h.Class, path, h.Param}]
		if t == nil && h.Param != "" {
			// NEXT163: endpoint-level cell (logic har-transition,
			// race variance) param-wali hypothesis ka saboot hai;
			// exact-param tally na mile to endpoint tally lo,
			// double-count 0 (exact mile to fallback nahi).
			t = byKey[key{h.Class, path, ""}]
		}
		if t == nil {
			t = &tally{methods: map[string]bool{}}
		}
		unknownNote := ""
		if unk := unknownByPathParam[path+"\x00"+h.Param]; len(unk) > 0 {
			var names []string
			for n := range unk {
				names = append(names, n)
			}
			sort.Strings(names)
			unknownNote = "; unknown cell class gin-ti se bahar named: " + strings.Join(names, ",")
		}
		gapWhy := ""
		if len(t.gapReasons) > 0 {
			gapWhy = " (" + strings.Join(t.gapReasons, "; ") + ")"
		}
		switch h.Class {
		case planner.ClassInjection:
			switch {
			case t.cand > 0:
				h.CloseReason = fmt.Sprintf("still-open: %d candidate cell(s) for this param; candidate != confirmed, validate decides%s", t.cand, unknownNote)
				open++
			case t.clean > 0 && t.gap == 0:
				_ = planner.CloseHypothesis(h, planner.StatusFalsified,
					fmt.Sprintf("cell ledger: all %d owned cell(s) (injection family) for %s param %q proven-clean against answering benign control, no candidate, no gap cell%s", t.clean, path, h.Param, unknownNote))
				falsified++
			case t.clean > 0:
				h.CloseReason = fmt.Sprintf("still-open: %d proven-clean but %d not-tested/degraded injection cell(s) for this param; partial coverage does not falsify%s%s", t.clean, t.gap, gapWhy, unknownNote)
				open++
			default:
				h.CloseReason = "still-open: no proven-clean or candidate injection cell for this param this hunt (not-tested/degraded/absent -- see cell ledger reasons)" + gapWhy + unknownNote
				open++
			}
		case planner.ClassAuthz:
			switch {
			case t.cand > 0:
				h.CloseReason = fmt.Sprintf("still-open: %d authz candidate cell(s) two-signal; candidate != confirmed, validate decides%s", t.cand, unknownNote)
				open++
			case t.readClean > 0 && t.readGap == 0:
				why := fmt.Sprintf("cell ledger: %d authz read cell(s) proven-clean (owner 2xx control + cross denied + guest owner-object nahi) for %s param %q, candidate 0, read gap 0", t.readClean, path, h.Param)
				if t.writeGap > 0 {
					why += "; write arm not-tested (approve gate) — read claim hi falsified"
				}
				_ = planner.CloseHypothesis(h, planner.StatusFalsified, why+unknownNote)
				falsified++
			default:
				h.CloseReason = fmt.Sprintf("still-open: authz cells clean %d (read clean %d), candidate %d, gap %d%s%s",
					t.clean, t.readClean, t.cand, t.gap, gapWhy, unknownNote)
				open++
			}
		case planner.ClassAPISurface:
			var methods []string
			for m := range t.methods {
				methods = append(methods, m)
			}
			sort.Strings(methods)
			h.CloseReason = fmt.Sprintf("still-open: api-surface cells clean %d (methods %s), candidate %d, gap %d; method-set poora nahi, falsify nahi%s%s",
				t.clean, strings.Join(methods, ","), t.cand, t.gap, gapWhy, unknownNote)
			open++
		case planner.ClassRace:
			// NEXT164: falsify sirf state-delta clean par
			// (invariant asal test hua), candidate/gap 0 ke
			// saath. Variance-clean akela kabhi falsify nahi.
			switch {
			case t.cand > 0:
				h.CloseReason = fmt.Sprintf("still-open: race cells clean %d, candidate %d (state-delta candidate %d), gap %d; candidate != confirmed, twin/validate decides%s%s",
					t.clean, t.cand, t.sdCand, t.gap, gapWhy, unknownNote)
				open++
			case t.sdClean > 0 && t.gap == 0:
				_ = planner.CloseHypothesis(h, planner.StatusFalsified,
					fmt.Sprintf("cell ledger: %d state-delta cell(s) proven-clean for %s (pre/post state invariant held, applied exactly 1 har round), candidate 0, gap 0 — daava tested operation/burst tak hi%s", t.sdClean, path, unknownNote))
				falsified++
			default:
				h.CloseReason = fmt.Sprintf("still-open: race cells clean %d (state-delta clean %d), candidate %d, gap %d (state-delta gap %d); variance-clean invariant saboot nahi, invariant untested (state-delta pul se test baki), falsify nahi%s%s",
					t.clean, t.sdClean, t.cand, t.gap, t.sdGap, gapWhy, unknownNote)
				open++
			}
		case planner.ClassLogic:
			// NEXT163: producer wired hai (h05 har-transition
			// cells); HAR observation live step-skip saboot
			// nahi, isliye falsify kabhi nahi is method se —
			// still-open asal cell hisaab ke saath.
			h.CloseReason = fmt.Sprintf("still-open: business-logic cells clean %d, candidate %d, gap %d; HAR transition observation hai, step-skip replay invariant untested, falsify nahi%s%s",
				t.clean, t.cand, t.gap, gapWhy, unknownNote)
			open++
		default:
			h.CloseReason = "still-open: is class ka cell producer named baki hai, cell saboot 0, falsify nahi" + unknownNote
			open++
		}
	}
	return falsified, open
}

// hypothesisHeadline renders the one-line hunt summary.
func hypothesisHeadline(source string, hyps []planner.Hypothesis) string {
	byRank := map[int]int{}
	profileScored, topScore := 0, 0
	for _, h := range hyps {
		byRank[h.PayoffRank]++
		if len(h.ProfileReasons) > 0 {
			profileScored++
		}
		if h.ProfileScore > topScore {
			topScore = h.ProfileScore
		}
	}
	patternHyps := 0
	for _, h := range hyps {
		if h.PatternID != "" {
			patternHyps++
		}
	}
	patternNote := fmt.Sprintf(", pattern-library %d (match andaza hai daava nahi)", patternHyps)
	if lastPatternLoadErr != "" {
		patternNote = ", pattern-library load FAIL named: " + lastPatternLoadErr
	}
	return fmt.Sprintf("hypotheses (%s): %d planned, payoff-ranked authz=%d injection=%d logic=%d api=%d race=%d, profile-scored %d/%d top-profile-score %d%s (journal hypotheses.jsonl; rank wajah har claim me)",
		source, len(hyps), byRank[planner.PayoffAuthz], byRank[planner.PayoffInjection],
		byRank[planner.PayoffLogic], byRank[planner.PayoffAPISurface], byRank[planner.PayoffRace],
		profileScored, len(hyps), topScore, patternNote)
}
