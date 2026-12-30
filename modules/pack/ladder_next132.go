package pack

// Adaptive ladder engine (NEXT132, advanced-approach design 3,
// 29 Dec 2026).
//
// Pehle generic/deep runner har point par ek hi fixed kram
// chalata tha: filtered point aur unfiltered point par ek hi
// payload list, ek hi order -- signal-blind sample. Ladder usi
// candidate pool ko signal-ranked deterministic queue me
// badalta hai:
//
//   - Score signal se: reflection context match, stripped-char
//     filter-avoid (jo akshar strip hua use maangne wala plain
//     variant neeche, encoding variant upar), oracle/DBMS/
//     framework match, diversity, cost (chhota pehle).
//   - Negative feedback demote: ek family ka variant saaf
//     nikla to usi family ke baki neeche; signal mila to usi
//     family ka confirm variant upar. Yahi asal adaptivity hai.
//   - Deterministic: score tie par variant hash-order. Same
//     profile + same signal = same kram har baar (replayable).
//     Random kabhi nahi.
//   - Seema bandhi: per point per class rung cap (runner ka
//     purana payload count hi -- volume nahi badhta, chaalaki
//     badhti hai); challenge/rate-limit/ip-reputation par
//     ladder RUKTA hai, bypass chaal kabhi nahi; waf-block par
//     encoding variant ek rung, phir rukna runner ke cap par.
//   - Har rung journal row (core.LadderRecord): signal-in ->
//     variant-ref (hash hi) -> wajah -> natija. Khaali wajah
//     row sink refused karta hai.
//
// Seema: scope andar, apna test account, approve-gated runner
// ke andar hi chalta hai (ladder khud koi request nahi bhejta,
// sirf agla variant chunta hai), destructive/DoS kabhi nahi.

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"

	"shikari/core"
	"shikari/core/waf"
)

// LadderCandidate is one payload variant in the pool. Text
// memory-only hai; journal me sirf Ref() hash jata hai.
type LadderCandidate struct {
	Text      string
	Family    string // json-operator|bare-operator|wildcard|paren|echo-var|magic-context...
	Encoding  string // plain|url|double-url|case|comment|unicode...
	Context   string // reflection context it was built for ("" = any)
	DBMS      string // mysql|postgres|... ("" = generic)
	Framework string // jinja|twig|... ("" = generic)
	Index     int    // pool order (halka tie-break input, kram nahi)
}

// Ref is the journal-safe variant reference.
func (c LadderCandidate) Ref() string {
	sum := sha256.Sum256([]byte(c.Text))
	return "sha256:" + hex.EncodeToString(sum[:])
}

// LadderSignal is what the point has shown so far.
type LadderSignal struct {
	Reflection    string // none|verbatim|encoded|stripped
	StrippedChars string // jo akshar gayab mile, naam ke saath
	WAFSignal     string // core/waf vocabulary
	Oracle        string // verbose-db|verbose-framework|validation-specific|generic|silent|waf-fronted
	DBMSHint      string
	FrameworkHint string
	Filter        string // quote-blocked|angle-blocked|encoding-stripped|none-observed|waf-block
	Context       string // reflection context (script|attr-quoted|html-text...)
}

// String renders the signal for the journal signal_in field.
func (s LadderSignal) String() string {
	parts := []string{}
	if s.Reflection != "" {
		parts = append(parts, "reflection="+s.Reflection)
	}
	if s.StrippedChars != "" {
		parts = append(parts, "stripped="+s.StrippedChars)
	}
	if s.WAFSignal != "" {
		parts = append(parts, "waf="+s.WAFSignal)
	}
	if s.Oracle != "" {
		parts = append(parts, "oracle="+s.Oracle)
	}
	if s.DBMSHint != "" {
		parts = append(parts, "dbms="+s.DBMSHint)
	}
	if s.FrameworkHint != "" {
		parts = append(parts, "framework="+s.FrameworkHint)
	}
	if s.Filter != "" {
		parts = append(parts, "filter="+s.Filter)
	}
	if s.Context != "" {
		parts = append(parts, "context="+s.Context)
	}
	if len(parts) == 0 {
		return "signal=none-observed"
	}
	return strings.Join(parts, " ")
}

// ladderClassCap per-class rung cap (design 3.4): generic 5,
// chhote deep runner apne purane pool size tak.
var ladderClassCap = map[string]int{
	"generic": 5, "nosql": 8, "ldap": 6, "xpath": 12, "ssi": 4,
	"crlf": 8, "hpp": 6, "ssti": 8, "sqli": 16, "xss": 8,
	"open-redirect": 12, "ssrf": 8, // NEXT135: purana pool size hi cap
	"smuggling": 9, // NEXT165: 2 plain shape + 7 TE.TE spelling, purana max hi
}

// LadderQueue is one point x class adaptive queue.
type LadderQueue struct {
	class     string
	cap       int
	remaining []LadderCandidate
	tried     int
	famClean  map[string]int
	famSignal map[string]int
	stopped   bool
	stopWhy   string
}

// NewLadderQueue builds the queue. cap runner ka purana volume
// hai; class cap se zyada kabhi nahi (volume na badhe).
func NewLadderQueue(class string, cands []LadderCandidate, cap int) *LadderQueue {
	if cc, ok := ladderClassCap[class]; ok && (cap <= 0 || cap > cc) {
		cap = cc
	}
	if cap <= 0 {
		cap = len(cands)
	}
	pool := append([]LadderCandidate{}, cands...)
	for i := range pool {
		pool[i].Index = i
		if pool[i].Encoding == "" {
			pool[i].Encoding = "plain"
		}
		if pool[i].Family == "" {
			pool[i].Family = "generic"
		}
	}
	return &LadderQueue{class: class, cap: cap, remaining: pool,
		famClean: map[string]int{}, famSignal: map[string]int{}}
}

// Tried is rungs already handed out.
func (q *LadderQueue) Tried() int { return q.tried }

// Stopped reports the named stop (challenge/rate-limit/...).
func (q *LadderQueue) Stopped() (bool, string) { return q.stopped, q.stopWhy }

// Next picks the next variant by signal score. Wajah har baar
// named: kis signal ne score badhaya/ghataya.
func (q *LadderQueue) Next(sig LadderSignal) (LadderCandidate, string, bool) {
	if q.stopped {
		return LadderCandidate{}, "ladder-stopped: " + q.stopWhy, false
	}
	if sig.WAFSignal == string(waf.SignalChallenge) || sig.WAFSignal == string(waf.SignalRateLimit) ||
		sig.WAFSignal == string(waf.SignalIPReputation) {
		q.stopped = true
		q.stopWhy = "blocked-" + sig.WAFSignal + " signal par rukna hai, bypass chaal nahi"
		return LadderCandidate{}, "ladder-stopped: " + q.stopWhy, false
	}
	if q.tried >= q.cap || len(q.remaining) == 0 {
		return LadderCandidate{}, fmt.Sprintf("rung-cap: %s cap %d poora, spray nahi", q.class, q.cap), false
	}
	type scored struct {
		cand   LadderCandidate
		score  int
		reason string
	}
	var all []scored
	for _, cand := range q.remaining {
		score, reason := q.score(cand, sig)
		all = append(all, scored{cand, score, reason})
	}
	sort.Slice(all, func(i, j int) bool {
		if all[i].score != all[j].score {
			return all[i].score > all[j].score
		}
		return all[i].cand.Ref() < all[j].cand.Ref() // deterministic hash-order
	})
	best := all[0]
	// Remaining se hatao (Ref identity).
	for i, cand := range q.remaining {
		if cand.Ref() == best.cand.Ref() && cand.Text == best.cand.Text {
			q.remaining = append(q.remaining[:i], q.remaining[i+1:]...)
			break
		}
	}
	q.tried++
	return best.cand, best.reason, true
}

func (q *LadderQueue) score(cand LadderCandidate, sig LadderSignal) (int, string) {
	score := 0
	var why []string
	// Pool order halka prior hai (purana kram default), signal
	// use palat sakta hai -- yahi farak hai fixed list se.
	score += (len(q.remaining) - cand.Index)
	why = append(why, fmt.Sprintf("pool-prior+%d", len(q.remaining)-cand.Index))
	if sig.Context != "" && cand.Context == sig.Context {
		score += 30
		why = append(why, "context-match("+sig.Context+")+30")
	}
	if sig.DBMSHint != "" && cand.DBMS == sig.DBMSHint {
		score += 25
		why = append(why, "oracle-dbms-match("+sig.DBMSHint+")+25")
	}
	if sig.FrameworkHint != "" && cand.Framework == sig.FrameworkHint {
		score += 25
		why = append(why, "framework-match("+sig.FrameworkHint+")+25")
	}
	if sig.StrippedChars != "" {
		needs := ""
		for _, r := range sig.StrippedChars {
			if strings.ContainsRune(cand.Text, r) {
				needs += string(r)
			}
		}
		if needs != "" && (cand.Encoding == "plain" || strings.Contains(needs, "%")) {
			// % stripped ho to url-encoding variant khud %
			// maangta hai -- wo bypass nahi, wahi rukawat hai
			// (NEXT133 crlf). Baki encoding variant stripped
			// akshar ko ghuma kar le jata hai, isliye upar.
			// Jitne zyada stripped akshar chahiye, utna neeche:
			// { } $ teeno maangne wala JSON variant bare $ne se
			// peeche rahega filtered point par.
			demote := 40 * len([]rune(needs))
			score -= demote
			why = append(why, fmt.Sprintf("stripped-chars(%s) plain variant demote-%d", needs, demote))
		} else if needs != "" {
			score += 20
			why = append(why, "stripped-chars("+needs+") encoding variant +20")
		} else {
			score += 15
			why = append(why, "stripped-chars("+sig.StrippedChars+") avoid karta hai +15")
		}
	}
	// NEXT133: angle stripped par entities encoding asal
	// bypass hai (app decode karta hai), case-mix tag naam
	// badalta hai par < waisa hi maangta hai.
	if strings.Contains(sig.StrippedChars, "<") && cand.Encoding == "entities" {
		score += 20
		why = append(why, "angle-stripped entities encoding +20")
	}
	if sig.Filter == "quote-blocked" && strings.Contains(cand.Text, "'") && cand.Encoding == "plain" {
		score -= 30
		why = append(why, "filter quote-blocked plain quote variant demote-30")
	}
	if sig.Filter == "angle-blocked" && strings.Contains(cand.Text, "<") && cand.Encoding == "plain" {
		score -= 30
		why = append(why, "filter angle-blocked plain tag variant demote-30")
	}
	// NEXT135 open-redirect Location-shape signal.
	switch sig.Filter {
	case "slash-stripped":
		if cand.Family == "backslash" || cand.Family == "triple-slash" {
			score += 35
			why = append(why, "filter slash-stripped "+cand.Family+" family +35")
		} else if cand.Family == "scheme-relative" {
			score -= 35
			why = append(why, "filter slash-stripped scheme-relative demote-35 (wahi rukawat)")
		}
	case "relative-prepend":
		if strings.HasPrefix(cand.Family, "absolute-") {
			score += 30
			why = append(why, "filter relative-prepend absolute-scheme family +30")
		}
	case "scheme-rejected":
		if cand.Family == "scheme-relative" || cand.Family == "backslash" || cand.Family == "triple-slash" {
			score += 30
			why = append(why, "filter scheme-rejected slash family +30")
		} else if strings.HasPrefix(cand.Family, "absolute-") {
			score -= 30
			why = append(why, "filter scheme-rejected absolute family demote-30")
		}
	// NEXT135 ssrf marker-response signal.
	case "url-validation":
		if cand.Encoding != "plain" {
			score += 30
			why = append(why, "filter url-validation encoding variant +30")
		} else {
			score -= 30
			why = append(why, "filter url-validation plain marker demote-30")
		}
	case "echo-only":
		if cand.Encoding != "plain" {
			score += 20
			why = append(why, "filter echo-only encoding variant +20 (echo fetch nahi)")
		}
	case "redirect-not-fetch":
		score -= 10
		why = append(why, "filter redirect-not-fetch demote-10 (open-redirect shape, SSRF nahi)")
	}
	if sig.WAFSignal == string(waf.SignalWAFBlock) {
		if cand.Encoding != "plain" {
			score += 20
			why = append(why, "waf-block encoding variant +20")
		} else {
			score -= 20
			why = append(why, "waf-block plain demote-20")
		}
	}
	if n := q.famClean[cand.Family]; n > 0 {
		score -= 25 * n
		why = append(why, fmt.Sprintf("negative-feedback family %s clean x%d demote-%d (diversity)", cand.Family, n, 25*n))
	} else if len(q.famClean) > 0 {
		why = append(why, "diversity: family "+cand.Family+" abhi clean nahi, pichhli family demoted hai")
	}
	if n := q.famSignal[cand.Family]; n > 0 {
		score += 25 * n
		why = append(why, fmt.Sprintf("family %s signal x%d confirm-variant + %d", cand.Family, n, 25*n))
	}
	cost := len(cand.Text) / 16
	if cost > 5 {
		cost = 5
	}
	score -= cost
	why = append(why, fmt.Sprintf("cost-%d", cost))
	return score, strings.Join(why, "; ")
}

// Feedback records one rung outcome and steers the queue.
// blocked-* rukna hai; clean family demote; signal/candidate
// family confirm-variant upar.
func (q *LadderQueue) Feedback(cand LadderCandidate, outcome string) {
	switch {
	case outcome == "clean":
		q.famClean[cand.Family]++
	case outcome == "signal" || outcome == "candidate":
		q.famSignal[cand.Family]++
	case strings.HasPrefix(outcome, "blocked-"):
		q.stopped = true
		q.stopWhy = outcome + " signal par rukna hai, bypass chaal nahi"
	case outcome == "waf-block":
		// Encoding variant ka ek rung milega (score se), cap
		// waisa hi -- spray nahi.
		q.famClean[cand.Family]++
	}
}

// ladderCandidatesFor class ke purane payload pool ko family/
// encoding metadata ke saath ladder candidate banata hai.
// Pool wahi hai, volume wahi -- sirf chunav signal se hota hai.
func ladderCandidatesFor(class string, texts []string) []LadderCandidate {
	var out []LadderCandidate
	for _, text := range texts {
		cand := LadderCandidate{Text: text, Encoding: "plain"}
		switch class {
		case "nosql":
			if strings.HasPrefix(strings.TrimSpace(text), "{") {
				cand.Family = "json-operator"
			} else {
				cand.Family = "bare-operator"
			}
		case "ldap":
			switch {
			case text == "*":
				cand.Family = "wildcard"
			case strings.Contains(text, "uid"):
				cand.Family = "complex-filter"
			default:
				cand.Family = "paren-break"
			}
		case "ssi":
			cand.Family = "echo-var"
			for _, v := range []string{"DATE_LOCAL", "DATE_GMT", "DOCUMENT_NAME", "LAST_MODIFIED"} {
				if strings.Contains(text, v) {
					cand.Family = "echo-" + strings.ToLower(v)
				}
			}
		case "xpath":
			cand.Family = "xpath-error"
			if strings.Contains(text, " or ") || strings.Contains(text, "' or") {
				cand.Family = "xpath-boolean"
			}
		case "sqli": // NEXT133
			switch {
			case text == "'":
				cand.Family = "quote-break"
			case text == "\"":
				cand.Family = "double-quote-break"
			case strings.Contains(strings.ToUpper(text), "UNION"):
				cand.Family = "union"
			case strings.Contains(strings.ToUpper(text), "SLEEP") || strings.Contains(strings.ToUpper(text), "WAITFOR"):
				cand.Family = "time"
			case strings.Contains(strings.ToUpper(text), " OR "):
				cand.Family = "tautology"
			case strings.Contains(strings.ToUpper(text), " AND "):
				cand.Family = "boolean"
			default:
				cand.Family = "sqli-error"
			}
		case "xss": // NEXT133
			switch {
			case strings.HasPrefix(strings.ToLower(text), "javascript:"):
				cand.Family = "href-scheme"
				cand.Context = "href"
			case strings.Contains(strings.ToLower(text), "<script"):
				cand.Family = "script-tag"
				cand.Context = "html-text"
			case strings.Contains(text, "onload") || strings.Contains(text, "onerror") || strings.Contains(text, "onmouseover"):
				cand.Family = "event-handler"
				cand.Context = "html-text"
			case strings.HasPrefix(text, "'") || strings.HasPrefix(text, "\""):
				cand.Family = "attr-break"
			default:
				cand.Family = "tag"
				cand.Context = "html-text"
			}
		case "crlf": // NEXT133: encoding hi family hai
			switch {
			case strings.HasPrefix(text, "%250d") || strings.HasPrefix(text, "%250D"):
				cand.Family, cand.Encoding = "double-url-crlf", "double-url"
			case strings.HasPrefix(text, "%0d") || strings.HasPrefix(text, "%0D"):
				cand.Family, cand.Encoding = "url-crlf", "url"
			case strings.HasPrefix(text, "\r\n"):
				cand.Family, cand.Encoding = "raw-crlf", "plain"
			case strings.HasPrefix(text, "\n"):
				cand.Family, cand.Encoding = "bare-lf", "plain"
			default:
				cand.Family = "crlf-encoding"
			}
		default:
			cand.Family = class
		}
		if strings.Contains(text, "%") && cand.Encoding == "plain" {
			cand.Encoding = "url"
		}
		out = append(out, cand)
	}
	return out
}

// deriveLadderSignal ek probe response se signal padhta hai:
// WAF class, reflection roop, stripped akshar (payload ka
// special akshar response reflection me gayab, alnum core
// maujood). Baseline marker reflection context deta hai.
func deriveLadderSignal(base, res *core.Result, sentText string) LadderSignal {
	sig := LadderSignal{WAFSignal: string(waf.Detect(res))}
	if res == nil {
		sig.Reflection = "none"
		return sig
	}
	if strings.Contains(res.Body, sentText) && sentText != "" {
		sig.Reflection = "verbatim"
		return sig
	}
	// Stripped: sent text ke special akshar gayab, par uska
	// alnum core reflect hua.
	coreText := alnumCore(sentText)
	if coreText != "" && strings.Contains(res.Body, coreText) {
		var stripped []rune
		seen := map[rune]bool{}
		for _, r := range sentText {
			if isSpecialRune(r) && !strings.ContainsRune(res.Body, r) && !seen[r] {
				seen[r] = true
				stripped = append(stripped, r)
			}
		}
		if len(stripped) > 0 {
			sig.Reflection = "stripped"
			sig.StrippedChars = string(stripped)
			sig.Filter = "encoding-stripped"
			return sig
		}
		sig.Reflection = "encoded"
		return sig
	}
	if base != nil && strings.Contains(base.Body, BaselineMarker) {
		sig.Reflection = "none" // baseline reflect hua, payload nahi
		return sig
	}
	sig.Reflection = "none"
	return sig
}

func alnumCore(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' {
			b.WriteRune(r)
		}
	}
	if b.Len() < 2 {
		return ""
	}
	return b.String()
}

func isSpecialRune(r rune) bool {
	return strings.ContainsRune(`${}()[]<>'"=*|&;%`, r)
}

// baselineSignal baseline response se pehla signal: marker
// reflection context + WAF class.
func baselineSignal(base *core.Result) LadderSignal {
	sig := LadderSignal{WAFSignal: string(waf.Detect(base)), Reflection: "none"}
	if base != nil && strings.Contains(base.Body, BaselineMarker) {
		sig.Reflection = "verbatim"
		sig.Context = "html-text"
	}
	return sig
}

// ladderOutcome ek rung ka natija naam deta hai.
func ladderOutcome(res *core.Result, hit bool) string {
	if hit {
		return "candidate"
	}
	if res == nil {
		return "transport"
	}
	switch waf.Detect(res) {
	case waf.SignalChallenge:
		return "blocked-challenge"
	case waf.SignalRateLimit:
		return "blocked-rate-limit"
	case waf.SignalWAFBlock:
		return "waf-block"
	}
	return "clean"
}

// mergeLadderSignal naya signal purane sticky signal (stripped
// chars, context) ke saath jodta hai: filter behaviour point
// ka hai, ek saaf response use mita nahi deta.
func mergeLadderSignal(prev, next LadderSignal) LadderSignal {
	// Stripped set union: filter naksha jama hota hai, ek
	// probe ka chhota set pichhle ko mita nahi deta.
	union := map[rune]bool{}
	var chars []rune
	for _, r := range prev.StrippedChars + next.StrippedChars {
		if !union[r] {
			union[r] = true
			chars = append(chars, r)
		}
	}
	next.StrippedChars = string(chars)
	if next.Filter == "" {
		next.Filter = prev.Filter
	}
	if next.Context == "" {
		next.Context = prev.Context
	}
	return next
}

// emitLadderRung journal row bhejta hai (sink nil ho to no-op).
func emitLadderRung(opts core.RunOptions, runner, class, endpoint, param, kind string, rung int, sig LadderSignal, cand LadderCandidate, reason, outcome string, out LadderSignal) {
	opts.EmitLadder(core.LadderRecord{
		Endpoint: endpoint, Param: param, ParamKind: kind,
		Class: class, Runner: runner, Rung: rung,
		SignalIn: sig.String(), VariantRef: cand.Ref(),
		Family: cand.Family, Reason: reason, Outcome: outcome,
		SignalOut: out.String(),
	})
}

// emitProfileObservation maujooda probe ka signal profile
// enrichment collector ko deta hai. Extra request 0; body
// memory-only.
func emitProfileObservation(opts core.RunOptions, target, param, kind, obsKind string, res *core.Result, sig LadderSignal) {
	if res == nil || opts.OnProfileObservation == nil {
		return
	}
	var headerNames []string
	for name := range res.Headers {
		headerNames = append(headerNames, name)
	}
	sort.Strings(headerNames)
	// NEXT141: role run ke session se sach — cookie wala run
	// owner/peer label hoga, anon shape ka jhooth band. Bina
	// cookie (ProfileRole khaali) anon hi sach hai.
	role := opts.ProfileRole
	if role == "" {
		role = "anon"
	}
	opts.EmitProfileObservation(core.ProfileObservation{
		Target: target, Method: "GET", Param: param, ParamKind: kind,
		Role: role, Kind: obsKind, Status: res.Status,
		ContentType: res.Headers.Get("Content-Type"),
		HeaderNames: headerNames, StrippedChars: sig.StrippedChars,
		WAFSignal: sig.WAFSignal, Body: res.Body,
		Server: res.Headers.Get("Server"), PoweredBy: res.Headers.Get("X-Powered-By"),
	})
}
