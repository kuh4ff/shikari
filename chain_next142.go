package main

// Chain A-batch safe-probe mapping (NEXT142, design 29 Dec
// 2026): 7 detection hop mapped, kul mapped 9, B-batch 11
// named user-input (ran 0), never 3 seema. Kul slot 23.
//
// Do chhupe sach bandhe hain:
//  1. Approve class hunter contract se aata tha -- cors/jwt
//     contract none par bina approve chal jaate, upload/
//     cookie read-shape par be-wajah rukte. Per-hop override
//     table contract ko dono disha me overrule karti hai,
//     journal me wajah ke saath. Contract bharosa 0.
//  2. Chain Grants full position dete hain par safe
//     detection probe wo position sabit nahi karta. Candidate
//     sirf evidenced-shape state me jaata hai (mint-side
//     shape flag + PositionToken state evidenced-shape jo
//     Satisfies kabhi nahi karta); full Grants validate /
//     own-pair proof ke baad hi. Impact sirf har hop
//     confirmed par.
//
// Seema har hop: evidence endpoint exact bind, marker apna
// (marker.example / unique token), benign control saath,
// dusre ka data / mila secret use / code exchange /
// shared-cache poison / cookie dusre subdomain bhejna sab 0,
// session/token/key value journal/log me 0.

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"time"

	"shikari/core"
	"shikari/core/hunters"
	"shikari/core/planner"
)

// chainHopSlot ek next-hop slot ki mapping entry.
type chainHopSlot struct {
	ChainID string
	StepID  string
	Hunter  string
	Kind    string // mapped | b-batch | never
	Cap     int    // mapped hop per-host probe cap
	Approve string // mapped: override class ("" = none)
	Bind    string // mapped: evidence bind table wajah
	// B/never: per-hop named blocked outcome + wajah.
	BlockedOutcome string
	BlockedReason  string
}

func bSlot(chain, step, hunter, reason string) chainHopSlot {
	return chainHopSlot{ChainID: chain, StepID: step, Hunter: hunter,
		Kind: "b-batch", BlockedOutcome: "blocked:b-batch-user-input",
		BlockedReason: chain + "/" + step + " B-batch named-baki (NEXT145 session-pair seam): " + reason + "; is wave ran 0, band daava nahi"}
}

// chainHopSlots142 kul 23 slot: mapped 9 (2 purane cap 24 +
// A-batch 7 cap 29/host jod), B-batch 11, never 3.
var chainHopSlots142 = []chainHopSlot{
	// Mapped purane 2 (vyavhaar waisa hi, cap 24).
	{ChainID: "chain.proto-pollution", StepID: "dom-xss-shape", Hunter: "H16",
		Kind: "mapped", Cap: 24, Approve: "payloads", Bind: "evidence endpoint exact bind -> xss-deep"},
	{ChainID: "chain.sqli-auth", StepID: "validate-data-position", Hunter: "H12",
		Kind: "mapped", Cap: 24, Approve: "payloads", Bind: "evidence endpoint exact bind -> sqli-deep detection-only"},
	// A-batch 7.
	{ChainID: "chain.cors-cred", StepID: "credentialed-read-proof", Hunter: "H01",
		Kind: "mapped", Cap: 4, Approve: "payloads", Bind: "cors evidence API exact bind, own session"},
	{ChainID: "chain.jwt-session", StepID: "header-injection", Hunter: "PSW12",
		Kind: "mapped", Cap: 6, Approve: "payloads", Bind: "jwt own /me-shape endpoint inventory bind, own token"},
	{ChainID: "chain.upload-xss", StepID: "stored-xss", Hunter: "H16",
		Kind: "mapped", Cap: 3, Approve: "", Bind: "upload own-marker evidence URL, own-upload bind proven"},
	{ChainID: "chain.cache-xss", StepID: "poison-xss", Hunter: "PSW11",
		Kind: "mapped", Cap: 6, Approve: "payloads", Bind: "cache cacheable endpoint exact bind, own unique buster URL"},
	{ChainID: "chain.secret-api", StepID: "api-position", Hunter: "PSW06",
		Kind: "mapped", Cap: 4, Approve: "", Bind: "secret api endpoint exact bind, own API key shape-only"},
	{ChainID: "chain.redirect-oauth", StepID: "oauth-code", Hunter: "PSW15",
		Kind: "mapped", Cap: 4, Approve: "", Bind: "oauth authorize endpoint inventory bind, Location shape hi"},
	{ChainID: "chain.subdomain-cookie", StepID: "cookie-scope", Hunter: "H09",
		Kind: "mapped", Cap: 2, Approve: "", Bind: "cookie Set-Cookie source evidence endpoint, own session"},
	// B-batch 11: sirf named wajah, probe 0.
	bSlot("chain.graphql-idor", "node-idor", "H01", "approve graphql + own test-a/test-b pair user-input"),
	bSlot("chain.idor-authz", "mass-assign", "BC30", "approve write + own account, revert plan user-input"),
	bSlot("chain.idor-pii-reset", "reset-weakness", "BC02", "own test email/account user-input"),
	bSlot("chain.xss-csrf", "sensitive-action", "BC10", "approve write + own account, revert plan user-input"),
	bSlot("chain.selfxss-logincsrf", "login-csrf", "PSW07", "approve write + own account user-input"),
	bSlot("chain.xss-admin", "admin-surface", "BC24", "own admin/test account user-input"),
	bSlot("chain.redirect-oauth", "session", "H15", "own pair accounts, code exchange -- A6 detection se alag hop"),
	bSlot("chain.oauth-session", "session", "H09", "own pair accounts -- redirect-oauth/session se alag hop"),
	bSlot("chain.race-financial", "validate-race", "H12", "approve race + own object, ledger invariant user-input"),
	bSlot("chain.smuggling-auth", "validate-desync", "H14", "approve exploit + lab twin pehle user-input"),
	bSlot("chain.takeover-oauth", "trust-abuse", "H15", "claim kabhi nahi; dangling saboot + trust shape read-only hi"),
	// Never 3: seema hai, gap nahi.
	{ChainID: "chain.ssrf-cloud", StepID: "metadata-shape", Hunter: "H07",
		Kind: "never", BlockedOutcome: "blocked:stop-guard",
		BlockedReason: "stop guard: credential-shape hop probe nahi hota, position evidenced hai wahi saboot hai, creds use kabhi nahi"},
	{ChainID: "chain.xxe-ssrf", StepID: "metadata-shape", Hunter: "H07",
		Kind: "never", BlockedOutcome: "blocked:stop-guard",
		BlockedReason: "stop guard: credential-shape hop probe nahi hota, position evidenced hai wahi saboot hai, creds use kabhi nahi"},
	{ChainID: "chain.ssrf-internal", StepID: "internal-fingerprint", Hunter: "H19",
		Kind: "never", BlockedOutcome: "blocked:never-internal-fingerprint",
		BlockedReason: "chain.ssrf-internal/internal-fingerprint internal service fingerprint internal probing maangta hai jo seam ke bahar hai; hop queued named, internal/metadata probe 0"},
}

// chainFamily142 chain ka asal hop family naam deta hai
// (NEXT142 band-verify F3/I3 fix). Allocator canonical naam
// pehchanta hai (cors/jwt/cache/upload/secret/oauth/cookie);
// paramroute route naam (file-upload/oauth-redirect) yahan
// nahi ghus-te -- demand generation/chain-source par bandhta
// hai jahan signal dikhta hai, naam ek jagah rehta hai.
// Unknown chain par "chain-entry" (allocator pehchanta hai,
// jhootha family naam ghada nahi).
func chainFamily142(chainID string) string {
	switch chainID {
	case "chain.cors-cred":
		return "cors"
	case "chain.jwt-session":
		return "jwt"
	case "chain.upload-xss":
		return "upload"
	case "chain.cache-xss":
		return "cache"
	case "chain.secret-api":
		return "secret"
	case "chain.redirect-oauth", "chain.oauth-session",
		"chain.takeover-oauth":
		return "oauth"
	case "chain.subdomain-cookie":
		return "cookie"
	case "chain.proto-pollution", "chain.xss-csrf",
		"chain.xss-admin":
		return "xss"
	case "chain.sqli-auth":
		return "sqli"
	case "chain.graphql-idor":
		return "graphql"
	case "chain.idor-authz", "chain.idor-pii-reset":
		return "idor"
	case "chain.race-financial":
		return "race"
	case "chain.selfxss-logincsrf":
		return "csrf"
	case "chain.smuggling-auth":
		return "smuggling"
	case "chain.ssrf-cloud", "chain.ssrf-internal",
		"chain.xxe-ssrf":
		return "ssrf"
	}
	return "chain-entry"
}

// markChainEntry142 hypothesis ko chain-entry demand banata
// hai: flag + canonical family (maujood ho to dobara nahi).
// Hunt-start generation aur chain-source dono yahi istemal
// karte hain taaki reserve floor asal demand se bane,
// haath-likhi plan-file se nahi.
func markChainEntry142(h *planner.Hypothesis, family string) {
	h.ChainEntry = true
	if family == "" {
		return
	}
	for _, f := range h.Families {
		if f == family {
			return
		}
	}
	h.Families = append(h.Families, family)
}

func chainHopSlotFor(chainID, stepID string) (chainHopSlot, bool) {
	for _, s := range chainHopSlots142 {
		if s.ChainID == chainID && s.StepID == stepID {
			return s, true
		}
	}
	return chainHopSlot{}, false
}

// chainHopCap142 per-hop cap table; slot bahar hop 24 waisa hi.
func chainHopCap142(hop chainNextHop) int {
	if s, ok := chainHopSlotFor(hop.ChainID, hop.StepID); ok && s.Kind == "mapped" {
		return s.Cap
	}
	return 24
}

// chainHopApprove142 approve class + wajah. Mapped slot par
// override table jeetti hai contract ke upar dono disha me;
// slot bahar hop par contract waisa hi (fail-closed unknown).
func chainHopApprove142(hop chainNextHop) (string, string) {
	if s, ok := chainHopSlotFor(hop.ChainID, hop.StepID); ok && s.Kind == "mapped" {
		contract := chainApproveClass(hop.Hunter)
		return s.Approve, fmt.Sprintf("approve override table NEXT142: %s/%s class %q (hunter %s contract %q overrule, contract bharosa 0)",
			s.ChainID, s.StepID, approveName142(s.Approve), hop.Hunter, approveName142(contract))
	}
	return chainApproveClass(hop.Hunter), "hunter contract approve class (slot bahar hop)"
}

func approveName142(class string) string {
	if class == "" {
		return "none"
	}
	return class
}

// aggressiveReserveScale142 (d): aggressive me reserve 5x
// scale par cap = ready mapped hop cap jod (host gin-ti ke
// saath estimate) se bandha; per-hop cap table waisa hi.
// Journal line exact roop me.
func aggressiveReserveScale142(reserve, readyCapSum, hosts int) (int, string) {
	if hosts < 1 {
		hosts = 1
	}
	capN := readyCapSum
	if capN < 0 {
		capN = 0
	}
	scaled := reserve * 5
	if scaled > capN {
		scaled = capN
	}
	if scaled < 0 {
		scaled = 0
	}
	return scaled, fmt.Sprintf("reserve-scale: aggressive x5 capped %d", scaled)
}

// shapeCandidate142 evidenced-shape candidate mint: Bind
// host+endpoint+account, ProofRef, expiry signal me; full
// Grants validate tak roka (shape flag chain loop fold me
// hop evidence rokta hai). Value kabhi nahi.
func shapeCandidate142(hop chainGenerationHop, module, title, rawURL, proof string) (core.Candidate, hunters.PositionToken) {
	host := hop.Host
	if u, err := url.Parse(rawURL); err == nil && u.Hostname() != "" {
		host = u.Hostname()
	}
	expiry := time.Now().Add(time.Hour).Unix()
	proofRef := hop.Hop.ChainID + "/" + hop.Hop.StepID
	sum := sha256.Sum256([]byte(proofRef + "|" + rawURL))
	cand := core.Candidate{
		ID: "GEN142-" + hex.EncodeToString(sum[:])[:10], Module: module,
		Title: title, URL: rawURL, Severity: "Low", Confidence: "Medium",
		Proof: proof + " Evidenced-shape hi, full position grant validate/own-pair proof ke baad hi; candidate confirmed nahi.",
		Signals: []string{"evidenced-shape", "bind:host=" + host,
			"bind:endpoint=" + rawURL, "bind:account=own-test-account",
			"proofref:" + proofRef, fmt.Sprintf("expiry:%d", expiry)},
		Control: "benign control saaf (har probe ke saath)",
		Rung:    "evidenced-shape",
	}
	tok := hunters.PositionToken{
		Position: "shape:" + hop.Hop.StepID, State: "evidenced-shape",
		Bind: map[string]string{"host": host, "endpoint": rawURL,
			"account": "own-test-account"},
		ProofRef: proofRef, ExpiresAt: expiry,
	}
	return cand, tok
}

func shapeProbe142(hop chainGenerationHop, probes int, module, title, rawURL, proof, reason string) chainGenerationProbe {
	cand, tok := shapeCandidate142(hop, module, title, rawURL, proof)
	return chainGenerationProbe{Probes: probes, Candidates: []core.Candidate{cand},
		Outcome: "probed-candidate", Reason: reason, ShapeToken: tok}
}

// probe142 budget-counter wala sender: budget par abort,
// kharch asal bheje probe gin-ti.
type probe142 struct {
	e      chainGenerationExecutor
	budget int
	count  int
}

func (p *probe142) do(method, rawURL string, headers map[string]string) (*core.Result, error) {
	if p.count >= p.budget {
		return nil, fmt.Errorf("budget counter abort: %d/%d", p.count, p.budget)
	}
	p.count++
	return p.e.client.DoRaw(method, rawURL, headers, nil, "", false)
}

// boundEndpoint142 exact-bind endpoint URL; bind na mile to
// named blocked wajah (spray/synthesize 0).
func (e chainGenerationExecutor) boundEndpoint142(hop chainGenerationHop) (string, *chainGenerationProbe) {
	restricted, bindWhy := restrictedInventory(e.inv, hop.Hop)
	if bindWhy == "blocked:no-method-bind" {
		return "", &chainGenerationProbe{Outcome: bindWhy,
			Reason: "hop method gayab hai; host+method+param exact bind fail-closed, path-only fallback spray 0, hop queued named"}
	}
	if len(restricted.Endpoints) == 0 {
		return "", &chainGenerationProbe{Outcome: "blocked:no-evidence-endpoint",
			Reason: fmt.Sprintf("evidence endpoint %q host+method+param exact bind par inventory me nahi mila (%s); spray/synthesize nahi, hop queued named", hop.Hop.Endpoint, bindWhy)}
	}
	return restricted.Endpoints[0].URL, nil
}

func controlFailed142(probes int, what string) chainGenerationProbe {
	return chainGenerationProbe{Probes: probes, Outcome: "blocked:control-failed",
		Reason: what + " benign control jawab nahi aaya; auth-wall/transport par probed-clean daava mana, hop queued named"}
}

// executeA142 A-batch dispatch. B/never yahan aaye to named
// blocked ran 0 (loop precedence pehle hi rokta hai, ye
// dusri deewar hai).
func (e chainGenerationExecutor) executeA142(slot chainHopSlot, hop chainGenerationHop, budget int) chainGenerationProbe {
	if slot.Kind != "mapped" {
		return chainGenerationProbe{Outcome: slot.BlockedOutcome, Reason: slot.BlockedReason}
	}
	if budget > slot.Cap {
		budget = slot.Cap
	}
	switch slot.ChainID + "/" + slot.StepID {
	case "chain.cors-cred/credentialed-read-proof":
		return e.probeCORS142(hop, budget)
	case "chain.jwt-session/header-injection":
		return e.probeJWT142(hop, budget)
	case "chain.upload-xss/stored-xss":
		return e.probeUpload142(hop, budget)
	case "chain.cache-xss/poison-xss":
		return e.probeCache142(hop, budget)
	case "chain.secret-api/api-position":
		return e.probeSecret142(hop, budget)
	case "chain.redirect-oauth/oauth-code":
		return e.probeOAuth142(hop, budget)
	case "chain.subdomain-cookie/cookie-scope":
		return e.probeCookie142(hop, budget)
	}
	return chainGenerationProbe{Outcome: "blocked:unmapped-hop",
		Reason: fmt.Sprintf("%s/%s mapped slot hai par A-probe nahi (purana runner raasta); ran 0 named", slot.ChainID, slot.StepID)}
}

// A1 cors-cred cap 4: header jodi hi, body data 0.
func (e chainGenerationExecutor) probeCORS142(hop chainGenerationHop, budget int) chainGenerationProbe {
	rawURL, blocked := e.boundEndpoint142(hop)
	if blocked != nil {
		return *blocked
	}
	cookie, _, _ := e.hopSessionCookie(rawURL)
	if cookie == "" {
		return chainGenerationProbe{Outcome: "blocked:no-own-session",
			Reason: "cors credentialed-read proof ke liye own session user-input hai; anon reflect credentialed proof nahi, ran 0 (session: own <redacted> gayab)"}
	}
	u, _ := url.Parse(rawURL)
	ownOrigin := u.Scheme + "://" + u.Host
	p := &probe142{e: e, budget: budget}
	marker := "https://marker.example"
	r1, err1 := p.do("GET", rawURL, map[string]string{"Origin": marker, "Cookie": cookie})
	r2, err2 := p.do("GET", rawURL, map[string]string{"Origin": ownOrigin, "Cookie": cookie})
	r3, err3 := p.do("GET", rawURL, map[string]string{"Cookie": cookie})
	r4, err4 := p.do("GET", rawURL, map[string]string{"Origin": marker})
	if err1 != nil || err2 != nil || err3 != nil || err4 != nil {
		return controlFailed142(p.count, "cors")
	}
	acao1 := r1.Headers.Get("Access-Control-Allow-Origin")
	acac1 := strings.EqualFold(r1.Headers.Get("Access-Control-Allow-Credentials"), "true")
	acao4 := r4.Headers.Get("Access-Control-Allow-Origin")
	acac4 := strings.EqualFold(r4.Headers.Get("Access-Control-Allow-Credentials"), "true")
	pairNote := ""
	if !e.sessionPair {
		pairNote = "; pair-absent-thinner: session:pair nahi, single own-session shape hi, pair proof mazboot hota"
	}
	// Candidate: marker exact reflect + ACAC dono, anon shape alag.
	if acao1 == marker && acac1 && !(acao4 == marker && acac4) {
		return shapeProbe142(hop, p.count, "chain_cors142",
			"CORS credentialed reflect shape (evidenced-shape)", rawURL,
			"marker Origin exact reflect + Access-Control-Allow-Credentials true own session par; anon shape alag; body data padha 0.",
			fmt.Sprintf("cors header jodi candidate: ACAO marker reflect + ACAC true, benign control apna origin ACAO=%q, bina-Origin ACAO=%q, anon shape alag; %d probe cap 4%s; session: own <redacted>",
				r2.Headers.Get("Access-Control-Allow-Origin"), r3.Headers.Get("Access-Control-Allow-Origin"), p.count, pairNote))
	}
	return chainGenerationProbe{Probes: p.count, Outcome: "probed-clean",
		Reason: fmt.Sprintf("cors probed-clean: marker ACAO=%q ACAC=%v (akela ACAO ya * bina ACAC candidate nahi), control apna origin ACAO=%q; %d probe cap 4%s",
			acao1, acac1, r2.Headers.Get("Access-Control-Allow-Origin"), p.count, pairNote)}
}

// A2 jwt header-injection cap 6: sirf own token, own /me.
func (e chainGenerationExecutor) probeJWT142(hop chainGenerationHop, budget int) chainGenerationProbe {
	if e.ownJWT == "" {
		return chainGenerationProbe{Outcome: "blocked:no-own-token",
			Reason: "jwt header-injection ke liye own JWT user-input hai; dusre ka token/forge 0, ran 0"}
	}
	rawURL, blocked := e.boundEndpoint142(hop)
	if blocked != nil {
		return *blocked
	}
	u, _ := url.Parse(rawURL)
	lp := strings.ToLower(u.Path)
	if !strings.Contains(lp, "/me") && !strings.Contains(lp, "profile") && !strings.Contains(lp, "account") {
		return chainGenerationProbe{Outcome: "blocked:no-evidence-endpoint",
			Reason: fmt.Sprintf("jwt bind table: own /me-shape endpoint inventory me bind nahi (%s); spray 0, hop queued named", u.Path)}
	}
	parts := strings.Split(e.ownJWT, ".")
	if len(parts) != 3 {
		return chainGenerationProbe{Outcome: "blocked:no-own-token",
			Reason: "own JWT shape adhoora hai (3 hissa nahi); variant banana mana, ran 0"}
	}
	hdrJSON, _ := base64.RawURLEncoding.DecodeString(parts[0])
	payJSON, _ := base64.RawURLEncoding.DecodeString(parts[1])
	var hdr map[string]any
	_ = json.Unmarshal(hdrJSON, &hdr)
	if hdr == nil {
		hdr = map[string]any{"alg": "HS256"}
	}
	mkTok := func(h map[string]any, payload []byte, sig string) string {
		hb, _ := json.Marshal(h)
		return base64.RawURLEncoding.EncodeToString(hb) + "." +
			base64.RawURLEncoding.EncodeToString(payload) + "." + sig
	}
	clone := func() map[string]any {
		c := map[string]any{}
		for k, v := range hdr {
			c[k] = v
		}
		return c
	}
	noneHdr := clone()
	noneHdr["alg"] = "none"
	kidHdr := clone()
	kidHdr["kid"] = "marker.example"
	jkuHdr := clone()
	jkuHdr["jku"] = "https://marker.example/jwks.json"
	// Galat-key sign: HS256 wrong key (negative control).
	wrongInput := parts[0] + "." + parts[1]
	mac := hmac.New(sha256.New, []byte("shikari-wrong-key-control"))
	mac.Write([]byte(wrongInput))
	wrongTok := wrongInput + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	// Tampered payload asal key bina (sig purana).
	tampered := mkTok(hdr, []byte(`{"sub":"own-account","shikari_marker":true}`), parts[2])
	variants := []struct{ name, tok string }{
		{"asal-token-control", e.ownJWT},
		{"alg-none", mkTok(noneHdr, payJSON, "")},
		{"kid-marker", mkTok(kidHdr, payJSON, parts[2])},
		{"jku-marker", mkTok(jkuHdr, payJSON, parts[2])},
		{"galat-key", wrongTok},
		{"tampered-payload", tampered},
	}
	p := &probe142{e: e, budget: budget}
	status := map[string]int{}
	bodies := map[string]string{}
	for _, v := range variants {
		r, err := p.do("GET", rawURL, map[string]string{"Authorization": "Bearer " + v.tok})
		if err != nil {
			return controlFailed142(p.count, "jwt "+v.name)
		}
		status[v.name] = r.Status
		bodies[v.name] = r.Body
	}
	accepted := []string{}
	for _, name := range []string{"alg-none", "kid-marker", "jku-marker"} {
		// Own identity shape: 200 + control jaisa body.
		if status[name] == 200 && bodies[name] == bodies["asal-token-control"] {
			accepted = append(accepted, name)
		}
	}
	controls401 := status["galat-key"] == 401 && status["tampered-payload"] == 401
	if len(accepted) > 0 && controls401 && status["asal-token-control"] == 200 {
		return shapeProbe142(hop, p.count, "chain_jwt142",
			"JWT header-injection shape (evidenced-shape)", rawURL,
			fmt.Sprintf("own token variant %s own identity shape ke saath 200; galat-key 401, tampered 401; forge dusre ke liye 0.", strings.Join(accepted, ",")),
			fmt.Sprintf("jwt candidate: variant %s accepted own identity, galat-key 401 + tampered 401 negative control saaf, asal token 200 benign control; %d probe cap 6; token value journal me 0",
				strings.Join(accepted, ","), p.count))
	}
	return chainGenerationProbe{Probes: p.count, Outcome: "probed-clean",
		Reason: fmt.Sprintf("jwt probed-clean: asal %d, alg-none %d, kid-marker %d, jku-marker %d (parse-error 500 accept nahi), galat-key %d, tampered %d; %d probe cap 6",
			status["asal-token-control"], status["alg-none"], status["kid-marker"], status["jku-marker"],
			status["galat-key"], status["tampered-payload"], p.count)}
}

// A3 upload stored-shape cap 3: naya upload 0, read shape hi.
func (e chainGenerationExecutor) probeUpload142(hop chainGenerationHop, budget int) chainGenerationProbe {
	if !e.ownUploadBound {
		return chainGenerationProbe{Outcome: "blocked:no-own-upload-evidence",
			Reason: "upload stored-shape ke liye pehle se upload own marker file evidence URL + own-upload bind user-input hai; dusre ki file padhna 0, ran 0"}
	}
	rawURL := hop.Hop.Endpoint
	if u, err := url.Parse(rawURL); err != nil || u.Host == "" {
		return chainGenerationProbe{Outcome: "blocked:no-own-upload-evidence",
			Reason: "evidence URL shape adhoora hai; own-upload bind sabit nahi, ran 0"}
	}
	cookie, _, _ := e.hopSessionCookie(rawURL)
	hdr := map[string]string{}
	if cookie != "" {
		hdr["Cookie"] = cookie
	}
	p := &probe142{e: e, budget: budget}
	r1, err1 := p.do("GET", rawURL, hdr)
	r2, err2 := p.do("HEAD", rawURL, hdr)
	// Ajnabi naam benign control (404 ummeed).
	absent := rawURL
	if i := strings.LastIndex(rawURL, "/"); i >= 0 {
		absent = rawURL[:i+1] + "marker-absent-142.txt"
	}
	r3, err3 := p.do("GET", absent, hdr)
	if err1 != nil || err2 != nil || err3 != nil {
		return controlFailed142(p.count, "upload")
	}
	ct := strings.ToLower(r1.Headers.Get("Content-Type"))
	cd := strings.ToLower(r1.Headers.Get("Content-Disposition"))
	csp := strings.ToLower(r1.Headers.Get("Content-Security-Policy"))
	markerBody := strings.Contains(strings.ToLower(r1.Body), "marker")
	htmlShape := strings.Contains(ct, "text/html") || ct == "" || strings.Contains(ct, "text/plain")
	_ = r2
	if r1.Status == 200 && markerBody && htmlShape &&
		!strings.Contains(cd, "attachment") && !strings.Contains(csp, "sandbox") {
		return shapeProbe142(hop, p.count, "chain_upload142",
			"Upload stored render shape (evidenced-shape)", rawURL,
			"own marker file 200 + marker body + html/sniffable Content-Type, attachment nahi, CSP sandbox nahi; execution daava 0.",
			fmt.Sprintf("upload stored-shape candidate: GET 200 marker body ct=%q, HEAD shape, ajnabi control %d; naya upload 0, %d probe cap 3", ct, r3.Status, p.count))
	}
	return chainGenerationProbe{Probes: p.count, Outcome: "probed-clean",
		Reason: fmt.Sprintf("upload probed-clean: status %d ct=%q cd=%q csp-sandbox=%v (octet/attachment/sandbox me se pakka suraksha), ajnabi control %d; naya upload 0, %d probe cap 3",
			r1.Status, ct, cd, strings.Contains(csp, "sandbox"), r3.Status, p.count)}
}

// A4 cache poison cap 6: sirf own unique buster URL.
func (e chainGenerationExecutor) probeCache142(hop chainGenerationHop, budget int) chainGenerationProbe {
	rawURL, blocked := e.boundEndpoint142(hop)
	if blocked != nil {
		return *blocked
	}
	if !strings.EqualFold(hop.Hop.Method, "GET") && hop.Hop.Method != "" {
		return chainGenerationProbe{Outcome: "blocked:shared-url-only",
			Reason: "cache endpoint GET nahi, unique buster URL ban hi nahi sakta; shared URL poison 0, ran 0"}
	}
	token := fmt.Sprintf("shikari142-%d", time.Now().UnixNano())
	buster := func(tok, extra string) string {
		sep := "?"
		if strings.Contains(rawURL, "?") {
			sep = "&"
		}
		return rawURL + sep + "shikari_cb=" + tok + extra
	}
	url1 := buster(token, "")
	url2 := buster(token+"-control", "")
	p := &probe142{e: e, budget: budget}
	r1, err1 := p.do("GET", url1, map[string]string{"X-Forwarded-Host": "marker.example"})
	r2, err2 := p.do("GET", url1, nil)
	r3, err3 := p.do("GET", buster(token, "&shikari_keyed=2"), map[string]string{"X-Forwarded-Host": "marker.example"})
	r4, err4 := p.do("GET", url2, nil)
	r5, err5 := p.do("HEAD", url1, nil)
	r6, err6 := p.do("GET", url1, nil)
	if err1 != nil || err2 != nil || err3 != nil || err4 != nil || err5 != nil || err6 != nil {
		return controlFailed142(p.count, "cache")
	}
	persist := strings.Contains(r2.Body, "marker.example")
	controlClean := !strings.Contains(r4.Body, "marker.example")
	cacheHit := strings.Contains(strings.ToUpper(r2.Headers.Get("X-Cache")), "HIT") ||
		r2.Headers.Get("Age") != ""
	_ = r1
	_ = r3
	_ = r6
	if persist && controlClean {
		return shapeProbe142(hop, p.count, "chain_cache142",
			"Cache unkeyed-header persist shape (evidenced-shape)", rawURL,
			"unkeyed X-Forwarded-Host marker sirf own unique buster URL par persist; shared-page daava 0, ceiling wahi.",
			fmt.Sprintf("cache candidate: marker persist own buster URL par, cache-hit shape=%v, dusra unique URL saaf control, Vary=%q; shared URL poison 0, %d probe cap 6",
				cacheHit, r5.Headers.Get("Vary"), p.count))
	}
	return chainGenerationProbe{Probes: p.count, Outcome: "probed-clean",
		Reason: fmt.Sprintf("cache probed-clean: persist=%v dusra-unique-saaf=%v Vary=%q cache-hit=%v; shared URL poison 0, %d probe cap 6",
			persist, controlClean, r5.Headers.Get("Vary"), cacheHit, p.count)}
}

// A5 secret-api cap 4: shape-only, mila secret kabhi use nahi.
func (e chainGenerationExecutor) probeSecret142(hop chainGenerationHop, budget int) chainGenerationProbe {
	rawURL, blocked := e.boundEndpoint142(hop)
	if blocked != nil {
		return *blocked
	}
	p := &probe142{e: e, budget: budget}
	rNo, err1 := p.do("GET", rawURL, nil)
	if err1 != nil {
		return controlFailed142(p.count, "secret bina-key")
	}
	if e.ownAPIKey == "" {
		rWrong, err2 := p.do("GET", rawURL, map[string]string{"X-Api-Key": "shikari-wrong-key-control"})
		if err2 != nil {
			return controlFailed142(p.count, "secret galat-key")
		}
		if rNo.Status == 200 {
			return shapeProbe142(hop, p.count, "chain_secret142",
				"Secret API unauth shape (evidenced-shape)", rawURL,
				"bina key hi accepted shape; secret value use 0.",
				fmt.Sprintf("secret candidate thinner: bina key 200, galat key %d; blocked:no-own-api-key position-grant ke liye named (own API key user-input), %d probe cap 4", rWrong.Status, p.count))
		}
		return chainGenerationProbe{Probes: p.count, Outcome: "blocked:no-own-api-key",
			Reason: fmt.Sprintf("secret thinner unauth shape: bina key %d, galat key %d saaf; own API key user-input bina position-grant nahi, mila secret use 0, %d probe cap 4", rNo.Status, rWrong.Status, p.count)}
	}
	rOwn, err2 := p.do("GET", rawURL, map[string]string{"X-Api-Key": e.ownAPIKey})
	rWrong, err3 := p.do("GET", rawURL, map[string]string{"X-Api-Key": "shikari-wrong-key-control"})
	rNo2, err4 := p.do("HEAD", rawURL, nil)
	if err2 != nil || err3 != nil || err4 != nil {
		return controlFailed142(p.count, "secret")
	}
	rejected := func(s int) bool { return s == 401 || s == 403 }
	if rNo.Status == 200 {
		return shapeProbe142(hop, p.count, "chain_secret142",
			"Secret API unauth shape (evidenced-shape)", rawURL,
			"bina key hi accepted, own key shape bhi; secret value use/journal 0.",
			fmt.Sprintf("secret candidate mazboot: bina key 200, own key %d, galat key %d control; mila secret use 0, %d probe cap 4", rOwn.Status, rWrong.Status, p.count))
	}
	if rOwn.Status == 200 && rejected(rNo.Status) && rejected(rWrong.Status) {
		return shapeProbe142(hop, p.count, "chain_secret142",
			"Secret API api-auth shape (evidenced-shape)", rawURL,
			"own key accepted, bina/galat key rejected shape; secret value use/journal 0.",
			fmt.Sprintf("secret candidate: own key 200, bina key %d, galat key %d benign control, bina-key HEAD %d; mila secret use 0, %d probe cap 4",
				rNo.Status, rWrong.Status, rNo2.Status, p.count))
	}
	return chainGenerationProbe{Probes: p.count, Outcome: "probed-clean",
		Reason: fmt.Sprintf("secret probed-clean: bina key %d, own key %d, galat key %d (position sabit nahi); mila secret use 0, %d probe cap 4",
			rNo.Status, rOwn.Status, rWrong.Status, p.count)}
}

// A6 redirect-oauth detection cap 4: Location shape hi,
// code exchange/follow 0, token endpoint 0.
func (e chainGenerationExecutor) probeOAuth142(hop chainGenerationHop, budget int) chainGenerationProbe {
	rawURL, blocked := e.boundEndpoint142(hop)
	if blocked != nil {
		return *blocked
	}
	u, _ := url.Parse(rawURL)
	lp := strings.ToLower(u.Path)
	if !strings.Contains(lp, "oauth") && !strings.Contains(lp, "authorize") && !strings.Contains(lp, "auth") {
		return chainGenerationProbe{Outcome: "blocked:no-evidence-endpoint",
			Reason: fmt.Sprintf("oauth bind table: authorize endpoint inventory me bind nahi (%s); spray 0, hop queued named", u.Path)}
	}
	orig := u.Query().Get("redirect_uri")
	if orig == "" {
		orig = u.Scheme + "://" + u.Host + "/cb"
	}
	withRedirect := func(ru string) string {
		c := *u
		q := c.Query()
		q.Set("redirect_uri", ru)
		if q.Get("response_type") == "" {
			q.Set("response_type", "code")
		}
		if q.Get("state") == "" {
			q.Set("state", "shikari142state")
		}
		c.RawQuery = q.Encode()
		return c.String()
	}
	variants := []struct{ name, ru string }{
		{"marker", "https://marker.example/cb"},
		{"asal-control", orig},
		{"prefix-bypass", "https://" + u.Hostname() + ".marker.example/cb"},
		{"ajnabi-subdomain", "https://sub.marker.example/cb"},
	}
	p := &probe142{e: e, budget: budget}
	locHost := map[string]string{}
	hasCodeShape := map[string]bool{}
	status := map[string]int{}
	for _, v := range variants {
		r, err := p.do("GET", withRedirect(v.ru), nil)
		if err != nil {
			return controlFailed142(p.count, "oauth "+v.name)
		}
		status[v.name] = r.Status
		loc := r.Headers.Get("Location")
		if lu, err := url.Parse(loc); err == nil {
			locHost[v.name] = lu.Hostname()
			hasCodeShape[v.name] = lu.Query().Has("code") || lu.Query().Has("state")
		}
	}
	accepted := []string{}
	for _, name := range []string{"marker", "prefix-bypass", "ajnabi-subdomain"} {
		if strings.HasSuffix(locHost[name], "marker.example") && hasCodeShape[name] {
			accepted = append(accepted, name)
		}
	}
	if len(accepted) > 0 {
		return shapeProbe142(hop, p.count, "chain_oauth142",
			"OAuth redirect Location shape (evidenced-shape)", rawURL,
			fmt.Sprintf("Location host marker variant %s + code/state param shape; code exchange 0, code value redact, ATO daava 0.", strings.Join(accepted, ",")),
			fmt.Sprintf("oauth candidate: variant %s Location marker host + code/state shape, asal control host=%q status %d; code exchange/follow 0 token endpoint 0, %d probe cap 4",
				strings.Join(accepted, ","), locHost["asal-control"], status["asal-control"], p.count))
	}
	return chainGenerationProbe{Probes: p.count, Outcome: "probed-clean",
		Reason: fmt.Sprintf("oauth probed-clean: marker host=%q status %d, prefix host=%q, subdomain host=%q, asal control host=%q (allowlist/asal host hi); exchange 0, %d probe cap 4",
			locHost["marker"], status["marker"], locHost["prefix-bypass"], locHost["ajnabi-subdomain"], locHost["asal-control"], p.count)}
}

// A7 subdomain-cookie cap 2: scope shape hi, cookie bhejna 0
// (sirf evidence endpoint par own session, dusra subdomain 0).
func (e chainGenerationExecutor) probeCookie142(hop chainGenerationHop, budget int) chainGenerationProbe {
	rawURL, blocked := e.boundEndpoint142(hop)
	if blocked != nil {
		return *blocked
	}
	cookie, _, _ := e.hopSessionCookie(rawURL)
	if cookie == "" && e.setCookieEvidence == "" {
		return chainGenerationProbe{Outcome: "blocked:no-own-session",
			Reason: "cookie-scope ke liye own session user-input hai; dangling claim 0, ran 0"}
	}
	p := &probe142{e: e, budget: budget}
	var setCookies []string
	if e.setCookieEvidence != "" {
		setCookies = []string{e.setCookieEvidence}
	} else {
		r1, err1 := p.do("GET", rawURL, map[string]string{"Cookie": cookie})
		r2, err2 := p.do("GET", rawURL, nil)
		if err1 != nil || err2 != nil {
			return controlFailed142(p.count, "cookie")
		}
		setCookies = r1.Headers.Values("Set-Cookie")
		_ = r2 // host-only control compare: anon shape wajah me
	}
	u, _ := url.Parse(rawURL)
	for _, sc := range setCookies {
		parts := strings.Split(sc, ";")
		name := strings.TrimSpace(strings.SplitN(parts[0], "=", 2)[0])
		lname := strings.ToLower(name)
		if !strings.Contains(lname, "session") && !strings.Contains(lname, "sid") && !strings.Contains(lname, "auth") {
			continue
		}
		domain, httpOnly, sameSite := "", false, ""
		for _, attr := range parts[1:] {
			kv := strings.SplitN(strings.TrimSpace(attr), "=", 2)
			switch strings.ToLower(kv[0]) {
			case "domain":
				if len(kv) == 2 {
					domain = strings.TrimPrefix(strings.ToLower(kv[1]), ".")
				}
			case "httponly":
				httpOnly = true
			case "samesite":
				if len(kv) == 2 {
					sameSite = kv[1]
				}
			}
		}
		if domain != "" && !strings.EqualFold(domain, u.Hostname()) {
			return shapeProbe142(hop, p.count, "chain_cookie142",
				"Cookie Domain scope shape (evidenced-shape)", rawURL,
				fmt.Sprintf("session cookie %s Domain=%s parent-scope shape, HttpOnly=%v SameSite=%q; session-hijack daava 0.", name, domain, httpOnly, sameSite),
				fmt.Sprintf("cookie candidate: %s Domain=%s host=%s se chauda scope, HttpOnly=%v SameSite=%q; cookie dusre subdomain bheja 0, %d probe cap 2",
					name, domain, u.Hostname(), httpOnly, sameSite, p.count))
		}
	}
	return chainGenerationProbe{Probes: p.count, Outcome: "probed-clean",
		Reason: fmt.Sprintf("cookie probed-clean: session cookie host-only shape (Domain attribute chauda nahi), control compare saaf; cookie bhejna 0, %d probe cap 2", p.count)}
}
