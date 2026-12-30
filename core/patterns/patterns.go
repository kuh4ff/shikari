// Package patterns is the disclosed-bug root-cause pattern
// library (NEXT136, chain-angle prep design C7 -- task text
// me C8 likha tha, prep me pattern library C7 hai, OAST C8
// hai; naam sach par rakha hai).
//
// Library curated, offline, versioned hai: embedded JSON,
// hunt ke beech live scraping nahi, kisi ka private data
// nahi, payload copy-paste nahi. Pattern root-cause soch
// hai, dusre ka PoC nahi. Loader fail-loud hai: schema
// galat, precondition predicate unknown, chain link maujud
// nahi, trap khaali, ya seeded twin proof khaali -- library
// load hi nahi hoti. Pattern bina twin seeded proof library
// me ghuse hi nahi (test har pattern ko seeded twin +
// benign control + clean twin par chalata hai).
//
// Pattern match andaza hai, daava nahi: match hypothesis
// banata hai rank wajah ke saath, confirm sirf validate
// karta hai, falsify cell ledger karta hai.
package patterns

import (
	"context"
	"crypto/rand"
	_ "embed"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/cookiejar"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"shikari/core/hunters"
)

//go:embed patterns.json
var embedded []byte

// ProbeShape is the tailored probe: kis param/header me,
// kya badalkar, signal kya dikhe to candidate. Probe value
// hamesha harmless marker hai (marker.example / own test
// object), asal payload ya dusre ka data kabhi nahi.
type ProbeShape struct {
	Param              string `json:"param,omitempty"`
	ProbeValue         string `json:"probe_value,omitempty"`
	ControlValue       string `json:"control_value,omitempty"`
	HeaderName         string `json:"header_name,omitempty"`
	HeaderValue        string `json:"header_value,omitempty"`
	ControlHeaderValue string `json:"control_header_value,omitempty"`
	SignalKind         string `json:"signal_kind"` // body-contains|location-contains|header-contains|oast-hit
	Signal             string `json:"signal"`
	// NEXT144 extension teen, har ek validator ke saath:
	// RequireACAC (P12): header-contains signal ke saath
	// Access-Control-Allow-Credentials: true bhi lazmi --
	// purana hardcoded pattern-ID CORS trap hata.
	RequireACAC bool `json:"require_acac,omitempty"`
	// PathSuffix/ControlPathSuffix (P14): probe target =
	// base + TwinRoute + suffix; control suffix khaali ho
	// sakta hai. Dummy param jhootha probe mana.
	PathSuffix        string `json:"path_suffix,omitempty"`
	ControlPathSuffix string `json:"control_path_suffix,omitempty"`
	// NEXT145 ek Sequence model (NEXT144 ke bool sequence
	// ka generalization, P15 isi par hai): har step ke
	// paas method/body/path, ek probe step parallel ho
	// sakta hai, signal OAST-hit bhi ho sakta hai.
	// POST-body/stateful/parallel/OAST-signal chaaron isi
	// ek shape me -- library arbitrary-request DSL nahi
	// hai: method/body/content-type allowlist, band
	// placeholder vocabulary, approve derived minimum
	// validator bandhta hai. Twin executor loopback-only;
	// live chalana runner + approve gate ka kaam hai.
	Method      string         `json:"method,omitempty"` // GET(default)|POST|PUT|PATCH, DELETE mana
	ContentType string         `json:"content_type,omitempty"`
	Body        string         `json:"body,omitempty"`
	ControlBody string         `json:"control_body,omitempty"`
	Sequence    []ProbeStep    `json:"sequence,omitempty"`
	Parallel    *ParallelShape `json:"parallel,omitempty"`
}

// ProbeStep ek sequence kadam hai. Role kram probe pehle,
// verify beech me, revert aakhir me; exactly ek step
// SignalOn (OAST signal par zero). Control cell har step
// par control variant chalata hai -- ek hi variable badle.
type ProbeStep struct {
	Role               string `json:"role"` // probe|verify|revert
	Method             string `json:"method,omitempty"`
	PathSuffix         string `json:"path_suffix,omitempty"`
	Param              string `json:"param,omitempty"`
	ProbeValue         string `json:"probe_value,omitempty"`
	ControlValue       string `json:"control_value,omitempty"`
	HeaderName         string `json:"header_name,omitempty"`
	HeaderValue        string `json:"header_value,omitempty"`
	ControlHeaderValue string `json:"control_header_value,omitempty"`
	ContentType        string `json:"content_type,omitempty"`
	Body               string `json:"body,omitempty"`
	ControlBody        string `json:"control_body,omitempty"`
	SignalOn           bool   `json:"signal_on,omitempty"`
}

// ParallelShape probe step ki bounded parallel copy hai
// (P20). Seema race engine wali: count 5-20, rounds 1-5,
// count x rounds <= 100. Pattern count shape hai, live
// burst ka adhikaar nahi -- live runner race engine cap +
// approve race + payment allow-list se bandha rahega.
type ParallelShape struct {
	Count  int `json:"count"`
	Rounds int `json:"rounds,omitempty"`
}

// SeededProof names the twin route the pattern is proven
// on. Bina iske pattern library me ghuse hi nahi.
type SeededProof struct {
	TwinRoute       string `json:"twin_route"`
	VulnExpect      string `json:"vuln_expect"`
	CleanExpect     string `json:"clean_expect"`
	NegativeControl string `json:"negative_control"`
}

// Pattern is one curated root-cause pattern, fixed shape
// (prep C7 point 2).
type Pattern struct {
	ID                string      `json:"id"`
	BugClass          string      `json:"bug_class"`
	RootCause         string      `json:"root_cause"`
	Preconditions     []string    `json:"preconditions"`
	ParamNames        []string    `json:"param_names"`
	Probe             ProbeShape  `json:"probe"`
	BenignControl     string      `json:"benign_control"`
	FalsePositiveTrap string      `json:"false_positive_trap"`
	ChainID           string      `json:"chain_id"`
	ChainStep         string      `json:"chain_step"`
	SeverityCeiling   string      `json:"severity_ceiling"`
	HypothesisClass   string      `json:"hypothesis_class"`
	PayoffRank        int         `json:"payoff_rank"`
	SeededProof       SeededProof `json:"seeded_proof"`
	// NEXT145: Approve derived minimum ka superset lazmi
	// (validator gin-ta hai, pattern apna gate ghata nahi
	// sakta; exploit kabhi nahi). RequiresSession/
	// RequiresOAST precondition NAHI hain (Surface ke paas
	// session jaankari nahi) -- hypothesis wajah + runner
	// gate ki jaankari hai.
	Approve         []string `json:"approve,omitempty"`          // payloads|write|race|graphql
	RequiresSession string   `json:"requires_session,omitempty"` // none|one|pair
	RequiresOAST    bool     `json:"requires_oast,omitempty"`
}

type libraryFile struct {
	Version  int       `json:"version"`
	Source   string    `json:"source"`
	Patterns []Pattern `json:"patterns"`
}

// KnownPredicates is the closed precondition vocabulary.
// Unknown predicate wala pattern loader rok deta hai --
// guess par match kabhi nahi.
var KnownPredicates = map[string]bool{
	"endpoint:oauth":            true,
	"endpoint:api":              true,
	"endpoint:graphql":          true,
	"endpoint:upload":           true,
	"endpoint:object-id":        true,
	"endpoint:url-like-param":   true,
	"endpoint:redirect-param":   true,
	"endpoint:cacheable":        true,
	"endpoint:credentialed-api": true,
	"param:redirect_uri":        true,
	"param:role":                true,
	"param:token":               true,
	// NEXT144: chain DAG ye naam pehle se use karta hai
	// (reset-weakness endpoint:reset, secret-found
	// endpoint:js) -- vocabulary ek. 12 -> 14.
	"endpoint:reset": true,
	"endpoint:js":    true,
	// NEXT145: chain DAG ye chaar naam pehle se use karta
	// hai, pattern vocabulary me nahi the -- do duniya
	// judi, par derivation chain wali dhili derivation se
	// sakht hai (Predicates dekho). 14 -> 18.
	"endpoint:json-merge":     true,
	"endpoint:xml":            true,
	"endpoint:stored-input":   true,
	"endpoint:state-changing": true,
}

var knownSignalKinds = map[string]bool{
	"body-contains": true, "location-contains": true, "header-contains": true,
	// NEXT145: OAST hit signal, Signal field rung hai
	// (http|dns). P16/P18 http maangte hain -- DNS-only
	// live me kamzor saboot, ceiling me named.
	"oast-hit": true,
}

var knownHypothesisClasses = map[string]bool{
	"authz": true, "injection": true, "business-logic": true,
	"api-surface": true, "race": true,
}

// Load returns the embedded curated library, validated
// fail-loud. Error matlab library ghusi hi nahi -- hunt
// pattern bina chalega, aadhi library kabhi nahi.
func Load() ([]Pattern, error) {
	return Parse(embedded)
}

// Parse validates a library document. Har pattern: fixed
// shape poora, trap + benign control + seeded proof
// mandatory, precondition known predicate, chain link
// asal chain DAG me maujud, id distinct.
func Parse(data []byte) ([]Pattern, error) {
	var lib libraryFile
	dec := json.NewDecoder(strings.NewReader(string(data)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&lib); err != nil {
		return nil, fmt.Errorf("patterns: library parse: %w", err)
	}
	if lib.Version != 1 {
		return nil, fmt.Errorf("patterns: library version %d want 1", lib.Version)
	}
	if len(lib.Patterns) == 0 {
		return nil, fmt.Errorf("patterns: library khaali hai")
	}
	chainSteps := map[string]bool{}
	for _, ch := range hunters.Chains() {
		for _, st := range ch.Steps {
			chainSteps[ch.ID+"/"+st.ID] = true
		}
	}
	seen := map[string]bool{}
	for _, p := range lib.Patterns {
		if err := validatePattern(p, chainSteps); err != nil {
			return nil, err
		}
		if seen[p.ID] {
			return nil, fmt.Errorf("patterns: duplicate pattern id %s", p.ID)
		}
		seen[p.ID] = true
	}
	sort.Slice(lib.Patterns, func(i, j int) bool {
		if lib.Patterns[i].PayoffRank != lib.Patterns[j].PayoffRank {
			return lib.Patterns[i].PayoffRank < lib.Patterns[j].PayoffRank
		}
		return lib.Patterns[i].ID < lib.Patterns[j].ID
	})
	return lib.Patterns, nil
}

func validatePattern(p Pattern, chainSteps map[string]bool) error {
	if !strings.HasPrefix(p.ID, "pat.") || p.BugClass == "" || p.RootCause == "" {
		return fmt.Errorf("patterns: pattern %q id/bug_class/root_cause incomplete", p.ID)
	}
	if len(p.Preconditions) == 0 {
		return fmt.Errorf("patterns: pattern %s precondition khaali -- bina shart match spray hai", p.ID)
	}
	for _, pre := range p.Preconditions {
		if !KnownPredicates[pre] {
			return fmt.Errorf("patterns: pattern %s unknown precondition predicate %q", p.ID, pre)
		}
	}
	if err := validateProbeExtension(p); err != nil {
		return err
	}
	if p.BenignControl == "" {
		return fmt.Errorf("patterns: pattern %s benign control khaali", p.ID)
	}
	if p.FalsePositiveTrap == "" {
		return fmt.Errorf("patterns: pattern %s false-positive trap khaali -- trap wala hissa hi chaalaki hai", p.ID)
	}
	if !chainSteps[p.ChainID+"/"+p.ChainStep] {
		return fmt.Errorf("patterns: pattern %s chain link %s/%s DAG me maujud nahi", p.ID, p.ChainID, p.ChainStep)
	}
	if p.SeverityCeiling == "" {
		return fmt.Errorf("patterns: pattern %s severity ceiling khaali -- pattern impact ka vaada nahi karta", p.ID)
	}
	if !knownHypothesisClasses[p.HypothesisClass] || p.PayoffRank < 1 || p.PayoffRank > 5 {
		return fmt.Errorf("patterns: pattern %s hypothesis class/payoff galat (%q/%d)", p.ID, p.HypothesisClass, p.PayoffRank)
	}
	sp := p.SeededProof
	if sp.TwinRoute == "" || sp.VulnExpect == "" || sp.CleanExpect == "" || sp.NegativeControl == "" {
		return fmt.Errorf("patterns: pattern %s seeded twin proof incomplete -- bina proof library me ghuse hi nahi", p.ID)
	}
	return nil
}

// --- NEXT145 schema extension validator (design 2.7) ---
// Har niyam load-fail hai. Library arbitrary-request DSL
// nahi banegi: method/body/content-type allowlist, band
// placeholder vocabulary, approve derived minimum.

var knownApproveClasses = map[string]bool{
	"payloads": true, "write": true, "race": true, "graphql": true,
}

var knownContentTypes = map[string]bool{
	"application/json": true, "application/xml": true, "text/xml": true,
	"application/x-www-form-urlencoded": true,
}

// placeholderRe band vocabulary: chaar naam hi.
var placeholderRe = regexp.MustCompile(`\{\{([a-z_]+)\}\}`)

var knownPlaceholders = map[string]bool{
	"cb": true, "oast_url": true, "twin_base": true, "marker": true,
}

var ipLiteralRe = regexp.MustCompile(`\b\d{1,3}(?:\.\d{1,3}){3}\b`)

func isWriteMethod(m string) bool {
	switch strings.ToUpper(m) {
	case "POST", "PUT", "PATCH":
		return true
	}
	return false
}

func checkMethod(p Pattern, m string) error {
	switch strings.ToUpper(m) {
	case "", "GET", "POST", "PUT", "PATCH":
		return nil
	}
	return fmt.Errorf("patterns: pattern %s method %q allowlist bahar (GET/POST/PUT/PATCH hi, DELETE library me mana, revert bhi POST se)", p.ID, m)
}

func checkBody(p Pattern, body, controlBody, contentType string) error {
	if body == "" && controlBody == "" {
		return nil
	}
	if contentType == "" {
		return fmt.Errorf("patterns: pattern %s body bina content-type hai", p.ID)
	}
	if !knownContentTypes[strings.ToLower(contentType)] {
		return fmt.Errorf("patterns: pattern %s content-type %q allowlist bahar", p.ID, contentType)
	}
	if len(body) > 4096 || len(controlBody) > 4096 {
		return fmt.Errorf("patterns: pattern %s body 4 KB cap se bada hai", p.ID)
	}
	if body != "" && controlBody == "" {
		return fmt.Errorf("patterns: pattern %s probe body hai par control body khaali -- benign control bina candidate jhootha hai", p.ID)
	}
	return nil
}

// templateStrings pattern ke saare template string deta hai
// placeholder/forbidden jaanch ke liye.
func templateStrings(p Pattern) []string {
	out := []string{p.Probe.ProbeValue, p.Probe.ControlValue, p.Probe.HeaderValue,
		p.Probe.ControlHeaderValue, p.Probe.Body, p.Probe.ControlBody,
		p.Probe.PathSuffix, p.Probe.ControlPathSuffix, p.SeededProof.TwinRoute}
	for _, st := range p.Probe.Sequence {
		out = append(out, st.PathSuffix, st.ProbeValue, st.ControlValue,
			st.HeaderValue, st.ControlHeaderValue, st.Body, st.ControlBody)
	}
	return out
}

func checkTemplates(p Pattern) error {
	for _, t := range templateStrings(p) {
		for _, m := range placeholderRe.FindAllStringSubmatch(t, -1) {
			if !knownPlaceholders[m[1]] {
				return fmt.Errorf("patterns: pattern %s ajnabi placeholder {{%s}} -- band vocabulary {{cb}}/{{oast_url}}/{{twin_base}}/{{marker}} hi", p.ID, m[1])
			}
		}
		if strings.Contains(t, "{cb}") && !strings.Contains(t, "{{cb}}") {
			return fmt.Errorf("patterns: pattern %s purani {cb} spelling hai -- ek hi spelling {{cb}}", p.ID)
		}
		low := strings.ToLower(t)
		if strings.Contains(low, "file:") {
			return fmt.Errorf("patterns: pattern %s template me file: hai -- asal file-path kabhi nahi", p.ID)
		}
		if strings.Contains(low, "metadata.google") || strings.Contains(low, "169.254.169.254") {
			return fmt.Errorf("patterns: pattern %s template me metadata host shape hai -- kabhi nahi", p.ID)
		}
		for _, ipStr := range ipLiteralRe.FindAllString(t, -1) {
			if ip := net.ParseIP(ipStr); ip != nil &&
				(ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast()) {
				return fmt.Errorf("patterns: pattern %s template me private-IP literal hai -- asal host/IP kabhi nahi", p.ID)
			}
		}
	}
	return nil
}

func hasPlaceholder(p Pattern, name string) bool {
	for _, t := range templateStrings(p) {
		if strings.Contains(t, "{{"+name+"}}") {
			return true
		}
	}
	return false
}

// DerivedApproveMinimum shape se approve minimum gin-ta
// hai (design 2.6 table code me, pattern text me nahi).
// Pattern apna gate khud ghata nahi sakta.
func DerivedApproveMinimum(p Pattern) []string {
	set := map[string]bool{}
	if p.Probe.SignalKind == "oast-hit" || hasPlaceholder(p, "oast_url") {
		set["payloads"] = true
	}
	if isWriteMethod(p.Probe.Method) && p.Probe.Body != "" {
		set["payloads"] = true
	}
	for _, st := range p.Probe.Sequence {
		if isWriteMethod(st.Method) {
			// Sequence write step = write. Step body akela
			// payloads nahi banata: P19 marker tag execution
			// payload nahi, P20 coupon body state shape hai
			// (design P19/P20). Payload-shape body wala
			// pattern (P17) approve me payloads khud jodega,
			// superset allowed hai.
			set["write"] = true
		}
	}
	if p.Probe.Parallel != nil {
		set["race"] = true
		set["write"] = true
	}
	if strings.Contains(strings.ToLower(p.SeededProof.TwinRoute), "graphql") {
		set["graphql"] = true
	}
	out := make([]string, 0, len(set))
	for k := range set {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func validateProbeExtension(p Pattern) error {
	pr := p.Probe
	if pr.Param == "" && pr.HeaderName == "" && pr.PathSuffix == "" &&
		pr.Body == "" && len(pr.Sequence) == 0 {
		return fmt.Errorf("patterns: pattern %s probe shape khaali (param, header, path_suffix, body ya sequence chahiye)", p.ID)
	}
	if strings.HasPrefix(pr.PathSuffix, "/") || strings.HasPrefix(pr.ControlPathSuffix, "/") {
		return fmt.Errorf("patterns: pattern %s path_suffix / se shuru nahi ho sakta (path traversal shape roka)", p.ID)
	}
	if pr.RequireACAC && pr.SignalKind != "header-contains" {
		return fmt.Errorf("patterns: pattern %s require_acac sirf header-contains signal par hai", p.ID)
	}
	if err := checkMethod(p, pr.Method); err != nil {
		return err
	}
	if err := checkBody(p, pr.Body, pr.ControlBody, pr.ContentType); err != nil {
		return err
	}
	if pr.Param != "" && len(pr.Sequence) == 0 && (pr.ProbeValue == "" || pr.ControlValue == "") {
		return fmt.Errorf("patterns: pattern %s probe/control value khaali -- benign control bina candidate jhootha hai", p.ID)
	}
	if pr.HeaderName != "" && len(pr.Sequence) == 0 && (pr.HeaderValue == "" || pr.ControlHeaderValue == "") {
		return fmt.Errorf("patterns: pattern %s probe/control header value khaali", p.ID)
	}
	// Authorization header value: maujud P13/alg-none static
	// lab token ke alawa naya koi nahi.
	authOK := p.ID == "pat.jwt-alg-none-accept" || p.ID == "pat.jwt-kid-header-injection"
	if !authOK {
		if strings.EqualFold(pr.HeaderName, "Authorization") {
			return fmt.Errorf("patterns: pattern %s Authorization header value naya static token mana (sirf maujud P13/alg-none fixture)", p.ID)
		}
		for _, st := range pr.Sequence {
			if strings.EqualFold(st.HeaderName, "Authorization") {
				return fmt.Errorf("patterns: pattern %s Authorization header value naya static token mana (sirf maujud P13/alg-none fixture)", p.ID)
			}
		}
	}
	if !knownSignalKinds[pr.SignalKind] || pr.Signal == "" {
		return fmt.Errorf("patterns: pattern %s signal kind/value galat (%q)", p.ID, pr.SignalKind)
	}
	if pr.SignalKind == "oast-hit" && pr.Signal != "http" && pr.Signal != "dns" {
		return fmt.Errorf("patterns: pattern %s oast-hit signal rung http|dns chahiye, %q mila", p.ID, pr.Signal)
	}
	if err := checkTemplates(p); err != nil {
		return err
	}
	// OAST mel: {{oast_url}} hai to signal oast-hit lazmi,
	// ulta bhi; RequiresOAST mismatch load-fail.
	oastShape := pr.SignalKind == "oast-hit" || hasPlaceholder(p, "oast_url")
	if hasPlaceholder(p, "oast_url") && pr.SignalKind != "oast-hit" {
		return fmt.Errorf("patterns: pattern %s {{oast_url}} hai par signal-kind oast-hit nahi", p.ID)
	}
	if pr.SignalKind == "oast-hit" && !hasPlaceholder(p, "oast_url") {
		return fmt.Errorf("patterns: pattern %s signal oast-hit hai par {{oast_url}} template me nahi", p.ID)
	}
	if oastShape && !p.RequiresOAST {
		return fmt.Errorf("patterns: pattern %s OAST shape hai par requires_oast false -- mismatch", p.ID)
	}
	if !oastShape && p.RequiresOAST {
		return fmt.Errorf("patterns: pattern %s requires_oast true hai par OAST shape nahi -- mismatch", p.ID)
	}
	// Sequence niyam.
	if len(pr.Sequence) > 5 {
		return fmt.Errorf("patterns: pattern %s sequence %d step, cap 5", p.ID, len(pr.Sequence))
	}
	roleRank := map[string]int{"probe": 0, "verify": 1, "revert": 2}
	signalOn := 0
	signalRole := ""
	writeStep, revertStep := false, false
	prevRank := -1
	for i, st := range pr.Sequence {
		rank, ok := roleRank[st.Role]
		if !ok {
			return fmt.Errorf("patterns: pattern %s step %d role %q ajnabi (probe|verify|revert)", p.ID, i, st.Role)
		}
		if rank < prevRank {
			return fmt.Errorf("patterns: pattern %s role kram ulta hai (probe pehle, verify beech me, revert aakhir me)", p.ID)
		}
		prevRank = rank
		if err := checkMethod(p, st.Method); err != nil {
			return err
		}
		if err := checkBody(p, st.Body, st.ControlBody, st.ContentType); err != nil {
			return err
		}
		if st.Param != "" && (st.ProbeValue == "" || st.ControlValue == "") {
			return fmt.Errorf("patterns: pattern %s step %d param probe/control value khaali", p.ID, i)
		}
		if st.HeaderName != "" && (st.HeaderValue == "" || st.ControlHeaderValue == "") {
			return fmt.Errorf("patterns: pattern %s step %d header probe/control value khaali", p.ID, i)
		}
		if strings.Contains(st.PathSuffix, "..") || strings.Contains(st.PathSuffix, "://") {
			return fmt.Errorf("patterns: pattern %s step %d path_suffix traversal/absolute shape roka", p.ID, i)
		}
		if st.SignalOn {
			signalOn++
			signalRole = st.Role
		}
		if isWriteMethod(st.Method) {
			writeStep = true
		}
		if st.Role == "revert" {
			revertStep = true
		}
	}
	if len(pr.Sequence) > 0 {
		// Cell isolation: sequence state {{cb}} namespace
		// se alag rahega (P15 cache, P17/P19/P20 state) --
		// route ya step path me {{cb}} lazmi.
		cbShape := strings.Contains(p.SeededProof.TwinRoute, "{{cb}}")
		for _, st := range pr.Sequence {
			if strings.Contains(st.PathSuffix, "{{cb}}") {
				cbShape = true
			}
		}
		if !cbShape {
			return fmt.Errorf("patterns: pattern %s sequence hai par {{cb}} namespace nahi -- cell state ek dusre ko khayega", p.ID)
		}
		if pr.SignalKind == "oast-hit" {
			if signalOn != 0 {
				return fmt.Errorf("patterns: pattern %s OAST signal par SignalOn zero chahiye, %d mila", p.ID, signalOn)
			}
		} else if signalOn != 1 {
			return fmt.Errorf("patterns: pattern %s SignalOn exactly ek chahiye, %d mila", p.ID, signalOn)
		}
		if signalRole == "revert" {
			return fmt.Errorf("patterns: pattern %s revert step ka signal kabhi naapa nahi jayega", p.ID)
		}
		if writeStep && !revertStep &&
			!strings.Contains(p.SeededProof.NegativeControl+p.BenignControl, "namespace-isolation") {
			return fmt.Errorf("patterns: pattern %s write-method step hai par revert step nahi (ya namespace-isolation wajah named karo)", p.ID)
		}
	}
	// Parallel niyam (race engine seema).
	if pr.Parallel != nil {
		rounds := pr.Parallel.Rounds
		if rounds == 0 {
			rounds = 1
		}
		if pr.Parallel.Count < 5 || pr.Parallel.Count > 20 || rounds < 1 || rounds > 5 ||
			pr.Parallel.Count*rounds > 100 {
			return fmt.Errorf("patterns: pattern %s parallel seema bahar (count 5-20, rounds 1-5, kul <=100; race engine seema)", p.ID)
		}
		if pr.SignalKind == "oast-hit" {
			return fmt.Errorf("patterns: pattern %s parallel + OAST signal saath mana (is wave me koi pattern nahi maangta, darwaza band)", p.ID)
		}
		if signalRole != "verify" {
			return fmt.Errorf("patterns: pattern %s parallel hai par signal verify step par nahi -- status akela candidate nahi", p.ID)
		}
	}
	// Approve niyam.
	for _, a := range p.Approve {
		if a == "exploit" {
			return fmt.Errorf("patterns: pattern %s exploit approve kabhi nahi -- pattern detection hai, extraction alag gate hai", p.ID)
		}
		if !knownApproveClasses[a] {
			return fmt.Errorf("patterns: pattern %s ajnabi approve naam %q", p.ID, a)
		}
	}
	have := map[string]bool{}
	for _, a := range p.Approve {
		have[a] = true
	}
	for _, need := range DerivedApproveMinimum(p) {
		if !have[need] {
			return fmt.Errorf("patterns: pattern %s approve derived minimum se kam hai: %q chahiye (shape se bana, pattern gate ghata nahi sakta)", p.ID, need)
		}
	}
	switch p.RequiresSession {
	case "", "none", "one", "pair":
	default:
		return fmt.Errorf("patterns: pattern %s requires_session %q ajnabi (none|one|pair)", p.ID, p.RequiresSession)
	}
	return nil
}

// Surface is the endpoint surface a pattern matches
// against: method/path/params (query+form+json+path) aur
// live signal naam (signal precondition ke liye; abhi
// offline surface par signal khaali ho sakta hai, named).
type Surface struct {
	Method  string
	Path    string
	Params  []string
	Signals []string
	// NEXT145 location jaankari (caller ke paas location
	// map pehle se tha, sirf thread hua). ContentTypes:
	// inventory me content-type evidence abhi nahi hai
	// (discovery.Endpoint me field nahi) -- caller khaali
	// deta hai, endpoint:xml tab path-only hai, named
	// baki. Evidence aaye to yahi field bharega.
	JSONFields   []string
	FormFields   []string
	ContentTypes []string
}

// Predicates derives the closed-vocabulary predicates a
// surface evidences. Derivation deterministic hai aur
// sirf naam/path shape par hai -- live signal daava nahi.
func Predicates(s Surface) map[string]bool {
	path := strings.ToLower(s.Path)
	preds := map[string]bool{}
	if strings.Contains(path, "oauth") || strings.Contains(path, "/authorize") {
		preds["endpoint:oauth"] = true
	}
	if strings.Contains(path, "/api/") || strings.HasPrefix(path, "/api") {
		preds["endpoint:api"] = true
	}
	if strings.Contains(path, "graphql") {
		preds["endpoint:graphql"] = true
		preds["endpoint:api"] = true
	}
	for _, seg := range []string{"/me", "/user", "/account", "/profile", "/cors", "/private", "/admin", "/session"} {
		if strings.Contains(path, seg) {
			// Credentialed-shape API path: CORS pattern har
			// api endpoint par spray nahi, sirf wahan jahan
			// credentialed read ka matlab banta hai. Live
			// Origin-reflect signal se widening named baki.
			preds["endpoint:credentialed-api"] = true
		}
	}
	if strings.Contains(path, "upload") {
		preds["endpoint:upload"] = true
	}
	// NEXT144 endpoint:reset: path segment exact --
	// reset/forgot-password/password-reset/forgot_password.
	// Sirf password akela nahi (login/change spray hoga).
	for _, seg := range strings.Split(path, "/") {
		switch seg {
		case "reset", "forgot-password", "password-reset", "forgot_password":
			preds["endpoint:reset"] = true
		}
	}
	// NEXT144 endpoint:js: .js suffix (.js.map nahi --
	// woh map khud hai).
	if strings.HasSuffix(path, ".js") {
		preds["endpoint:js"] = true
	}
	method := strings.ToUpper(s.Method)
	if method == "" {
		method = "GET"
	}
	// NEXT145 predicate chaar naam, derivation sakht
	// (chain wali dhili derivation se alag, spray nahi).
	write := method == "POST" || method == "PUT" || method == "PATCH"
	if write && len(s.JSONFields) > 0 {
		// merge-semantics-unproven-offline wajah me named
		// rahega (MatchPatterns); path verb precondition
		// nahi hai.
		preds["endpoint:json-merge"] = true
	}
	if strings.HasSuffix(path, ".xml") {
		preds["endpoint:xml"] = true
	}
	for _, seg := range strings.Split(path, "/") {
		if seg == "xml" {
			preds["endpoint:xml"] = true
		}
	}
	for _, ct := range s.ContentTypes {
		if strings.Contains(strings.ToLower(ct), "xml") {
			preds["endpoint:xml"] = true
		}
	}
	if write {
		stored := map[string]bool{
			"display_name": true, "name": true, "bio": true,
			"comment": true, "title": true, "description": true,
			"profile": true,
		}
		for _, f := range append(append([]string{}, s.JSONFields...), s.FormFields...) {
			if stored[strings.ToLower(f)] {
				preds["endpoint:stored-input"] = true
			}
		}
	}
	if write || method == "DELETE" {
		preds["endpoint:state-changing"] = true
	}
	if method == "GET" && (path == "/" || strings.Contains(path, "/home") ||
		strings.Contains(path, "/landing") || strings.Contains(path, "/static") ||
		strings.Contains(path, "/assets") || strings.Contains(path, "/cache")) {
		preds["endpoint:cacheable"] = true
	}
	for _, name := range s.Params {
		n := strings.ToLower(name)
		preds["param:"+n] = true
		switch {
		case n == "id" || strings.HasSuffix(n, "_id") || n == "nodeid" ||
			strings.HasSuffix(n, ".id") || strings.HasSuffix(n, "_id") && strings.Contains(n, "."):
			// NEXT144: GraphQL surface param field.arg
			// roop me aata hai (user.id) -- object-id
			// wahi se banta hai, attach field.arg par.
			preds["endpoint:object-id"] = true
		}
		switch n {
		case "url", "uri", "target", "fetch_url", "callback_url", "image_url", "webhook_url":
			preds["endpoint:url-like-param"] = true
		case "next", "redirect", "return_to", "return_url", "continue":
			preds["endpoint:redirect-param"] = true
		case "token", "access_token", "jwt", "auth_token":
			preds["param:token"] = true
		}
	}
	for _, sig := range s.Signals {
		preds["signal:"+sig] = true
	}
	return preds
}

// Match is one pattern whose every precondition the
// surface evidences. Param is the actual surface param
// the probe targets ("" for header/endpoint patterns).
type Match struct {
	Pattern Pattern
	Param   string
	Wajah   string
}

// MatchPatterns returns every pattern whose preconditions
// all match. Partial match = match nahi, counted bhi
// nahi -- aadhi shart par hypothesis spray hai.
func MatchPatterns(lib []Pattern, s Surface) []Match {
	preds := Predicates(s)
	var out []Match
	for _, p := range lib {
		ok := true
		for _, pre := range p.Preconditions {
			if !preds[pre] {
				ok = false
				break
			}
		}
		if !ok {
			continue
		}
		param := ""
		if len(p.ParamNames) > 0 {
			for _, want := range p.ParamNames {
				for _, have := range s.Params {
					// NEXT144: GraphQL surface param
					// field.arg roop me hai -- want "id"
					// have "user.id" se jude, attach
					// param field.arg hi bane.
					if strings.EqualFold(have, want) ||
						strings.HasSuffix(strings.ToLower(have), "."+strings.ToLower(want)) {
						param = have
						break
					}
				}
				if param != "" {
					break
				}
			}
			if param == "" {
				// Precondition mili par probe param surface
				// par nahi (jaise object-id kisi aur naam
				// se aaya) -- nishana bina match nahi.
				continue
			}
		}
		approve := strings.Join(p.Approve, "+")
		if approve == "" {
			approve = "none-derived"
		}
		session := p.RequiresSession
		if session == "" {
			session = "none"
		}
		extra := ""
		for _, pre := range p.Preconditions {
			switch pre {
			case "endpoint:json-merge":
				extra += "; merge-semantics-unproven-offline named"
			case "endpoint:stored-input":
				extra += "; render-context-unproven-offline named"
			case "endpoint:xml":
				extra += "; content-type evidence inventory me nahi, xml path-only named baki"
			}
		}
		if p.RequiresOAST {
			extra += "; OAST consent user-input, late-hit still-open hai falsified nahi; {{twin_base}} twin-only placeholder live me kabhi nahi, live roop own OAST redirector setup user-input named"
		}
		if p.Probe.Parallel != nil {
			extra += "; race dedup honest: maujud default race hypothesis se gin-ti alag named, chup dedup nahi; payment-shape path par race engine allow-list union named"
		}
		// Live union niyam: pattern approve U surface-shape
		// approve, kabhi ghatega nahi (P18 XML POST
		// state-changing surface par write bhi lagega).
		extra += "; approve union niyam: pattern approve U surface-shape approve kabhi ghatega nahi"
		out = append(out, Match{
			Pattern: p, Param: param,
			Wajah: fmt.Sprintf("pattern %s precondition %s match; root-cause: %s; chain %s/%s kholta hai; trap: %s; severity-ceiling: %s; approve: %s; session: %s; oast: %v%s; pattern match andaza hai daava nahi",
				p.ID, strings.Join(p.Preconditions, "+"), p.RootCause, p.ChainID, p.ChainStep, p.FalsePositiveTrap, p.SeverityCeiling, approve, session, p.RequiresOAST, extra),
		})
	}
	return out
}

// ProbeResult is one twin probe outcome. Signal tabhi
// true jab pattern ka named signal dikhe -- status akela
// kabhi signal nahi.
type ProbeResult struct {
	Status   int
	Signal   bool
	Location string
	// Note: revert fail / OAST hit gin-ti jaisi named
	// baat -- chup safai-jhooth nahi.
	Note string
}

// TwinProof is the seeded-proof verdict for one pattern:
// vulnerable twin par probe signal + control saaf, clean
// twin par probe signal 0 + control saaf.
type TwinProof struct {
	PatternID     string
	VulnProbe     ProbeResult
	VulnControl   ProbeResult
	CleanProbe    ProbeResult
	CleanControl  ProbeResult
	Proven        bool
	NegativeNamed string
}

// TwinEnv OAST sink + twin base deta hai (NEXT145).
// Sink test me loopback httptest server hai jo token
// gin-ta hai; live OAST channel iska kaam nahi hai.
type TwinEnv struct {
	OASTURL  func(token string) string
	HitCount func(token string) int
	TwinBase string
}

// ProbeTwin runs the pattern's probe + benign control
// against a lab twin base URL. Seema sakht hai: sirf
// loopback host -- ye seeded proof ka probe hai, live
// hunt probing existing runner ka kaam hai approve-gate
// ke andar. Non-loopback par fail-loud, request 0.
// Bina-OAST pattern ke liye purana wrapper waisa hi hai.
func ProbeTwin(ctx context.Context, baseURL string, p Pattern) (probe, control ProbeResult, err error) {
	return ProbeTwinEnv(ctx, baseURL, p, TwinEnv{})
}

// ProbeTwinEnv ek cell-jodi (control pehle, probe baad
// me) chalata hai. Har cell ka apna cb, apna cookie jar,
// apna OAST token -- state ek dusre ko khaye nahi.
// Redirect policy waisi hi (ErrUseLastResponse): P16 ka
// redirect server-side fetch follow hai, client follow
// nahi -- yahi asal bug hai.
func ProbeTwinEnv(ctx context.Context, baseURL string, p Pattern, env TwinEnv) (probe, control ProbeResult, err error) {
	u, err := url.Parse(baseURL)
	if err != nil {
		return probe, control, fmt.Errorf("patterns: twin base URL galat: %w", err)
	}
	host := u.Hostname()
	ip := net.ParseIP(host)
	if host != "localhost" && (ip == nil || !ip.IsLoopback()) {
		return probe, control, fmt.Errorf("patterns: twin probe sirf loopback lab par hai, %q par request 0 (live probing runner ka kaam hai approve-gate me)", host)
	}
	if p.Probe.SignalKind == "oast-hit" && (env.OASTURL == nil || env.HitCount == nil) {
		return probe, control, fmt.Errorf("patterns: pattern %s oast-hit signal hai par TwinEnv sink nahi mila -- proof adhoora, signal jhootha nahi banega", p.ID)
	}
	control, err = probeCell(ctx, baseURL, p, env, false)
	if err != nil {
		return probe, control, err
	}
	probe, err = probeCell(ctx, baseURL, p, env, true)
	return probe, control, err
}

func randToken(prefix string) string {
	var b [6]byte
	_, _ = rand.Read(b[:])
	return prefix + hex.EncodeToString(b[:])
}

// cellCtx ek cell ki pehchan hai: cb namespace, OAST
// token, marker -- probe/control alag.
type cellCtx struct {
	cb     string
	token  string
	marker string
	env    TwinEnv
	base   string
}

func (c cellCtx) subst(t string) string {
	twinBase := c.env.TwinBase
	if twinBase == "" {
		twinBase = c.base
	}
	oast := ""
	if c.env.OASTURL != nil {
		oast = c.env.OASTURL(c.token)
	}
	r := strings.NewReplacer(
		"{{cb}}", c.cb,
		"{{oast_url}}", oast,
		"{{twin_base}}", strings.TrimSuffix(twinBase, "/"),
		"{{marker}}", c.marker,
	)
	return r.Replace(t)
}

type stepResult struct {
	status   int
	location string
	body     string
	header   http.Header
}

func (c cellCtx) signalOf(p Pattern, res stepResult) bool {
	switch p.Probe.SignalKind {
	case "body-contains":
		return strings.Contains(res.body, p.Probe.Signal)
	case "location-contains":
		return strings.Contains(res.location, p.Probe.Signal)
	case "header-contains":
		var sb strings.Builder
		for k, vs := range res.header {
			for _, v := range vs {
				sb.WriteString(strings.ToLower(k) + ": " + v + "\n")
			}
		}
		sig := strings.Contains(sb.String(), strings.ToLower(p.Probe.Signal))
		// NEXT144 RequireACAC trap: ACAO akela candidate
		// nahi, ACAC:true saath chahiye.
		if p.Probe.RequireACAC && sig {
			sig = strings.Contains(sb.String(), "access-control-allow-credentials: true")
		}
		return sig
	}
	return false
}

// probeCell poori sequence (ya ek-step probe) ek cell me
// chalata hai. Signal sirf SignalOn step par (ya OAST
// hit par); baki step ka status/body signal nahi --
// status akela kabhi signal nahi. Revert fail Note me
// named hai.
func probeCell(ctx context.Context, baseURL string, p Pattern, env TwinEnv, isProbe bool) (ProbeResult, error) {
	jar, _ := cookiejar.New(nil)
	client := &http.Client{
		Timeout: 5 * time.Second,
		Jar:     jar,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			return http.ErrUseLastResponse // off-scope host par request kabhi nahi
		},
	}
	cell := cellCtx{
		cb: randToken("cb-"), token: randToken("tok-"),
		marker: randToken("marker-"), env: env, base: baseURL,
	}
	route := cell.subst(p.SeededProof.TwinRoute)
	base := strings.TrimSuffix(baseURL, "/") + route

	doReq := func(method, target, contentType, body string, headers map[string]string) (stepResult, error) {
		if method == "" {
			method = http.MethodGet
		}
		var rdr io.Reader
		if body != "" {
			rdr = strings.NewReader(body)
		}
		req, err := http.NewRequestWithContext(ctx, strings.ToUpper(method), target, rdr)
		if err != nil {
			return stepResult{}, err
		}
		if contentType != "" {
			req.Header.Set("Content-Type", contentType)
		}
		for k, v := range headers {
			req.Header.Set(k, v)
		}
		resp, err := client.Do(req)
		if err != nil {
			return stepResult{}, fmt.Errorf("patterns: twin probe %s: %w", p.ID, err)
		}
		defer resp.Body.Close()
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 64*1024))
		return stepResult{status: resp.StatusCode, location: resp.Header.Get("Location"),
			body: string(b), header: resp.Header}, nil
	}

	// Ek-step probe (sequence khaali): purana shape + NEXT145
	// method/body. P14 path_suffix, P16 param, P18 body yahi.
	if len(p.Probe.Sequence) == 0 {
		suffix := p.Probe.ControlPathSuffix
		if isProbe {
			suffix = p.Probe.PathSuffix
		}
		target := base + cell.subst(suffix)
		if p.Probe.Param != "" {
			v := p.Probe.ControlValue
			if isProbe {
				v = p.Probe.ProbeValue
			}
			target += "?" + url.QueryEscape(p.Probe.Param) + "=" + url.QueryEscape(cell.subst(v))
		}
		headers := map[string]string{}
		if p.Probe.HeaderName != "" {
			v := p.Probe.ControlHeaderValue
			if isProbe {
				v = p.Probe.HeaderValue
			}
			headers[p.Probe.HeaderName] = cell.subst(v)
		}
		body := p.Probe.ControlBody
		if isProbe {
			body = p.Probe.Body
		}
		res, err := doReq(p.Probe.Method, target, p.Probe.ContentType, cell.subst(body), headers)
		if err != nil {
			return ProbeResult{}, err
		}
		out := ProbeResult{Status: res.status, Location: res.location, Signal: cell.signalOf(p, res)}
		if p.Probe.SignalKind == "oast-hit" {
			out.Signal, out.Note = cell.oastSignal(p)
		}
		return out, nil
	}

	// Sequence: har step, control cell control variant.
	var out ProbeResult
	var notes []string
	for _, st := range p.Probe.Sequence {
		target := base + cell.subst(st.PathSuffix)
		if st.Param != "" {
			v := st.ControlValue
			if isProbe {
				v = st.ProbeValue
			}
			target += "?" + url.QueryEscape(st.Param) + "=" + url.QueryEscape(cell.subst(v))
		}
		headers := map[string]string{}
		if st.HeaderName != "" {
			v := st.ControlHeaderValue
			if isProbe {
				v = st.HeaderValue
			}
			headers[st.HeaderName] = cell.subst(v)
		}
		body := st.ControlBody
		if isProbe {
			body = st.Body
		}
		body = cell.subst(body)

		runOnce := func() (stepResult, error) {
			return doReq(st.Method, target, st.ContentType, body, headers)
		}
		var res stepResult
		var err error
		if st.Role == "probe" && p.Probe.Parallel != nil {
			rounds := p.Probe.Parallel.Rounds
			if rounds == 0 {
				rounds = 1
			}
			total := p.Probe.Parallel.Count * rounds
			if isProbe {
				// Parallel burst: sab copy ek saath. Signal
				// is step ke status par kabhi nahi, verify
				// step par hai.
				var wg sync.WaitGroup
				errs := make([]error, total)
				results := make([]stepResult, total)
				for i := 0; i < total; i++ {
					wg.Add(1)
					go func(i int) {
						defer wg.Done()
						results[i], errs[i] = runOnce()
					}(i)
				}
				wg.Wait()
				for i := range errs {
					if errs[i] != nil {
						return ProbeResult{}, errs[i]
					}
				}
				res = results[0]
			} else {
				// Benign control sequential hai: wahi step
				// kram se total baar -- race ka control hi
				// sequential hai, parallel control probe ki
				// copy hogi.
				for i := 0; i < total; i++ {
					res, err = runOnce()
					if err != nil {
						return ProbeResult{}, err
					}
				}
			}
		} else {
			res, err = runOnce()
			if err != nil {
				return ProbeResult{}, err
			}
		}
		if st.Role == "revert" && res.status >= 400 {
			notes = append(notes, fmt.Sprintf("revert-fail status=%d named", res.status))
		}
		if st.SignalOn {
			out = ProbeResult{Status: res.status, Location: res.location, Signal: cell.signalOf(p, res)}
		}
	}
	if p.Probe.SignalKind == "oast-hit" {
		sig, note := cell.oastSignal(p)
		out.Signal = sig
		notes = append(notes, note)
	}
	out.Note = strings.Join(notes, "; ")
	return out, nil
}

// oastSignal bounded 2 second poll ke baad hit gin-ta
// hai. Control token par hit = proof fail chaar-cell
// gate me ghula hai. Live late hit still-open hai
// falsified nahi -- twin wait usey badalta nahi.
func (c cellCtx) oastSignal(p Pattern) (bool, string) {
	deadline := time.Now().Add(2 * time.Second)
	for {
		hits := c.env.HitCount(c.token)
		if hits > 0 {
			return true, fmt.Sprintf("oast-hit rung=%s hits=%d", p.Probe.Signal, hits)
		}
		if time.Now().After(deadline) {
			return false, "oast-hit hits=0 (bounded 2s poll)"
		}
		time.Sleep(25 * time.Millisecond)
	}
}

// ProveOnTwins runs one pattern against its vulnerable
// and clean twin and folds the verdict. Proven tabhi jab
// vuln probe signal de, baki teen (vuln control, clean
// probe, clean control) saaf hon -- negative counted
// proof named hai, chhupa nahi. Chaar-cell gate NEXT145
// me badla nahi, sirf cell ke andar ka shape bada hua.
func ProveOnTwins(ctx context.Context, vulnBase, cleanBase string, p Pattern) (TwinProof, error) {
	return ProveOnTwinsEnv(ctx, vulnBase, cleanBase, p, TwinEnv{})
}

// ProveOnTwinsEnv OAST sink ke saath wahi chaar-cell gate.
func ProveOnTwinsEnv(ctx context.Context, vulnBase, cleanBase string, p Pattern, env TwinEnv) (TwinProof, error) {
	vp, vc, err := ProbeTwinEnv(ctx, vulnBase, p, env)
	if err != nil {
		return TwinProof{}, err
	}
	cp, cc, err := ProbeTwinEnv(ctx, cleanBase, p, env)
	if err != nil {
		return TwinProof{}, err
	}
	tp := TwinProof{
		PatternID: p.ID, VulnProbe: vp, VulnControl: vc,
		CleanProbe: cp, CleanControl: cc,
	}
	tp.Proven = vp.Signal && !vc.Signal && !cp.Signal && !cc.Signal
	tp.NegativeNamed = fmt.Sprintf("negative counted: vuln-control signal=%v, clean-probe signal=%v, clean-control signal=%v (teenon saaf chahiye)",
		vc.Signal, cp.Signal, cc.Signal)
	return tp, nil
}
