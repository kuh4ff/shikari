package discovery

// Endpoint profile charan B -- live enrichment (NEXT132,
// advanced-approach design 2, 29 Dec 2026).
//
// Offline profile (NEXT126) andaza tha; ye charan use hunt ke
// MAUJOODA probe observation se sach ke qareeb lata hai:
// baseline/control/probe response jo deep runner pehle se bhej
// raha hai, usi ka signal. Profile ke liye alag request kabhi
// nahi, extra spray 0. Observation ka Body/Server memory-only
// hai (core.ProfileObservation json:"-"); enriched row me sirf
// shape fingerprint, key naam, length bucket, hint naam --
// observed value, cookie, header value kabhi store nahi.
//
// Auth boundary chaar-state: anon-ok (anon 2xx asal content),
// auth-required (anon 401/403/login-redirect, owner 2xx),
// mixed (anon 2xx par owner shape zyada), auth-unknown
// (observation hi nahi -- named, saaf ka jhooth nahi). Saare
// observation apne account/object par hi; dusre ke object par
// boundary test kabhi nahi (cross-object IDOR swap-matrix ke
// andar, approve-gated, waisa hi jaisa pehle tha).
//
// Error oracle: verbose-db tabhi jab DBMS signature probe
// response me ho AUR baseline me absent ho AUR signature
// mazboot ho (akele "postgresql"/"syntax error" shabd se
// DBMS daava kabhi nahi -- design ki generic-signature safai).

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"time"

	"shikari/core"
)

// dbmsSignatures: mazboot signature -> DBMS naam. Akele generic
// shabd jaan-boojh kar nahi hain.
var dbmsSignatures = []struct {
	dbms string
	sigs []string
}{
	{"mysql", []string{"you have an error in your sql syntax", "mysql_fetch", "mysql server version", "mariadb server version"}},
	{"postgres", []string{"pg_query", "psql:", "unterminated quoted string at or near", "invalid input syntax for type"}},
	{"mssql", []string{"microsoft ole db", "unclosed quotation mark after the character string", "sqlserver jdbc"}},
	{"oracle", []string{"ora-00933", "ora-01756", "oracle error"}},
	{"sqlite", []string{"sqlite3::", "sqlite error", "unrecognized token:"}},
}

var frameworkSignatures = []struct {
	name string
	sigs []string
}{
	{"wordpress", []string{"wp-content", "wp-includes"}},
	{"laravel", []string{"laravel_session", "illuminate\\"}},
	{"django", []string{"django", "csrfmiddlewaretoken"}},
	{"rails", []string{"_rails", "actioncontroller"}},
	{"spring", []string{"whitelabel error page", "org.springframework"}},
	{"express", []string{"x-powered-by: express", "cannot get /"}},
	{"next", []string{"__next_data__", "_next/static"}},
	{"php", []string{"php warning", "php fatal error", "on line "}},
}

// ClassifyOracle tay karta hai endpoint galti par kitna bolta
// hai. Baseline-absent shart har verbose daave par lazmi hai.
func ClassifyOracle(baselineBody, probeBody string, probeStatus int, wafSignal string) (oracle, dbms, errorShape string) {
	if wafSignal == "waf-block" || wafSignal == "challenge" {
		return "waf-fronted", "", "html-error-page"
	}
	base := strings.ToLower(baselineBody)
	probe := strings.ToLower(probeBody)
	for _, row := range dbmsSignatures {
		for _, sig := range row.sigs {
			if strings.Contains(probe, sig) && !strings.Contains(base, sig) {
				return "verbose-db", row.dbms, "stack-trace-hint"
			}
		}
	}
	for _, row := range frameworkSignatures {
		for _, sig := range row.sigs {
			if strings.Contains(probe, sig) && !strings.Contains(base, sig) && probeStatus >= 400 {
				return "verbose-framework", "", "stack-trace-hint"
			}
		}
	}
	if probeStatus == 422 || (probeStatus == 400 && validationShaped(probe)) {
		return "validation-specific", "", "validation-message"
	}
	if probeStatus >= 500 {
		if strings.Contains(probe, `"error"`) || strings.Contains(probe, `"code"`) {
			return "generic", "", "json-error-code"
		}
		return "generic", "", "generic-500"
	}
	if probeStatus >= 400 {
		if strings.Contains(probe, `"error"`) {
			return "generic", "", "json-error-code"
		}
		return "generic", "", "html-error-page"
	}
	if strings.TrimSpace(probeBody) == "" {
		return "silent", "", ""
	}
	return "generic", "", ""
}

func validationShaped(lowerBody string) bool {
	for _, w := range []string{"must be", "is required", "invalid value", "should be", "too short", "too long"} {
		if strings.Contains(lowerBody, w) {
			return true
		}
	}
	return false
}

// frameworkHint server/powered-by/body signal se (value store
// nahi, hint naam hi).
func frameworkHint(server, poweredBy, body string) string {
	hay := strings.ToLower(server + " " + poweredBy + " " + body)
	for _, row := range frameworkSignatures {
		for _, sig := range row.sigs {
			if strings.Contains(hay, sig) {
				return row.name
			}
		}
	}
	switch {
	case strings.Contains(hay, "nginx"):
		return "nginx"
	case strings.Contains(hay, "apache"):
		return "apache"
	case strings.Contains(hay, "cloudflare"):
		return "cloudflare"
	}
	return "unknown"
}

// shapeFingerprint response ka roop: JSON key-tree hash + key
// naam (value nahi), HTML title/form maujoodgi, length bucket.
func shapeFingerprint(body, contentType string) (hash string, keys []string, bucket, ctype string) {
	ctype = contentTypeClass(contentType, body)
	switch {
	case len(body) < 1024:
		bucket = "small"
	case len(body) < 16384:
		bucket = "medium"
	default:
		bucket = "large"
	}
	var shape string
	if ctype == "json" {
		var v any
		if json.Unmarshal([]byte(body), &v) == nil {
			keys = jsonKeys(v, "", 0)
			sort.Strings(keys)
			shape = "json:" + strings.Join(keys, ",")
		}
	}
	if shape == "" {
		lower := strings.ToLower(body)
		shape = ctype + ":title=" + boolStr(strings.Contains(lower, "<title")) +
			",form=" + boolStr(strings.Contains(lower, "<form")) +
			",bucket=" + bucket
	}
	sum := sha256.Sum256([]byte(shape))
	return hex.EncodeToString(sum[:])[:16], keys, bucket, ctype
}

func jsonKeys(v any, prefix string, depth int) []string {
	if depth > 4 {
		return nil
	}
	var out []string
	switch t := v.(type) {
	case map[string]any:
		for k, sub := range t {
			name := k
			if prefix != "" {
				name = prefix + "." + k
			}
			out = append(out, name)
			out = append(out, jsonKeys(sub, name, depth+1)...)
		}
	case []any:
		if len(t) > 0 {
			out = append(out, jsonKeys(t[0], prefix+"[]", depth+1)...)
		}
	}
	if len(out) > 64 {
		out = out[:64]
	}
	return out
}

func contentTypeClass(contentType, body string) string {
	ct := strings.ToLower(contentType)
	switch {
	case strings.Contains(ct, "json"):
		return "json"
	case strings.Contains(ct, "html"):
		return "html"
	case strings.Contains(ct, "xml"):
		return "xml"
	case ct != "":
		return "text"
	}
	trim := strings.TrimSpace(body)
	switch {
	case strings.HasPrefix(trim, "{") || strings.HasPrefix(trim, "["):
		return "json"
	case strings.HasPrefix(strings.ToLower(trim), "<!doctype") || strings.HasPrefix(strings.ToLower(trim), "<html"):
		return "html"
	case strings.HasPrefix(trim, "<?xml"):
		return "xml"
	}
	return "text"
}

func boolStr(b bool) string {
	if b {
		return "1"
	}
	return "0"
}

// observationKey observation target ko profile key se jodta
// hai: host + path-template (method profile ka apna rehta hai;
// observation method alag ho to MethodSet me judta hai).
func observationKey(target string) (host, template string) {
	u, err := url.Parse(target)
	if err != nil {
		return "", pathTemplate(target)
	}
	return u.Host, pathTemplate(u.Path)
}

// EnrichProfiles offline profiles ko observation se enriched
// superseding rows me badalta hai. Sirf woh endpoint jinpar
// observation hai; baki offline hi rehte hain (named). Purani
// row journal me rehti hai, fold latest-wins -- distinct
// gin-ti double-count 0.
func EnrichProfiles(profiles []EndpointProfile, observations []core.ProfileObservation) []EndpointProfile {
	if len(profiles) == 0 || len(observations) == 0 {
		return nil
	}
	byHostPath := map[string][]core.ProfileObservation{}
	for _, obs := range observations {
		host, template := observationKey(obs.Target)
		byHostPath[host+"\x00"+template] = append(byHostPath[host+"\x00"+template], obs)
	}
	var out []EndpointProfile
	now := time.Now().Format(time.RFC3339)
	for _, p := range profiles {
		obs := byHostPath[p.Host+"\x00"+p.PathTemplate]
		if len(obs) == 0 {
			// Host bina wala profile (inventory subdomain hi
			// tha): template-only match, ek hi candidate ho to.
			for k, v := range byHostPath {
				if strings.HasSuffix(k, "\x00"+p.PathTemplate) {
					obs = append(obs, v...)
				}
			}
		}
		if len(obs) == 0 {
			continue
		}
		out = append(out, enrichOne(p, obs, now))
	}
	return out
}

func enrichOne(p EndpointProfile, obs []core.ProfileObservation, now string) EndpointProfile {
	e := p
	e.Stage = "live"
	e.LiveEnriched = true
	e.TS = now
	e.PrevHash, e.RecordHash = "", ""
	e.Provenance = append(append([]string{}, p.Provenance...), "live-observation-existing-probe")

	statusSet := map[int]bool{}
	methodSet := map[string]bool{}
	for _, m := range p.MethodSet {
		methodSet[m] = true
	}
	var baselineBody string
	var anonObs, ownerObs *core.ProfileObservation
	var probeObs []core.ProfileObservation
	secHeaders := map[string]bool{}
	cacheHeaders := map[string]bool{}
	reflections := map[string]ReflectionPoint{}
	filter := ""
	for i := range obs {
		o := &obs[i]
		if o.Status > 0 {
			statusSet[o.Status] = true
		}
		if o.Method != "" {
			methodSet[strings.ToUpper(o.Method)] = true
		}
		for _, h := range o.HeaderNames {
			switch strings.ToLower(h) {
			case "content-security-policy", "strict-transport-security", "x-frame-options", "x-content-type-options", "referrer-policy":
				secHeaders[strings.ToLower(h)] = true
			case "cache-control", "etag", "expires", "vary":
				cacheHeaders[strings.ToLower(h)] = true
			}
		}
		if o.ReflectionContext != "" && o.Param != "" {
			reflections[o.Param] = ReflectionPoint{Param: o.Param, Context: o.ReflectionContext}
		}
		if o.StrippedChars != "" {
			filter = filterBehaviourName(o.StrippedChars, o.WAFSignal)
		}
		if o.WAFSignal == "waf-block" || o.WAFSignal == "challenge" {
			filter = "waf-block"
		}
		switch o.Kind {
		case "baseline", "control":
			if baselineBody == "" {
				baselineBody = o.Body
			}
			switch o.Role {
			case "anon":
				if anonObs == nil {
					anonObs = o
				}
			case "owner", "peer":
				// NEXT141 best-owner: 2xx baseline ko non-2xx
				// par tarjeeh (reverse-pair denied baseline
				// pehle aakar boundary rok deta tha); barabar
				// ho to pehla, deterministic.
				if ownerObs == nil ||
					(o.Status >= 200 && o.Status < 300 &&
						!(ownerObs.Status >= 200 && ownerObs.Status < 300)) {
					ownerObs = o
				}
			}
		case "probe":
			probeObs = append(probeObs, *o)
		}
	}
	// Baseline role unknown (deep runner session ke saath bhi
	// chal sakta hai): anon daava nahi, sirf shape/oracle.
	if anonObs == nil && ownerObs == nil {
		for i := range obs {
			if obs[i].Kind == "baseline" || obs[i].Kind == "control" {
				ownerObs = &obs[i] // shape ke liye; auth-state unknown rahega
				break
			}
		}
	}

	// Shape fingerprint: owner baseline pehle, warna anon.
	shapeObs := ownerObs
	if shapeObs == nil {
		shapeObs = anonObs
	}
	if shapeObs != nil {
		hash, keys, bucket, ctype := shapeFingerprint(shapeObs.Body, shapeObs.ContentType)
		e.ShapeFingerprint, e.ShapeKeys, e.LengthBucket, e.ContentType = hash, keys, bucket, ctype
		e.FrameworkHint = frameworkHint(shapeObs.Server, shapeObs.PoweredBy, shapeObs.Body)
	}
	if e.FrameworkHint == "" {
		e.FrameworkHint = "unknown"
	}

	// Auth boundary chaar-state.
	e.AuthState, e.AuthBoundary = authBoundary(anonObs, ownerObs, p.AuthState)

	// Oracle: sabse bolne wala probe jeeta; baseline-absent
	// shart ClassifyOracle ke andar hai.
	bestOracle, bestDBMS, bestShape := "", "", ""
	oracleRank := map[string]int{"verbose-db": 5, "verbose-framework": 4, "waf-fronted": 3, "validation-specific": 2, "generic": 1, "silent": 0}
	for _, o := range probeObs {
		oracle, dbms, shape := ClassifyOracle(baselineBody, o.Body, o.Status, o.WAFSignal)
		if oracleRank[oracle] > oracleRank[bestOracle] {
			bestOracle, bestDBMS, bestShape = oracle, dbms, shape
		}
	}
	if bestOracle == "" && shapeObs != nil {
		bestOracle, bestDBMS, bestShape = ClassifyOracle("", shapeObs.Body, shapeObs.Status, shapeObs.WAFSignal)
		if bestOracle == "verbose-db" || bestOracle == "verbose-framework" {
			// Baseline hi signature ka source hai to verbose
			// daava nahi (probe-context absent).
			bestOracle, bestDBMS = "generic", ""
		}
	}
	e.OracleType, e.DBMSHint, e.ErrorShape = bestOracle, bestDBMS, bestShape

	if filter == "" {
		filter = "none-observed"
	}
	e.FilterBehaviour = filter
	for s := range statusSet {
		e.StatusSet = append(e.StatusSet, s)
	}
	sort.Ints(e.StatusSet)
	for m := range methodSet {
		e.MethodSet = append(e.MethodSet, m)
	}
	sort.Strings(e.MethodSet)
	for h := range secHeaders {
		e.SecurityHeaders = append(e.SecurityHeaders, h)
	}
	sort.Strings(e.SecurityHeaders)
	for h := range cacheHeaders {
		e.CacheHeaders = append(e.CacheHeaders, h)
	}
	sort.Strings(e.CacheHeaders)
	for _, rp := range reflections {
		e.ReflectionPoints = append(e.ReflectionPoints, rp)
	}
	sort.Slice(e.ReflectionPoints, func(i, j int) bool { return e.ReflectionPoints[i].Param < e.ReflectionPoints[j].Param })
	if e.Confidence == "low" {
		e.Confidence = "medium"
	}
	e.EnrichmentNote = fmt.Sprintf("live enriched from %d existing-probe observation(s), extra request 0; value/cookie/header-value stored 0", len(obs))
	return e
}

func authBoundary(anon, owner *core.ProfileObservation, offlineState string) (string, []string) {
	evidence := func(role string, o *core.ProfileObservation) string {
		hash, _, _, _ := shapeFingerprint(o.Body, o.ContentType)
		return fmt.Sprintf("%s status=%d shape=%s", role, o.Status, hash)
	}
	var ev []string
	if anon != nil {
		ev = append(ev, evidence("anon", anon))
	}
	if owner != nil && (owner.Role == "owner" || owner.Role == "peer") {
		ev = append(ev, evidence(owner.Role, owner))
	}
	anonOK := anon != nil && anon.Status >= 200 && anon.Status < 300 && strings.TrimSpace(anon.Body) != ""
	anonRefused := anon != nil && (anon.Status == 401 || anon.Status == 403 ||
		(anon.Status >= 300 && anon.Status < 400))
	ownerOK := owner != nil && (owner.Role == "owner" || owner.Role == "peer") &&
		owner.Status >= 200 && owner.Status < 300
	switch {
	case anonRefused && (ownerOK || offlineState == "auth-required"):
		return "auth-required", ev
	case anonOK && ownerOK:
		anonHash, anonKeys, _, _ := shapeFingerprint(anon.Body, anon.ContentType)
		ownerHash, ownerKeys, _, _ := shapeFingerprint(owner.Body, owner.ContentType)
		if anonHash != ownerHash || len(ownerKeys) > len(anonKeys) {
			return "mixed", ev
		}
		return "anon-ok", ev
	case anonOK:
		return "anon-ok", ev
	case anonRefused:
		return "auth-required", ev
	default:
		// Observation hai par boundary tay nahi (role unknown
		// baseline): offline state waisa hi, wajah evidence me.
		if owner == nil || (owner.Role != "owner" && owner.Role != "peer") {
			ev = append(ev, "boundary-not-observed: role-tagged owner/peer baseline absent")
		}
		if offlineState == "auth-required" {
			return "auth-required", ev
		}
		return "auth-unknown", ev
	}
}

func filterBehaviourName(stripped, wafSignal string) string {
	if wafSignal == "waf-block" || wafSignal == "challenge" {
		return "waf-block"
	}
	switch {
	case strings.ContainsAny(stripped, "<>"):
		return "angle-blocked"
	case strings.ContainsAny(stripped, "'\"`"):
		return "quote-blocked"
	case stripped != "":
		return "encoding-stripped"
	}
	return "none-observed"
}
