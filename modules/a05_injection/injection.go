// Package a05_injection implements the OWASP:2025 A05 Injection
// detectors (plan/04 §1: modules/a05_injection). These are pure
// functions over response bodies — they never send requests. The
// caller (modules/pack payload prober) sends one safe probe per point
// and asks these detectors whether the response proves anything.
//
// Detection is deliberately narrow and honest:
//   - SQLi: error-based only. A DB error signature must appear in the
//     probe response and be absent from the baseline. Time-based /
//     blind payloads are never loaded (delays are out of scope) and
//     no data is ever exfiltrated: the signal is the error string.
//   - SSTI: simple integer-math evaluation only ({{N*M}} -> product).
//     Any line that is not a simple math template is ignored.
//     Config dumps, object traversal and RCE primitives never reach
//     the detector: the loader's content denylist drops them first.
//   - LDAP: error-based only, same shape as SQLi. Filter
//     metacharacters only; no filter is crafted to extract data.
//   - NoSQL: error-based only, same shape as SQLi. Server-side-JS
//     lines ($where, mapReduce, function(, sleep(), db.*) never reach
//     the detector: the prober's nosqlUsable filter drops them first.
//   - SSI: inert-echo evaluation only (<!--#echo var="DATE_LOCAL"
//     and its siblings). The literal directive must be absent and a
//     date value present that the baseline does not show; #exec,
//     #include and friends never reach the detector: the prober's
//     ssiUsable filter keeps only #echo lines.
package a05_injection

import (
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// SQLiErrorSignatures are DB error phrases. A hit requires the phrase
// to be present in the probe body and absent from the baseline body.
var SQLiErrorSignatures = []string{
	"you have an error in your sql syntax",
	"warning: mysql",
	"unclosed quotation mark",
	"quoted string not properly terminated",
	"ora-01756",
	"ora-00933",
	"ora-00936",
	"ora-00907",
	"postgresql",
	"pg_query",
	"sqlite",
	"microsoft ole db",
	"sqlserver",
	"odbc",
	"jdbc",
	"mysql_fetch",
	"supplied argument is not a valid mysql",
	"unterminated string",
	"invalid query",
	"syntax error",
}

// DetectSQLiError reports whether probeBody contains a DB error
// signature that baselineBody does not. It returns the matched
// signature (empty when no hit).
func DetectSQLiError(baselineBody, probeBody string) (bool, string) {
	base := strings.ToLower(baselineBody)
	probe := strings.ToLower(probeBody)
	for _, sig := range SQLiErrorSignatures {
		if strings.Contains(probe, sig) && !strings.Contains(base, sig) {
			return true, sig
		}
	}
	return false, ""
}

var sstiMathRe = regexp.MustCompile(`\{\{\s*(\d{1,4})\s*\*\s*(\d{1,4})\s*\}\}`)

// ParseSSTIMath extracts a simple {{N*M}} integer multiplication from
// a payload line and returns the expected product. Lines that are not
// simple math templates return ok=false and are never sent.
func ParseSSTIMath(payload string) (product int, ok bool) {
	m := sstiMathRe.FindStringSubmatch(payload)
	if m == nil {
		return 0, false
	}
	a, err1 := strconv.Atoi(m[1])
	b, err2 := strconv.Atoi(m[2])
	if err1 != nil || err2 != nil {
		return 0, false
	}
	return a * b, true
}

// DetectSSTIMath reports whether the probe response shows the template
// was evaluated: the expected product is present and the literal
// template text is not. The literal template itself must not be in
// the body — a literal reflection is not evaluation.
func DetectSSTIMath(payload, body string, product int) bool {
	if strings.Contains(body, payload) {
		return false // reflected literally, not evaluated
	}
	return strings.Contains(body, strconv.Itoa(product))
}

// LDAPErrorSignatures are error phrases from LDAP stacks. A hit
// requires the phrase to be present in the probe body and absent
// from the baseline body. Mirrors the BC28 hunter's signature set
// (modules/bugclasses/ldap-injection) so the payload-backed path and
// the built-in-marker path agree on what counts as a signal.
var LDAPErrorSignatures = []string{
	"ldap",
	"javax.naming",
	"namingexception",
	"ldapexception",
	"invalid dn",
	"operations error",
	"ldap error",
	"invalid ldap filter",
}

// DetectLDAPError reports whether probeBody contains an LDAP error
// signature that baselineBody does not. Error disclosure only: no
// filter is crafted to extract directory data.
func DetectLDAPError(baselineBody, probeBody string) (bool, string) {
	base := strings.ToLower(baselineBody)
	probe := strings.ToLower(probeBody)
	for _, sig := range LDAPErrorSignatures {
		if strings.Contains(probe, sig) && !strings.Contains(base, sig) {
			return true, sig
		}
	}
	return false, ""
}

// NoSQLErrorSignatures are error phrases from NoSQL drivers. A hit
// requires the phrase to be present in the probe body and absent
// from the baseline body. Mirrors the BC31 hunter's signature set
// (modules/bugclasses/nosql-injection) so both paths agree.
// NOTE: "$ne" and "$gt" are deliberately NOT signatures — they are
// the probe's own operators, so any reflection of the probe value
// would "match". Only real error words count.
var NoSQLErrorSignatures = []string{
	"mongoerror",
	"mongodb",
	"bson",
	"casterror",
	"objectid",
	"unknown operator",
	"invalid operator",
	"nosql",
	"mongoose",
}

// DetectNoSQLError reports whether probeBody contains a NoSQL error
// signature that baselineBody does not. Error disclosure only: no
// operator is used to bypass authentication or extract data.
func DetectNoSQLError(baselineBody, probeBody string) (bool, string) {
	base := strings.ToLower(baselineBody)
	probe := strings.ToLower(probeBody)
	for _, sig := range NoSQLErrorSignatures {
		if strings.Contains(probe, sig) && !strings.Contains(base, sig) {
			return true, sig
		}
	}
	return false, ""
}

// ssiDateRe matches date-shaped output an evaluated DATE_LOCAL echo
// would produce: weekday/month names, ISO dates, clock times.
// Mirrors the BC37 hunter's date regex.
var ssiDateRe = regexp.MustCompile(`(?i)\b(monday|tuesday|wednesday|thursday|friday|saturday|sunday|january|february|march|april|may|june|july|august|september|october|november|december)\b|\b\d{4}[-/]\d{2}[-/]\d{2}\b|\b\d{2}:\d{2}:\d{2}\b`)

// DetectSSI reports whether the probe response shows an SSI directive
// was evaluated: the literal directive is absent, a date value is
// present, the baseline shows no date, and the body changed. A
// verbatim reflection of the directive is NOT a hit. Mirrors the
// BC37 hunter's detectSSI (modules/bugclasses/
// server-side-include-injection). Only <!--#echo lines ever reach
// this detector — the prober's ssiUsable filter drops #exec,
// #include, #config, #printenv, #fsize and #flastmod lines first.
func DetectSSI(probeBody, baselineBody string) bool {
	if strings.Contains(probeBody, "<!--#echo") {
		return false // reflected verbatim — not evaluated
	}
	if !ssiDateRe.MatchString(probeBody) {
		return false
	}
	if ssiDateRe.MatchString(baselineBody) {
		return false // the page already shows a date without any probe
	}
	return probeBody != baselineBody
}

// XPathErrorSignatures are error phrases from XPath engines. A hit
// requires the phrase to be present in the probe body and absent
// from the baseline body. Mirrors the BC42 hunter's signature set
// (modules/bugclasses/xpath-injection) so the payload-backed path
// and the built-in-marker path agree on what counts as a signal.
// (plan/84 Batch D)
var XPathErrorSignatures = []string{
	"xpath",
	"invalid expression",
	"xpath syntax error",
	"xpath exception",
	"failed to evaluate xpath",
	"javax.xml.xpath",
	"xpath query",
	"expression must evaluate",
}

// DetectXPathError reports whether probeBody contains an XPath error
// signature that baselineBody does not. Error disclosure only: no
// document is extracted and no node is enumerated.
func DetectXPathError(baselineBody, probeBody string) (bool, string) {
	base := strings.ToLower(baselineBody)
	probe := strings.ToLower(probeBody)
	for _, sig := range XPathErrorSignatures {
		if strings.Contains(probe, sig) && !strings.Contains(base, sig) {
			return true, sig
		}
	}
	return false, ""
}

// DetectHPP reports whether a duplicated parameter was processed
// differently from either single value: the duplicated-param
// response differs from BOTH single-value baselines. An app that
// takes the first value returns baseline1, one that takes the last
// returns baseline2 — neither is HPP. An app that joins both values
// (or errors on the duplication) returns something else, which is
// the candidate signal. (plan/84 Batch D)
func DetectHPP(base1Body, base2Body, dupBody string) bool {
	return dupBody != base1Body && dupBody != base2Body
}

// hppNoiseRes strips per-request random tokens before bodies are
// compared. The live site embeds Sentry telemetry in every page
// (plan/43 A4): two byte-identical fetches of the same URL differ
// only in sentry-trace / sentry-trace_id / sentry-sample_rand, so a
// raw body comparison "differs" on every request and the hunter
// fires on any page — BC20-001 was a false positive of exactly
// this. Only the varying token VALUES are masked; the surrounding
// markup (and any real content diff) survives. (Copied from the
// BC20 hunter, modules/bugclasses/http-parameter-pollution.)
var hppNoiseRes = []*regexp.Regexp{
	regexp.MustCompile(`sentry-trace" content="[^"]*"`),
	regexp.MustCompile(`sentry-trace":\s*"[^"]*"`),
	regexp.MustCompile(`sentry-trace_id=[0-9a-f]+`),
	regexp.MustCompile(`sentry-sample_rand=[0-9.]+`),
	regexp.MustCompile(`nonce\s*=\s*["'][^"']*["']`),
}

// hppNormaliseBody masks per-request random tokens so two fetches
// of the same content compare equal.
func hppNormaliseBody(body string) string {
	for _, re := range hppNoiseRes {
		body = re.ReplaceAllString(body, "SHIKARI-NOISE")
	}
	return body
}

// hppEchoForms returns the literal strings a server echo of the
// probe can take: the full query strings (plain, & as \u0026, &
// as %26), the JSON searchParams forms, and the bare param=value
// forms. Each is also returned with quotes escaped once and twice,
// because RSC flight data nests JSON inside JSON (plan/43 A4
// follow-up). (Copied from the BC20 hunter.)
func hppEchoForms(param, v1, v2 string) []string {
	queries := []string{
		"?" + param + "=" + v1,
		"?" + param + "=" + v2,
		"?" + param + "=" + v1 + "&" + param + "=" + v2,
		"?" + param + "=" + v2 + "&" + param + "=" + v1,
		"?" + param + "=" + v1 + `\u0026` + param + "=" + v2,
		"?" + param + "=" + v2 + `\u0026` + param + "=" + v1,
		"?" + param + "=" + v1 + "%26" + param + "=" + v2,
		"?" + param + "=" + v2 + "%26" + param + "=" + v1,
	}
	jsons := []string{
		`"` + param + `":"` + v1 + `"`,
		`"` + param + `":"` + v2 + `"`,
		`"` + param + `":["` + v1 + `","` + v2 + `"]`,
		`"` + param + `":["` + v2 + `","` + v1 + `"]`,
		param + "=" + v1,
		param + "=" + v2,
	}
	plain := append(queries, jsons...)
	var out []string
	for _, f := range plain {
		// Escaping levels 0-3: the __PAGE__ echo in RSC flight
		// data is escaped three levels deep.
		cur := f
		out = append(out, cur)
		for level := 1; level <= 3; level++ {
			cur = strings.ReplaceAll(cur, `"`, `\"`)
			out = append(out, cur)
		}
	}
	// Longest first so a short form never masks half of a long one.
	sort.Slice(out, func(i, j int) bool { return len(out[i]) > len(out[j]) })
	return out
}

// hppMaskEchoes replaces every echo of the probe query with a
// placeholder, so the comparison sees the page's own content,
// not the query it was asked to reflect.
func hppMaskEchoes(body, param, v1, v2 string) string {
	for _, f := range hppEchoForms(param, v1, v2) {
		body = strings.ReplaceAll(body, f, "SHIKARI-ECHO")
	}
	return body
}

// DetectHPPMasked reports whether a duplicated-param response
// differs from both single-value baselines, after per-request
// noise is normalised out and the probe echo is masked. A pure
// reflector (dup echoes the query) and a noisy page (per-request
// tokens) both compare equal after masking, so they are not
// candidates — unlike the raw DetectHPP byte comparison.
func DetectHPPMasked(dupBody, base1Body, base2Body, param, v1, v2 string) bool {
	dup := hppMaskEchoes(hppNormaliseBody(dupBody), param, v1, v2)
	return dup != hppMaskEchoes(hppNormaliseBody(base1Body), param, v1, v2) &&
		dup != hppMaskEchoes(hppNormaliseBody(base2Body), param, v1, v2)
}

// HPPValueUse classifies how the duplicated values appear in the
// (unmasked) response, once a masked difference is proven:
// "join" (both values present — the app used both), "first" /
// "last" (only one value visible), "unclear" (neither — the
// behaviour differs but the values are not in the response).
func HPPValueUse(dupBody, v1, v2 string) string {
	has1 := strings.Contains(dupBody, v1)
	has2 := strings.Contains(dupBody, v2)
	switch {
	case has1 && has2:
		return "join"
	case has1:
		return "first"
	case has2:
		return "last"
	default:
		return "unclear"
	}
}
