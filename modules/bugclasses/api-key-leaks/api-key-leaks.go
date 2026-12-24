// Package apikeyleaks implements BC01: API key leaks (CWE-798).
// Static scan of JS chunks + page responses. A candidate shows
// pattern + location + spec.MaskSecret sample ONLY — a full key
// is never stored, and a found key is never used or validated
// against its provider (prove position and stop).
package apikeyleaks

import (
	"fmt"
	"regexp"
	"strings"

	"shikari/core"
	"shikari/discovery"
	"shikari/modules/bugclasses/spec"
)

type Hunter struct{}

func (Hunter) Meta() spec.Entry {
	return spec.Entry{ID: "BC01", Slug: "api-key-leaks", Name: "API Key Leaks",
		CWE: "CWE-798", Ceiling: "Medium", Mode: "probe",
		Summary: "JS chunks + responses scanned for high-entropy key patterns; pattern + location only, full key never stored."}
}

type keyPattern struct {
	name  string
	re    *regexp.Regexp
	group int
}

// Named-prefix patterns first: the same secret matched by both a
// named pattern and the generic assignment is ONE hit (Batch15
// dedup by masked sample), credited to the named pattern.
var keyPatterns = []keyPattern{
	{"openai-sk", regexp.MustCompile(`sk-(?:proj-|svcacct-|admin-)?[A-Za-z0-9_-]{32,}`), 0},
	{"stripe-secret", regexp.MustCompile(`(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}`), 0},
	{"aws-access-key", regexp.MustCompile(`(?:AKIA|ASIA)[0-9A-Z]{16}`), 0},
	{"github-pat", regexp.MustCompile(`(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}`), 0},
	{"github-fine-grained-pat", regexp.MustCompile(`github_pat_[A-Za-z0-9_]{20,}`), 0},
	{"slack-token", regexp.MustCompile(`xox[baprs]-[A-Za-z0-9-]{10,}`), 0},
	{"slack-app-token", regexp.MustCompile(`xapp-[A-Za-z0-9-]{10,}`), 0},
	{"google-api-key", regexp.MustCompile(`AIza[0-9A-Za-z_-]{35}`), 0},
	{"sendgrid-key", regexp.MustCompile(`SG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}`), 0},
	{"npm-token", regexp.MustCompile(`npm_[A-Za-z0-9]{20,}`), 0},
	{"private-key-block", regexp.MustCompile(`-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----`), 0},
	{"generic-key-assignment", regexp.MustCompile(`(?i)(?:api[_-]?key|secret|private[_-]?key)\s*[:=]\s*['"]?([A-Za-z0-9_\-+/=]{32,})['"]?`), 1},
}

// maskSecret delegates to the one allowed masking shape
// (first2 + len + short hash). The old first4+last4 revealed 8
// chars of every key in proof text.
func maskSecret(v string) string { return spec.MaskSecret(v) }

func isExampleValue(v string) bool {
	l := strings.ToLower(v)
	if l == "akiaiosfodnn7example" {
		return true
	}
	for _, s := range []string{"example", "your_", "your-", "xxx", "placeholder", "testtest", "changeme", "000000"} {
		if strings.Contains(l, s) {
			return true
		}
	}
	// Low-diversity values (aaaa..., ababab...) are fixtures, not keys.
	distinct := map[rune]bool{}
	for _, r := range v {
		distinct[r] = true
	}
	return len(v) >= 16 && len(distinct) < 3
}

type keyHit struct {
	Pattern string
	Sample  string
	// Class is the privileged-secret classification
	// (privileged | public-test | unknown, classify.go);
	// ClassWhy is value-free. The raw value is never kept.
	Class    string
	ClassWhy string
}

func scanKeys(body string) []keyHit {
	var out []keyHit
	seenSample := map[string]bool{}
	for _, p := range keyPatterns {
		for _, idx := range p.re.FindAllStringSubmatchIndex(body, -1) {
			// next20261222: a match glued to a preceding
			// identifier char is part of a longer word
			// (task-..., disk-...), not a standalone key.
			if idx[0] > 0 {
				prev := body[idx[0]-1]
				if prev == '_' || prev == '-' || prev >= '0' && prev <= '9' || prev >= 'a' && prev <= 'z' || prev >= 'A' && prev <= 'Z' {
					continue
				}
			}
			v := body[idx[2*p.group]:idx[2*p.group+1]]
			if isExampleValue(v) {
				continue
			}
			sample := maskSecret(v)
			if p.name == "private-key-block" {
				sample = "(key block header only)"
			}
			if seenSample[sample] {
				continue
			}
			seenSample[sample] = true
			lo := idx[0] - 160
			if lo < 0 {
				lo = 0
			}
			hi := idx[1] + 80
			if hi > len(body) {
				hi = len(body)
			}
			class, why := classifySecret(p.name, v, body[lo:hi])
			out = append(out, keyHit{Pattern: p.name, Sample: sample, Class: class, ClassWhy: why})
		}
	}
	if strings.Contains(body, "[KEY-REDACTED]") && !seenSample["[redacted by client]"] {
		out = append(out, keyHit{Pattern: "redacted-key-assignment", Sample: "[redacted by client]", Class: "unknown", ClassWhy: "client-redacted assignment - value unavailable to classify"})
	}
	return out
}

func isNamedPrefix(pattern string) bool {
	switch pattern {
	case "generic-key-assignment", "redacted-key-assignment":
		return false
	}
	return true
}

func (Hunter) Run(c *core.Client, inv discovery.Inventory, scope *core.Scope) ([]core.Candidate, []string) {
	var out []core.Candidate
	var skips []string
	n, total := 0, 0
	seenGlobal := map[string]bool{}
	addHits := func(u string, hits []keyHit) {
		u = spec.StripQueryFrag(u)
		for _, h := range hits {
			gk := h.Pattern + "|" + h.Sample
			if seenGlobal[gk] {
				continue // same key in many chunks = one candidate
			}
			seenGlobal[gk] = true
			total++
			if n >= 10 {
				continue
			}
			n++
			sev, conf := "Low", "Low"
			if h.Class == "privileged" {
				sev, conf = "Medium", "Medium"
			}
			note := "pattern: " + h.Pattern + " at " + u + "; sample: " + h.Sample + "; class: " + h.Class + " (" + h.ClassWhy + ") (full key never stored, never used; a browser/public key can be legitimate if provider-restricted — manual restriction check)"
			out = append(out, spec.Cand(spec.IDFor("BC01", n), "bc_api-key-leaks",
				"Possible leaked API key ("+h.Pattern+")", u, sev, conf, "OWASP:2025 A02", "CWE-798", note))
		}
	}
	chunks, sk := spec.JSChunksRanked(c, inv, scope, 256) // laneN6: was 8/182 coverage hole; shared cache keeps fetch cost bounded
	skips = append(skips, sk...)
	for _, u := range spec.SortedChunkURLs(chunks) {
		addHits(u, scanKeys(chunks[u]))
	}
	// Page arm over the whole inventory (old: FirstEndpoints(5),
	// JS rows consumed the budget and real pages starved).
	pages, eligible, _ := spec.PageEndpoints(inv, scope, 8)
	fetched, failed := 0, 0
	for _, ep := range pages {
		res, err := c.Get(spec.StripQueryFrag(ep.URL))
		if err != nil || res == nil {
			failed++
			continue
		}
		fetched++
		addHits(ep.URL, scanKeys(res.Body))
	}
	if total > n {
		skips = append(skips, spec.CapNote("bc01", total, n))
	}
	if len(out) == 0 {
		if len(chunks) == 0 && fetched == 0 && failed > 0 {
			skips = append(skips, fmt.Sprintf("bc01: inconclusive — no chunk scanned and all %d page fetch(es) failed", failed))
		} else {
			skips = append(skips, fmt.Sprintf("bc01: no key patterns in %d JS chunk(s) + %d page(s) scanned (%d eligible pages; client-redacted assignments are reported when seen)", len(chunks), fetched, eligible))
		}
	}
	return out, skips
}

func proofField(proof, label string) string {
	i := strings.Index(proof, label)
	if i < 0 {
		return ""
	}
	rest := proof[i+len(label):]
	if j := strings.Index(rest, ";"); j >= 0 {
		return strings.TrimSpace(rest[:j])
	}
	return strings.TrimSpace(rest)
}

// Reconfirm re-fetches and requires the SAME masked sample, not
// merely any key of the same pattern (Batch15), AND a
// privileged-secret classification with the benign control
// measured (fixwave Lane C B3): a public/test/unknown-class hit
// (publishable key, test key, browser key, analytics ID,
// redacted assignment) stays needs-review, never confirmed.
// The raw value is classified transiently and never stored.
func (Hunter) Reconfirm(c *core.Client, cd core.Candidate) (bool, string) {
	if !secretControlOK() {
		return false, "needs-review: control failed - public/test/example control value classified privileged"
	}
	pat := proofField(cd.Proof, "pattern: ")
	if j := strings.Index(pat, " at "); j >= 0 {
		pat = pat[:j]
	}
	sample := proofField(cd.Proof, "sample: ")
	if j := strings.Index(sample, " ("); j >= 0 {
		sample = sample[:j]
	}
	res, err := c.GetFull(cd.URL)
	if err != nil || res == nil {
		return false, "re-fetch failed: " + cd.URL
	}
	for _, h := range scanKeys(res.Body) {
		if (pat == "" || h.Pattern == pat) && (sample == "" || h.Sample == sample) {
			if h.Class != "privileged" {
				return false, "info-advisory: pattern " + h.Pattern + " sample " + h.Sample + " still present but classified " + h.Class + " (" + h.ClassWhy + ") - not a privileged secret"
			}
			return true, "reproduced: pattern " + h.Pattern + " sample " + h.Sample + " still present at " + cd.URL + ", classified privileged (" + h.ClassWhy + "); control: publishable/test/browser/analytics/example control values classified non-privileged"
		}
	}
	return false, "pattern " + pat + " sample no longer present at " + cd.URL
}
