// Package jwtheader implements PSW12: JWT header parameter
// injection surface (jwk/jku/x5u/x5c/kid). Identify only: headers
// found in JS chunks are decoded and the key-source surface is
// noted. No token is forged, signed, replayed, or brute-forced,
// and header values are never stored verbatim (URLs are
// query-stripped, kid is masked).
package jwtheader

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"regexp"
	"strings"

	"shikari/core"
	"shikari/discovery"
	"shikari/modules/bugclasses/spec"
)

type Hunter struct{}

func (Hunter) Meta() spec.Entry {
	return spec.Entry{ID: "PSW12", Slug: "jwt-header-injection", Name: "JWT Header Parameter Injection Surface",
		CWE: "CWE-347", Ceiling: "Medium", Mode: "identify",
		Summary: "JWT header carries jku/x5u URL or path-like kid; identification only — no token is forged or replayed."}
}

var jwtRe = regexp.MustCompile(`eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*`)

func decodeHeader(token string) map[string]interface{} {
	parts := strings.SplitN(token, ".", 2)
	if len(parts) < 1 {
		return nil
	}
	raw := parts[0]
	if m := len(raw) % 4; m != 0 {
		raw += strings.Repeat("=", 4-m)
	}
	b, err := base64.URLEncoding.DecodeString(raw)
	if err != nil {
		return nil
	}
	var h map[string]interface{}
	if json.Unmarshal(b, &h) != nil {
		return nil
	}
	return h
}

// pathLikeKid: traversal / absolute path / URL / backslash. A plain
// kid containing "/" as a namespace separator (key/2024-01) or ".."
// inside a version string is not key-file selection.
func pathLikeKid(v string) bool {
	l := strings.ToLower(v)
	return strings.Contains(v, "../") || strings.Contains(v, `..\`) ||
		strings.HasPrefix(v, "/") || strings.HasPrefix(v, `\`) ||
		strings.Contains(l, "://") || strings.Contains(v, "\x00")
}

// detectJWTHeader returns a reason when the header carries an
// injectable key-source parameter, else "". Batch15: embedded
// jwk/x5c (the classic header injection) were missed entirely; a
// header without alg is not a JWT header (random eyJ JSON in a JS
// config fired); jku/x5u values were stored verbatim incl. query.
func detectJWTHeader(token string) string {
	h := decodeHeader(token)
	if h == nil {
		return ""
	}
	if alg, ok := h["alg"].(string); !ok || alg == "" {
		return ""
	}
	if _, ok := h["jwk"]; ok {
		return "jwk=embedded-key(value withheld)"
	}
	if _, ok := h["x5c"]; ok {
		return "x5c=embedded-cert(value withheld)"
	}
	if v, ok := h["jku"].(string); ok && v != "" {
		return "jku=" + spec.StripQueryFrag(v)
	}
	if v, ok := h["x5u"].(string); ok && v != "" {
		return "x5u=" + spec.StripQueryFrag(v)
	}
	if v, ok := h["kid"].(string); ok && pathLikeKid(v) {
		return "kid=" + spec.MaskSecret(v)
	}
	return ""
}

func (Hunter) Run(c *core.Client, inv discovery.Inventory, scope *core.Scope) ([]core.Candidate, []string) {
	var out []core.Candidate
	chunks, skips := spec.JSChunksRanked(c, inv, scope, 256) // laneN6: was 8/182 coverage hole; shared cache keeps fetch cost bounded
	n, total := 0, 0
	seen := map[string]bool{}
	for _, url := range spec.SortedChunkURLs(chunks) {
		for _, tok := range jwtRe.FindAllString(chunks[url], -1) {
			why := detectJWTHeader(tok)
			if why == "" || seen[why] {
				continue
			}
			seen[why] = true
			total++
			if n >= 10 {
				continue
			}
			n++
			u := spec.StripQueryFrag(url)
			out = append(out, spec.Cand(spec.IDFor("PSW12", n), "psw_jwt-header-injection",
				"JWT header carries injectable key source: "+why, u,
				"Info", "Low", "A02:2021-Cryptographic Failures", "CWE-347",
				"static: JWT found in JS chunk with header "+why+"; the key source may be attacker-influenceable (a same-origin JWKS URL can be legitimate); identification only — no token forged, signed, or replayed; manual own-token check is the follow-up"))
		}
	}
	if total > n {
		skips = append(skips, spec.CapNote("psw12", total, n))
	}
	if len(out) == 0 {
		skips = append(skips, fmt.Sprintf("psw12: no JWT with jwk/x5c/jku/x5u/path-like kid in %d scanned JS chunk(s)", len(chunks)))
	}
	return out, skips
}

func (Hunter) Reconfirm(c *core.Client, cd core.Candidate) (bool, string) {
	return false, "identification only — no re-probe"
}
