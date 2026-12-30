package pack

// Adaptive ladder wire, teesra hissa (NEXT135, design 3,
// 29 Dec 2026): openredirect/ssrf runner bhi signal-ranked
// queue par. NEXT132/133 ke baad ye do deep runner fixed
// kram par bache the:
//
//   - open-redirect-deep: 12 magic value pool family shape
//     se (scheme-relative / triple-slash / backslash /
//     absolute-scheme / scheme-no-slashes / encoded-path).
//     Signal pehle hop ke Location shape se: app ne
//     double-slash ko single bana diya (slash-stripped) to
//     backslash/triple
//     upar; relative prepend mila to absolute-scheme upar;
//     scheme value reject hua to scheme-relative upar.
//   - ssrf-deep: 8 marker variant (raw/urlenc/double/
//     trailing-path). Signal response se: url-validation
//     (400 invalid-url) par encoding variant upar, raw
//     neeche; echo-only (marker wapas dikha, fetch sabit
//     nahi) par encoding variant upar.
//
// Seema wahi: pool wahi, volume wahi (rung cap = purana
// pool size 12/8), challenge/rate-limit/ip-reputation par
// rukna, off-scope host kabhi request nahi (redirect chain
// wahi rukti hai), internal/metadata probing kabhi nahi
// (marker external hi), har rung wajah ke saath journal.

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"

	"shikari/core"
	"shikari/core/waf"
)

// openRedirectLadderCandidates 12 magic value ko family/
// encoding metadata ke saath ladder candidate banata hai.
func openRedirectLadderCandidates(values []string) []LadderCandidate {
	var out []LadderCandidate
	for _, v := range values {
		cand := LadderCandidate{Text: v, Encoding: "plain"}
		lv := strings.ToLower(v)
		switch {
		case strings.HasPrefix(v, "///"):
			cand.Family = "triple-slash"
		case strings.HasPrefix(v, "/\\/") || strings.HasPrefix(v, "/\\"):
			cand.Family = "backslash"
		case strings.HasPrefix(v, "//"):
			cand.Family = "scheme-relative"
		case strings.HasPrefix(lv, "https://"):
			cand.Family = "absolute-https"
		case strings.HasPrefix(lv, "http://"):
			cand.Family = "absolute-http"
		case strings.HasPrefix(lv, "https:") || strings.HasPrefix(lv, "http:"):
			cand.Family = "scheme-no-slashes"
		default:
			cand.Family = "redirect-shape"
		}
		if strings.Contains(v, "%2f") || strings.Contains(v, "%2F") {
			cand.Encoding = "url"
			if cand.Family == "scheme-relative" || cand.Family == "absolute-https" {
				cand.Family += "-encoded-path"
			}
		}
		out = append(out, cand)
	}
	return out
}

// redirectLadderSignal ek probe ke pehle hop se signal:
// Location shape hi filter naksha hai. finalHost off-scope
// matlab candidate, signal candidate-family confirm karega
// (Feedback se), filter yahan nahi banta.
func redirectLadderSignal(sentValue, firstLocation string, firstStatus int, finalHost string) LadderSignal {
	sig := LadderSignal{Reflection: "none"}
	loc := strings.TrimSpace(firstLocation)
	sent := strings.TrimSpace(sentValue)
	switch {
	case finalHost != "":
		sig.Reflection = "verbatim" // chain off-scope gayi, shape chala
	case loc == "":
		// Redirect hi nahi: value reject/ignore hua. Absolute
		// scheme bheja tha to scheme-relative chaal bachi hai.
		if strings.HasPrefix(strings.ToLower(sent), "http") {
			sig.Filter = "scheme-rejected"
		} else {
			sig.Filter = "no-redirect"
		}
	case strings.HasPrefix(sent, "//") && strings.HasPrefix(loc, "/") &&
		!strings.HasPrefix(loc, "//") && strings.Contains(loc, "example."):
		// App ne // ko / bana kar relative path bana diya.
		sig.Filter = "slash-stripped" // StrippedChars nahi: har variant me / hai, generic demote sabko marega
	case strings.HasPrefix(loc, "/") && !strings.Contains(loc, "example."):
		// Location relative hai aur marker host gayab: app
		// apna path prepend karta hai, absolute scheme chaal.
		sig.Filter = "relative-prepend"
	case strings.Contains(loc, "example."):
		sig.Reflection = "verbatim"
	}
	_ = firstStatus
	return sig
}

// ssrfLadderCandidates 8 marker variant ko ladder candidate
// banata hai. Text me marker value/token kabhi nahi --
// encoding naam + value hash ka tukda hi (journal hash-of-
// hash, token wapas nahi milta).
func ssrfLadderCandidates(markers []ssrfDeepMarker) []LadderCandidate {
	var out []LadderCandidate
	for _, m := range markers {
		sum := sha256.Sum256([]byte(m.value))
		cand := LadderCandidate{
			Text: "ssrf-marker:" + m.enc + ":" + hex.EncodeToString(sum[:])[:12],
		}
		switch m.enc {
		case "urlenc":
			cand.Family, cand.Encoding = "url-encoded", "url"
		case "double-urlenc":
			cand.Family, cand.Encoding = "double-encoded", "double-url"
		case "trailing-path":
			cand.Family, cand.Encoding = "trailing-path", "plain"
		default:
			// example.com pool me enc khaali hai: value shape
			// se family padho (raw / encoded / trailing).
			switch {
			case strings.Contains(m.value, "%252F") || strings.Contains(m.value, "%253A"):
				cand.Family, cand.Encoding = "double-encoded", "double-url"
			case strings.Contains(m.value, "%2F") || strings.Contains(m.value, "%3A"):
				cand.Family, cand.Encoding = "url-encoded", "url"
			case strings.HasSuffix(m.value, "/x") || strings.HasSuffix(m.value, "/p"):
				cand.Family, cand.Encoding = "trailing-path", "plain"
			default:
				cand.Family, cand.Encoding = "raw", "plain"
			}
		}
		out = append(out, cand)
	}
	return out
}

// ssrfLadderSignal ek marker probe response se signal:
// WAF class, url-validation rejection, echo-only (marker
// wapas, fetch sabit nahi -- open-redirect/echo trap waisa
// hi band), redirect shape. Fetch candidate runner khud
// tay karta hai; signal sirf agla variant chunta hai.
func ssrfLadderSignal(base, res *core.Result, marker ssrfDeepMarker) LadderSignal {
	sig := LadderSignal{WAFSignal: string(waf.Detect(res)), Reflection: "none"}
	if res == nil {
		return sig
	}
	body := strings.ToLower(res.Body)
	switch {
	case res.Status >= 300 && res.Status < 400:
		// Redirect marker ki taraf = open-redirect shape,
		// SSRF evidence nahi (runner ka trap waisa hi).
		sig.Filter = "redirect-not-fetch"
	case (res.Status == 400 || res.Status == 403 || res.Status == 422) &&
		(strings.Contains(body, "invalid url") || strings.Contains(body, "invalid-url") ||
			strings.Contains(body, "url not allowed") || strings.Contains(body, "blocked url") ||
			strings.Contains(body, "ssrf")):
		sig.Filter = "url-validation"
	case marker.value != "" && strings.Contains(res.Body, marker.value):
		sig.Filter = "echo-only"
		sig.Reflection = "verbatim"
	case base != nil && res.Status != base.Status:
		sig.Filter = "status-diff"
	}
	return sig
}
