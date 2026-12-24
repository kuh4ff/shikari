package spec

import (
	"net/url"
	"regexp"
	"sort"
	"strings"
)

// Batch13 shared helpers (P153-P164). JSChunks returns a map, so
// hunters that cap candidates while ranging it minted a different
// subset every run; sorted iteration makes caps deterministic and
// dedup/truncation honest.

func SortedChunkURLs(chunks map[string]string) []string {
	out := make([]string, 0, len(chunks))
	for u := range chunks {
		out = append(out, u)
	}
	sort.Strings(out)
	return out
}

// TruncProof caps a proof fragment and redacts long token-shaped
// runs a JS line may carry (a sink line is evidence, not a secret
// carrier).
var tokenRunRe = regexp.MustCompile(`[A-Za-z0-9_\-]{32,}`)

func TruncProof(s string, n int) string {
	s = tokenRunRe.ReplaceAllString(strings.TrimSpace(s), "[redacted]")
	if len(s) > n {
		return s[:n] + "..."
	}
	return s
}

// FormActionPath returns the path part of a form action (actions may
// be absolute URLs, relative paths, or empty = the page itself).
func FormActionPath(action, pagePath string) string {
	action = strings.TrimSpace(action)
	if action == "" {
		return pagePath
	}
	if u, err := url.Parse(action); err == nil && u.Path != "" {
		return u.Path
	}
	return action
}

// Itoa is a tiny int formatter for skip notes (hunters previously
// each carried a private copy).
func Itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	s := ""
	for n > 0 {
		s = string(rune('0'+n%10)) + s
		n /= 10
	}
	if neg {
		return "-" + s
	}
	return s
}
