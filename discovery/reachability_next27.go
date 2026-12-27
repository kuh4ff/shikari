package discovery

import (
	"fmt"
	"strings"

	"shikari/core"
)

// ReachabilityVerdict is the NEXT27 fail-fast preflight result.
// Root gap it closes: a target that does not resolve/answer from
// this machine (DNS fail, proxy block, closed port) used to flow
// through ResolveCrawlBases unchanged ("resolution narrows, never
// empties") and the full discover+hunt pipeline burned hundreds
// of exchanges that all failed identically — the 142-exchange,
// 0-answered human run — before reporting what one probe knew at
// the start. The verdict is bounded (at most 2 attempts per base,
// scheme flip included), named by failure class, and says NOT
// PROBED so a dead run can never read as a clean scan.
type ReachabilityVerdict struct {
	Reachable bool
	Base      string // base that answered, when reachable
	Status    int    // HTTP status of the answering base
	Class     string // dns | refused | timeout | tls | proxy | transport
	Detail    string // redacted transport error of the last attempt
	Attempts  int
	// Tried names every base actually probed, in order, so the
	// scheme order is visible in output (NEXT32-human).
	Tried []string
	// Pinned is true when an explicit-scheme base was probed
	// without the scheme flip.
	Pinned bool
}

// Line renders the one-line verdict for logs and errors. The
// NOT PROBED wording is unchanged; the attempted bases (scheme
// order) are named after it.
func (v ReachabilityVerdict) Line() string {
	if v.Reachable {
		return fmt.Sprintf("reachability: %s answered HTTP %d (%d attempt(s))", v.Base, v.Status, v.Attempts)
	}
	line := fmt.Sprintf("reachability: target NOT PROBED - no base answered (%s: %s) after %d attempt(s); "+
		"fix DNS/proxy/target or pass --allow-unreachable for passive-only research", v.Class, v.Detail, v.Attempts)
	if len(v.Tried) > 0 {
		line += "; attempted " + strings.Join(v.Tried, " then ")
		if v.Pinned {
			line += " (explicit scheme preserved, no scheme flip)"
		} else {
			line += " (bare-host default scheme order)"
		}
	}
	return line
}

// classifyReachErr buckets a transport error by its stable
// substring shape. Unknown stays "transport" — never guessed.
func classifyReachErr(err error) string {
	s := strings.ToLower(err.Error())
	switch {
	case strings.Contains(s, "no such host") || strings.Contains(s, "dns") ||
		strings.Contains(s, "name resolution") || strings.Contains(s, "server misbehaving"):
		return "dns"
	case strings.Contains(s, "connection refused"):
		return "refused"
	case strings.Contains(s, "timeout") || strings.Contains(s, "deadline exceeded"):
		return "timeout"
	case strings.Contains(s, "tls") || strings.Contains(s, "certificate"):
		return "tls"
	case strings.Contains(s, "proxy"):
		return "proxy"
	default:
		return "transport"
	}
}

// ProbeReachability GETs each base once (plus the scheme flip on
// failure, same rule as ResolveCrawlBases). Any HTTP response —
// 403 challenge included — proves the target serves. It stops at
// the first answering base.
func ProbeReachability(c *core.Client, bases []string) ReachabilityVerdict {
	return ProbeReachabilityPinned(c, bases, nil)
}

// ProbeReachabilityPinned is ProbeReachability with explicit-
// scheme bases pinned (NEXT32-human, HUMAN16228-C section 6):
// a base the user typed with a scheme (seed_origin / --target
// URL / --base-url) is probed on THAT scheme only — the flip
// used to send the second attempt to https://127.0.0.1:9 for a
// seed_origin of http://127.0.0.1:9. Bare-host bases keep the
// existing default order (given scheme, then flip), named in
// the verdict line either way.
func ProbeReachabilityPinned(c *core.Client, bases, pinned []string) ReachabilityVerdict {
	v := ReachabilityVerdict{Class: "transport", Detail: "no bases to probe"}
	if c == nil {
		v.Detail = "no client"
		return v
	}
	pin := map[string]bool{}
	for _, p := range pinned {
		if p = strings.TrimSuffix(strings.TrimSpace(p), "/"); p != "" {
			pin[strings.ToLower(p)] = true
		}
	}
	for _, b := range bases {
		cands := []string{b}
		if pin[strings.ToLower(strings.TrimSuffix(b, "/"))] {
			v.Pinned = true
		} else if flipped, ok := flipScheme(b); ok {
			cands = append(cands, flipped)
		}
		for _, cand := range cands {
			v.Attempts++
			v.Tried = append(v.Tried, strings.TrimSuffix(cand, "/"))
			res, err := c.Get(strings.TrimSuffix(cand, "/") + "/")
			if err == nil && res != nil {
				v.Reachable = true
				v.Base = cand
				v.Status = res.Status
				v.Class = ""
				v.Detail = ""
				return v
			}
			if err != nil {
				v.Class = classifyReachErr(err)
				v.Detail = core.Redact(err.Error())
			}
		}
	}
	return v
}
