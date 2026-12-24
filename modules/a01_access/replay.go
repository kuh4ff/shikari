package a01_access

import (
	"fmt"
	"net/url"
	"regexp"
	"strconv"
	"strings"

	"shikari/core"
	"shikari/core/authz"
	"shikari/discovery"
)

var idParamRe = regexp.MustCompile(`(?i)^(id|userid|user_id|journeyid|journey_id|orderid|order_id|dealid|deal_id|accountid)$`)
var numSegmentRe = regexp.MustCompile(`/\d+(/|$)`)

// idEndpoints returns inventory endpoints that carry an object id,
// either as a query param or as a numeric path segment.
func idEndpoints(inv discovery.Inventory) []discovery.Endpoint {
	var out []discovery.Endpoint
	for _, ep := range inv.Endpoints {
		hit := false
		for _, p := range ep.Params {
			if idParamRe.MatchString(p) {
				hit = true
			}
		}
		if numSegmentRe.MatchString(ep.Path) {
			hit = true
		}
		if hit {
			out = append(out, ep)
		}
	}
	return out
}

// bumpID returns the URL with its id value incremented by one
// (query param first, else first numeric path segment). Empty string
// when no id can be bumped.
// segmentTail returns the path remainder after a matched numeric
// segment: the trailing "/" plus whatever follows it ("/edit"),
// or "" when the id is the path's last segment. The old code used
// u.Path[loc[1]-1:] unconditionally, which is right only when the
// match ends in a slash — for a trailing id ("/api/deal/123")
// loc[1]-1 is the id's last digit, so bumpID produced
// "/api/deal/1243": that control hit a 404 and "passed" by
// accident (plan/56 §7). The
// twin gate never caught it because a 404 control is
// indistinguishable from a passing one in the detector.
func segmentTail(path string, loc []int) string {
	if loc[1] > loc[0] && path[loc[1]-1] == '/' {
		return path[loc[1]-1:]
	}
	return ""
}

func bumpID(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	q := u.Query()
	for key, vals := range q {
		if idParamRe.MatchString(key) && len(vals) > 0 {
			if n, err := strconv.Atoi(vals[0]); err == nil {
				q.Set(key, strconv.Itoa(n+1))
				u.RawQuery = q.Encode()
				return u.String()
			}
		}
	}
	if loc := numSegmentRe.FindStringIndex(u.Path); loc != nil {
		seg := u.Path[loc[0]:loc[1]]
		num := strings.Trim(seg, "/")
		if n, err := strconv.Atoi(num); err == nil {
			u.Path = u.Path[:loc[0]] + "/" + strconv.Itoa(n+1) + segmentTail(u.Path, loc)
			return u.String()
		}
	}
	return ""
}

// Replay runs H01 cross-account replay. It needs two sessions (A and B).
// For each id endpoint it probes:
//  1. baseline: URL with session A.
//  2. same URL with session B — B must NOT see A's object.
//  3. (removed phase374: bumped-id read a neighbour object.)
//
// A candidate is raised only when (2) returns 200 with a body equal to
// A's baseline AND the guest control does not return the same body.
// No guessed-id control is sent: 999999999 was deleted (P0-1 class —
// only harvested/own ids are ever requested).
// Confidence is Low; L8 + Burp confirm is still required.
// bindSessionsForClient binds legacy unbound sessions to this
// client's scope target for this run only. The caller selected
// these sessions for this hunt (production: exact-target
// ForTarget + live-check); the scope client is the explicit
// target context, so domainless/Bearer material may ride to
// that target and nowhere else (core.Session target gate).
// Sessions bound to another target are left bound and send
// nothing here.
func bindSessionsForClient(c *core.Client, sessions []core.Session) []core.Session {
	if c == nil || c.Scope == nil || c.Scope.Target == "" {
		return sessions
	}
	out := make([]core.Session, len(sessions))
	for i, sess := range sessions {
		if sess.Target == "" {
			sess.Target = c.Scope.Target
		}
		out[i] = sess
	}
	return out
}

func bindSessionForClient(c *core.Client, sess core.Session) core.Session {
	return bindSessionsForClient(c, []core.Session{sess})[0]
}

func Replay(c *core.Client, inv discovery.Inventory, sessions []core.Session) []core.Candidate {
	sessions = bindSessionsForClient(c, sessions)
	if len(sessions) < 2 {
		return nil
	}
	a, b := sessions[0], sessions[1]
	if a.Cookie != "" && a.Cookie == b.Cookie {
		return nil // batch11: identical cookie is one account, not a pair
	}
	if av, bv := a.Headers["Authorization"], b.Headers["Authorization"]; av != "" && av == bv {
		return nil // identical Bearer is one account, not a pair
	}
	if a.IdentityHash != "" && a.IdentityHash == b.IdentityHash {
		return nil // same /me identity: same principal
	}
	var out []core.Candidate
	n := 0
	for _, ep := range idEndpoints(inv) {
		pairID := pairIDFor(ep.URL, a.Role, b.Role)
		base, err := getAs(c, ep.URL, a, pairID, "baseline-a")
		if err != nil || base.Status != 200 || core.IsBlocked(base) {
			continue
		}
		other, err := getAs(c, ep.URL, b, pairID, "swapped-b")
		if err != nil || core.IsBlocked(other) {
			continue
		}
		guestStatus, guestBody := 0, ""
		if guest, gerr := getGuest(c, ep.URL, pairID); gerr == nil && !core.IsBlocked(guest) {
			guestStatus, guestBody = guest.Status, guest.Body
		}
		sem := authz.SemanticVerdict(authz.SemanticInput{
			BaselineStatus: base.Status, BaselineBody: base.Body,
			CrossStatus: other.Status, CrossBody: other.Body,
			GuestStatus: guestStatus, GuestBody: guestBody,
			SeededMarkers: a.Markers, ObjectKnown: true,
		})
		if sem.Verdict != "leak" {
			continue
		}
		// phase374 H01 + P0-1: no bumped-id and no guessed-id
		// (999999999) control — only the harvested own-object URL
		// above is ever requested. Generic-200 risk is carried by
		// the guest control + Low confidence + L8 validation.
		n++
		out = append(out, core.Candidate{
			ID:         fmt.Sprintf("EV-A01-R%03d", n),
			Module:     "a01_access",
			Title:      "Cross-account replay: session B receives session A's object (candidate)",
			URL:        ep.URL,
			Severity:   "High",
			Confidence: "Low",
			OWASP:      "OWASP:2025 A01",
			CWE:        "CWE-639",
			Proof: fmt.Sprintf("GET %s with session %s -> 200 (%d bytes); "+
				"same URL with session %s -> 200 with identical body; "+
				"guest control did not return the same body; no guessed/neighbour id was probed. "+
				"Requires L8 validation + Burp Repeater confirm.",
				ep.URL, a.Role, base.BodyLength, b.Role),
		})
	}
	return out
}
