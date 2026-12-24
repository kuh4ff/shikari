package authz

// semantic.go — ONE semantic diff (improvement 3).
//
// Swap engine, DeepReplay (a01) and Replay all judge through
// SemanticVerdict now: normalised similarity + marker oracle
// + guest control. Exact-body equality is gone (volatile
// bodies were false negatives), status alone never leaks,
// identical-empty is UNCERTAIN (not enforced, not leak), and
// a UUID/gated object with no known-object control and no
// marker can never rise above uncertain.

import "strings"

// SemanticInput is one cross-account comparison.
type SemanticInput struct {
	BaselineStatus int
	BaselineBody   string
	CrossStatus    int
	CrossBody      string
	GuestStatus    int // 0 = guest control not run
	GuestBody      string
	Markers        []string // owner seeded markers / object id
	SeededMarkers  []string // subset planted by the owner
	// ObjectKnown: the object id is a harvested own-object
	// (owner-labelled). False for gated/UUID routes where
	// ownership of the addressed object is unconfirmed.
	ObjectKnown bool
}

// SemanticResult verdict: leak | enforced | uncertain.
type SemanticResult struct {
	Verdict    string
	Similarity float64
	MarkerHit  bool
	SeededHit  bool
	// Public: guest control got the same body/marker -
	// public/generic endpoint, not a cross-account leak.
	Public bool
	Reason string
}

func SemanticVerdict(in SemanticInput) SemanticResult {
	sim := Similarity(in.BaselineBody, in.CrossBody)
	res := SemanticResult{Similarity: sim}
	for _, mk := range in.SeededMarkers {
		if mk != "" && strings.Contains(in.CrossBody, mk) {
			res.MarkerHit, res.SeededHit = true, true
		}
	}
	if !res.MarkerHit {
		for _, mk := range in.Markers {
			if mk != "" && strings.Contains(in.CrossBody, mk) {
				res.MarkerHit = true
				break
			}
		}
	}
	guestSame := in.GuestStatus == in.BaselineStatus && in.GuestStatus != 0 &&
		!IsEmptyBody(in.GuestBody) && Similarity(in.BaselineBody, in.GuestBody) >= SimilarityThreshold
	guestMarker := false
	for _, mk := range append(append([]string{}, in.Markers...), in.SeededMarkers...) {
		if mk != "" && strings.Contains(in.GuestBody, mk) {
			guestMarker = true
		}
	}
	switch {
	case in.CrossStatus == 401 || in.CrossStatus == 403 || in.CrossStatus == 404:
		res.Verdict, res.Reason = "enforced", "cross arm refused"
		return res
	case IsEmptyBody(in.BaselineBody) && IsEmptyBody(in.CrossBody):
		res.Verdict, res.Reason = "uncertain", "identical empty bodies prove nothing (UNCERTAIN, never leak/enforced)"
		return res
	case IsEmptyBody(in.CrossBody):
		res.Verdict, res.Reason = "enforced", "cross arm got an empty body where owner got data"
		return res
	case guestSame || guestMarker:
		res.Verdict, res.Public, res.Reason = "uncertain", true, "guest control receives the same body/marker - public/generic, not a cross-account leak"
		return res
	case res.SeededHit && in.CrossStatus == in.BaselineStatus:
		res.Verdict, res.Reason = "leak", "owner seeded marker present under cross session (signal-1)"
		return res
	case in.CrossStatus != in.BaselineStatus:
		res.Verdict, res.Reason = "enforced", "cross status differs from owner baseline"
		return res
	case sim >= SimilarityThreshold && (res.MarkerHit || in.ObjectKnown):
		res.Verdict, res.Reason = "leak", "normalised body matches owner baseline under cross session"
		return res
	case sim >= SimilarityThreshold:
		res.Verdict, res.Reason = "uncertain", "bodies match but object ownership is unconfirmed (no owner-labelled object, no marker) - UNCERTAIN, never LEAK"
		return res
	default:
		res.Verdict, res.Reason = "uncertain", "same status, body differs - status alone never proves a leak"
		return res
	}
}
