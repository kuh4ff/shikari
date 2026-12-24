// CheckOTPAnomalies implements the candidate half of H03 OTPwn
// (census-deep, 2026-11-27). ExtractOTPFlow models the OTP states
// from a user-provided HAR trace; this function turns the modelled
// states into candidates. It sends NO request and never guesses an
// OTP code - HAR modelling only, exactly like H05 CheckTrace.
//
// Two deterministic rules, both straight from the H03 brain
// ("verified without sent, no lockout after failures"):
//
//   - Rule 1, verified-without-sent (GLOBAL, sent is CONSUMED by
//     a verify): a "verified" state with no unconsumed earlier
//     "sent" state anywhere in the trace, once per endpoint.
//     Batch14: one send used to legitimise every later verify in
//     the trace, and each extra verify minted another candidate.
//   - Rule 2, no-lockout (per-endpoint): a run of
//     otpLockoutFailures (5) "failed" states with no "locked" or
//     "verified" breaking the run. Batch14: only the TRAILING run
//     counted, so 6 failures followed by a resend ("sent") read
//     clean; sent/requested no longer break the run.
//
// Confidence is Low: a HAR trace is a heuristic model (the trace
// may start mid-flow), so proof tells the human to confirm on
// their own flow. Remaining-B CWE split: verified-without-sent is
// CWE-287 (improper authentication), no-lockout is CWE-307
// (improper restriction of excessive authentication attempts);
// CWE-384 (session fixation) was wrong for both. A verified state
// after a locked state with no new send is its own anomaly.
package burp

import (
	"fmt"

	"shikari/core"
)

// otpLockoutFailures is the Rule-2 floor.
const otpLockoutFailures = 5

// CheckOTPAnomalies returns one candidate per OTP state-machine
// anomaly in the modelled states. It never sends a request.
func CheckOTPAnomalies(states []OTPState) []core.Candidate {
	var out []core.Candidate
	n := 0
	// Rule 1 (global, in trace order, sent consumed by verify).
	sent := false
	lockedSinceSend := false
	rule1Seen := map[string]bool{}
	for _, st := range states {
		switch st.State {
		case "sent":
			sent = true
			lockedSinceSend = false
		case "locked":
			lockedSinceSend = true
		case "verified":
			if lockedSinceSend && !rule1Seen["locked|"+st.Endpoint] {
				rule1Seen["locked|"+st.Endpoint] = true
				n++
				out = append(out, core.Candidate{
					ID:         fmt.Sprintf("EV-H03-%03d", n),
					Module:     "burp-otp",
					Title:      "OTP verified after lockout with no new code sent (candidate)",
					URL:        st.Endpoint,
					Severity:   "Medium",
					Confidence: "Low",
					OWASP:      "OWASP:2025 A07",
					CWE:        "CWE-307",
					Proof:      fmt.Sprintf("HAR trace shows %s locked, then verified (HTTP %d) with no intervening sent state. Confirm manually on the user's own OTP flow - never automated, never a guessed code.", st.Endpoint, st.Status),
				})
			}
			if !sent && !rule1Seen[st.Endpoint] {
				rule1Seen[st.Endpoint] = true
				n++
				out = append(out, core.Candidate{
					ID:         fmt.Sprintf("EV-H03-%03d", n),
					Module:     "burp-otp",
					Title:      "OTP verified without a code being sent (candidate)",
					URL:        st.Endpoint,
					Severity:   "Medium",
					Confidence: "Low",
					OWASP:      "OWASP:2025 A07",
					CWE:        "CWE-287",
					Proof:      fmt.Sprintf("HAR trace shows %s reaching state verified (HTTP %d) with no earlier unconsumed sent state anywhere in the trace (the trace may start mid-flow). Confirm manually on the user's own OTP flow - never automated, never a guessed code.", st.Endpoint, st.Status),
				})
			}
			sent = false
			lockedSinceSend = false
		}
	}
	// Rule 2 (per-endpoint failure run; locked/verified break it,
	// sent/requested do not).
	byEndpoint := map[string][]OTPState{}
	var order []string
	for _, st := range states {
		if _, ok := byEndpoint[st.Endpoint]; !ok {
			order = append(order, st.Endpoint)
		}
		byEndpoint[st.Endpoint] = append(byEndpoint[st.Endpoint], st)
	}
	for _, ep := range order {
		// Trailing failure run: a locked/verified state after the
		// failures means protection (or success) did arrive, so
		// only a run still open at trace end is anomalous.
		run := 0
		for _, st := range byEndpoint[ep] {
			switch st.State {
			case "failed":
				run++
			case "locked", "verified":
				run = 0
			}
		}
		maxRun := run
		if maxRun >= otpLockoutFailures {
			n++
			out = append(out, core.Candidate{
				ID:         fmt.Sprintf("EV-H03-%03d", n),
				Module:     "burp-otp",
				Title:      fmt.Sprintf("OTP shows %d consecutive failures with no lockout (candidate)", maxRun),
				URL:        ep,
				Severity:   "Low",
				Confidence: "Low",
				OWASP:      "OWASP:2025 A07",
				CWE:        "CWE-307",
				Proof:      fmt.Sprintf("HAR trace shows %d consecutive failed OTP verifications for %s and no locked state breaking the run. A lockout is expected after a small number of failures; confirm manually on the user's own OTP flow - never automated, never a guessed code.", maxRun, ep),
			})
		}
	}
	return out
}
