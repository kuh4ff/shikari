package race

// limits.go — hard bounds for the R5 race engine (DESIGN.md
// §7.3). The bounds live in CODE, not in flags: a larger burst
// needs a design change, not a flag value. Exceeding a bound is
// a code error returned before any request is sent.
//
// Bounds (DESIGN §7.3, §7.5):
//   - identical-copies burst: 5–20 per round (default 10,
//     hard cap 20 — never 50, never 10,000)
//   - different-requests (TOCTOU) list: 2–20 requests per
//     round (see the deviation note on MinDifferentRequests)
//   - rounds: 1–5 (default 3, hard cap 5)
//   - total requests per operation per run: <= 100
//
// The D5 race boundary (DESIGN §13) is the DESIGN default
// until the user answers: burst 5–10, test accounts only,
// never production money flows without his explicit say.
// Payment operations need the request ID on an explicit
// allow-list file (--allow-list); see IsPaymentPath.

import (
	"fmt"
	"strings"
)

// DefaultBurstSize is the default identical-copies burst
// (DESIGN §7.3).
const DefaultBurstSize = 10

// MinBurstSize is the minimum identical-copies burst. A burst
// smaller than 5 is not a race test — it is sequential sending
// with extra steps.
const MinBurstSize = 5

// MaxBurstSize is the hard cap on the identical-copies burst
// (DESIGN §7.3). Never 50, never 10,000.
const MaxBurstSize = 20

// DefaultRounds is the default number of burst rounds
// (DESIGN §7.3).
const DefaultRounds = 3

// MinRounds is the minimum number of rounds.
const MinRounds = 1

// MaxRounds is the hard cap on rounds (DESIGN §7.3).
const MaxRounds = 5

// MaxRequestsPerOperation is the hard cap on total requests
// per operation per run (burst x rounds, DESIGN §7.3):
// 20 x 5 = 100. This is NOT a load test.
const MaxRequestsPerOperation = 100

// MinDifferentRequests is the minimum length of a
// different-requests (TOCTOU) list. DEVIATION from a flat
// reading of DESIGN §7.3 (burst 5–20): a TOCTOU pair is 2
// requests by nature (register-then-confirm, create-then-
// redeem) — enforcing a minimum of 5 would forbid the very
// shape the mode exists for. The 5–20 bound is a
// limit-overrun concept (identical copies); the TOCTOU list
// is bounded 2–20 instead, and the <= 100 total cap still
// applies (list length x rounds). Recorded in REPORT.md.
const MinDifferentRequests = 2

// MaxDifferentRequests is the hard cap on the length of a
// different-requests (TOCTOU) list.
const MaxDifferentRequests = 20

// paymentHints is the fixed, documented list of path
// substrings that mark an operation as a money-movement
// operation (DESIGN §7.5). Such operations need the request
// ID on the explicit allow-list file (--allow-list) in
// addition to --approve race; without it the operation is
// refused with zero sends. The list is a heuristic on the
// path only — an operator whose money flow does not match
// it is responsible for saying so; a non-matching operation
// is NOT silently treated as safe, it is simply not gated
// by this list (the --approve race gate still applies).
var paymentHints = []string{
	"payment", "checkout", "transfer", "wallet",
	"payout", "refund", "purchase", "billing", "pay",
}

// IsPaymentPath reports whether a URL path looks like a
// money-movement operation (case-insensitive substring
// match against paymentHints).
func IsPaymentPath(path string) bool {
	lower := strings.ToLower(path)
	for _, h := range paymentHints {
		if strings.Contains(lower, h) {
			return true
		}
	}
	return false
}

// ValidateIdentical checks an identical-copies burst
// configuration (burst copies per round, rounds). It
// returns an error before any request is sent.
func ValidateIdentical(burst, rounds int) error {
	if burst < MinBurstSize || burst > MaxBurstSize {
		return fmt.Errorf("race: --burst %d out of bounds (identical-copies burst must be %d-%d)", burst, MinBurstSize, MaxBurstSize)
	}
	if rounds < MinRounds || rounds > MaxRounds {
		return fmt.Errorf("race: --rounds %d out of bounds (rounds must be %d-%d)", rounds, MinRounds, MaxRounds)
	}
	if burst*rounds > MaxRequestsPerOperation {
		return fmt.Errorf("race: burst %d x rounds %d = %d requests exceeds the %d-per-operation cap", burst, rounds, burst*rounds, MaxRequestsPerOperation)
	}
	return nil
}

// ValidateDifferent checks a different-requests (TOCTOU)
// configuration (list length per round, rounds).
func ValidateDifferent(n, rounds int) error {
	if n < MinDifferentRequests || n > MaxDifferentRequests {
		return fmt.Errorf("race: --requests list of %d out of bounds (different-requests list must be %d-%d)", n, MinDifferentRequests, MaxDifferentRequests)
	}
	if rounds < MinRounds || rounds > MaxRounds {
		return fmt.Errorf("race: --rounds %d out of bounds (rounds must be %d-%d)", rounds, MinRounds, MaxRounds)
	}
	if n*rounds > MaxRequestsPerOperation {
		return fmt.Errorf("race: %d requests x rounds %d = %d requests exceeds the %d-per-operation cap", n, rounds, n*rounds, MaxRequestsPerOperation)
	}
	return nil
}
