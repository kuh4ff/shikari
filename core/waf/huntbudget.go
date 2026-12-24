// Shared per-hunt WAF-bypass budget (Resilience Phase C,
// DESIGN.md §3.5).
//
// The Phase B bug this fixes: every pilot Session had its own
// huntTotal (max 50), so SQLi 50 + XSS 50 = 100/hunt — double
// the approved bound "max 50 per hunt" (Resilience DESIGN
// §3.3). One HuntBudget is created in main.go's payloads block,
// stored on core.RunOptions (WAFBudget, so C4's login-bypass
// can draw from the same counter), and handed to both pilot
// Sessions via SessionConfig.Budget. The per-point bound (3)
// stays per-Session (per tool+point); only the hunt total is
// shared.
//
// Behaviour change, stated honestly (honest-counts rule):
// pilot bypass budget 100/hunt (50+50) -> 50/hunt (shared) —
// a deliberate correction to the approved bound, not a silent
// tightening. Budget exhausted -> remaining points
// "blocked: budget" (the Phase B rule — bypass stops, the
// normal flow continues).
//
// A nil *HuntBudget in SessionConfig means "own counter"
// (library callers keep today's behaviour); the hunt path
// always passes the shared budget.
package waf

import "sync"

// HuntBudget is the shared per-hunt bypass budget: one
// counter for the whole hunt. max <= 0 means
// DefaultMaxPerHunt (50). TrySpend is the only way to spend;
// it is mutex-protected (two pilot Sessions share one
// budget). Spent/Max/Remaining are reporting reads.
type HuntBudget struct {
	mu    sync.Mutex
	max   int
	spent int
}

// NewHuntBudget builds a shared budget. max <= 0 means
// DefaultMaxPerHunt (50).
func NewHuntBudget(max int) *HuntBudget {
	if max <= 0 {
		max = DefaultMaxPerHunt
	}
	return &HuntBudget{max: max}
}

// TrySpend spends n attempts when the budget remains and
// reports true; when the budget is exhausted it spends
// nothing and reports false. The spend happens at selection
// time (Session.Next), the same moment the per-Session
// huntTotal was spent in Phase B — a granted attempt is a
// spent attempt even if the send that follows fails.
func (b *HuntBudget) TrySpend(n int) bool {
	if b == nil {
		return false
	}
	if n <= 0 {
		return true
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.spent+n > b.max {
		return false
	}
	b.spent += n
	return true
}

// Spent returns the attempts drawn from this budget so far.
func (b *HuntBudget) Spent() int {
	if b == nil {
		return 0
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.spent
}

// Max returns the budget's cap (DefaultMaxPerHunt when built
// with max <= 0).
func (b *HuntBudget) Max() int {
	if b == nil {
		return 0
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.max
}

// Remaining returns the attempts left in this budget.
func (b *HuntBudget) Remaining() int {
	if b == nil {
		return 0
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.max - b.spent
}
