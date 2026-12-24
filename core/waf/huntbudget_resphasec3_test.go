// Resilience Phase C C3 tests (DESIGN.md §6 C3): the shared
// per-hunt bypass budget (§3.5) — one counter for the whole
// hunt, 50 by default.
package waf

import "testing"

// TestHuntBudgetDefault: max 0 means DefaultMaxPerHunt (50);
// 50 spends succeed, the 51st refuses and spends nothing.
func TestHuntBudgetDefault(t *testing.T) {
	b := NewHuntBudget(0)
	if got := b.Max(); got != DefaultMaxPerHunt {
		t.Fatalf("NewHuntBudget(0).Max() = %d, want %d", got, DefaultMaxPerHunt)
	}
	for i := 0; i < DefaultMaxPerHunt; i++ {
		if !b.TrySpend(1) {
			t.Fatalf("TrySpend(1) #%d refused, want allowed", i+1)
		}
	}
	if b.TrySpend(1) {
		t.Error("TrySpend(1) past the cap allowed, want refused")
	}
	if got := b.Spent(); got != DefaultMaxPerHunt {
		t.Errorf("Spent() = %d, want %d", got, DefaultMaxPerHunt)
	}
	if got := b.Remaining(); got != 0 {
		t.Errorf("Remaining() = %d, want 0", got)
	}
}

// TestHuntBudgetCustom: an explicit max is honoured.
func TestHuntBudgetCustom(t *testing.T) {
	b := NewHuntBudget(5)
	if got := b.Max(); got != 5 {
		t.Fatalf("Max() = %d, want 5", got)
	}
	for i := 0; i < 5; i++ {
		if !b.TrySpend(1) {
			t.Fatalf("TrySpend(1) #%d refused, want allowed", i+1)
		}
	}
	if b.TrySpend(1) {
		t.Error("6th TrySpend(1) allowed with max 5, want refused")
	}
	if got, want := b.Spent(), 5; got != want {
		t.Errorf("Spent() = %d, want %d", got, want)
	}
}

// TestHuntBudgetNilSafe: the methods never panic on a nil
// budget (a nil budget means "no shared counter" — the
// Session guards it — but the reads stay safe).
func TestHuntBudgetNilSafe(t *testing.T) {
	var b *HuntBudget
	if b.TrySpend(1) {
		t.Error("nil TrySpend(1) allowed, want refused")
	}
	if got := b.Spent(); got != 0 {
		t.Errorf("nil Spent() = %d, want 0", got)
	}
	if got := b.Max(); got != 0 {
		t.Errorf("nil Max() = %d, want 0", got)
	}
	if got := b.Remaining(); got != 0 {
		t.Errorf("nil Remaining() = %d, want 0", got)
	}
}
