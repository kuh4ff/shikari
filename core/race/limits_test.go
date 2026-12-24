package race

import "testing"

// TestValidateIdenticalBounds pins the DESIGN §7.3 caps:
// burst 5–20, rounds 1–5, total <= 100. A bound change is
// a design change — this test must be updated deliberately,
// never by accident.
func TestValidateIdenticalBounds(t *testing.T) {
	cases := []struct {
		burst, rounds int
		wantErr       bool
	}{
		{10, 3, false}, // defaults
		{5, 1, false},  // minima
		{20, 5, false}, // maxima: 20 x 5 = 100, exactly at the cap
		{4, 3, true},   // below the burst minimum — not a race test
		{21, 3, true},  // above the burst cap — never 50, never 10,000
		{10, 0, true},  // zero rounds
		{10, 6, true},  // above the rounds cap
		{20, 5, false}, // 100 is allowed; 101 is not (see below)
	}
	for _, c := range cases {
		err := ValidateIdentical(c.burst, c.rounds)
		if c.wantErr && err == nil {
			t.Errorf("ValidateIdentical(%d, %d): want error, got nil", c.burst, c.rounds)
		}
		if !c.wantErr && err != nil {
			t.Errorf("ValidateIdentical(%d, %d): want nil, got %v", c.burst, c.rounds, err)
		}
	}
	// The total cap: burst 20 x rounds 5 = 100 passes, but
	// there is no (burst, rounds) pair inside the per-field
	// bounds that exceeds 100 — the cap is enforced by the
	// field bounds themselves. Assert the arithmetic the
	// cap rests on, so a future bound change re-checks it.
	if MaxBurstSize*MaxRounds != MaxRequestsPerOperation {
		t.Errorf("MaxBurstSize(%d) x MaxRounds(%d) = %d, want MaxRequestsPerOperation(%d)",
			MaxBurstSize, MaxRounds, MaxBurstSize*MaxRounds, MaxRequestsPerOperation)
	}
}

// TestValidateDifferentBounds pins the TOCTOU list bounds:
// 2–20 requests per round (the deviation from a flat 5–20
// reading is documented on MinDifferentRequests), rounds
// 1–5, total <= 100.
func TestValidateDifferentBounds(t *testing.T) {
	cases := []struct {
		n, rounds int
		wantErr   bool
	}{
		{2, 3, false},  // a register+confirm pair — the mode's reason to exist
		{20, 5, false}, // maxima: 20 x 5 = 100
		{1, 3, true},   // a single request is the identical mode, not TOCTOU
		{21, 3, true},  // above the list cap
		{2, 6, true},   // above the rounds cap
		{2, 0, true},   // zero rounds
	}
	for _, c := range cases {
		err := ValidateDifferent(c.n, c.rounds)
		if c.wantErr && err == nil {
			t.Errorf("ValidateDifferent(%d, %d): want error, got nil", c.n, c.rounds)
		}
		if !c.wantErr && err != nil {
			t.Errorf("ValidateDifferent(%d, %d): want nil, got %v", c.n, c.rounds, err)
		}
	}
}

// TestIsPaymentPath pins the payment-hint list: the gate
// must fire on money-movement paths and stay silent on
// plain reads.
func TestIsPaymentPath(t *testing.T) {
	payment := []string{
		"/api/payment/charge", "/checkout/confirm", "/api/transfer",
		"/wallet/topup", "/payouts/create", "/refunds/1",
		"/purchase/complete", "/billing/invoice", "/pay/verify",
		"/API/PAYMENT/CHARGE", // case-insensitive
	}
	for _, p := range payment {
		if !IsPaymentPath(p) {
			t.Errorf("IsPaymentPath(%q): want true", p)
		}
	}
	plain := []string{
		"/api/users/42", "/redeem", "/state", "/api/coupons/list",
	}
	// NOTE: the caller passes u.Path (parsed, no query) —
	// a "?q=pay" query string never reaches IsPaymentPath.
	for _, p := range plain {
		if IsPaymentPath(p) {
			t.Errorf("IsPaymentPath(%q): want false", p)
		}
	}
}
