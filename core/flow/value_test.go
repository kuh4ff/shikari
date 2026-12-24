package flow

// value_test.go — value manipulation tests (T7, PQ-10).

import (
	"testing"
	"time"

	"shikari/core/authz"
	"shikari/core/intercept"
)

// checkoutRequests returns: login -> checkout -> order
// (GET, the persistence follow-up).
func checkoutRequests(srvURL string, base time.Time) []*intercept.RecordedRequest {
	return []*intercept.RecordedRequest{
		recReq("req-test-1", base, "test:A", "POST", srvURL, "/api/login", map[string]any{"username": "alice"}, true, true),
		recReq("req-test-2", base.Add(time.Minute), "test:A", "POST", srvURL, "/api/checkout", map[string]any{"price": float64(10), "quantity": float64(1), "currency": "USD", "coupon": "SAVE10"}, true, true),
		recReq("req-test-3", base.Add(2*time.Minute), "test:A", "GET", srvURL, "/api/order", nil, false, true),
	}
}

func TestFindValueFields(t *testing.T) {
	fx := newFlowFixture(t, false, true, "accept")
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	req := checkoutRequests(fx.url(), base)[1]
	fields := FindValueFields(req)
	kinds := map[ValueKind]bool{}
	for _, f := range fields {
		kinds[f.Kind] = true
	}
	for _, want := range []ValueKind{ValuePrice, ValueQuantity, ValueCurrency, ValueCoupon} {
		if !kinds[want] {
			t.Errorf("FindValueFields missing kind %q in %+v", want, fields)
		}
	}
}

func TestValueNameLists(t *testing.T) {
	cases := map[string]ValueKind{
		"price": "price", "total_amount": "price", "grand_total": "price",
		"qty": "quantity", "units": "quantity",
		"currency": "currency", "ccy": "currency",
		"promo": "coupon", "discount_code": "coupon",
		"is_admin": "role-flag", "role": "role-flag", "verified": "role-flag",
		"name": "", "username": "",
	}
	for name, want := range cases {
		if got := matchValueKind(name); got != want {
			t.Errorf("matchValueKind(%q) = %q, want %q", name, got, want)
		}
	}
}

func TestBuildValueMutationsOneField(t *testing.T) {
	fx := newFlowFixture(t, false, true, "accept")
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	req := checkoutRequests(fx.url(), base)[1]
	muts := BuildValueMutations(req, []string{"USD", "EUR"})
	// price 3 + quantity 3 + currency 1 (EUR) = 7; the
	// coupon field produces no value mutation (double-apply
	// is a flow-level test).
	if len(muts) != 7 {
		t.Fatalf("BuildValueMutations = %d, want 7 (3 price + 3 quantity + 1 currency)", len(muts))
	}
	baseline, _ := BuildSendParams(req, testSessionFile("A", "sess-a"))
	for _, vm := range muts {
		mutated, err := ApplyValueMutation(baseline, req, vm.Mutation)
		if err != nil {
			t.Fatalf("ApplyValueMutation: %v", err)
		}
		// The R1 invariant in send form: exactly one
		// field differs (T7).
		if n := authz.CountSendDiffs(baseline, mutated); n != 1 {
			t.Errorf("CountSendDiffs = %d for %+v, want 1", n, vm.Mutation)
		}
	}
}

func TestBuildValueMutationsSingleCurrencySeen(t *testing.T) {
	fx := newFlowFixture(t, false, true, "accept")
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	req := checkoutRequests(fx.url(), base)[1]
	muts := BuildValueMutations(req, []string{"USD"})
	for _, vm := range muts {
		if vm.Field.Kind == ValueCurrency && vm.Skipped != "single-currency-seen" {
			t.Errorf("currency mutation with one code seen: skipped = %q, want single-currency-seen", vm.Skipped)
		}
	}
	found := false
	for _, vm := range muts {
		if vm.Field.Kind == ValueCurrency && vm.Skipped == "single-currency-seen" {
			found = true
		}
	}
	if !found {
		t.Errorf("no single-currency-seen skip for the currency field")
	}
}

func TestValueVerdictUnit(t *testing.T) {
	mutant := &authz.ArmResult{Status: 200, Body: `{"price":"0.01","status":"ok"}`}
	stored := &authz.ArmResult{Status: 200, Body: `{"price":"0.01","currency":"USD"}`}
	if got := ValueVerdict(mutant, stored, "0.01"); got != "value-persisted" {
		t.Errorf("ValueVerdict stored = %q, want value-persisted", got)
	}
	orig := &authz.ArmResult{Status: 200, Body: `{"price":"10.00","currency":"USD"}`}
	if got := ValueVerdict(mutant, orig, "0.01"); got != "needs-review" {
		t.Errorf("ValueVerdict echo-only = %q, want needs-review", got)
	}
	if got := ValueVerdict(mutant, nil, "0.01"); got != "needs-review" {
		t.Errorf("ValueVerdict no-followup = %q, want needs-review", got)
	}
	rejected := &authz.ArmResult{Status: 400, Body: `{"error":"price mismatch"}`}
	if got := ValueVerdict(rejected, nil, "0.01"); got != "value-rejected" {
		t.Errorf("ValueVerdict 400 = %q, want value-rejected", got)
	}
}

// --- T7: value manipulation on the fixture apps ---

func TestValueEngineAcceptPersists(t *testing.T) {
	fx := newFlowFixture(t, false, true, "accept")
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	dir := writeRunDir(t, checkoutRequests(fx.url(), base))
	markMacro(t, dir, "req-test-1")
	// The checkout flow is a payment flow (T11): it is
	// deviation-tested only because the --flows file names
	// it in payment_allow_list.
	sum, err := runEngineWithFlows(t, dir, true, writeCheckoutFlowsFile(t, dir))
	if err != nil {
		t.Fatalf("Engine.Run: %v", err)
	}
	values := recordsOfKind(readReplay(t, dir, sum.RunID), "value")
	persisted := 0
	for _, rec := range values {
		if rec.Verdict == "value-persisted" {
			persisted++
		}
	}
	if persisted == 0 {
		t.Errorf("no value-persisted verdict in %v (accept fixture must persist the 0.01 price)", verdicts(values))
	}
	// The 0.01 price mutation itself must be persisted.
	found := false
	for _, rec := range values {
		if rec.Mutation != nil && rec.Mutation.New == "0.01" && rec.Verdict == "value-persisted" {
			found = true
		}
	}
	if !found {
		t.Errorf("price 0.01 mutation not value-persisted in %v", verdicts(values))
	}
}

func TestValueEngineReject(t *testing.T) {
	fx := newFlowFixture(t, false, true, "reject")
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	dir := writeRunDir(t, checkoutRequests(fx.url(), base))
	markMacro(t, dir, "req-test-1")
	sum, err := runEngineWithFlows(t, dir, true, writeCheckoutFlowsFile(t, dir))
	if err != nil {
		t.Fatalf("Engine.Run: %v", err)
	}
	values := recordsOfKind(readReplay(t, dir, sum.RunID), "value")
	for _, rec := range values {
		if rec.Mutation != nil && rec.Verdict == "value-persisted" {
			t.Errorf("reject fixture produced value-persisted for %+v", rec.Mutation)
		}
	}
	priceRejected := false
	for _, rec := range values {
		if rec.Mutation != nil && rec.Mutation.Name == "price" && rec.Verdict == "value-rejected" {
			priceRejected = true
		}
	}
	if !priceRejected {
		t.Errorf("no value-rejected price mutation in %v (reject fixture)", verdicts(values))
	}
}

func TestValueEngineEchoOnlyIsNeedsReview(t *testing.T) {
	fx := newFlowFixture(t, false, true, "echo")
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	dir := writeRunDir(t, checkoutRequests(fx.url(), base))
	markMacro(t, dir, "req-test-1")
	sum, err := runEngineWithFlows(t, dir, true, writeCheckoutFlowsFile(t, dir))
	if err != nil {
		t.Fatalf("Engine.Run: %v", err)
	}
	// The echo fixture must produce at least one value
	// record — otherwise this test passes vacuously.
	values := recordsOfKind(readReplay(t, dir, sum.RunID), "value")
	if len(values) == 0 {
		t.Fatalf("no value records at all (payment flow not deviation-tested?)")
	}
	for _, rec := range values {
		if rec.Mutation != nil && rec.Mutation.New == "0.01" {
			if rec.Verdict != "needs-review" {
				t.Errorf("echo fixture price 0.01 verdict = %q, want needs-review (echo-only)", rec.Verdict)
			}
		}
		if rec.Verdict == "value-persisted" && rec.Mutation != nil {
			t.Errorf("echo fixture produced value-persisted for %+v", rec.Mutation)
		}
	}
}

// --- T11: payment flows are learn-only by default ---

func TestPaymentFlowLearnOnlyWithoutAllowList(t *testing.T) {
	fx := newFlowFixture(t, false, true, "accept")
	base := time.Date(2026, 12, 1, 10, 0, 0, 0, time.UTC)
	dir := writeRunDir(t, checkoutRequests(fx.url(), base))
	markMacro(t, dir, "req-test-1")
	// No --flows file: the checkout flow is learned and
	// reported, but NEVER deviation-tested.
	sum, err := runEngine(t, dir, true)
	if err != nil {
		t.Fatalf("Engine.Run: %v", err)
	}
	if sum.PaymentLearnOnly != 1 {
		t.Errorf("PaymentLearnOnly = %d, want 1 (the checkout flow)", sum.PaymentLearnOnly)
	}
	if sum.DeviationTestsRun != 0 {
		t.Errorf("DeviationTestsRun = %d, want 0 (payment learn-only)", sum.DeviationTestsRun)
	}
	if sum.FlowsTotal != 1 {
		t.Errorf("FlowsTotal = %d, want 1 (learned, not dropped)", sum.FlowsTotal)
	}
	if n := fx.hitCount("/api/checkout"); n != 0 {
		t.Errorf("checkout hit %d time(s) without an allow-list entry, want 0 (nothing sent)", n)
	}
	// The same run WITH the allow-list entry deviation-tests
	// the flow (the T7 tests above assert the value verdicts).
	sum2, err := runEngineWithFlows(t, dir, true, writeCheckoutFlowsFile(t, dir))
	if err != nil {
		t.Fatalf("Engine.Run (allow-list): %v", err)
	}
	if sum2.PaymentLearnOnly != 0 {
		t.Errorf("PaymentLearnOnly (allow-list) = %d, want 0", sum2.PaymentLearnOnly)
	}
	if sum2.DeviationTestsRun == 0 {
		t.Errorf("DeviationTestsRun (allow-list) = 0, want > 0")
	}
}
