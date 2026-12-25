package env

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"shikari/core"
	"shikari/core/payloads"
	"shikari/discovery"
	"shikari/modules/bugclasses"
)

// testScope is a valid, safe scope for provisioning tests.
func testScope() *core.Scope {
	return &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}, RateLimitPerSec: 5}
}

// testDir builds a temp run dir. When withSessions is true it writes
// config/sessions.json (0600) with usera/userb roles.
func testDir(t *testing.T, withSessions bool) string {
	t.Helper()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "config"), 0o755); err != nil {
		t.Fatal(err)
	}
	if withSessions {
		data := `[{"role":"usera","cookie":"session=a"},{"role":"userb","cookie":"session=b"}]`
		if err := os.WriteFile(filepath.Join(dir, "config", "sessions.json"), []byte(data), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

// twinDir builds a temp twin run dir with a minimal inventory.
func twinDir(t *testing.T) string {
	t.Helper()
	dir := testDir(t, true)
	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Subdomain: "127.0.0.1", Method: "GET", Path: "/", URL: "http://127.0.0.1:12777/", Protocol: "rest", Source: "twin"},
	}}
	if err := discovery.WriteInventory(dir, inv); err != nil {
		t.Fatal(err)
	}
	return dir
}

func vendorRoot(t *testing.T) string {
	t.Helper()
	// Tests run from core/env; the repo root is two levels up.
	root, err := filepath.Abs(filepath.Join("..", "..", payloads.DefaultVendorRoot))
	if err != nil {
		t.Fatal(err)
	}
	if !payloads.VendorAvailable(root) {
		t.Skipf("vendored payload tree not found at %s", root)
	}
	return root
}

// TestTableCompleteness: every registered bug-class hunter has a
// spec, addressable by slug and by BC id, and the tables cover all
// 46 BC classes + 60 H hunters + 5 injection classes.
func TestTableCompleteness(t *testing.T) {
	if got := len(BCSpecs); got != 46 {
		t.Fatalf("BCSpecs = %d, want 46", got)
	}
	if got := len(HunterSpecs); got != 60 {
		t.Fatalf("HunterSpecs = %d, want 60", got)
	}
	if got := len(InjectionSpecs); got != 5 {
		t.Fatalf("InjectionSpecs = %d, want 5", got)
	}
	if got := len(Specs()); got != 111 {
		t.Fatalf("Specs() = %d, want 111 (46 BC + 60 H + 5 injection)", got)
	}
	for _, h := range bugclasses.All {
		m := h.Meta()
		if ByKey(m.Slug) == nil {
			t.Errorf("registered hunter %s (%s) has no env spec by slug", m.ID, m.Slug)
		}
		if ByKey(m.ID) == nil {
			t.Errorf("registered hunter %s (%s) has no env spec by BC id", m.ID, m.Slug)
		}
	}
	if problems := ValidateSpecs(); len(problems) > 0 {
		t.Fatalf("ValidateSpecs: %v", problems)
	}
}

// TestEverySpecHasRequirements: no spec is empty — an empty spec
// would read as "nothing needed" and fake readiness.
func TestEverySpecHasRequirements(t *testing.T) {
	for _, s := range Specs() {
		if len(s.Requirements) == 0 {
			t.Errorf("%s: no requirements declared", s.Key)
		}
	}
}

// TestBannedClassesNeverCarryPayloadSets: BC09 (command injection)
// and BC13 (denial of service) are identification-only; no spec
// may name an excluded payload category.
func TestBannedClassesNeverCarryPayloadSets(t *testing.T) {
	for _, key := range []string{"command-injection", "denial-of-service"} {
		s := ByKey(key)
		if s == nil {
			t.Fatalf("%s: no spec", key)
		}
		if s.HasRequirement(KindPayloadSet) {
			t.Errorf("%s: banned class carries a payload set", key)
		}
		if !s.IdentificationOnly() && key == "denial-of-service" {
			t.Errorf("%s: must be identification-only", key)
		}
	}
	for _, s := range Specs() {
		for _, r := range s.Requirements {
			if r.Kind == KindPayloadSet && IsExcludedPayloadSet(r.Name) {
				t.Errorf("%s: payload set %q is excluded", s.Key, r.Name)
			}
		}
	}
	// SSRF must be OAST-gated to the user's own collaborator, and
	// must never carry a payload set (SSRF is an excluded category).
	h07 := ByKey("H07")
	if h07 == nil || !h07.HasRequirement(KindOAST) {
		t.Fatalf("H07: missing OAST requirement")
	}
	if h07.HasRequirement(KindPayloadSet) {
		t.Errorf("H07: SSRF must not carry a payload set")
	}
	// The explicitly required classes are present with their shape.
	for key, want := range map[string]RequirementKind{
		"H06": KindApproval, "H08": KindConfigFile, "H09": KindSession,
		"H11": KindIdentificationOnly, "H15": KindPayloadSet,
		"cve-exploits": KindConfigFile, "upload-insecure-files": KindIdentificationOnly,
		"saml-injection": KindIdentificationOnly,
	} {
		s := ByKey(key)
		if s == nil {
			t.Errorf("%s: no spec", key)
			continue
		}
		if !s.HasRequirement(want) {
			t.Errorf("%s: missing %s requirement", key, want)
		}
	}
}

// TestReadinessStates covers ready / needs session / needs tool /
// identification-only (+ needs config / needs payloads).
func TestReadinessStates(t *testing.T) {
	dir := testDir(t, false)
	p := NewProvisioner(dir, "nonexistent-vendor", testScope(), false, 0)

	// Identification-only: BC13 needs nothing provisioned.
	if st, _ := p.Readiness("denial-of-service"); st != StateIdentificationOnly {
		t.Errorf("denial-of-service readiness = %q, want identification-only", st)
	}
	// Needs session: H01 needs usera/userb; the dir has none.
	if st, reason := p.Readiness("H01"); st != StateNeedsSession {
		t.Errorf("H01 readiness = %q (%s), want needs session", st, reason)
	}
	// Needs payloads: H16 needs the vendor tree.
	if st, reason := p.Readiness("H16"); st != StateNeedsPayloads {
		t.Errorf("H16 readiness = %q (%s), want needs payloads", st, reason)
	}
	// Needs config: H08 needs config/race-targets.json.
	if st, reason := p.Readiness("H08"); st != StateNeedsConfig {
		t.Errorf("H08 readiness = %q (%s), want needs config", st, reason)
	}
	// Unknown class.
	if st, _ := p.Readiness("no-such-class"); st != StateUnknown {
		t.Errorf("unknown readiness = %q, want unknown class", st)
	}

	// Ready: give H01 its sessions (no payload/tool/config needs).
	dir2 := testDir(t, true)
	p2 := NewProvisioner(dir2, "nonexistent-vendor", testScope(), false, 0)
	if st, reason := p2.Readiness("H01"); st != StateReady {
		t.Errorf("H01 with sessions readiness = %q (%s), want ready", st, reason)
	}
	// Needs tool: stub lookPath to find nothing.
	oldLookPath := lookPath
	lookPath = func(string) (string, error) { return "", os.ErrNotExist }
	defer func() { lookPath = oldLookPath }()
	if st, reason := p2.Readiness("H32"); st != StateReady {
		// H32's subfinder is optional, so it must NOT block readiness.
		t.Errorf("H32 readiness with no tools = %q (%s), want ready (optional tool)", st, reason)
	}
}

// TestProvisionerSkipReasons: every missing piece produces a
// structured SkipError naming the reason — never a silent skip.
func TestProvisionerSkipReasons(t *testing.T) {
	// No scope at all.
	p := NewProvisioner(testDir(t, true), "nonexistent-vendor", nil, false, 0)
	if _, err := p.Provision("H01"); err == nil {
		t.Fatal("Provision without scope: want SkipError, got nil")
	} else if sk, ok := err.(*SkipError); !ok {
		t.Fatalf("Provision without scope: want *SkipError, got %T", err)
	} else if !strings.Contains(sk.Error(), "skipped — environment missing:") {
		t.Errorf("SkipError = %q, want the 'skipped — environment missing:' prefix", sk.Error())
	}

	// Destructive scope is refused.
	bad := testScope()
	bad.DestructiveTests = true
	p = NewProvisioner(testDir(t, true), "nonexistent-vendor", bad, false, 0)
	if _, err := p.Provision("H01"); err == nil || !strings.Contains(err.Error(), "destructive") {
		t.Errorf("destructive scope: err = %v, want a SkipError naming destructive tests", err)
	}

	// Rate over the 5/sec cap is refused for an external target.
	fast := testScope()
	fast.Target = "example.com"
	fast.InScope = []string{"example.com"}
	fast.RateLimitPerSec = 50
	p = NewProvisioner(testDir(t, true), "nonexistent-vendor", fast, false, 0)
	if _, err := p.Provision("H01"); err == nil || !strings.Contains(err.Error(), "5/sec") {
		t.Errorf("fast external scope: err = %v, want a SkipError naming the 5/sec cap", err)
	}

	// The same rate on a loopback twin/lab target is the
	// operator's explicit lab rate: checkScope must not refuse
	// it (Scope.Validate and the gate allow it; provisioning
	// refusing would silently degrade a fast loopback hunt).
	lab := testScope()
	lab.RateLimitPerSec = 50
	p = NewProvisioner(testDir(t, true), "nonexistent-vendor", lab, false, 0)
	if sk := p.checkScope(); sk != nil {
		t.Errorf("fast loopback scope: checkScope = %v, want nil", sk)
	}

	// Missing session.
	p = NewProvisioner(testDir(t, false), "nonexistent-vendor", testScope(), false, 0)
	res, err := p.Provision("H01")
	if err == nil || res == nil || !res.Skipped {
		t.Fatalf("H01 without sessions: err=%v res=%+v, want skipped result + SkipError", err, res)
	}
	if !strings.Contains(res.Reason, "usera") {
		t.Errorf("H01 skip reason = %q, want it to name the missing role", res.Reason)
	}

	// Missing payload vendor.
	p = NewProvisioner(testDir(t, true), "nonexistent-vendor", testScope(), false, 0)
	if _, err := p.Provision("H16"); err == nil || !strings.Contains(err.Error(), "vendor") {
		t.Errorf("H16 without vendor: err = %v, want a SkipError naming the vendor tree", err)
	}

	// Unknown class.
	p = NewProvisioner(testDir(t, true), "nonexistent-vendor", testScope(), false, 0)
	if _, err := p.Provision("no-such-class"); err == nil {
		t.Error("unknown class: want SkipError, got nil")
	}

	// SSRF without a collaborator.
	p = NewProvisioner(testDir(t, true), "nonexistent-vendor", testScope(), false, 0)
	if _, err := p.Provision("H07"); err == nil || !strings.Contains(err.Error(), "collaborator") {
		t.Errorf("H07 without collaborator: err = %v, want a SkipError naming the collaborator", err)
	}
	// SSRF with an internal collaborator is refused, not used.
	p.OAST = "http://169.254.169.254/latest/meta-data/"
	if _, err := p.Provision("H07"); err == nil || !strings.Contains(err.Error(), "internal") {
		t.Errorf("H07 with metadata collaborator: err = %v, want a SkipError refusing internal hosts", err)
	}
	// SSRF with the user's own external collaborator provisions.
	p.OAST = "https://oast.example.invalid/callback"
	res, err = p.Provision("H07")
	if err != nil || res == nil || !res.Ready {
		t.Errorf("H07 with own collaborator: err=%v res=%+v, want ready", err, res)
	}
}

// TestProvisionLoadsPayloads: a mapped set loads through the real
// loader (counts only — payload text never recorded).
func TestProvisionLoadsPayloads(t *testing.T) {
	root := vendorRoot(t)
	dir := testDir(t, true)
	p := NewProvisioner(dir, root, testScope(), false, 0)
	res, err := p.Provision("H16")
	if err != nil {
		t.Fatalf("H16 provision: %v", err)
	}
	if !res.Ready || len(res.Loaded) != 1 {
		t.Fatalf("H16 result = %+v, want ready with 1 loaded set", res)
	}
	if !strings.Contains(res.Loaded[0], "safe lines loaded") {
		t.Errorf("H16 loaded = %q, want a safe-lines count", res.Loaded[0])
	}
	// No payload text in the result: the loaded line is a count +
	// set name, never a payload.
	for _, s := range append(append(res.Loaded, res.Seeded...), res.Checked...) {
		if strings.Contains(s, "<script") || strings.Contains(s, "alert(") {
			t.Errorf("provision result leaks payload text: %q", s)
		}
	}
}

// TestProvisionLoadsNewInjectionClasses (plan/47): the wave-1
// payload mappings (ldap/nosql/ssi) are wired into env — the BC
// specs carry real loader keys (not payloadSetUnmapped), the
// provisioner routes them through payloads.LoadClass, and the
// loaded counts match the registry (33/26/88). Before the fix the
// specs said "unmapped" and Provision only checked the vendor
// tree; LoadClass was never reached for these keys.
func TestProvisionLoadsNewInjectionClasses(t *testing.T) {
	root := vendorRoot(t)
	dir := testDir(t, true)
	p := NewProvisioner(dir, root, testScope(), false, 0)
	cases := []struct {
		key       string // BC slug
		loaderKey string
		wantLines int
	}{
		{"ldap-injection", "ldap", 33},
		{"nosql-injection", "nosql", 26},
		{"server-side-include-injection", "ssi", 88},
	}
	for _, tc := range cases {
		spec := ByKey(tc.key)
		if spec == nil {
			t.Fatalf("%s: no spec", tc.key)
		}
		var gotKey string
		for _, r := range spec.Requirements {
			if r.Kind == KindPayloadSet {
				gotKey = r.LoaderKey
			}
		}
		if gotKey != tc.loaderKey {
			t.Errorf("%s: loader key = %q, want %q (spec still unmapped)", tc.key, gotKey, tc.loaderKey)
		}
		res, err := p.Provision(tc.key)
		if err != nil {
			t.Errorf("%s provision: %v", tc.key, err)
			continue
		}
		if !res.Ready || len(res.Loaded) != 1 {
			t.Errorf("%s result = %+v, want ready with 1 loaded set", tc.key, res)
			continue
		}
		want := "safe lines loaded (loader " + tc.loaderKey + ")"
		if !strings.Contains(res.Loaded[0], want) {
			t.Errorf("%s loaded = %q, want %q", tc.key, res.Loaded[0], want)
		}
		// Count check: LoadClass returns the loader's line count
		// (the prober's usable filter — 33/16/59 — applies later,
		// at probe time, not here).
		got, _, err := payloads.LoadClass(tc.loaderKey, root)
		if err != nil {
			t.Errorf("LoadClass(%s): %v", tc.loaderKey, err)
			continue
		}
		if len(got) != tc.wantLines {
			t.Errorf("LoadClass(%s) = %d lines, want %d", tc.loaderKey, len(got), tc.wantLines)
		}
	}
	// The A05 injection specs exist for all five classes now.
	for _, key := range []string{"sqli", "ssti", "ldap", "nosql", "ssi"} {
		if ByKey(key) == nil {
			t.Errorf("injection spec %q missing", key)
		}
	}
	// ValidateSpecs must pass with the new loader keys.
	if problems := ValidateSpecs(); len(problems) > 0 {
		t.Fatalf("ValidateSpecs: %v", problems)
	}
}

// TestProvisionRefusesWrongVendorRoot (plan/47): a vendor root
// that exists but holds no mapped files (the old hunt bug: the
// third_party parent was passed as the root) must fail with a
// SkipError — never report "0 safe lines loaded" as ready.
func TestProvisionRefusesWrongVendorRoot(t *testing.T) {
	dir := testDir(t, true)
	emptyRoot := t.TempDir() // exists, but no payload tree inside
	p := NewProvisioner(dir, emptyRoot, testScope(), false, 0)
	if _, err := p.Provision("ldap-injection"); err == nil || !strings.Contains(err.Error(), "missing") {
		t.Errorf("ldap-injection with wrong vendor root: err = %v, want a SkipError naming the missing files", err)
	}
	if _, err := p.Provision("H16"); err == nil || !strings.Contains(err.Error(), "missing") {
		t.Errorf("H16 with wrong vendor root: err = %v, want a SkipError naming the missing files", err)
	}
}

// TestTwinSeeding: on the twin, a missing route is appended to the
// local inventory; on a live target nothing is seeded.
func TestTwinSeeding(t *testing.T) {
	dir := twinDir(t)
	p := NewProvisioner(dir, "nonexistent-vendor", testScope(), true, 12777)
	res, err := p.Provision("cors-misconfiguration")
	if err != nil {
		t.Fatalf("twin provision cors: %v", err)
	}
	if !res.Ready || len(res.Seeded) != 1 {
		t.Fatalf("cors result = %+v, want ready with 1 seeded route", res)
	}
	inv, err := discovery.LoadInventory(dir)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, ep := range inv.Endpoints {
		if ep.Path == "/api/cors" {
			found = true
			if !strings.HasPrefix(ep.URL, "http://127.0.0.1:12777") {
				t.Errorf("seeded route URL = %q, want loopback only", ep.URL)
			}
		}
	}
	if !found {
		t.Error("twin route /api/cors was not seeded into inventory.json")
	}
	// Second provision: already seeded, no duplicate.
	res2, err := p.Provision("cors-misconfiguration")
	if err != nil || !res2.Ready || len(res2.Seeded) != 0 {
		t.Errorf("second provision = %+v err=%v, want ready with 0 newly seeded", res2, err)
	}
	inv2, _ := discovery.LoadInventory(dir)
	n := 0
	for _, ep := range inv2.Endpoints {
		if ep.Path == "/api/cors" {
			n++
		}
	}
	if n != 1 {
		t.Errorf("inventory has %d /api/cors entries, want exactly 1", n)
	}

	// Live target: the same class provisions without seeding.
	liveDir := testDir(t, true)
	pl := NewProvisioner(liveDir, "nonexistent-vendor", &core.Scope{Target: "kuashal.tech", InScope: []string{"kuashal.tech"}, RateLimitPerSec: 5}, false, 0)
	res3, err := pl.Provision("cors-misconfiguration")
	if err != nil || !res3.Ready || len(res3.Seeded) != 0 {
		t.Errorf("live provision = %+v err=%v, want ready with 0 seeded", res3, err)
	}

	// Twin without an inventory: cannot set up, skipped with reason.
	emptyTwin := testDir(t, true)
	pt := NewProvisioner(emptyTwin, "nonexistent-vendor", testScope(), true, 12777)
	if _, err := pt.Provision("cors-misconfiguration"); err == nil || !strings.Contains(err.Error(), "twin inventory missing") {
		t.Errorf("twin without inventory: err = %v, want a SkipError naming the missing inventory", err)
	}
}

// TestCannotSetUpSkippedWithReason: the "cannot set up" path end
// to end — Readiness says what is missing, Provision returns the
// same reason as a SkipError, and the result is marked skipped,
// never ready, never silent.
func TestCannotSetUpSkippedWithReason(t *testing.T) {
	dir := testDir(t, false) // no sessions
	p := NewProvisioner(dir, "nonexistent-vendor", testScope(), false, 0)
	st, reason := p.Readiness("account-takeover")
	if st != StateNeedsSession {
		t.Fatalf("readiness = %q (%s), want needs session", st, reason)
	}
	res, err := p.Provision("account-takeover")
	if err == nil {
		t.Fatal("Provision: want SkipError, got nil")
	}
	sk, ok := err.(*SkipError)
	if !ok {
		t.Fatalf("Provision: want *SkipError, got %T", err)
	}
	if !strings.Contains(sk.Error(), "skipped — environment missing:") {
		t.Errorf("SkipError = %q, want the structured prefix", sk.Error())
	}
	if res.Ready || !res.Skipped || res.Reason == "" {
		t.Errorf("result = %+v, want Skipped=true, Ready=false, Reason set", res)
	}
	if res.Reason != sk.Reason {
		t.Errorf("result reason %q != error reason %q", res.Reason, sk.Reason)
	}
	// The reason is JSON-recordable (what hunt/auto writes to the
	// skip log) and carries no secret.
	data, err := json.Marshal(res)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "session=a") || strings.Contains(string(data), "cookie") && strings.Contains(string(data), "session=") {
		t.Errorf("skip result leaks session material: %s", data)
	}
}

// TestReadinessAllCoversEverySpec: env list renders one row per
// spec, with a state for each.
func TestReadinessAllCoversEverySpec(t *testing.T) {
	p := NewProvisioner(testDir(t, true), "nonexistent-vendor", testScope(), false, 0)
	rows := p.ReadinessAll()
	if len(rows) != len(Specs()) {
		t.Fatalf("ReadinessAll = %d rows, want %d", len(rows), len(Specs()))
	}
	for _, r := range rows {
		if r.State == "" || r.Reason == "" {
			t.Errorf("row %s: empty state/reason", r.Key)
		}
	}
}

// TestIsInternalHost: loopback, RFC-1918 and metadata hosts are
// refused as OAST collaborators.
func TestIsInternalHost(t *testing.T) {
	for _, h := range []string{"localhost", "127.0.0.1", "10.0.0.5", "172.16.0.1", "172.31.255.1", "192.168.1.1", "169.254.169.254", "metadata.google.internal", "::1"} {
		if !isInternalHost(h) {
			t.Errorf("%q: want internal", h)
		}
	}
	for _, h := range []string{"oast.example.invalid", "example.com", "172.15.0.1", "172.32.0.1"} {
		if isInternalHost(h) {
			t.Errorf("%q: want NOT internal", h)
		}
	}
}
