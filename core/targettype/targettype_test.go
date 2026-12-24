// Tests for the target classifier (plan/68). Ground truth: the
// seeded twin inventory (twin.Setup) must classify e-commerce, and
// the real kuashal.tech inventory (repo-root inventory.json, 63
// rows) must classify saas-app — and the two plans must differ
// measurably. No test invents target features: every fixture is
// either a real inventory file or a hand-built route shape with
// the exact paths the class needs.
package targettype

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"shikari/core/payloads"
	"shikari/core/targets"
	"shikari/twin"
)

// ep is a one-line endpoint fixture.
func ep(path string, params []string, forms []FormInput) EndpointInput {
	return EndpointInput{Path: path, URL: "https://example.test" + path, Params: params, Forms: forms}
}

func inputFor(target string, eps ...EndpointInput) Input {
	return Input{Target: target, Endpoints: eps}
}

func TestClassifyTwinSeededIsECommerce(t *testing.T) {
	dir := t.TempDir()
	if err := twin.Setup(dir, 12777); err != nil {
		t.Fatalf("twin.Setup: %v", err)
	}
	in, err := LoadInventoryFile(filepath.Join(dir, "inventory.json"))
	if err != nil {
		t.Fatalf("LoadInventoryFile: %v", err)
	}
	res := Classify(*in)
	if res.Class != ClassECommerce {
		t.Fatalf("twin class %q (scores %v), want e-commerce", res.Class, res.Scores)
	}
	if res.Confidence != "high" {
		t.Errorf("twin confidence %q, want high (score %d)", res.Confidence, res.Scores[ClassECommerce])
	}
	// The e-commerce verdict must rest on the cart + order + price
	// form evidence, not on a single stray route.
	var fired []string
	for _, e := range res.Evidence {
		if e.Class == ClassECommerce {
			fired = append(fired, e.RuleID)
		}
	}
	for _, want := range []string{"TT-EC-CART", "TT-EC-ORDER", "TT-EC-PRICE-FORM"} {
		found := false
		for _, f := range fired {
			if f == want {
				found = true
			}
		}
		if !found {
			t.Errorf("twin: e-commerce rule %s did not fire (fired %v)", want, fired)
		}
	}
}

func TestClassifyKuashalTechIsSaaS(t *testing.T) {
	// Ground truth: the live-discovered kuashal.tech inventory at
	// the repo root (63 rows, 22 Nov 2026). Skip when the file is
	// absent (e.g. a bare package checkout) — the synthetic SaaS
	// fixture below pins the scoring logic instead.
	path := filepath.Join("..", "..", "inventory.json")
	if _, err := os.Stat(path); err != nil {
		t.Skip("repo-root inventory.json absent")
	}
	in, err := LoadInventoryFile(path)
	if err != nil {
		t.Fatalf("LoadInventoryFile: %v", err)
	}
	res := Classify(*in)
	if res.Class != ClassSaaS {
		t.Fatalf("kuashal.tech class %q (scores %v), want saas-app", res.Class, res.Scores)
	}
	// Dashboard + auth/user API + websocket must be the evidence;
	// there must be NO commerce evidence at all on this target.
	for _, e := range res.Evidence {
		if e.Class == ClassECommerce {
			t.Errorf("kuashal.tech: commerce rule %s fired on a SaaS target: %s", e.RuleID, e.Text)
		}
	}
	var fired []string
	for _, e := range res.Evidence {
		if e.Class == ClassSaaS {
			fired = append(fired, e.RuleID)
		}
	}
	for _, want := range []string{"TT-SAAS-DASHBOARD", "TT-SAAS-AUTH-API", "TT-SAAS-WS"} {
		found := false
		for _, f := range fired {
			if f == want {
				found = true
			}
		}
		if !found {
			t.Errorf("kuashal.tech: saas rule %s did not fire (fired %v)", want, fired)
		}
	}
}

func TestClassifySyntheticClasses(t *testing.T) {
	cases := []struct {
		name  string
		in    Input
		class string
	}{
		{
			name: "google-style search",
			in: inputFor("search.example.test",
				ep("/", nil, nil),
				ep("/search", []string{"q"}, nil),
				ep("/images", []string{"q"}, nil),
				ep("/maps", nil, nil),
			),
			class: ClassSearch,
		},
		{
			name: "amazon-style e-commerce",
			in: inputFor("shop.example.test",
				ep("/", nil, nil),
				ep("/products/123", nil, nil),
				ep("/cart", nil, []FormInput{{Action: "/cart", Method: "POST", Inputs: []string{"productId", "quantity", "price"}}}),
				ep("/checkout", nil, nil),
				ep("/api/orders", nil, nil),
			),
			class: ClassECommerce,
		},
		{
			name: "login-wall auth-gated",
			in: inputFor("app.example.test",
				ep("/", nil, nil),
				ep("/login", nil, nil),
				ep("/register", nil, nil),
				ep("/forgot-password", nil, nil),
				ep("/dashboard", nil, nil),
			),
			class: ClassAuthGated,
		},
		{
			name: "api-only",
			in: inputFor("api.example.test",
				ep("/", nil, nil),
				ep("/api/v1/users", nil, nil),
				ep("/api/v1/orders", nil, nil),
				ep("/api/v1/items/42", nil, nil),
				ep("/openapi.json", nil, nil),
				ep("/api/health", nil, nil),
			),
			class: ClassAPIOnly,
		},
		{
			name: "static site",
			in: inputFor("static.example.test",
				ep("/", nil, nil),
				ep("/style.css", nil, nil),
				ep("/app.js", nil, nil),
				ep("/logo.png", nil, nil),
			),
			class: ClassStatic,
		},
		{
			name: "content blog",
			in: Input{Target: "blog.example.test",
				Fingerprint: map[string]string{"cms": "WordPress 6.4"},
				Endpoints: []EndpointInput{
					ep("/", nil, nil),
					ep("/blog", nil, nil),
					ep("/article/hello-world", nil, nil),
					ep("/blog/page/2", nil, nil),
				}},
			class: ClassContent,
		},
		{
			name: "social",
			in: inputFor("social.example.test",
				ep("/", nil, nil),
				ep("/feed", nil, nil),
				ep("/profile/alice", nil, nil),
				ep("/follow", nil, nil),
				ep("/messages", nil, nil),
			),
			class: ClassSocial,
		},
		{
			name: "saas with graphql keeps graphql in plan",
			in: inputFor("saas.example.test",
				ep("/", nil, nil),
				ep("/dashboard", nil, nil),
				ep("/api/v1/users/me", nil, nil),
				ep("/graphql", nil, nil),
				ep("/login", nil, nil),
			),
			class: ClassSaaS,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			res := Classify(tc.in)
			if res.Class != tc.class {
				t.Fatalf("class %q (scores %v), want %q", res.Class, res.Scores, tc.class)
			}
			if len(res.Evidence) == 0 {
				t.Fatalf("no evidence for class %q", tc.class)
			}
			for _, e := range res.Evidence {
				if e.Text == "" || e.RuleID == "" {
					t.Fatalf("evidence without rule/text: %+v", e)
				}
			}
		})
	}
}

func TestClassifyUnknownNeverGuesses(t *testing.T) {
	// Empty: nothing discovered.
	if res := Classify(Input{Target: "empty.test"}); res.Class != ClassUnknown {
		t.Fatalf("empty input class %q, want unknown", res.Class)
	}
	// One endpoint: discovery too thin (a single "/" proves nothing).
	if res := Classify(inputFor("thin.test", ep("/", nil, nil))); res.Class != ClassUnknown {
		t.Fatalf("thin input class %q, want unknown", res.Class)
	}
	// Several generic routes, no class signal: below threshold.
	res := Classify(inputFor("generic.test",
		ep("/", nil, nil),
		ep("/about", nil, nil),
		ep("/contact", nil, nil),
		ep("/privacy", nil, nil),
	))
	if res.Class != ClassUnknown {
		t.Fatalf("generic input class %q, want unknown (scores %v)", res.Class, res.Scores)
	}
	if !strings.Contains(res.Reason, "threshold") {
		t.Errorf("unknown reason %q does not name the threshold", res.Reason)
	}
	// Infrastructure fingerprints are NOT class signals: a
	// Cloudflare/Vercel/HSTS fingerprint on generic routes must
	// not flip the answer to any class.
	res = Classify(Input{Target: "infra.test",
		Fingerprint: map[string]string{"server": "cloudflare", "x-powered-by": "Next.js"},
		Headers:     map[string]string{"https://infra.test": "Strict-Transport-Security: max-age=31536000, Server: cloudflare"},
		Endpoints: []EndpointInput{
			ep("/", nil, nil), ep("/about", nil, nil), ep("/contact", nil, nil),
		}})
	if res.Class != ClassUnknown {
		t.Fatalf("infra-only input class %q, want unknown", res.Class)
	}
}

func TestPlanDiffTwinVsKuashal(t *testing.T) {
	// The two plans must be measurably different: different class,
	// different first hunter, different first payload class, and
	// different tool sets — a google-style target and an
	// amazon-style target must never get the same plan, and neither
	// may the twin and kuashal.tech.
	dir := t.TempDir()
	if err := twin.Setup(dir, 12777); err != nil {
		t.Fatalf("twin.Setup: %v", err)
	}
	twinIn, err := LoadInventoryFile(filepath.Join(dir, "inventory.json"))
	if err != nil {
		t.Fatalf("twin inventory: %v", err)
	}
	twinPlan := BuildPlan(*twinIn)
	kuashalPath := filepath.Join("..", "..", "inventory.json")
	if _, err := os.Stat(kuashalPath); err != nil {
		t.Skip("repo-root inventory.json absent")
	}
	kuIn, err := LoadInventoryFile(kuashalPath)
	if err != nil {
		t.Fatalf("kuashal inventory: %v", err)
	}
	kuPlan := BuildPlan(*kuIn)
	if twinPlan.Class == kuPlan.Class {
		t.Fatalf("both plans class %q — the twin (e-commerce) and kuashal.tech (saas-app) must differ", twinPlan.Class)
	}
	if twinPlan.HunterOrder[0].Module == kuPlan.HunterOrder[0].Module {
		t.Errorf("first hunter identical (%q) for %s vs %s", twinPlan.HunterOrder[0].Module, twinPlan.Class, kuPlan.Class)
	}
	if twinPlan.PayloadClasses[0].Class == kuPlan.PayloadClasses[0].Class {
		t.Errorf("first payload class identical (%q) for %s vs %s", twinPlan.PayloadClasses[0].Class, twinPlan.Class, kuPlan.Class)
	}
	// Tool sets must differ (commerce tools vs SaaS/API tools).
	twinTools, kuTools := map[string]bool{}, map[string]bool{}
	for _, s := range twinPlan.Tools {
		twinTools[s] = true
	}
	for _, s := range kuPlan.Tools {
		kuTools[s] = true
	}
	same := 0
	for s := range twinTools {
		if kuTools[s] {
			same++
		}
	}
	if same == len(twinPlan.Tools) && same == len(kuPlan.Tools) {
		t.Errorf("tool sets identical: %v", twinPlan.Tools)
	}
	// Both plans are advisory and carry their why.
	for _, p := range []*Plan{twinPlan, kuPlan} {
		if !p.Advisory || p.Version != PlanVersion || len(p.Evidence) == 0 || p.Reason == "" {
			t.Errorf("plan %s missing advisory/version/evidence/reason: %+v", p.Class, p)
		}
		if len(p.HunterOrder) == 0 || len(p.PayloadClasses) == 0 || len(p.Tools) == 0 {
			t.Errorf("plan %s has an empty order/tools list", p.Class)
		}
	}
	// Round-trip: the written plan reads back identical.
	outDir := t.TempDir()
	if err := WritePlan(outDir, twinPlan); err != nil {
		t.Fatalf("WritePlan: %v", err)
	}
	back, err := LoadPlan(outDir)
	if err != nil {
		t.Fatalf("LoadPlan: %v", err)
	}
	if back.Class != twinPlan.Class || len(back.HunterOrder) != len(twinPlan.HunterOrder) {
		t.Fatalf("round-trip plan mismatch: %+v vs %+v", back.Class, twinPlan.Class)
	}
	t.Logf("twin plan: class=%s first-hunter=%s first-payload=%s tools=%v",
		twinPlan.Class, twinPlan.HunterOrder[0].Module, twinPlan.PayloadClasses[0].Class, twinPlan.Tools)
	t.Logf("kuashal plan: class=%s first-hunter=%s first-payload=%s tools=%v",
		kuPlan.Class, kuPlan.HunterOrder[0].Module, kuPlan.PayloadClasses[0].Class, kuPlan.Tools)
}

func TestPlanVocabularyIsReal(t *testing.T) {
	// Every hunter module a plan can emit must be a real --modules
	// name, and every payload class must be a real magic slug or
	// one of the correlation layer's identification labels. A plan
	// that names a hunter or payload that does not exist would
	// send the hunt phase somewhere imaginary.
	knownMods := map[string]bool{}
	for _, m := range targets.KnownModules {
		knownMods[m] = true
	}
	allowedPayloads := map[string]bool{
		"secret-exposure": true, "known-cve": true, "auth-logic": true,
	}
	for _, ci := range payloads.MagicClasses() {
		allowedPayloads[ci.ID] = true
	}
	// Exercise every class, including unknown, through BuildPlan.
	fixtures := map[string]Input{
		ClassECommerce: inputFor("s.test", ep("/", nil, nil), ep("/cart", nil, nil), ep("/checkout", nil, nil), ep("/products/1", nil, nil)),
		ClassSaaS:      inputFor("s.test", ep("/", nil, nil), ep("/dashboard", nil, nil), ep("/api/v1/users/me", nil, nil), ep("/login", nil, nil)),
		ClassSearch:    inputFor("s.test", ep("/", nil, nil), ep("/search", []string{"q"}, nil), ep("/images", nil, nil)),
		ClassSocial:    inputFor("s.test", ep("/", nil, nil), ep("/feed", nil, nil), ep("/follow", nil, nil), ep("/messages", nil, nil)),
		ClassContent:   inputFor("s.test", ep("/", nil, nil), ep("/blog", nil, nil), ep("/article/x", nil, nil), ep("/news", nil, nil)),
		ClassAPIOnly:   inputFor("s.test", ep("/", nil, nil), ep("/api/v1/a", nil, nil), ep("/api/v1/b", nil, nil), ep("/api/v1/c", nil, nil), ep("/openapi.json", nil, nil)),
		ClassStatic:    inputFor("s.test", ep("/", nil, nil), ep("/app.js", nil, nil), ep("/style.css", nil, nil)),
		ClassAuthGated: inputFor("s.test", ep("/", nil, nil), ep("/login", nil, nil), ep("/register", nil, nil), ep("/forgot-password", nil, nil), ep("/dashboard", nil, nil)),
		ClassUnknown:   inputFor("s.test", ep("/", nil, nil), ep("/about", nil, nil), ep("/contact", nil, nil)),
	}
	for want, in := range fixtures {
		p := BuildPlan(in)
		if p.Class != want {
			t.Fatalf("fixture for %q classified %q", want, p.Class)
		}
		seen := map[string]bool{}
		for _, h := range p.HunterOrder {
			if !knownMods[h.Module] {
				t.Errorf("plan %s names unknown module %q", want, h.Module)
			}
			if seen[h.Module] {
				t.Errorf("plan %s lists module %q twice", want, h.Module)
			}
			seen[h.Module] = true
			if h.Priority < 1 || h.Reason == "" {
				t.Errorf("plan %s hunter %+v lacks priority/reason", want, h)
			}
		}
		for _, pc := range p.PayloadClasses {
			if !allowedPayloads[pc.Class] {
				t.Errorf("plan %s names unknown payload class %q", want, pc.Class)
			}
			if pc.Priority < 1 || pc.Reason == "" {
				t.Errorf("plan %s payload %+v lacks priority/reason", want, pc)
			}
		}
		// h06 appears only with GraphQL evidence; graphql payload
		// likewise. The SaaS-with-graphql fixture proves the
		// positive case; here none of the fixtures has /graphql.
		for _, h := range p.HunterOrder {
			if h.Module == "h06" {
				t.Errorf("plan %s includes h06 without a GraphQL endpoint", want)
			}
		}
		for _, pc := range p.PayloadClasses {
			if pc.Class == "graphql" {
				t.Errorf("plan %s includes graphql payloads without a GraphQL endpoint", want)
			}
		}
	}
}

func TestGraphQLStepsAppearOnlyWithEvidence(t *testing.T) {
	in := inputFor("gql.test",
		ep("/", nil, nil),
		ep("/dashboard", nil, nil),
		ep("/api/v1/users/me", nil, nil),
		ep("/graphql", nil, nil),
		ep("/login", nil, nil),
	)
	p := BuildPlan(in)
	if p.Class != ClassSaaS {
		t.Fatalf("class %q, want saas-app", p.Class)
	}
	foundHunter, foundPayload := false, false
	for _, h := range p.HunterOrder {
		if h.Module == "h06" {
			foundHunter = true
		}
	}
	for _, pc := range p.PayloadClasses {
		if pc.Class == "graphql" {
			foundPayload = true
		}
	}
	if !foundHunter || !foundPayload {
		t.Fatalf("GraphQL endpoint present but h06=%v graphql-payload=%v", foundHunter, foundPayload)
	}
}

func TestReorderModulesIsAdvisoryOnly(t *testing.T) {
	plan := BuildPlan(inputFor("s.test",
		ep("/", nil, nil), ep("/cart", nil, nil), ep("/checkout", nil, nil), ep("/products/1", nil, nil)))
	if plan.Class != ClassECommerce {
		t.Fatalf("fixture class %q, want e-commerce", plan.Class)
	}
	mods := []string{"a01", "a05", "h02", "h16_clientside", "pack-live", "pack-inventory", "ai-pack", "bugclasses", "psw"}
	got := ReorderModules(mods, plan)
	if len(got) != len(mods) {
		t.Fatalf("reorder changed the set: %v -> %v", mods, got)
	}
	seen := map[string]bool{}
	for _, m := range got {
		seen[m] = true
	}
	for _, m := range mods {
		if !seen[m] {
			t.Fatalf("reorder dropped module %q", m)
		}
	}
	// bugclasses is first in the e-commerce plan, so it must lead.
	if got[0] != "bugclasses" {
		t.Errorf("reordered %v, want bugclasses first", got)
	}
	// A nil plan leaves the order untouched.
	if same := ReorderModules(mods, nil); strings.Join(same, ",") != strings.Join(mods, ",") {
		t.Errorf("nil plan reordered: %v", same)
	}
}

func TestLoadDirFromFlowArtifacts(t *testing.T) {
	// A flow-out dir: state.json + fingerprint/headers/js files.
	// The classifier reads them exactly as the DAG wrote them.
	dir := t.TempDir()
	write := func(name, data string) {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write("state.json", `{"target":"flow.test","endpoints":["https://flow.test/","https://flow.test/cart","https://flow.test/checkout","https://flow.test/products/1"],"fingerprint":{"shop":"shopify"},"js_chunks":["https://flow.test/app.js"]}`)
	write("fingerprint.json", `{"shop":"shopify"}`)
	write("headers.json", `{"https://flow.test":"Server: cloudflare"}`)
	write("js-inventory.json", `{"js_chunks":["https://flow.test/app.js"],"count":1}`)
	in, err := LoadDir(dir)
	if err != nil {
		t.Fatalf("LoadDir: %v", err)
	}
	if res := Classify(*in); res.Class != ClassECommerce {
		t.Fatalf("flow-artifact class %q, want e-commerce (scores %v)", res.Class, res.Scores)
	}
	// Missing dir is an error, not an empty classification.
	if _, err := LoadDir(filepath.Join(dir, "nope")); err == nil {
		t.Fatal("LoadDir on a missing dir succeeded")
	}
}
