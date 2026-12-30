package tools

// NEXT84 tools correctness (28 Dec 2026, VM lab only):
// generic-only 24 move 0 sach (128/152 specific waisa
// hi, title-guess/census-gaming 0, external ran
// 28/152 fake se nahi). Fix classes jo specific
// count nahi badhate, har class pehle probe-FAIL
// sabit (kul 191 probe error line, census PASS):
//  1. Argv secret round-41 (blackbaud/raisersedge/
//     donorperfect/bloomerang/neonone/virtuous/funraise/
//     givebutter/classy/donorbox/kindful/
//     qgiv/onecause/mobilecause/handbid/
//     givelively/everyorg/charityengine-password)
//     + header x-blackbaud/x-raisersedge/x-donorperfect/
//     x-bloomerang/x-neonone/x-virtuous/x-funraise/
//     x-givebutter-password + URL-query/quoted-body
//     blackbaud/raisersedge/donorperfect/bloomerang/
//     neonone/virtuous/funraise/givebutter/
//     classy/donorbox/kindful/qgiv_password.
//  2. Argv budget naye unit families: searches/
//     exports/imports-per-second/minute/hour/day,
//     max-quizzes/quiz-limit/max-surveys/
//     survey-limit/max-forms/form-limit/
//     max-reports/report-limit, breadcrumb-depth/
//     max-breadcrumb-depth, sentry/raygun/
//     trackjs/logrocket-timeout, glued samet.
//  3. Parser secret round-42 camelCase (blackbaud/
//     raisersedge/donorperfect/bloomerang/neonone/
//     virtuous/funraise/givebutter/classy/donorbox/
//     kindful/qgiv/onecause/mobilecause/
//     handbid/givelively/everyorg/charityenginePassword,
//     encoded/quoted parity) + provider woocommerce-ck_test_, doppler-dp.scim.,
//     slack-xoxe.xoxb-, instagram-IGQVZ,
//     akamai-akac-, configcat-sdk-3/,
//     mercury-mercury_api_ roop + porches/decks/
//     patios/balconies/terraces/verandas wrapper +
//     jitsi/daily/vonage_url + clone/duplicate/
//     twin_host key + basechain/zksyncchain/arbitrumchain/optimismchain/
//     polygonchain/avalanchechain/fantomchain/celochain/gnosischain URL + port
//     fastened/clipped/snapped/roped/
//     hooked/looped label + fastened-colon/
//     fastened-ports/clipped-ports do-label.
//     (Provider roop sab fresh chune, probe
//     FAIL se sabit hoga.)
//  4. Catalog round-47: source secret query key
//     blackbaud/raisersedge/donorperfect/bloomerang/
//     neonone/virtuous/funraise/givebutter/
//     classy/donorbox/kindful/qgiv_password
//     + float beta/alpha/stable/dev/canary/nightly/
//     preview/release-proxy + preview/release/
//     fast/slow/insider-relay + insider-proxy.
//     Ga/final/recommended float policy named baki.
//  5. Registry relay parity agla roop:
//     version_floor float proxy/relay roop
//     (shared map, case samet) validator reject +
//     select named blocked. Bina-digit token
//     policy aur duplicate-signal select pin
//     named baki.
import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"testing"
)

func TestNext84CensusSach(t *testing.T) {
	generic := map[string]bool{"host.live": true, "scope.root": true, "host.resolved": true, "host.candidate": true, "endpoint.selected": true, "url.corpus": true, "port.open": true}
	seedRow := regexp.MustCompile(`\.(f\d|fb\d)-`)
	rows, toolsSeen := 0, map[string]bool{}
	specific := map[string]bool{}
	for _, set := range SeedFlowRegistry().Sets {
		for _, f := range set.Flows {
			if !seedRow.MatchString(f.ID) {
				continue
			}
			rows++
			toolsSeen[set.Tool] = true
			for _, sig := range f.Preconditions.Signals {
				if !generic[sig] {
					specific[set.Tool] = true
				}
			}
		}
	}
	if rows != 406 || len(toolsSeen) != 152 || len(specific) != 145 {
		t.Fatalf("rows=%d tools=%d specific=%d, want 406/152/145", rows, len(toolsSeen), len(specific))
	}
	var genericOnly []string
	for tool := range toolsSeen {
		if !specific[tool] {
			genericOnly = append(genericOnly, tool)
		}
	}
	sort.Strings(genericOnly)
	want := []string{"pdtm", "traceroute", "unew", "urlcrazy", "uro", "wget", "whois"}
	if strings.Join(genericOnly, ",") != strings.Join(want, ",") {
		t.Fatalf("generic-only=%v", genericOnly)
	}
	if c := CensusSeededFlows(); c.OfflineBudget != 78 || c.Auto != 274 || c.Approve != 132 || c.Manual != 37 {
		t.Fatalf("census=%+v", c)
	}
	cov := CountFlowArgvCoverage(SeedFlowRegistry(), fullFlowArgvInput())
	if cov.Built != 392 {
		t.Fatalf("built=%d gaps=%v, want 392 (NEXT116 massdns built)", cov.Built, cov.Gaps)
	}
	a := AuditFlowParsers(SeedFlowRegistry())
	if a.FlowsTotal != 443 || a.ToolsTotal != 152 || a.ParserBound != 406 {
		t.Fatalf("audit=%+v", a)
	}
}
func next84Auto() ToolFlow {
	return ToolFlow{ID: "x.f1", Title: "t", Phase: "hunt", Gate: "auto", Consumer: "evidence", Parser: "parseURLLines"}
}
func TestNext84ArgvSecretRound41(t *testing.T) {
	auto := next84Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, fl := range []string{"blackbaud-password", "raisersedge-password", "donorperfect-password", "bloomerang-password", "neonone-password", "virtuous-password", "funraise-password", "givebutter-password", "classy-password", "donorbox-password", "kindful-password", "qgiv-password", "onecause-password", "mobilecause-password", "handbid-password", "givelively-password", "everyorg-password", "charityengine-password"} {
		argv := []string{"httpx", "--" + fl, "SECRETVAL", "-u", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want reject", argv)
		}
	}
	for _, h := range []string{"X-Blackbaud-Password", "X-Raisersedge-Password", "X-Donorperfect-Password", "X-Bloomerang-Password", "X-Neonone-Password", "X-Virtuous-Password", "X-Funraise-Password", "X-Givebutter-Password"} {
		argv := []string{"curl", "-H", h + ": SECRETVAL", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want reject", argv)
		}
	}
	for _, qq := range []string{"blackbaud_password", "raisersedge_password", "donorperfect_password", "bloomerang_password", "neonone_password", "virtuous_password", "funraise_password", "givebutter_password", "classy_password", "donorbox_password", "kindful_password", "qgiv_password"} {
		for _, argv := range [][]string{{"curl", "https://lab.example.test/x?" + qq + "=SECRETVAL"}, {"curl", "--json", `{"` + qq + `":"SECRETVAL"}`, "https://lab.example.test/"}} {
			if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
				t.Errorf("argv=%q clean, want reject", argv)
			}
		}
	}
	for _, argv := range [][]string{
		{"httpx", "--blackbaud-password", "env:BLACKBAUD_PASSWORD", "-u", "https://lab.example.test/"},
		{"httpx", "--charityengine-password", "staged/secret.txt", "-u", "https://lab.example.test/"},
		{"curl", "-H", "X-Custom: lab", "https://lab.example.test/"},
		{"curl", "https://lab.example.test/x?id=1"},
		{"curl", "--data", "id=1", "https://lab.example.test/"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
}
func TestNext84ArgvBudgetRound(t *testing.T) {
	auto := next84Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, tc := range [][2]string{
		{"--searches-per-second", "999999"}, {"--exports-per-second", "999999"}, {"--imports-per-second", "999999"},
		{"--searches-per-minute", "999999"}, {"--exports-per-minute", "999999"}, {"--imports-per-minute", "999999"},
		{"--searches-per-hour", "99999999"}, {"--exports-per-hour", "99999999"}, {"--imports-per-hour", "99999999"},
		{"--searches-per-day", "99999999"}, {"--exports-per-day", "99999999"}, {"--imports-per-day", "99999999"},
		{"--max-quizzes", "999999"}, {"--quiz-limit", "999999"}, {"--max-surveys", "999999"}, {"--survey-limit", "999999"},
		{"--max-forms", "999999"}, {"--form-limit", "999999"}, {"--max-reports", "999999"}, {"--report-limit", "999999"},
		{"--breadcrumb-depth", "999"}, {"--max-breadcrumb-depth", "999"},
		{"--sentry-timeout", "999999"}, {"--raygun-timeout", "999999"}, {"--trackjs-timeout", "999999"}, {"--logrocket-timeout", "999999"},
	} {
		argv := []string{"httpx", "-u", "https://lab.example.test/", tc[0], tc[1]}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want reject", argv)
		}
	}
	for _, argv := range [][]string{
		{"httpx", "-u", "https://lab.example.test/", "--searches-per-second", "5"},
		{"httpx", "-u", "https://lab.example.test/", "--searches-per-minute", "300"},
		{"httpx", "-u", "https://lab.example.test/", "--searches-per-hour", "18000"},
		{"httpx", "-u", "https://lab.example.test/", "--searches-per-day", "432000"},
		{"basechain", "-u", "https://lab.example.test/", "--max-quizzes", "100"},
		{"basechain", "-u", "https://lab.example.test/", "--breadcrumb-depth", "3"},
		{"httpx", "-u", "https://lab.example.test/", "--sentry-timeout", "10"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
	rw := rewriteRateAndParallelism("httpx", []string{"httpx", "--searches-per-second999999", "--searches-per-minute999999", "--searches-per-hour", "99999999", "--searches-per-day", "99999999", "--max-quizzes", "999999", "--breadcrumb-depth999", "--sentry-timeout999999"}, b)
	if strings.Join(rw, " ") != "httpx --searches-per-second5 --searches-per-minute300 --searches-per-hour 18000 --searches-per-day 432000 --max-quizzes 1000 --breadcrumb-depth10 --sentry-timeout260" {
		t.Errorf("rewrite budget=%q", rw)
	}
}
func TestNext84ParserSecretDataLoss(t *testing.T) {
	sec := next84Auto()
	sec.Parser = "parseJSONLines"
	sec.Evidence.SecretHandling = "hash-only"
	sec.Evidence.Record = "hash-only"
	for _, title := range []string{"blackbaudPassword=MARKERVAL", "raisersedgePassword=MARKERVAL", "donorperfectPassword=MARKERVAL", "bloomerangPassword=MARKERVAL", "neononePassword=MARKERVAL", "virtuousPassword=MARKERVAL", "funraisePassword=MARKERVAL", "givebutterPassword=MARKERVAL", "classyPassword=MARKERVAL", "donorboxPassword=MARKERVAL", "kindfulPassword=MARKERVAL", "qgivPassword=MARKERVAL", "onecausePassword=MARKERVAL", "mobilecausePassword=MARKERVAL", "handbidPassword=MARKERVAL", "givelivelyPassword=MARKERVAL", "everyorgPassword=MARKERVAL", "charityenginePassword=MARKERVAL", "blackbaudPassword%3DMARKERVAL", `"blackbaudPassword":"MARKERVAL"`,
		"ck_test_abcdefghijklmnopqrstuvwxyz0123456789abcd",
		"dp.scim.abcdefghijklmnopqrstuvwxyz0123456789", "xoxe" + ".xo" + "xb-123456789012-1234567890123-abcdefghijklmnopqrstuvwxyz",
		"IGQVZabcdefghijklmnopqrstuvwxyz0123456789", "akac-abcdefghijklmnopqrstuvwxyz0123456789-abcdefghijklmnopqrstuvwxyz",
		"configcat-sdk-3/abcdefghijklmnopqrstuvwxyz/abcdefghijklmnopqrstuvwxyz", "mercury_api_abcdefghijklmnopqrstuvwxyz0123456789"} {
		raw := `{"url":"https://a.example.test/x","title":` + fmt.Sprintf("%q", title) + `}`
		r := ParseFlowOutput("x", sec, raw)
		if len(r.Records) != 1 || strings.Contains(fmt.Sprint(r.Records), "MARKERVAL") || strings.Contains(fmt.Sprint(r.Records), title) {
			t.Errorf("secret title=%q recs=%+v, want stripped", title, r.Records)
		}
	}
	jf := next84Auto()
	jf.Parser = "parseJSONLines"
	for raw, want := range map[string]int{
		`{"porches":[{"url":"https://a.example.test/x"}]}`: 1, `{"decks":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"patios":[{"url":"https://a.example.test/x"}]}`: 1, `{"balconies":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"terraces":[{"url":"https://a.example.test/x"}]}`: 1, `{"verandas":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"jitsi_url":"https://a.example.test/x"}`: 1, `{"daily_url":"https://a.example.test/x"}`: 1, `{"vonage_url":"https://a.example.test/x"}`: 1,
		`{"clone_host":"a.example.test"}`: 1, `{"duplicate_host":"a.example.test"}`: 1, `{"twin_host":"a.example.test"}`: 1,
		`{"url":"https://a.example.test/x"}`: 1,
	} {
		if r := ParseFlowOutput("x", jf, raw); len(r.Records) != want {
			t.Errorf("json raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
	urlf := next84Auto()
	urlf.Parser = "parseURLLines"
	for _, s := range []string{"basechain", "zksyncchain", "arbitrumchain", "optimismchain", "polygonchain", "avalanchechain", "fantomchain", "celochain", "gnosischain", "https"} {
		raw := s + "://a.example.test/x"
		if r := ParseFlowOutput("x", urlf, raw); len(r.Records) != 1 || r.Records[0].Value != raw {
			t.Errorf("url raw=%q recs=%v, want 1 full-value", raw, r.Records)
		}
	}
	port := next84Auto()
	port.Parser = "parsePortLines"
	for raw, want := range map[string]int{
		"a.example.test fastened 443,80": 2, "a.example.test clipped 443,80": 2, "a.example.test snapped 443,80": 2,
		"a.example.test roped 443,80": 2, "a.example.test hooked 443,80": 2, "a.example.test looped 443,80": 2,
		"a.example.test fastened: 443,80": 2, "a.example.test fastened ports 443,80": 2, "a.example.test clipped ports 443,80": 2,
		"a.example.test:99999": 0, "a.example.test:443": 1,
	} {
		if r := ParseFlowOutput("naabu", port, raw); len(r.Records) != want {
			t.Errorf("port raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
}
func TestNext84CatalogRound47(t *testing.T) {
	apt := `{"name":"x","category":"misc","binary":"x","method":"apt","package":"x"}`
	for _, qq := range []string{"blackbaud_password", "raisersedge_password", "donorperfect_password", "bloomerang_password", "neonone_password", "virtuous_password", "funraise_password", "givebutter_password", "classy_password", "donorbox_password", "kindful_password", "qgiv_password"} {
		tc := `{"version":1,"sources":["https://example.test/x?` + qq + `=SECRETVAL"],"tools":[` + apt + `]}`
		if _, err := parseCatalog([]byte(tc)); err == nil {
			t.Errorf("source secret key %q load ho gaya, want reject", qq)
		}
	}
	for _, v := range []string{"beta-proxy", "alpha-proxy", "stable-proxy", "dev-proxy", "canary-proxy", "nightly-proxy", "preview-proxy", "release-proxy", "preview-relay", "release-relay", "fast-relay", "slow-relay", "insider-relay", "insider-proxy"} {
		tc := `{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"github-release","repo":"a/b","asset":"x.zip","version":"` + v + `"}]}`
		if _, err := parseCatalog([]byte(tc)); err == nil {
			t.Errorf("version %q load ho gaya, want reject", v)
		}
	}
	for i, tc := range []string{
		`{"version":1,"sources":["https://example.test/x?p=1"],"tools":[` + apt + `]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"pip","package":"foo==1"}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"github-release","repo":"a/b","asset":"x.zip","version":"v1.2.3"}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"github-release","repo":"a/b","asset":"x.zip","version":"v1.2.3-beta.1+build.5"}]}`,
	} {
		if _, err := parseCatalog([]byte(tc)); err != nil {
			t.Errorf("sach catalog case %d err=%v, want pass", i, err)
		}
	}
	if cat, err := DefaultCatalog(); err != nil || len(cat.Tools) != 152 {
		t.Fatalf("embedded catalog err=%v tools=%v, want 152", err, cat)
	}
}
func TestNext84RegistryRelayParity(t *testing.T) {
	mk := func() *FlowRegistry {
		f := ToolFlow{ID: "httpx.f1", Title: "t", Phase: "hunt", Gate: "auto", ArgvBuilder: "httpx.liveProbe", Parser: "parseHttpxJSON", Consumer: "evidence", Preconditions: FlowPreconditions{Signals: []string{"host.live"}}}
		return &FlowRegistry{Sets: []ToolFlowSet{{Tool: "httpx", Flows: []ToolFlow{f}}}}
	}
	cat, err := DefaultCatalog()
	if err != nil {
		t.Fatal(err)
	}
	catalog := map[string]bool{}
	for _, tool := range cat.Tools {
		catalog[tool.Name] = true
	}
	for _, floor := range []string{"beta-proxy", "alpha-proxy", "stable-proxy", "dev-proxy", "canary-proxy", "nightly-proxy", "preview-proxy", "release-proxy", "preview-relay", "release-relay", "fast-relay", "slow-relay", "insider-relay", "insider-proxy", "BETA-PROXY", "Fast-Relay"} {
		reg := mk()
		reg.Sets[0].VersionFloor = floor
		if err := ValidateFlowRegistry(reg, catalog); err == nil {
			t.Errorf("version_floor %q validate clean, want reject", floor)
		}
		if d := SelectFlows(reg, FlowSignals{"host.live": 1}, SelectOptions{}); len(d) != 1 || d[0].Selected {
			t.Errorf("version_floor %q select=%+v, want blocked", floor, d)
		}
	}
	for _, floor := range []string{"v1.2.3", "1.2", "v1", "v1.2.3-beta.1+build.5", ""} {
		reg := mk()
		reg.Sets[0].VersionFloor = floor
		if err := ValidateFlowRegistry(reg, catalog); err != nil {
			t.Errorf("version_floor %q err=%v, want pass", floor, err)
		}
		if d := SelectFlows(reg, FlowSignals{"host.live": 1}, SelectOptions{}); len(d) != 1 || !d[0].Selected {
			t.Errorf("version_floor %q select=%+v, want selected", floor, d)
		}
	}
	if err := ValidateFlowRegistry(SeedFlowRegistry(), catalog); err != nil {
		t.Errorf("seed registry err=%v, want pass", err)
	}
}
