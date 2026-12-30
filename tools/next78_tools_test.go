package tools

// NEXT78 tools correctness (28 Dec 2026, VM lab only):
// generic-only 24 move 0 sach (128/152 specific waisa
// hi, title-guess/census-gaming 0, external ran
// 28/152 fake se nahi). Fix classes jo specific
// count nahi badhate, har class pehle probe-FAIL
// sabit (kul 190 probe error line, census PASS):
//  1. Argv secret round-35 (appfolio/buildium/
//     yardi/realpage/entrata/resman/propertyware/
//     rentmanager/doorloop/tenantcloud/baselane/
//     zillow/redfin/compass/followupboss/
//     kvcore/boomtown/costar-password)
//     + header x-appfolio/x-buildium/x-yardi/
//     x-realpage/x-entrata/x-resman/x-propertyware/
//     x-rentmanager-password + URL-query/quoted-body
//     appfolio/buildium/yardi/realpage/
//     entrata/resman/propertyware/rentmanager/
//     doorloop/tenantcloud/baselane/zillow_password.
//  2. Argv budget naye unit families: signals/
//     callbacks/digests-per-second/minute/hour/day,
//     max-units/unit-limit/max-leases/
//     lease-limit/max-doors/door-limit/
//     max-slots/slot-limit, chain-depth/
//     max-chain-depth, sisense/thoughtspot/
//     microstrategy/cognos-timeout, glued samet.
//  3. Parser secret round-36 camelCase (appfolio/
//     buildium/yardi/realpage/entrata/
//     resman/propertyware/rentmanager/doorloop/tenantcloud/
//     baselane/zillow/redfin/compass/
//     followupboss/kvcore/boomtown/costarPassword,
//     encoded/quoted parity) + provider midtrans-
//     Mid-server/braintree-access_token$sandbox/
//     matrix-syt_/pubnub-pub-c/sub-c/mandrill-md-/
//     asana-1/digits:hex32 roop + cohorts/intakes/
//     syndicates/consortia/alliances/federations wrapper +
//     teams/zoom/meet_url + portal/admin/
//     tenant_host key + karura/shiden/altair/centrifuge/
//     phala/khala/interlay/kintsugi/darwinia URL + port
//     plotted/graphed/diagrammed/sketched/
//     outlined/annotated label + plotted-colon/
//     plotted-ports/graphed-ports do-label.
//     (Provider roop sab fresh chune, probe
//     FAIL se sabit hoga.)
//  4. Catalog round-41: source secret query key
//     appfolio/buildium/yardi/realpage/
//     entrata/resman/propertyware/rentmanager/
//     doorloop/tenantcloud/baselane/zillow_password
//     + float beta/alpha/stable/dev/canary/nightly/
//     preview/release-agent + preview/release/
//     fast/slow/insider-runtime + insider-agent.
//     Ga/final/recommended float policy named baki.
//  5. Registry runtime parity agla roop:
//     version_floor float agent/runtime roop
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

func TestNext78CensusSach(t *testing.T) {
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
func next78Auto() ToolFlow {
	return ToolFlow{ID: "x.f1", Title: "t", Phase: "hunt", Gate: "auto", Consumer: "evidence", Parser: "parseURLLines"}
}
func TestNext78ArgvSecretRound35(t *testing.T) {
	auto := next78Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, fl := range []string{"appfolio-password", "buildium-password", "yardi-password", "realpage-password", "entrata-password", "resman-password", "propertyware-password", "rentmanager-password", "doorloop-password", "tenantcloud-password", "baselane-password", "zillow-password", "redfin-password", "compass-password", "followupboss-password", "kvcore-password", "boomtown-password", "costar-password"} {
		argv := []string{"httpx", "--" + fl, "SECRETVAL", "-u", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, h := range []string{"X-Appfolio-Password", "X-Buildium-Password", "X-Yardi-Password", "X-Realpage-Password", "X-Entrata-Password", "X-Resman-Password", "X-Propertyware-Password", "X-Rentmanager-Password"} {
		argv := []string{"curl", "-H", h + ": SECRETVAL", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, qq := range []string{"appfolio_password", "buildium_password", "yardi_password", "realpage_password", "entrata_password", "resman_password", "propertyware_password", "rentmanager_password", "doorloop_password", "tenantcloud_password", "baselane_password", "zillow_password"} {
		for _, argv := range [][]string{{"curl", "https://lab.example.test/x?" + qq + "=SECRETVAL"}, {"curl", "--json", `{"` + qq + `":"SECRETVAL"}`, "https://lab.example.test/"}} {
			if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
				t.Errorf("argv=%q clean, want refuse", argv)
			}
		}
	}
	for _, argv := range [][]string{
		{"httpx", "--appfolio-password", "env:APPFOLIO_PASSWORD", "-u", "https://lab.example.test/"},
		{"httpx", "--costar-password", "staged/secret.txt", "-u", "https://lab.example.test/"},
		{"curl", "-H", "X-Custom: lab", "https://lab.example.test/"},
		{"curl", "https://lab.example.test/x?id=1"},
		{"curl", "--data", "id=1", "https://lab.example.test/"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
}
func TestNext78ArgvBudgetRound(t *testing.T) {
	auto := next78Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, tc := range [][2]string{
		{"--signals-per-second", "999999"}, {"--callbacks-per-second", "999999"}, {"--digests-per-second", "999999"},
		{"--signals-per-minute", "999999"}, {"--callbacks-per-minute", "999999"}, {"--digests-per-minute", "999999"},
		{"--signals-per-hour", "99999999"}, {"--callbacks-per-hour", "99999999"}, {"--digests-per-hour", "99999999"},
		{"--signals-per-day", "99999999"}, {"--callbacks-per-day", "99999999"}, {"--digests-per-day", "99999999"},
		{"--max-units", "999999"}, {"--unit-limit", "999999"}, {"--max-leases", "999999"}, {"--lease-limit", "999999"},
		{"--max-doors", "999999"}, {"--door-limit", "999999"}, {"--max-slots", "999999"}, {"--slot-limit", "999999"},
		{"--chain-depth", "999"}, {"--max-chain-depth", "999"},
		{"--sisense-timeout", "999999"}, {"--thoughtspot-timeout", "999999"}, {"--microstrategy-timeout", "999999"}, {"--cognos-timeout", "999999"},
	} {
		argv := []string{"httpx", "-u", "https://lab.example.test/", tc[0], tc[1]}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, argv := range [][]string{
		{"httpx", "-u", "https://lab.example.test/", "--signals-per-second", "5"},
		{"httpx", "-u", "https://lab.example.test/", "--signals-per-minute", "300"},
		{"httpx", "-u", "https://lab.example.test/", "--signals-per-hour", "18000"},
		{"httpx", "-u", "https://lab.example.test/", "--signals-per-day", "432000"},
		{"kintsugi", "-u", "https://lab.example.test/", "--max-units", "100"},
		{"kintsugi", "-u", "https://lab.example.test/", "--chain-depth", "3"},
		{"httpx", "-u", "https://lab.example.test/", "--sisense-timeout", "10"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
	rw := rewriteRateAndParallelism("httpx", []string{"httpx", "--signals-per-second999999", "--signals-per-minute999999", "--signals-per-hour", "99999999", "--signals-per-day", "99999999", "--max-units", "999999", "--chain-depth999", "--sisense-timeout999999"}, b)
	if strings.Join(rw, " ") != "httpx --signals-per-second5 --signals-per-minute300 --signals-per-hour 18000 --signals-per-day 432000 --max-units 1000 --chain-depth10 --sisense-timeout260" {
		t.Errorf("rewrite budget=%q", rw)
	}
}
func TestNext78ParserSecretDataLoss(t *testing.T) {
	sec := next78Auto()
	sec.Parser = "parseJSONLines"
	sec.Evidence.SecretHandling = "hash-only"
	sec.Evidence.Record = "hash-only"
	for _, title := range []string{"appfolioPassword=MARKERVAL", "buildiumPassword=MARKERVAL", "yardiPassword=MARKERVAL", "realpagePassword=MARKERVAL", "entrataPassword=MARKERVAL", "resmanPassword=MARKERVAL", "propertywarePassword=MARKERVAL", "rentmanagerPassword=MARKERVAL", "doorloopPassword=MARKERVAL", "tenantcloudPassword=MARKERVAL", "baselanePassword=MARKERVAL", "zillowPassword=MARKERVAL", "redfinPassword=MARKERVAL", "compassPassword=MARKERVAL", "followupbossPassword=MARKERVAL", "kvcorePassword=MARKERVAL", "boomtownPassword=MARKERVAL", "costarPassword=MARKERVAL", "appfolioPassword%3DMARKERVAL", `"appfolioPassword":"MARKERVAL"`,
		"Mid-server-abcdefghijklmnopqrstuvwxyz0123456789",
		"access_token$sandbox$0123456789abcdef$0123456789abcdef0123456789abcdef", "syt_abcdefghijklmnopqrstuvwxyz0123456789",
		"pub-c-01234567-89ab-cdef-0123-456789abcdef", "sub-c-01234567-89ab-cdef-0123-456789abcdef",
		"md-abcdefghijklmnopqrstuvwxyz0123456789", "1/12"+"34567890123456:0123456789abcdef0123456789abcdef"} {
		raw := `{"url":"https://a.example.test/x","title":` + fmt.Sprintf("%q", title) + `}`
		r := ParseFlowOutput("x", sec, raw)
		if len(r.Records) != 1 || strings.Contains(fmt.Sprint(r.Records), "MARKERVAL") || strings.Contains(fmt.Sprint(r.Records), title) {
			t.Errorf("secret title=%q recs=%+v, want stripped", title, r.Records)
		}
	}
	jf := next78Auto()
	jf.Parser = "parseJSONLines"
	for raw, want := range map[string]int{
		`{"cohorts":[{"url":"https://a.example.test/x"}]}`: 1, `{"intakes":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"syndicates":[{"url":"https://a.example.test/x"}]}`: 1, `{"consortia":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"alliances":[{"url":"https://a.example.test/x"}]}`: 1, `{"federations":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"teams_url":"https://a.example.test/x"}`: 1, `{"zoom_url":"https://a.example.test/x"}`: 1, `{"meet_url":"https://a.example.test/x"}`: 1,
		`{"portal_host":"a.example.test"}`: 1, `{"admin_host":"a.example.test"}`: 1, `{"tenant_host":"a.example.test"}`: 1,
		`{"url":"https://a.example.test/x"}`: 1,
	} {
		if r := ParseFlowOutput("x", jf, raw); len(r.Records) != want {
			t.Errorf("json raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
	urlf := next78Auto()
	urlf.Parser = "parseURLLines"
	for _, s := range []string{"karura", "shiden", "altair", "centrifuge", "phala", "khala", "interlay", "kintsugi", "darwinia", "https"} {
		raw := s + "://a.example.test/x"
		if r := ParseFlowOutput("x", urlf, raw); len(r.Records) != 1 || r.Records[0].Value != raw {
			t.Errorf("url raw=%q recs=%v, want 1 full-value", raw, r.Records)
		}
	}
	port := next78Auto()
	port.Parser = "parsePortLines"
	for raw, want := range map[string]int{
		"a.example.test plotted 443,80": 2, "a.example.test graphed 443,80": 2, "a.example.test diagrammed 443,80": 2,
		"a.example.test sketched 443,80": 2, "a.example.test outlined 443,80": 2, "a.example.test annotated 443,80": 2,
		"a.example.test plotted: 443,80": 2, "a.example.test plotted ports 443,80": 2, "a.example.test graphed ports 443,80": 2,
		"a.example.test:99999": 0, "a.example.test:443": 1,
	} {
		if r := ParseFlowOutput("naabu", port, raw); len(r.Records) != want {
			t.Errorf("port raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
}
func TestNext78CatalogRound41(t *testing.T) {
	apt := `{"name":"x","category":"misc","binary":"x","method":"apt","package":"x"}`
	for _, qq := range []string{"appfolio_password", "buildium_password", "yardi_password", "realpage_password", "entrata_password", "resman_password", "propertyware_password", "rentmanager_password", "doorloop_password", "tenantcloud_password", "baselane_password", "zillow_password"} {
		tc := `{"version":1,"sources":["https://example.test/x?` + qq + `=SECRETVAL"],"tools":[` + apt + `]}`
		if _, err := parseCatalog([]byte(tc)); err == nil {
			t.Errorf("source secret key %q load ho gaya, want reject", qq)
		}
	}
	for _, v := range []string{"beta-agent", "alpha-agent", "stable-agent", "dev-agent", "canary-agent", "nightly-agent", "preview-agent", "release-agent", "preview-runtime", "release-runtime", "fast-runtime", "slow-runtime", "insider-runtime", "insider-agent"} {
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
func TestNext78RegistryRuntimeParity(t *testing.T) {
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
	for _, floor := range []string{"beta-agent", "alpha-agent", "stable-agent", "dev-agent", "canary-agent", "nightly-agent", "preview-agent", "release-agent", "preview-runtime", "release-runtime", "fast-runtime", "slow-runtime", "insider-runtime", "insider-agent", "BETA-MODULE", "Fast-Runtime"} {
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
