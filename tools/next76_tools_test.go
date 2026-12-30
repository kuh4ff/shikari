package tools

// NEXT76 tools correctness (28 Dec 2026, VM lab only):
// generic-only 24 move 0 sach (128/152 specific waisa
// hi, title-guess/census-gaming 0, external ran
// 28/152 fake se nahi). Fix classes jo specific
// count nahi badhate, har class pehle probe-FAIL
// sabit (kul 192 probe error line, census PASS):
//  1. Argv secret round-33 (dentrix/eaglesoft/
//     opendental/planetdds/tab32/axiium/carestream/
//     henryschein/dentech/ortho2/gaidge/
//     weave/nexhealth/rhinogram/solutionreach/
//     revenuewell/demandforce/podium-password)
//     + header x-dentrix/x-eaglesoft/x-opendental/
//     x-planetdds/x-tab32/x-axiium/x-carestream/
//     x-henryschein-password + URL-query/quoted-body
//     dentrix/eaglesoft/opendental/planetdds/
//     tab32/axiium/carestream/henryschein/
//     dentech/ortho2/gaidge/weave_password.
//  2. Argv budget naye unit families: pings/
//     beacons/notifications-per-second/minute/hour/day,
//     max-members/member-limit/max-students/
//     student-limit/max-employees/employee-limit/
//     max-seats/seat-limit, menu-depth/
//     max-menu-depth, mode/periscope/
//     chartio/redash-timeout, glued samet.
//  3. Parser secret round-34 camelCase (dentrix/
//     eaglesoft/opendental/planetdds/tab32/
//     axiium/carestream/henryschein/dentech/ortho2/
//     gaidge/weave/nexhealth/rhinogram/
//     solutionreach/revenuewell/demandforce/podiumPassword,
//     encoded/quoted parity) + provider shopify-
//     shpu_/mailgun-pubkey-/ghost-hex24:hex64/
//     adyen-AQE/grafana-eyJr/doppler-dp.sa./
//     stripe-uk_live_ roop (xoxe.xoxp- probe me
//     pehle se redacted tha, swap kiya) + departments/divisions/
//     branches/offices/regions/districts wrapper +
//     tiktok/instagram/reddit_url + cache/queue/
//     asset_host key + starknet/zora/morph/lisk/
//     unichain/soneium/hemi/swell/berachain URL + port
//     inventoried/catalogued/cataloged/characterized/
//     assessed/evaluated label + inventoried-colon/
//     inventoried-ports/catalogued-ports do-label.
//     (Provider roop sab fresh chune, probe
//     FAIL se sabit hoga.)
//  4. Catalog round-39: source secret query key
//     dentrix/eaglesoft/opendental/planetdds/
//     tab32/axiium/carestream/henryschein/
//     dentech/ortho2/gaidge/weave_password
//     + float beta/alpha/stable/dev/canary/nightly/
//     preview/release-module + preview/release/
//     fast/slow/insider-kernel + insider-module.
//     Ga/final/recommended float policy named baki.
//  5. Registry runtime parity agla roop:
//     version_floor float module/kernel roop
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

func TestNext76CensusSach(t *testing.T) {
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
func next76Auto() ToolFlow {
	return ToolFlow{ID: "x.f1", Title: "t", Phase: "hunt", Gate: "auto", Consumer: "evidence", Parser: "parseURLLines"}
}
func TestNext76ArgvSecretRound33(t *testing.T) {
	auto := next76Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, fl := range []string{"dentrix-password", "eaglesoft-password", "opendental-password", "planetdds-password", "tab32-password", "axiium-password", "carestream-password", "henryschein-password", "dentech-password", "ortho2-password", "gaidge-password", "weave-password", "nexhealth-password", "rhinogram-password", "solutionreach-password", "revenuewell-password", "demandforce-password", "podium-password"} {
		argv := []string{"httpx", "--" + fl, "SECRETVAL", "-u", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, h := range []string{"X-Dentrix-Password", "X-Eaglesoft-Password", "X-Opendental-Password", "X-Planetdds-Password", "X-Tab32-Password", "X-Axiium-Password", "X-Carestream-Password", "X-Henryschein-Password"} {
		argv := []string{"curl", "-H", h + ": SECRETVAL", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, qq := range []string{"dentrix_password", "eaglesoft_password", "opendental_password", "planetdds_password", "tab32_password", "axiium_password", "carestream_password", "henryschein_password", "dentech_password", "ortho2_password", "gaidge_password", "weave_password"} {
		for _, argv := range [][]string{{"curl", "https://lab.example.test/x?" + qq + "=SECRETVAL"}, {"curl", "--json", `{"` + qq + `":"SECRETVAL"}`, "https://lab.example.test/"}} {
			if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
				t.Errorf("argv=%q clean, want refuse", argv)
			}
		}
	}
	for _, argv := range [][]string{
		{"httpx", "--dentrix-password", "env:DENTRIX_PASSWORD", "-u", "https://lab.example.test/"},
		{"httpx", "--podium-password", "staged/secret.txt", "-u", "https://lab.example.test/"},
		{"curl", "-H", "X-Custom: lab", "https://lab.example.test/"},
		{"curl", "https://lab.example.test/x?id=1"},
		{"curl", "--data", "id=1", "https://lab.example.test/"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
}
func TestNext76ArgvBudgetRound(t *testing.T) {
	auto := next76Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, tc := range [][2]string{
		{"--pings-per-second", "999999"}, {"--beacons-per-second", "999999"}, {"--notifications-per-second", "999999"},
		{"--pings-per-minute", "999999"}, {"--beacons-per-minute", "999999"}, {"--notifications-per-minute", "999999"},
		{"--pings-per-hour", "99999999"}, {"--beacons-per-hour", "99999999"}, {"--notifications-per-hour", "99999999"},
		{"--pings-per-day", "99999999"}, {"--beacons-per-day", "99999999"}, {"--notifications-per-day", "99999999"},
		{"--max-members", "999999"}, {"--member-limit", "999999"}, {"--max-students", "999999"}, {"--student-limit", "999999"},
		{"--max-employees", "999999"}, {"--employee-limit", "999999"}, {"--max-seats", "999999"}, {"--seat-limit", "999999"},
		{"--menu-depth", "999"}, {"--max-menu-depth", "999"},
		{"--mode-timeout", "999999"}, {"--periscope-timeout", "999999"}, {"--chartio-timeout", "999999"}, {"--redash-timeout", "999999"},
	} {
		argv := []string{"httpx", "-u", "https://lab.example.test/", tc[0], tc[1]}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, argv := range [][]string{
		{"httpx", "-u", "https://lab.example.test/", "--pings-per-second", "5"},
		{"httpx", "-u", "https://lab.example.test/", "--pings-per-minute", "300"},
		{"httpx", "-u", "https://lab.example.test/", "--pings-per-hour", "18000"},
		{"httpx", "-u", "https://lab.example.test/", "--pings-per-day", "432000"},
		{"katana", "-u", "https://lab.example.test/", "--max-members", "100"},
		{"katana", "-u", "https://lab.example.test/", "--menu-depth", "3"},
		{"httpx", "-u", "https://lab.example.test/", "--mode-timeout", "10"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
	rw := rewriteRateAndParallelism("httpx", []string{"httpx", "--pings-per-second999999", "--pings-per-minute999999", "--pings-per-hour", "99999999", "--pings-per-day", "99999999", "--max-members", "999999", "--menu-depth999", "--mode-timeout999999"}, b)
	if strings.Join(rw, " ") != "httpx --pings-per-second5 --pings-per-minute300 --pings-per-hour 18000 --pings-per-day 432000 --max-members 1000 --menu-depth10 --mode-timeout260" {
		t.Errorf("rewrite budget=%q", rw)
	}
}
func TestNext76ParserSecretDataLoss(t *testing.T) {
	sec := next76Auto()
	sec.Parser = "parseJSONLines"
	sec.Evidence.SecretHandling = "hash-only"
	sec.Evidence.Record = "hash-only"
	for _, title := range []string{"dentrixPassword=MARKERVAL", "eaglesoftPassword=MARKERVAL", "opendentalPassword=MARKERVAL", "planetddsPassword=MARKERVAL", "tab32Password=MARKERVAL", "axiiumPassword=MARKERVAL", "carestreamPassword=MARKERVAL", "henryscheinPassword=MARKERVAL", "dentechPassword=MARKERVAL", "ortho2Password=MARKERVAL", "gaidgePassword=MARKERVAL", "weavePassword=MARKERVAL", "nexhealthPassword=MARKERVAL", "rhinogramPassword=MARKERVAL", "solutionreachPassword=MARKERVAL", "revenuewellPassword=MARKERVAL", "demandforcePassword=MARKERVAL", "podiumPassword=MARKERVAL", "dentrixPassword%3DMARKERVAL", `"dentrixPassword":"MARKERVAL"`,
		"shpu_abcdefghijklmnopqrstuvwxyz0123456789",
		"pubkey-0123456789abcdef0123456789abcdef", "0123456789abcdef01234567:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
		"AQEabcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJ", "eyJrIjoia2V5X2lkIiwibiI6ImFiY2RlZmdoaWprbG1ub3BxcnN0dXZ3eHl6IiwiaWQiOjF9",
		"dp.sa.abcdefghijklmnopqrstuvwxyz0123456789", "uk_live_abcdefghijklmnopqrstuvwxyz0123456789"} {
		raw := `{"url":"https://a.example.test/x","title":` + fmt.Sprintf("%q", title) + `}`
		r := ParseFlowOutput("x", sec, raw)
		if len(r.Records) != 1 || strings.Contains(fmt.Sprint(r.Records), "MARKERVAL") || strings.Contains(fmt.Sprint(r.Records), title) {
			t.Errorf("secret title=%q recs=%+v, want stripped", title, r.Records)
		}
	}
	jf := next76Auto()
	jf.Parser = "parseJSONLines"
	for raw, want := range map[string]int{
		`{"departments":[{"url":"https://a.example.test/x"}]}`: 1, `{"divisions":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"branches":[{"url":"https://a.example.test/x"}]}`: 1, `{"offices":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"regions":[{"url":"https://a.example.test/x"}]}`: 1, `{"districts":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"pinterest_url":"https://a.example.test/x"}`: 1, `{"snapchat_url":"https://a.example.test/x"}`: 1, `{"reddit_url":"https://a.example.test/x"}`: 1,
		`{"search_host":"a.example.test"}`: 1, `{"index_host":"a.example.test"}`: 1, `{"asset_host":"a.example.test"}`: 1,
		`{"url":"https://a.example.test/x"}`: 1,
	} {
		if r := ParseFlowOutput("x", jf, raw); len(r.Records) != want {
			t.Errorf("json raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
	urlf := next76Auto()
	urlf.Parser = "parseURLLines"
	for _, s := range []string{"starknet", "zora", "morph", "lisk", "unichain", "soneium", "hemi", "swell", "berachain", "https"} {
		raw := s + "://a.example.test/x"
		if r := ParseFlowOutput("x", urlf, raw); len(r.Records) != 1 || r.Records[0].Value != raw {
			t.Errorf("url raw=%q recs=%v, want 1 full-value", raw, r.Records)
		}
	}
	port := next76Auto()
	port.Parser = "parsePortLines"
	for raw, want := range map[string]int{
		"a.example.test inventoried 443,80": 2, "a.example.test catalogued 443,80": 2, "a.example.test cataloged 443,80": 2,
		"a.example.test characterized 443,80": 2, "a.example.test assessed 443,80": 2, "a.example.test evaluated 443,80": 2,
		"a.example.test inventoried: 443,80": 2, "a.example.test inventoried ports 443,80": 2, "a.example.test catalogued ports 443,80": 2,
		"a.example.test:99999": 0, "a.example.test:443": 1,
	} {
		if r := ParseFlowOutput("naabu", port, raw); len(r.Records) != want {
			t.Errorf("port raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
}
func TestNext76CatalogRound39(t *testing.T) {
	apt := `{"name":"x","category":"misc","binary":"x","method":"apt","package":"x"}`
	for _, qq := range []string{"dentrix_password", "eaglesoft_password", "opendental_password", "planetdds_password", "tab32_password", "axiium_password", "carestream_password", "henryschein_password", "dentech_password", "ortho2_password", "gaidge_password", "weave_password"} {
		tc := `{"version":1,"sources":["https://example.test/x?` + qq + `=SECRETVAL"],"tools":[` + apt + `]}`
		if _, err := parseCatalog([]byte(tc)); err == nil {
			t.Errorf("source secret key %q load ho gaya, want reject", qq)
		}
	}
	for _, v := range []string{"beta-module", "alpha-module", "stable-module", "dev-module", "canary-module", "nightly-module", "preview-module", "release-module", "preview-kernel", "release-kernel", "fast-kernel", "slow-kernel", "insider-kernel", "insider-module"} {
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
func TestNext76RegistryRuntimeParity(t *testing.T) {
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
	for _, floor := range []string{"beta-module", "alpha-module", "stable-module", "dev-module", "canary-module", "nightly-module", "preview-module", "release-module", "preview-kernel", "release-kernel", "fast-kernel", "slow-kernel", "insider-kernel", "insider-module", "BETA-MODULE", "Fast-Kernel"} {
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
