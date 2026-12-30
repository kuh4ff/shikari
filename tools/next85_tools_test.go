package tools

// NEXT85 tools correctness (28 Dec 2026, VM lab only):
// generic-only 24 move 0 sach (128/152 specific waisa
// hi, title-guess/census-gaming 0, external ran
// 28/152 fake se nahi). Fix classes jo specific
// count nahi badhate, har class pehle probe-FAIL
// sabit (kul 191 probe error line, census PASS):
//  1. Argv secret round-42 (tithely/pushpay/
//     planningcenter/breezechms/realmchurch/servantkeeper/churchtrac/
//     easytithe/givelify/subsplash/aware3/
//     pocketplatform/faithlife/logosministry/churchsuite/
//     elvanto/rockrms/ministryplatform-password)
//     + header x-tithely/x-pushpay/x-planningcenter/
//     x-breezechms/x-realmchurch/x-servantkeeper/x-churchtrac/
//     x-easytithe-password + URL-query/quoted-body
//     tithely/pushpay/planningcenter/breezechms/
//     realmchurch/servantkeeper/churchtrac/easytithe/
//     givelify/subsplash/aware3/pocketplatform_password.
//  2. Argv budget naye unit families: transcodes/
//     renders/syncs-per-second/minute/hour/day,
//     max-podcasts/podcast-limit/max-webinars/
//     webinar-limit/max-chapters/chapter-limit/
//     max-episodes/episode-limit, taxonomy-depth/
//     max-taxonomy-depth, sentry/raygun/
//     trackjs/scoutapm-timeout, glued samet.
//  3. Parser secret round-43 camelCase (tithely/
//     pushpay/planningcenter/breezechms/realmchurch/
//     servantkeeper/churchtrac/easytithe/givelify/subsplash/
//     aware3/pocketplatform/faithlife/logosministry/
//     churchsuite/elvanto/rockrms/ministryplatformPassword,
//     encoded/quoted parity) + provider langsmith-ls__, facebook-EAACEdEose0cBA,
//     slack-xoxe-1-, instagram-IGQVA,
//     akamai-akad-, configcat-sdk-4/,
//     mercury-mercury_live_ roop + gazebos/pergolas/
//     awnings/carports/sunrooms/mudrooms wrapper +
//     jitsi/daily/streamyard_url + clone/duplicate/
//     mirror_hostname key + solanachain/cardanochain/polkadotchain/tezoschain/
//     algorandchain/hederachain/aptoschain/stellarchain/filecoinchain URL + port
//     moored/docked/berthed/lashed/
//     welded/soldered label + moored-colon/
//     moored-ports/docked-ports do-label.
//     (Provider roop sab fresh chune, probe
//     FAIL se sabit hoga.)
//  4. Catalog round-48: source secret query key
//     tithely/pushpay/planningcenter/breezechms/
//     realmchurch/servantkeeper/churchtrac/easytithe/
//     givelify/subsplash/aware3/pocketplatform_password
//     + float beta/alpha/stable/dev/canary/nightly/
//     preview/release-tunnel + preview/release/
//     fast/slow/insider-bridge + insider-tunnel.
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

func TestNext85CensusSach(t *testing.T) {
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
func next85Auto() ToolFlow {
	return ToolFlow{ID: "x.f1", Title: "t", Phase: "hunt", Gate: "auto", Consumer: "evidence", Parser: "parseURLLines"}
}
func TestNext85ArgvSecretRound42(t *testing.T) {
	auto := next85Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, fl := range []string{"tithely-password", "pushpay-password", "planningcenter-password", "breezechms-password", "realmchurch-password", "servantkeeper-password", "churchtrac-password", "easytithe-password", "givelify-password", "subsplash-password", "aware3-password", "pocketplatform-password", "faithlife-password", "logosministry-password", "churchsuite-password", "elvanto-password", "rockrms-password", "ministryplatform-password"} {
		argv := []string{"httpx", "--" + fl, "SECRETVAL", "-u", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want reject", argv)
		}
	}
	for _, h := range []string{"X-Tithely-Password", "X-Pushpay-Password", "X-Planningcenter-Password", "X-Breezechms-Password", "X-Realmchurch-Password", "X-Servantkeeper-Password", "X-Churchtrac-Password", "X-Easytithe-Password"} {
		argv := []string{"curl", "-H", h + ": SECRETVAL", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want reject", argv)
		}
	}
	for _, qq := range []string{"tithely_password", "pushpay_password", "planningcenter_password", "breezechms_password", "realmchurch_password", "servantkeeper_password", "churchtrac_password", "easytithe_password", "givelify_password", "subsplash_password", "aware3_password", "pocketplatform_password"} {
		for _, argv := range [][]string{{"curl", "https://lab.example.test/x?" + qq + "=SECRETVAL"}, {"curl", "--json", `{"` + qq + `":"SECRETVAL"}`, "https://lab.example.test/"}} {
			if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
				t.Errorf("argv=%q clean, want reject", argv)
			}
		}
	}
	for _, argv := range [][]string{
		{"httpx", "--tithely-password", "env:TITHELY_PASSWORD", "-u", "https://lab.example.test/"},
		{"httpx", "--ministryplatform-password", "staged/secret.txt", "-u", "https://lab.example.test/"},
		{"curl", "-H", "X-Custom: lab", "https://lab.example.test/"},
		{"curl", "https://lab.example.test/x?id=1"},
		{"curl", "--data", "id=1", "https://lab.example.test/"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
}
func TestNext85ArgvBudgetRound(t *testing.T) {
	auto := next85Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, tc := range [][2]string{
		{"--transcodes-per-second", "999999"}, {"--renders-per-second", "999999"}, {"--syncs-per-second", "999999"},
		{"--transcodes-per-minute", "999999"}, {"--renders-per-minute", "999999"}, {"--syncs-per-minute", "999999"},
		{"--transcodes-per-hour", "99999999"}, {"--renders-per-hour", "99999999"}, {"--syncs-per-hour", "99999999"},
		{"--transcodes-per-day", "99999999"}, {"--renders-per-day", "99999999"}, {"--syncs-per-day", "99999999"},
		{"--max-podcasts", "999999"}, {"--podcast-limit", "999999"}, {"--max-webinars", "999999"}, {"--webinar-limit", "999999"},
		{"--max-chapters", "999999"}, {"--chapter-limit", "999999"}, {"--max-episodes", "999999"}, {"--episode-limit", "999999"},
		{"--taxonomy-depth", "999"}, {"--max-taxonomy-depth", "999"},
		{"--honeybadger-timeout", "999999"}, {"--appsignal-timeout", "999999"}, {"--skylight-timeout", "999999"}, {"--scoutapm-timeout", "999999"},
	} {
		argv := []string{"httpx", "-u", "https://lab.example.test/", tc[0], tc[1]}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want reject", argv)
		}
	}
	for _, argv := range [][]string{
		{"httpx", "-u", "https://lab.example.test/", "--transcodes-per-second", "5"},
		{"httpx", "-u", "https://lab.example.test/", "--transcodes-per-minute", "300"},
		{"httpx", "-u", "https://lab.example.test/", "--transcodes-per-hour", "18000"},
		{"httpx", "-u", "https://lab.example.test/", "--transcodes-per-day", "432000"},
		{"solanachain", "-u", "https://lab.example.test/", "--max-podcasts", "100"},
		{"solanachain", "-u", "https://lab.example.test/", "--taxonomy-depth", "3"},
		{"httpx", "-u", "https://lab.example.test/", "--honeybadger-timeout", "10"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
	rw := rewriteRateAndParallelism("httpx", []string{"httpx", "--transcodes-per-second999999", "--transcodes-per-minute999999", "--transcodes-per-hour", "99999999", "--transcodes-per-day", "99999999", "--max-podcasts", "999999", "--taxonomy-depth999", "--honeybadger-timeout999999"}, b)
	if strings.Join(rw, " ") != "httpx --transcodes-per-second5 --transcodes-per-minute300 --transcodes-per-hour 18000 --transcodes-per-day 432000 --max-podcasts 1000 --taxonomy-depth10 --honeybadger-timeout260" {
		t.Errorf("rewrite budget=%q", rw)
	}
}
func TestNext85ParserSecretDataLoss(t *testing.T) {
	sec := next85Auto()
	sec.Parser = "parseJSONLines"
	sec.Evidence.SecretHandling = "hash-only"
	sec.Evidence.Record = "hash-only"
	for _, title := range []string{"tithelyPassword=MARKERVAL", "pushpayPassword=MARKERVAL", "planningcenterPassword=MARKERVAL", "breezechmsPassword=MARKERVAL", "realmchurchPassword=MARKERVAL", "servantkeeperPassword=MARKERVAL", "churchtracPassword=MARKERVAL", "easytithePassword=MARKERVAL", "givelifyPassword=MARKERVAL", "subsplashPassword=MARKERVAL", "aware3Password=MARKERVAL", "pocketplatformPassword=MARKERVAL", "faithlifePassword=MARKERVAL", "logosministryPassword=MARKERVAL", "churchsuitePassword=MARKERVAL", "elvantoPassword=MARKERVAL", "rockrmsPassword=MARKERVAL", "ministryplatformPassword=MARKERVAL", "tithelyPassword%3DMARKERVAL", `"tithelyPassword":"MARKERVAL"`,
		"ls__abcdefghijklmnopqrstuvwxyz0123456789abcd",
		"EAACEdEose0cBAabcdefghijklmnopqrstuvwxyz0123456789", "xoxe"+"-1-abcdefghijklmnopqrstuvwxyz0123456789abcd",
		"IGQVAabcdefghijklmnopqrstuvwxyz0123456789", "akad-abcdefghijklmnopqrstuvwxyz0123456789-abcdefghijklmnopqrstuvwxyz",
		"configcat-sdk-4/abcdefghijklmnopqrstuvwxyz/abcdefghijklmnopqrstuvwxyz", "mercury_live_abcdefghijklmnopqrstuvwxyz0123456789"} {
		raw := `{"url":"https://a.example.test/x","title":` + fmt.Sprintf("%q", title) + `}`
		r := ParseFlowOutput("x", sec, raw)
		if len(r.Records) != 1 || strings.Contains(fmt.Sprint(r.Records), "MARKERVAL") || strings.Contains(fmt.Sprint(r.Records), title) {
			t.Errorf("secret title=%q recs=%+v, want stripped", title, r.Records)
		}
	}
	jf := next85Auto()
	jf.Parser = "parseJSONLines"
	for raw, want := range map[string]int{
		`{"gazebos":[{"url":"https://a.example.test/x"}]}`: 1, `{"pergolas":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"awnings":[{"url":"https://a.example.test/x"}]}`: 1, `{"carports":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"sunrooms":[{"url":"https://a.example.test/x"}]}`: 1, `{"mudrooms":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"livestorm_url":"https://a.example.test/x"}`: 1, `{"demio_url":"https://a.example.test/x"}`: 1, `{"streamyard_url":"https://a.example.test/x"}`: 1,
		`{"primary_hostname":"a.example.test"}`: 1, `{"secondary_hostname":"a.example.test"}`: 1, `{"mirror_hostname":"a.example.test"}`: 1,
		`{"url":"https://a.example.test/x"}`: 1,
	} {
		if r := ParseFlowOutput("x", jf, raw); len(r.Records) != want {
			t.Errorf("json raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
	urlf := next85Auto()
	urlf.Parser = "parseURLLines"
	for _, s := range []string{"solanachain", "cardanochain", "polkadotchain", "tezoschain", "algorandchain", "hederachain", "aptoschain", "stellarchain", "filecoinchain", "https"} {
		raw := s + "://a.example.test/x"
		if r := ParseFlowOutput("x", urlf, raw); len(r.Records) != 1 || r.Records[0].Value != raw {
			t.Errorf("url raw=%q recs=%v, want 1 full-value", raw, r.Records)
		}
	}
	port := next85Auto()
	port.Parser = "parsePortLines"
	for raw, want := range map[string]int{
		"a.example.test moored 443,80": 2, "a.example.test docked 443,80": 2, "a.example.test berthed 443,80": 2,
		"a.example.test lashed 443,80": 2, "a.example.test welded 443,80": 2, "a.example.test soldered 443,80": 2,
		"a.example.test moored: 443,80": 2, "a.example.test moored ports 443,80": 2, "a.example.test docked ports 443,80": 2,
		"a.example.test:99999": 0, "a.example.test:443": 1,
	} {
		if r := ParseFlowOutput("naabu", port, raw); len(r.Records) != want {
			t.Errorf("port raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
}
func TestNext85CatalogRound48(t *testing.T) {
	apt := `{"name":"x","category":"misc","binary":"x","method":"apt","package":"x"}`
	for _, qq := range []string{"tithely_password", "pushpay_password", "planningcenter_password", "breezechms_password", "realmchurch_password", "servantkeeper_password", "churchtrac_password", "easytithe_password", "givelify_password", "subsplash_password", "aware3_password", "pocketplatform_password"} {
		tc := `{"version":1,"sources":["https://example.test/x?` + qq + `=SECRETVAL"],"tools":[` + apt + `]}`
		if _, err := parseCatalog([]byte(tc)); err == nil {
			t.Errorf("source secret key %q load ho gaya, want reject", qq)
		}
	}
	for _, v := range []string{"beta-tunnel", "alpha-tunnel", "stable-tunnel", "dev-tunnel", "canary-tunnel", "nightly-tunnel", "preview-tunnel", "release-tunnel", "preview-bridge", "release-bridge", "fast-bridge", "slow-bridge", "insider-bridge", "insider-tunnel"} {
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
func TestNext85RegistryBridgeParity(t *testing.T) {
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
	for _, floor := range []string{"beta-tunnel", "alpha-tunnel", "stable-tunnel", "dev-tunnel", "canary-tunnel", "nightly-tunnel", "preview-tunnel", "release-tunnel", "preview-bridge", "release-bridge", "fast-bridge", "slow-bridge", "insider-bridge", "insider-tunnel", "BETA-TUNNEL", "Fast-Bridge"} {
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
