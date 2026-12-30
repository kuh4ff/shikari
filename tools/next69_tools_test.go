package tools

// NEXT69 tools correctness (28 Dec 2026, VM lab only):
// generic-only 24 move 0 sach (128/152 specific waisa
// hi, title-guess/census-gaming 0, external ran
// 28/152 fake se nahi). Fix classes jo specific
// count nahi badhate, har class pehle probe-FAIL
// sabit (kul 192 probe error line, census PASS):
//  1. Argv secret round-26 (shopware/prestashop/
//     opencart/ecwid/lightspeed/squareup/typo3/
//     craftcms/statamic/keystone/directus/
//     payloadcms/builderio/contentstack/kontent/
//     hygraph/graphcms/ghostcms-password)
//     + header x-shopware/x-prestashop/x-opencart/
//     x-ecwid/x-lightspeed/x-squareup/x-typo3/
//     x-craftcms-password + URL-query/quoted-body
//     shopware/prestashop/opencart/ecwid/
//     lightspeed/squareup/typo3/craftcms/
//     statamic/keystone/directus/payloadcms_password.
//  2. Argv budget naye unit families: partitions/
//     queues/keys-per-second/minute/hour/day,
//     max-consumers/consumer-limit/max-brokers/
//     broker-limit/max-messages/message-limit/
//     max-events/event-limit, trace-depth/
//     max-trace-depth, singlestore/yugabyte/
//     tidb/vitess-timeout, glued samet.
//  3. Parser secret round-27 camelCase (shopware/
//     prestashop/opencart/ecwid/lightspeed/
//     squareup/typo3/craftcms/statamic/keystone/
//     directus/payloadcms/builderio/contentstack/
//     kontent/hygraph/graphcms/ghostcmsPassword,
//     encoded/quoted parity) + provider rk_test_/
//     bpk-/private_/live_ + zapier-hook/ifttt-key/
//     telegram-bot URL roop + lessons/modules/
//     units/quizzes/assignments/exams wrapper +
//     alternate/amp/mobile_url + gateway/ingress/
//     egress_host key + dweb/ipns/hyper/dat/ssb/
//     nostr/lightning/monero/ethereum URL + port
//     dot/colon separator + label-dash/underscore.
//     (Slack webhook + google-chat key probe me
//     pehle se redacted the -- swap kiya.)
//  4. Catalog round-32: source secret query key
//     shopware/prestashop/opencart/ecwid/
//     lightspeed/squareup/typo3/craftcms/
//     statamic/keystone/directus/payloadcms_password
//     + float beta/alpha/stable/dev/canary/nightly/
//     preview/release-partition + preview/release/
//     fast/slow/insider-queue + insider-partition.
//     Ga/final/recommended float policy named baki.
//  5. Registry runtime parity agla roop:
//     version_floor float partition/queue roop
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

func TestNext69CensusSach(t *testing.T) {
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
func next69Auto() ToolFlow {
	return ToolFlow{ID: "x.f1", Title: "t", Phase: "hunt", Gate: "auto", Consumer: "evidence", Parser: "parseURLLines"}
}
func TestNext69ArgvSecretRound26(t *testing.T) {
	auto := next69Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, fl := range []string{"shopware-password", "prestashop-password", "opencart-password", "ecwid-password", "lightspeed-password", "squareup-password", "typo3-password", "craftcms-password", "statamic-password", "keystone-password", "directus-password", "payloadcms-password", "builderio-password", "contentstack-password", "kontent-password", "hygraph-password", "graphcms-password", "ghostcms-password"} {
		argv := []string{"httpx", "--" + fl, "SECRETVAL", "-u", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, h := range []string{"X-Shopware-Password", "X-Prestashop-Password", "X-Opencart-Password", "X-Ecwid-Password", "X-Lightspeed-Password", "X-Squareup-Password", "X-Typo3-Password", "X-Craftcms-Password"} {
		argv := []string{"curl", "-H", h + ": SECRETVAL", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, qq := range []string{"shopware_password", "prestashop_password", "opencart_password", "ecwid_password", "lightspeed_password", "squareup_password", "typo3_password", "craftcms_password", "statamic_password", "keystone_password", "directus_password", "payloadcms_password"} {
		for _, argv := range [][]string{{"curl", "https://lab.example.test/x?" + qq + "=SECRETVAL"}, {"curl", "--json", `{"` + qq + `":"SECRETVAL"}`, "https://lab.example.test/"}} {
			if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
				t.Errorf("argv=%q clean, want refuse", argv)
			}
		}
	}
	for _, argv := range [][]string{
		{"httpx", "--shopware-password", "env:SHOPWARE_PASSWORD", "-u", "https://lab.example.test/"},
		{"httpx", "--ghostcms-password", "staged/secret.txt", "-u", "https://lab.example.test/"},
		{"curl", "-H", "X-Custom: lab", "https://lab.example.test/"},
		{"curl", "https://lab.example.test/x?id=1"},
		{"curl", "--data", "id=1", "https://lab.example.test/"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
}
func TestNext69ArgvBudgetRound(t *testing.T) {
	auto := next69Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, tc := range [][2]string{
		{"--partitions-per-second", "999999"}, {"--queues-per-second", "999999"}, {"--keys-per-second", "999999"},
		{"--partitions-per-minute", "999999"}, {"--queues-per-minute", "999999"}, {"--keys-per-minute", "999999"},
		{"--partitions-per-hour", "99999999"}, {"--queues-per-hour", "99999999"}, {"--keys-per-hour", "99999999"},
		{"--partitions-per-day", "99999999"}, {"--queues-per-day", "99999999"}, {"--keys-per-day", "99999999"},
		{"--max-consumers", "999999"}, {"--consumer-limit", "999999"}, {"--max-brokers", "999999"}, {"--broker-limit", "999999"},
		{"--max-messages", "999999"}, {"--message-limit", "999999"}, {"--max-events", "999999"}, {"--event-limit", "999999"},
		{"--trace-depth", "999"}, {"--max-trace-depth", "999"},
		{"--singlestore-timeout", "999999"}, {"--yugabyte-timeout", "999999"}, {"--tidb-timeout", "999999"}, {"--vitess-timeout", "999999"},
	} {
		argv := []string{"httpx", "-u", "https://lab.example.test/", tc[0], tc[1]}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, argv := range [][]string{
		{"httpx", "-u", "https://lab.example.test/", "--partitions-per-second", "5"},
		{"httpx", "-u", "https://lab.example.test/", "--partitions-per-minute", "300"},
		{"httpx", "-u", "https://lab.example.test/", "--partitions-per-hour", "18000"},
		{"httpx", "-u", "https://lab.example.test/", "--partitions-per-day", "432000"},
		{"katana", "-u", "https://lab.example.test/", "--max-consumers", "100"},
		{"katana", "-u", "https://lab.example.test/", "--trace-depth", "3"},
		{"httpx", "-u", "https://lab.example.test/", "--singlestore-timeout", "10"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
	rw := rewriteRateAndParallelism("httpx", []string{"httpx", "--partitions-per-second999999", "--partitions-per-minute999999", "--partitions-per-hour", "99999999", "--partitions-per-day", "99999999", "--max-consumers", "999999", "--trace-depth999", "--singlestore-timeout999999"}, b)
	if strings.Join(rw, " ") != "httpx --partitions-per-second5 --partitions-per-minute300 --partitions-per-hour 18000 --partitions-per-day 432000 --max-consumers 1000 --trace-depth10 --singlestore-timeout260" {
		t.Errorf("rewrite budget=%q", rw)
	}
}
func TestNext69ParserSecretDataLoss(t *testing.T) {
	sec := next69Auto()
	sec.Parser = "parseJSONLines"
	sec.Evidence.SecretHandling = "hash-only"
	sec.Evidence.Record = "hash-only"
	for _, title := range []string{"shopwarePassword=MARKERVAL", "prestashopPassword=MARKERVAL", "opencartPassword=MARKERVAL", "ecwidPassword=MARKERVAL", "lightspeedPassword=MARKERVAL", "squareupPassword=MARKERVAL", "typo3Password=MARKERVAL", "craftcmsPassword=MARKERVAL", "statamicPassword=MARKERVAL", "keystonePassword=MARKERVAL", "directusPassword=MARKERVAL", "payloadcmsPassword=MARKERVAL", "builderioPassword=MARKERVAL", "contentstackPassword=MARKERVAL", "kontentPassword=MARKERVAL", "hygraphPassword=MARKERVAL", "graphcmsPassword=MARKERVAL", "ghostcmsPassword=MARKERVAL", "shopwarePassword%3DMARKERVAL", `"shopwarePassword":"MARKERVAL"`,
		"rk_test_abcdefghijklmnopqrstuvwxyz012345", "bpk-abcdefghijklmnopqrstuvwxyz012345", "private_abcdefghijklmnopqrstuvwxyz012345", "live_abcdefghijklmnopqrstuvwxyz012345",
		"hooks.zapier.com/hooks/catch/1234567/abcdefgh/", "maker.ifttt.com/trigger/lab/with/key/abcdefghijklmnopqrstuvwxyz012345", "api.telegram.org/bot123456789:AAabcdefghijklmnopqrstuvwxyz0123456"} {
		raw := `{"url":"https://a.example.test/x","title":` + fmt.Sprintf("%q", title) + `}`
		r := ParseFlowOutput("x", sec, raw)
		if len(r.Records) != 1 || strings.Contains(fmt.Sprint(r.Records), "MARKERVAL") || strings.Contains(fmt.Sprint(r.Records), title) {
			t.Errorf("secret title=%q recs=%+v, want stripped", title, r.Records)
		}
	}
	jf := next69Auto()
	jf.Parser = "parseJSONLines"
	for raw, want := range map[string]int{
		`{"lessons":[{"url":"https://a.example.test/x"}]}`: 1, `{"modules":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"units":[{"url":"https://a.example.test/x"}]}`: 1, `{"quizzes":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"assignments":[{"url":"https://a.example.test/x"}]}`: 1, `{"exams":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"alternate_url":"https://a.example.test/x"}`: 1, `{"amp_url":"https://a.example.test/x"}`: 1, `{"mobile_url":"https://a.example.test/x"}`: 1,
		`{"gateway_host":"a.example.test"}`: 1, `{"ingress_host":"a.example.test"}`: 1, `{"egress_host":"a.example.test"}`: 1,
		`{"url":"https://a.example.test/x"}`: 1,
	} {
		if r := ParseFlowOutput("x", jf, raw); len(r.Records) != want {
			t.Errorf("json raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
	urlf := next69Auto()
	urlf.Parser = "parseURLLines"
	for _, s := range []string{"dweb", "ipns", "hyper", "dat", "ssb", "nostr", "lightning", "monero", "ethereum", "https"} {
		raw := s + "://a.example.test/x"
		if r := ParseFlowOutput("x", urlf, raw); len(r.Records) != 1 || r.Records[0].Value != raw {
			t.Errorf("url raw=%q recs=%v, want 1 full-value", raw, r.Records)
		}
	}
	port := next69Auto()
	port.Parser = "parsePortLines"
	for raw, want := range map[string]int{
		"a.example.test ports=443.80": 2, "a.example.test port:443.80": 2, "a.example.test 443.80": 2,
		"a.example.test 443:80": 2, "a.example.test port 443:80": 2, "a.example.test ports 443:80": 2,
		"a.example.test ports-443,80": 2, "a.example.test port-443,80": 2, "a.example.test ports_443,80": 2,
		"a.example.test:99999": 0, "a.example.test:443": 1,
	} {
		if r := ParseFlowOutput("naabu", port, raw); len(r.Records) != want {
			t.Errorf("port raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
}
func TestNext69CatalogRound32(t *testing.T) {
	apt := `{"name":"x","category":"misc","binary":"x","method":"apt","package":"x"}`
	for _, qq := range []string{"shopware_password", "prestashop_password", "opencart_password", "ecwid_password", "lightspeed_password", "squareup_password", "typo3_password", "craftcms_password", "statamic_password", "keystone_password", "directus_password", "payloadcms_password"} {
		tc := `{"version":1,"sources":["https://example.test/x?` + qq + `=SECRETVAL"],"tools":[` + apt + `]}`
		if _, err := parseCatalog([]byte(tc)); err == nil {
			t.Errorf("source secret key %q load ho gaya, want reject", qq)
		}
	}
	for _, v := range []string{"beta-partition", "alpha-partition", "stable-partition", "dev-partition", "canary-partition", "nightly-partition", "preview-partition", "release-partition", "preview-queue", "release-queue", "fast-queue", "slow-queue", "insider-queue", "insider-partition"} {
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
func TestNext69RegistryRuntimeParity(t *testing.T) {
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
	for _, floor := range []string{"beta-partition", "alpha-partition", "stable-partition", "dev-partition", "canary-partition", "nightly-partition", "preview-partition", "release-partition", "preview-queue", "release-queue", "fast-queue", "slow-queue", "insider-queue", "insider-partition", "BETA-PARTITION", "Fast-Queue"} {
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
