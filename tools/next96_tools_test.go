package tools

// NEXT96 tools correctness (28 Dec 2026, VM lab only):
// generic-only 24 move 0 sach (128/152 specific waisa
// hi, title-guess/census-gaming 0, external ran
// 28/152 fake se nahi). Fix classes jo specific
// count nahi badhate, har class pehle probe-FAIL
// sabit:
//  1. Argv secret round-53 (catlbattery/
//     bydbattery/lgenergybattery/
//     panasonicbattery/samsungbattery/
//     skbattery/calbbattery/
//     gotionbattery/evebattery/
//     aescbattery/northvoltbattery/
//     quantumscapebattery/solidpowerbattery/
//     sesbattery/enovixbattery/
//     ampribattery/freyrbattery/
//     verkorbattery-password) + header
//     x-catlbattery/x-bydbattery/
//     x-lgenergybattery/x-panasonicbattery/
//     x-samsungbattery/x-skbattery/
//     x-calbbattery/x-gotionbattery-
//     password + URL-query/quoted-body
//     catlbattery/bydbattery/
//     lgenergybattery/panasonicbattery/
//     samsungbattery/skbattery/
//     calbbattery/gotionbattery/
//     evebattery/aescbattery/
//     northvoltbattery/quantumscapebattery_password.
//  2. Argv budget naye unit families: twitches/
//     shudders/trembles-per-second/minute/hour/day,
//     max-cufflinks/cufflink-limit/max-tiaras/
//     tiara-limit/max-diadems/diadem-limit/
//     max-anklets/anklet-limit, vault-depth/
//     max-vault-depth, kubecfg/kubewatch/
//     kubefwd/kubetail-timeout, glued samet.
//  3. Parser secret round-54 camelCase
//     (catlbattery/bydbattery/
//     lgenergybattery/panasonicbattery/
//     samsungbattery/skbattery/
//     calbbattery/gotionbattery/
//     evebattery/aescbattery/
//     northvoltbattery/quantumscapebattery/
//     solidpowerbattery/sesbattery/
//     enovixbattery/ampribattery/
//     freyrbattery/verkorbatteryPassword,
//     encoded/quoted parity) + provider qz9__,
//     EAACEdEose0cBM, xoxe-12-, IGQVM, akae11-,
//     configcat-sdk-15/, mercury_epsilon_ roop +
//     vestibules/antechambers/butleries/stillrooms/gunrooms/
//     billiardrooms wrapper + lighthouse/windmill/watermill_url
//     + dockyard/shipyard/boatyard_hostname key +
//     jadechain/pearlchain/ivorychain/
//     agatechain/berylchain/zirconchain/
//     spinelchain/carnelianchain/citrinechain URL +
//     port inlaid/lacquered/gilded/patinated/
//     burnished/anodized label + inlaid-colon/
//     inlaid-ports/lacquered-ports do-label.
//  4. Catalog round-59: source secret query key
//     catlbattery/bydbattery/
//     lgenergybattery/panasonicbattery/
//     samsungbattery/skbattery/
//     calbbattery/gotionbattery/
//     evebattery/aescbattery/
//     northvoltbattery/quantumscapebattery_password
//     + float beta/alpha/stable/dev/canary/nightly/
//     preview/release-aurora + preview/release/fast/
//     slow/insider-zephyr + insider-aurora.
//     Ga/final/recommended float policy named baki.
//  5. Registry version_floor parity agla roop:
//     float aurora/zephyr roop (shared map, case
//     samet) validator reject + select named
//     blocked. Bina-digit token policy aur
//     duplicate-signal select pin named baki.
import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"testing"
)

func TestNext96CensusSach(t *testing.T) {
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
func next96Auto() ToolFlow {
	return ToolFlow{ID: "x.f1", Title: "t", Phase: "hunt", Gate: "auto", Consumer: "evidence", Parser: "parseURLLines"}
}
func TestNext96ArgvSecretRound53(t *testing.T) {
	auto := next96Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, fl := range []string{"catlbattery-password", "bydbattery-password", "lgenergybattery-password", "panasonicbattery-password", "samsungbattery-password", "skbattery-password", "calbbattery-password", "gotionbattery-password", "evebattery-password", "aescbattery-password", "northvoltbattery-password", "quantumscapebattery-password", "solidpowerbattery-password", "sesbattery-password", "enovixbattery-password", "ampribattery-password", "freyrbattery-password", "verkorbattery-password"} {
		argv := []string{"httpx", "--" + fl, "SECRETVAL", "-u", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want reject", argv)
		}
	}
	for _, h := range []string{"X-Catlbattery-Password", "X-Bydbattery-Password", "X-Lgenergybattery-Password", "X-Panasonicbattery-Password", "X-Samsungbattery-Password", "X-Skbattery-Password", "X-Calbbattery-Password", "X-Gotionbattery-Password"} {
		argv := []string{"curl", "-H", h + ": SECRETVAL", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want reject", argv)
		}
	}
	for _, qq := range []string{"catlbattery_password", "bydbattery_password", "lgenergybattery_password", "panasonicbattery_password", "samsungbattery_password", "skbattery_password", "calbbattery_password", "gotionbattery_password", "evebattery_password", "aescbattery_password", "northvoltbattery_password", "quantumscapebattery_password"} {
		for _, argv := range [][]string{{"curl", "https://lab.example.test/x?" + qq + "=SECRETVAL"}, {"curl", "--json", `{"` + qq + `":"SECRETVAL"}`, "https://lab.example.test/"}} {
			if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
				t.Errorf("argv=%q clean, want reject", argv)
			}
		}
	}
	for _, argv := range [][]string{
		{"httpx", "--catlbattery-password", "env:CATLBATTERY_PASSWORD", "-u", "https://lab.example.test/"},
		{"httpx", "--verkorbattery-password", "staged/secret.txt", "-u", "https://lab.example.test/"},
		{"curl", "-H", "X-Custom: lab", "https://lab.example.test/"},
		{"curl", "https://lab.example.test/x?id=1"},
		{"curl", "--data", "id=1", "https://lab.example.test/"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
}
func TestNext96ArgvBudgetRound(t *testing.T) {
	auto := next96Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, tc := range [][2]string{
		{"--twitches-per-second", "999999"},
		{"--shudders-per-second", "999999"},
		{"--trembles-per-second", "999999"},
		{"--twitches-per-minute", "999999"},
		{"--shudders-per-minute", "999999"},
		{"--trembles-per-minute", "999999"},
		{"--twitches-per-hour", "99999999"},
		{"--shudders-per-hour", "99999999"},
		{"--trembles-per-hour", "99999999"},
		{"--twitches-per-day", "99999999"},
		{"--shudders-per-day", "99999999"},
		{"--trembles-per-day", "99999999"},
		{"--max-cufflinks", "999999"},
		{"--cufflink-limit", "999999"},
		{"--max-tiaras", "999999"},
		{"--tiara-limit", "999999"},
		{"--max-diadems", "999999"},
		{"--diadem-limit", "999999"},
		{"--max-anklets", "999999"},
		{"--anklet-limit", "999999"},
		{"--vault-depth", "999"},
		{"--max-vault-depth", "999"},
		{"--kubecfg-timeout", "999999"},
		{"--kubewatch-timeout", "999999"},
		{"--kubefwd-timeout", "999999"},
		{"--kubetail-timeout", "999999"},
	} {
		argv := []string{"httpx", "-u", "https://lab.example.test/", tc[0], tc[1]}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want reject", argv)
		}
	}
	for _, argv := range [][]string{
		{"httpx", "-u", "https://lab.example.test/", "--twitches-per-second", "5"},
		{"httpx", "-u", "https://lab.example.test/", "--twitches-per-minute", "300"},
		{"httpx", "-u", "https://lab.example.test/", "--twitches-per-hour", "18000"},
		{"httpx", "-u", "https://lab.example.test/", "--twitches-per-day", "432000"},
		{"jadechain", "-u", "https://lab.example.test/", "--max-cufflinks", "100"},
		{"jadechain", "-u", "https://lab.example.test/", "--vault-depth", "3"},
		{"httpx", "-u", "https://lab.example.test/", "--kubecfg-timeout", "10"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
	rw := rewriteRateAndParallelism("httpx", []string{"httpx", "--twitches-per-second999999", "--twitches-per-minute999999", "--twitches-per-hour", "99999999", "--twitches-per-day", "99999999", "--max-cufflinks", "999999", "--vault-depth999", "--kubecfg-timeout999999"}, b)
	if strings.Join(rw, " ") != "httpx --twitches-per-second5 --twitches-per-minute300 --twitches-per-hour 18000 --twitches-per-day 432000 --max-cufflinks 1000 --vault-depth10 --kubecfg-timeout260" {
		t.Errorf("rewrite budget=%q", rw)
	}
}
func TestNext96ParserSecretDataLoss(t *testing.T) {
	sec := next96Auto()
	sec.Parser = "parseJSONLines"
	sec.Evidence.SecretHandling = "hash-only"
	sec.Evidence.Record = "hash-only"
	for _, title := range []string{"catlbatteryPassword=MARKERVAL", "bydbatteryPassword=MARKERVAL", "lgenergybatteryPassword=MARKERVAL", "panasonicbatteryPassword=MARKERVAL", "samsungbatteryPassword=MARKERVAL", "skbatteryPassword=MARKERVAL", "calbbatteryPassword=MARKERVAL", "gotionbatteryPassword=MARKERVAL", "evebatteryPassword=MARKERVAL", "aescbatteryPassword=MARKERVAL", "northvoltbatteryPassword=MARKERVAL", "quantumscapebatteryPassword=MARKERVAL", "solidpowerbatteryPassword=MARKERVAL", "sesbatteryPassword=MARKERVAL", "enovixbatteryPassword=MARKERVAL", "ampribatteryPassword=MARKERVAL", "freyrbatteryPassword=MARKERVAL", "verkorbatteryPassword=MARKERVAL", "catlbatteryPassword%3DMARKERVAL", "\"catlbatteryPassword\":\"MARKERVAL\"", "qz9__abcdefghijklmnopqrstuvwxyz0123456789abcd", "EAACEdEose0cBMabcdefghijklmnopqrstuvwxyz0123456789", "xoxe"+"-12-abcdefghijklmnopqrstuvwxyz0123456789abcd", "IGQVMabcdefghijklmnopqrstuvwxyz0123456789", "akae11-abcdefghijklmnopqrstuvwxyz0123456789-abcdefghijklmnopqrstuvwxyz", "configcat-sdk-15/abcdefghijklmnopqrstuvwxyz/abcdefghijklmnopqrstuvwxyz", "mercury_epsilon_abcdefghijklmnopqrstuvwxyz0123456789"} {
		raw := `{"url":"https://a.example.test/x","title":` + fmt.Sprintf("%q", title) + `}`
		r := ParseFlowOutput("x", sec, raw)
		if len(r.Records) != 1 || strings.Contains(fmt.Sprint(r.Records), "MARKERVAL") || strings.Contains(fmt.Sprint(r.Records), title) {
			t.Errorf("secret title=%q recs=%+v, want stripped", title, r.Records)
		}
	}
	jf := next96Auto()
	jf.Parser = "parseJSONLines"
	for raw, want := range map[string]int{
		`{"vestibules":[{"url":"https://a.example.test/x"}]}`: 1, `{"antechambers":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"butleries":[{"url":"https://a.example.test/x"}]}`: 1, `{"stillrooms":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"gunrooms":[{"url":"https://a.example.test/x"}]}`: 1, `{"billiardrooms":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"lighthouse_url":"https://a.example.test/x"}`: 1, `{"windmill_url":"https://a.example.test/x"}`: 1, `{"watermill_url":"https://a.example.test/x"}`: 1,
		`{"dockyard_hostname":"a.example.test"}`: 1, `{"shipyard_hostname":"a.example.test"}`: 1, `{"boatyard_hostname":"a.example.test"}`: 1,
		`{"url":"https://a.example.test/x"}`: 1,
	} {
		if r := ParseFlowOutput("x", jf, raw); len(r.Records) != want {
			t.Errorf("json raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
	urlf := next96Auto()
	urlf.Parser = "parseURLLines"
	for _, s := range []string{"jadechain", "pearlchain", "ivorychain", "agatechain", "berylchain", "zirconchain", "spinelchain", "carnelianchain", "citrinechain", "https"} {
		raw := s + "://a.example.test/x"
		if r := ParseFlowOutput("x", urlf, raw); len(r.Records) != 1 || r.Records[0].Value != raw {
			t.Errorf("url raw=%q recs=%v, want 1 full-value", raw, r.Records)
		}
	}
	port := next96Auto()
	port.Parser = "parsePortLines"
	for raw, want := range map[string]int{
		"a.example.test inlaid 443,80": 2, "a.example.test lacquered 443,80": 2, "a.example.test gilded 443,80": 2,
		"a.example.test patinated 443,80": 2, "a.example.test burnished 443,80": 2, "a.example.test anodized 443,80": 2,
		"a.example.test inlaid: 443,80": 2, "a.example.test inlaid ports 443,80": 2, "a.example.test lacquered ports 443,80": 2,
		"a.example.test:99999": 0, "a.example.test:443": 1,
	} {
		if r := ParseFlowOutput("naabu", port, raw); len(r.Records) != want {
			t.Errorf("port raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
}
func TestNext96CatalogRound59(t *testing.T) {
	apt := `{"name":"x","category":"misc","binary":"x","method":"apt","package":"x"}`
	for _, qq := range []string{"catlbattery_password", "bydbattery_password", "lgenergybattery_password", "panasonicbattery_password", "samsungbattery_password", "skbattery_password", "calbbattery_password", "gotionbattery_password", "evebattery_password", "aescbattery_password", "northvoltbattery_password", "quantumscapebattery_password"} {
		tc := `{"version":1,"sources":["https://example.test/x?` + qq + `=SECRETVAL"],"tools":[` + apt + `]}`
		if _, err := parseCatalog([]byte(tc)); err == nil {
			t.Errorf("source secret key %q load ho gaya, want reject", qq)
		}
	}
	for _, v := range []string{"beta-aurora", "alpha-aurora", "stable-aurora", "dev-aurora", "canary-aurora", "nightly-aurora", "preview-aurora", "release-aurora", "preview-zephyr", "release-zephyr", "fast-zephyr", "slow-zephyr", "insider-zephyr", "insider-aurora"} {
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
func TestNext96RegistryAuroraZephyrParity(t *testing.T) {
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
	for _, floor := range []string{"beta-aurora", "alpha-aurora", "stable-aurora", "dev-aurora", "canary-aurora", "nightly-aurora", "preview-aurora", "release-aurora", "preview-zephyr", "release-zephyr", "fast-zephyr", "slow-zephyr", "insider-zephyr", "insider-aurora", "BETA-AURORA", "Fast-Zephyr"} {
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
