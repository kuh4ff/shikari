package tools

// NEXT101 tools correctness (28 Dec 2026, VM lab only):
// generic-only 24 move 0 sach (128/152 specific waisa
// hi, title-guess/census-gaming 0, external ran
// 28/152 fake se nahi). Fix classes jo specific
// count nahi badhate, har class pehle probe-FAIL
// sabit:
//  1. Argv secret round-58 (solaredgesolarinverter/
//     froniussolarinverter/smasolarinverter/
//     huaweisolarinverter/growattsolarinverter/
//     sungrowsolarinverter/goodwesolarinverter/
//     deyesolarinverter/solissolarinverter/
//     foxesssolarinverter/givenergysolarinverter/
//     enphasesolarinverter/teslasolarinverter/
//     abbsolarinverter/schneidersolarinverter/
//     deltasolarinverter/kacosolarinverter/
//     kostalsolarinverter-password) + header
//     x-solaredgesolarinverter/x-froniussolarinverter/
//     x-smasolarinverter/x-huaweisolarinverter/
//     x-growattsolarinverter/x-sungrowsolarinverter/
//     x-goodwesolarinverter/x-deyesolarinverter-
//     password + URL-query/quoted-body
//     solaredgesolarinverter/froniussolarinverter/
//     smasolarinverter/huaweisolarinverter/
//     growattsolarinverter/sungrowsolarinverter/
//     goodwesolarinverter/deyesolarinverter/
//     solissolarinverter/foxesssolarinverter/
//     givenergysolarinverter/enphasesolarinverter_password.
//  2. Argv budget naye unit families: gulps/
//     burps/belches-per-second/minute/hour/day,
//     max-jewels/jewel-limit/max-gems/
//     gem-limit/max-pearls/pearl-limit/
//     max-rubies/ruby-limit, abyss-depth/
//     max-abyss-depth, kubefed/kubemci/
//     kubespray/kubecni-timeout, glued samet.
//  3. Parser secret round-59 camelCase
//     (solaredgesolarinverter/froniussolarinverter/
//     smasolarinverter/huaweisolarinverter/
//     growattsolarinverter/sungrowsolarinverter/
//     goodwesolarinverter/deyesolarinverter/
//     solissolarinverter/foxesssolarinverter/
//     givenergysolarinverter/enphasesolarinverter/
//     teslasolarinverter/abbsolarinverter/
//     schneidersolarinverter/deltasolarinverter/
//     kacosolarinverter/kostalsolarinverterPassword,
//     encoded/quoted parity) + provider qz14__,
//     EAACEdEose0cBR, xoxe-17-, IGQVR, akae16-,
//     configcat-sdk-20/, mars_eta_ roop +
//     pantryrooms/cellarrooms/atticrooms/basementrooms/garagerooms/
//     porchrooms wrapper + manor/estate/chateau_url
//     + mooring/berth/slipway_hostname key +
//     howlitechain/magnesitechain/rhodochrositechain/
//     smithsonitechain/hemimorphitechain/willemitechain/
//     dioptasechain/chrysocollachain/shattuckitechain URL +
//     port darted/seamed/flounced/scalloped/
//     pinked/serged label + darted-colon/
//     darted-ports/seamed-ports do-label.
//  4. Catalog round-64: source secret query key
//     solaredgesolarinverter/froniussolarinverter/
//     smasolarinverter/huaweisolarinverter/
//     growattsolarinverter/sungrowsolarinverter/
//     goodwesolarinverter/deyesolarinverter/
//     solissolarinverter/foxesssolarinverter/
//     givenergysolarinverter/enphasesolarinverter_password
//     + float beta/alpha/stable/dev/canary/nightly/
//     preview/release-earthquake + preview/release/fast/
//     slow/insider-tsunami + insider-earthquake.
//     Ga/final/recommended float policy named baki.
//  5. Registry version_floor parity agla roop:
//     float earthquake/tsunami roop (shared map, case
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

func TestNext101CensusSach(t *testing.T) {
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
func next101Auto() ToolFlow {
	return ToolFlow{ID: "x.f1", Title: "t", Phase: "hunt", Gate: "auto", Consumer: "evidence", Parser: "parseURLLines"}
}
func TestNext101ArgvSecretRound58(t *testing.T) {
	auto := next101Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, fl := range []string{"solaredgesolarinverter-password", "froniussolarinverter-password", "smasolarinverter-password", "huaweisolarinverter-password", "growattsolarinverter-password", "sungrowsolarinverter-password", "goodwesolarinverter-password", "deyesolarinverter-password", "solissolarinverter-password", "foxesssolarinverter-password", "givenergysolarinverter-password", "enphasesolarinverter-password", "teslasolarinverter-password", "abbsolarinverter-password", "schneidersolarinverter-password", "deltasolarinverter-password", "kacosolarinverter-password", "kostalsolarinverter-password"} {
		argv := []string{"httpx", "--" + fl, "SECRETVAL", "-u", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want reject", argv)
		}
	}
	for _, h := range []string{"X-Solaredgesolarinverter-Password", "X-Froniussolarinverter-Password", "X-Smasolarinverter-Password", "X-Huaweisolarinverter-Password", "X-Growattsolarinverter-Password", "X-Sungrowsolarinverter-Password", "X-Goodwesolarinverter-Password", "X-Deyesolarinverter-Password"} {
		argv := []string{"curl", "-H", h + ": SECRETVAL", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want reject", argv)
		}
	}
	for _, qq := range []string{"solaredgesolarinverter_password", "froniussolarinverter_password", "smasolarinverter_password", "huaweisolarinverter_password", "growattsolarinverter_password", "sungrowsolarinverter_password", "goodwesolarinverter_password", "deyesolarinverter_password", "solissolarinverter_password", "foxesssolarinverter_password", "givenergysolarinverter_password", "enphasesolarinverter_password"} {
		for _, argv := range [][]string{{"curl", "https://lab.example.test/x?" + qq + "=SECRETVAL"}, {"curl", "--json", `{"` + qq + `":"SECRETVAL"}`, "https://lab.example.test/"}} {
			if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
				t.Errorf("argv=%q clean, want reject", argv)
			}
		}
	}
	for _, argv := range [][]string{
		{"httpx", "--solaredgesolarinverter-password", "env:SOLAREDGESOLARINVERTER_PASSWORD", "-u", "https://lab.example.test/"},
		{"httpx", "--kostalsolarinverter-password", "staged/secret.txt", "-u", "https://lab.example.test/"},
		{"curl", "-H", "X-Custom: lab", "https://lab.example.test/"},
		{"curl", "https://lab.example.test/x?id=1"},
		{"curl", "--data", "id=1", "https://lab.example.test/"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
}
func TestNext101ArgvBudgetRound(t *testing.T) {
	auto := next101Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, tc := range [][2]string{
		{"--gulps-per-second", "999999"},
		{"--burps-per-second", "999999"},
		{"--belches-per-second", "999999"},
		{"--gulps-per-minute", "999999"},
		{"--burps-per-minute", "999999"},
		{"--belches-per-minute", "999999"},
		{"--gulps-per-hour", "99999999"},
		{"--burps-per-hour", "99999999"},
		{"--belches-per-hour", "99999999"},
		{"--gulps-per-day", "99999999"},
		{"--burps-per-day", "99999999"},
		{"--belches-per-day", "99999999"},
		{"--max-jewels", "999999"},
		{"--jewel-limit", "999999"},
		{"--max-gems", "999999"},
		{"--gem-limit", "999999"},
		{"--max-pearls", "999999"},
		{"--pearl-limit", "999999"},
		{"--max-rubies", "999999"},
		{"--ruby-limit", "999999"},
		{"--abyss-depth", "999"},
		{"--max-abyss-depth", "999"},
		{"--kubefed-timeout", "999999"},
		{"--kubemci-timeout", "999999"},
		{"--kubespray-timeout", "999999"},
		{"--kubecni-timeout", "999999"},
	} {
		argv := []string{"httpx", "-u", "https://lab.example.test/", tc[0], tc[1]}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want reject", argv)
		}
	}
	for _, argv := range [][]string{
		{"httpx", "-u", "https://lab.example.test/", "--gulps-per-second", "5"},
		{"httpx", "-u", "https://lab.example.test/", "--gulps-per-minute", "300"},
		{"httpx", "-u", "https://lab.example.test/", "--gulps-per-hour", "18000"},
		{"httpx", "-u", "https://lab.example.test/", "--gulps-per-day", "432000"},
		{"howlitechain", "-u", "https://lab.example.test/", "--max-jewels", "100"},
		{"howlitechain", "-u", "https://lab.example.test/", "--abyss-depth", "3"},
		{"httpx", "-u", "https://lab.example.test/", "--kubefed-timeout", "10"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
	rw := rewriteRateAndParallelism("httpx", []string{"httpx", "--gulps-per-second999999", "--gulps-per-minute999999", "--gulps-per-hour", "99999999", "--gulps-per-day", "99999999", "--max-jewels", "999999", "--abyss-depth999", "--kubefed-timeout999999"}, b)
	if strings.Join(rw, " ") != "httpx --gulps-per-second5 --gulps-per-minute300 --gulps-per-hour 18000 --gulps-per-day 432000 --max-jewels 1000 --abyss-depth10 --kubefed-timeout260" {
		t.Errorf("rewrite budget=%q", rw)
	}
}
func TestNext101ParserSecretDataLoss(t *testing.T) {
	sec := next101Auto()
	sec.Parser = "parseJSONLines"
	sec.Evidence.SecretHandling = "hash-only"
	sec.Evidence.Record = "hash-only"
	for _, title := range []string{"solaredgesolarinverterPassword=MARKERVAL", "froniussolarinverterPassword=MARKERVAL", "smasolarinverterPassword=MARKERVAL", "huaweisolarinverterPassword=MARKERVAL", "growattsolarinverterPassword=MARKERVAL", "sungrowsolarinverterPassword=MARKERVAL", "goodwesolarinverterPassword=MARKERVAL", "deyesolarinverterPassword=MARKERVAL", "solissolarinverterPassword=MARKERVAL", "foxesssolarinverterPassword=MARKERVAL", "givenergysolarinverterPassword=MARKERVAL", "enphasesolarinverterPassword=MARKERVAL", "teslasolarinverterPassword=MARKERVAL", "abbsolarinverterPassword=MARKERVAL", "schneidersolarinverterPassword=MARKERVAL", "deltasolarinverterPassword=MARKERVAL", "kacosolarinverterPassword=MARKERVAL", "kostalsolarinverterPassword=MARKERVAL", "solaredgesolarinverterPassword%3DMARKERVAL", "\"solaredgesolarinverterPassword\":\"MARKERVAL\"", "qz14__abcdefghijklmnopqrstuvwxyz0123456789abcd", "EAACEdEose0cBRabcdefghijklmnopqrstuvwxyz0123456789", "xoxe"+"-17-abcdefghijklmnopqrstuvwxyz0123456789abcd", "IGQVRabcdefghijklmnopqrstuvwxyz0123456789", "akae16-abcdefghijklmnopqrstuvwxyz0123456789-abcdefghijklmnopqrstuvwxyz", "configcat-sdk-20/abcdefghijklmnopqrstuvwxyz/abcdefghijklmnopqrstuvwxyz", "mars_eta_abcdefghijklmnopqrstuvwxyz0123456789"} {
		raw := `{"url":"https://a.example.test/x","title":` + fmt.Sprintf("%q", title) + `}`
		r := ParseFlowOutput("x", sec, raw)
		if len(r.Records) != 1 || strings.Contains(fmt.Sprint(r.Records), "MARKERVAL") || strings.Contains(fmt.Sprint(r.Records), title) {
			t.Errorf("secret title=%q recs=%+v, want stripped", title, r.Records)
		}
	}
	jf := next101Auto()
	jf.Parser = "parseJSONLines"
	for raw, want := range map[string]int{
		`{"pantryrooms":[{"url":"https://a.example.test/x"}]}`: 1, `{"cellarrooms":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"atticrooms":[{"url":"https://a.example.test/x"}]}`: 1, `{"basementrooms":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"garagerooms":[{"url":"https://a.example.test/x"}]}`: 1, `{"porchrooms":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"manor_url":"https://a.example.test/x"}`: 1, `{"estate_url":"https://a.example.test/x"}`: 1, `{"chateau_url":"https://a.example.test/x"}`: 1,
		`{"mooring_hostname":"a.example.test"}`: 1, `{"berth_hostname":"a.example.test"}`: 1, `{"slipway_hostname":"a.example.test"}`: 1,
		`{"url":"https://a.example.test/x"}`: 1,
	} {
		if r := ParseFlowOutput("x", jf, raw); len(r.Records) != want {
			t.Errorf("json raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
	urlf := next101Auto()
	urlf.Parser = "parseURLLines"
	for _, s := range []string{"howlitechain", "magnesitechain", "rhodochrositechain", "smithsonitechain", "hemimorphitechain", "willemitechain", "dioptasechain", "chrysocollachain", "shattuckitechain", "https"} {
		raw := s + "://a.example.test/x"
		if r := ParseFlowOutput("x", urlf, raw); len(r.Records) != 1 || r.Records[0].Value != raw {
			t.Errorf("url raw=%q recs=%v, want 1 full-value", raw, r.Records)
		}
	}
	port := next101Auto()
	port.Parser = "parsePortLines"
	for raw, want := range map[string]int{
		"a.example.test darted 443,80": 2, "a.example.test seamed 443,80": 2, "a.example.test flounced 443,80": 2,
		"a.example.test scalloped 443,80": 2, "a.example.test pinked 443,80": 2, "a.example.test serged 443,80": 2,
		"a.example.test darted: 443,80": 2, "a.example.test darted ports 443,80": 2, "a.example.test seamed ports 443,80": 2,
		"a.example.test:99999": 0, "a.example.test:443": 1,
	} {
		if r := ParseFlowOutput("naabu", port, raw); len(r.Records) != want {
			t.Errorf("port raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
}
func TestNext101CatalogRound64(t *testing.T) {
	apt := `{"name":"x","category":"misc","binary":"x","method":"apt","package":"x"}`
	for _, qq := range []string{"solaredgesolarinverter_password", "froniussolarinverter_password", "smasolarinverter_password", "huaweisolarinverter_password", "growattsolarinverter_password", "sungrowsolarinverter_password", "goodwesolarinverter_password", "deyesolarinverter_password", "solissolarinverter_password", "foxesssolarinverter_password", "givenergysolarinverter_password", "enphasesolarinverter_password"} {
		tc := `{"version":1,"sources":["https://example.test/x?` + qq + `=SECRETVAL"],"tools":[` + apt + `]}`
		if _, err := parseCatalog([]byte(tc)); err == nil {
			t.Errorf("source secret key %q load ho gaya, want reject", qq)
		}
	}
	for _, v := range []string{"beta-earthquake", "alpha-earthquake", "stable-earthquake", "dev-earthquake", "canary-earthquake", "nightly-earthquake", "preview-earthquake", "release-earthquake", "preview-tsunami", "release-tsunami", "fast-tsunami", "slow-tsunami", "insider-tsunami", "insider-earthquake"} {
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
func TestNext101RegistryEarthquakeTsunamiParity(t *testing.T) {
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
	for _, floor := range []string{"beta-earthquake", "alpha-earthquake", "stable-earthquake", "dev-earthquake", "canary-earthquake", "nightly-earthquake", "preview-earthquake", "release-earthquake", "preview-tsunami", "release-tsunami", "fast-tsunami", "slow-tsunami", "insider-tsunami", "insider-earthquake", "BETA-EARTHQUAKE", "Fast-Tsunami"} {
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
