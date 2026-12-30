package tools

// NEXT97 tools correctness (28 Dec 2026, VM lab only):
// generic-only 24 move 0 sach (128/152 specific waisa
// hi, title-guess/census-gaming 0, external ran
// 28/152 fake se nahi). Fix classes jo specific
// count nahi badhate, har class pehle probe-FAIL
// sabit:
//  1. Argv secret round-54 (vestasturbine/
//     siemensgamesaturbine/goldwindturbine/
//     envisionturbine/mingyangturbine/
//     nordexturbine/enerconturbine/
//     suzlonturbine/hitachiturbine/
//     mitsubishiturbine/doosanturbine/
//     senvionturbine/gamesaturbine/
//     alstomturbine/arevaturbine/
//     repowerturbine/clipperturbine/
//     accionaturbine-password) + header
//     x-vestasturbine/x-siemensgamesaturbine/
//     x-goldwindturbine/x-envisionturbine/
//     x-mingyangturbine/x-nordexturbine/
//     x-enerconturbine/x-suzlonturbine-
//     password + URL-query/quoted-body
//     vestasturbine/siemensgamesaturbine/
//     goldwindturbine/envisionturbine/
//     mingyangturbine/nordexturbine/
//     enerconturbine/suzlonturbine/
//     hitachiturbine/mitsubishiturbine/
//     doosanturbine/senvionturbine_password.
//  2. Argv budget naye unit families: quivers/
//     wobbles/jitters-per-second/minute/hour/day,
//     max-cameos/cameo-limit/max-lockets/
//     locket-limit/max-charms/charm-limit/
//     max-amulets/amulet-limit, crypt-depth/
//     max-crypt-depth, kubectx/kubevirt/
//     kubehunter/kubesec-timeout, glued samet.
//  3. Parser secret round-55 camelCase
//     (vestasturbine/siemensgamesaturbine/
//     goldwindturbine/envisionturbine/
//     mingyangturbine/nordexturbine/
//     enerconturbine/suzlonturbine/
//     hitachiturbine/mitsubishiturbine/
//     doosanturbine/senvionturbine/
//     gamesaturbine/alstomturbine/
//     arevaturbine/repowerturbine/
//     clipperturbine/accionaturbinePassword,
//     encoded/quoted parity) + provider qz10__,
//     EAACEdEose0cBN, xoxe-13-, IGQVN, akae12-,
//     configcat-sdk-16/, mercury_zeta_ roop +
//     cloakrooms/boilerrooms/laundryrooms/drawingrooms/sittingrooms/
//     morningrooms wrapper + castle/fortress/citadel_url
//     + airfield/heliport/seaport_hostname key +
//     turquoisechain/moonstonechain/sunstonechain/
//     bloodstonechain/tigereyechain/aventurinechain/
//     sodalitechain/malachitechain/labradoritechain URL +
//     port glazed/frosted/textured/ribbed/
//     fluted/beveled label + glazed-colon/
//     glazed-ports/frosted-ports do-label.
//  4. Catalog round-60: source secret query key
//     vestasturbine/siemensgamesaturbine/
//     goldwindturbine/envisionturbine/
//     mingyangturbine/nordexturbine/
//     enerconturbine/suzlonturbine/
//     hitachiturbine/mitsubishiturbine/
//     doosanturbine/senvionturbine_password
//     + float beta/alpha/stable/dev/canary/nightly/
//     preview/release-monsoon + preview/release/fast/
//     slow/insider-cyclone + insider-monsoon.
//     Ga/final/recommended float policy named baki.
//  5. Registry version_floor parity agla roop:
//     float monsoon/cyclone roop (shared map, case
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

func TestNext97CensusSach(t *testing.T) {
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
func next97Auto() ToolFlow {
	return ToolFlow{ID: "x.f1", Title: "t", Phase: "hunt", Gate: "auto", Consumer: "evidence", Parser: "parseURLLines"}
}
func TestNext97ArgvSecretRound54(t *testing.T) {
	auto := next97Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, fl := range []string{"vestasturbine-password", "siemensgamesaturbine-password", "goldwindturbine-password", "envisionturbine-password", "mingyangturbine-password", "nordexturbine-password", "enerconturbine-password", "suzlonturbine-password", "hitachiturbine-password", "mitsubishiturbine-password", "doosanturbine-password", "senvionturbine-password", "gamesaturbine-password", "alstomturbine-password", "arevaturbine-password", "repowerturbine-password", "clipperturbine-password", "accionaturbine-password"} {
		argv := []string{"httpx", "--" + fl, "SECRETVAL", "-u", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want reject", argv)
		}
	}
	for _, h := range []string{"X-Vestasturbine-Password", "X-Siemensgamesaturbine-Password", "X-Goldwindturbine-Password", "X-Envisionturbine-Password", "X-Mingyangturbine-Password", "X-Nordexturbine-Password", "X-Enerconturbine-Password", "X-Suzlonturbine-Password"} {
		argv := []string{"curl", "-H", h + ": SECRETVAL", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want reject", argv)
		}
	}
	for _, qq := range []string{"vestasturbine_password", "siemensgamesaturbine_password", "goldwindturbine_password", "envisionturbine_password", "mingyangturbine_password", "nordexturbine_password", "enerconturbine_password", "suzlonturbine_password", "hitachiturbine_password", "mitsubishiturbine_password", "doosanturbine_password", "senvionturbine_password"} {
		for _, argv := range [][]string{{"curl", "https://lab.example.test/x?" + qq + "=SECRETVAL"}, {"curl", "--json", `{"` + qq + `":"SECRETVAL"}`, "https://lab.example.test/"}} {
			if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
				t.Errorf("argv=%q clean, want reject", argv)
			}
		}
	}
	for _, argv := range [][]string{
		{"httpx", "--vestasturbine-password", "env:VESTASTURBINE_PASSWORD", "-u", "https://lab.example.test/"},
		{"httpx", "--accionaturbine-password", "staged/secret.txt", "-u", "https://lab.example.test/"},
		{"curl", "-H", "X-Custom: lab", "https://lab.example.test/"},
		{"curl", "https://lab.example.test/x?id=1"},
		{"curl", "--data", "id=1", "https://lab.example.test/"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
}
func TestNext97ArgvBudgetRound(t *testing.T) {
	auto := next97Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, tc := range [][2]string{
		{"--quivers-per-second", "999999"},
		{"--wobbles-per-second", "999999"},
		{"--jitters-per-second", "999999"},
		{"--quivers-per-minute", "999999"},
		{"--wobbles-per-minute", "999999"},
		{"--jitters-per-minute", "999999"},
		{"--quivers-per-hour", "99999999"},
		{"--wobbles-per-hour", "99999999"},
		{"--jitters-per-hour", "99999999"},
		{"--quivers-per-day", "99999999"},
		{"--wobbles-per-day", "99999999"},
		{"--jitters-per-day", "99999999"},
		{"--max-cameos", "999999"},
		{"--cameo-limit", "999999"},
		{"--max-lockets", "999999"},
		{"--locket-limit", "999999"},
		{"--max-charms", "999999"},
		{"--charm-limit", "999999"},
		{"--max-amulets", "999999"},
		{"--amulet-limit", "999999"},
		{"--crypt-depth", "999"},
		{"--max-crypt-depth", "999"},
		{"--kubectx-timeout", "999999"},
		{"--kubevirt-timeout", "999999"},
		{"--kubehunter-timeout", "999999"},
		{"--kubesec-timeout", "999999"},
	} {
		argv := []string{"httpx", "-u", "https://lab.example.test/", tc[0], tc[1]}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want reject", argv)
		}
	}
	for _, argv := range [][]string{
		{"httpx", "-u", "https://lab.example.test/", "--quivers-per-second", "5"},
		{"httpx", "-u", "https://lab.example.test/", "--quivers-per-minute", "300"},
		{"httpx", "-u", "https://lab.example.test/", "--quivers-per-hour", "18000"},
		{"httpx", "-u", "https://lab.example.test/", "--quivers-per-day", "432000"},
		{"turquoisechain", "-u", "https://lab.example.test/", "--max-cameos", "100"},
		{"turquoisechain", "-u", "https://lab.example.test/", "--crypt-depth", "3"},
		{"httpx", "-u", "https://lab.example.test/", "--kubectx-timeout", "10"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
	rw := rewriteRateAndParallelism("httpx", []string{"httpx", "--quivers-per-second999999", "--quivers-per-minute999999", "--quivers-per-hour", "99999999", "--quivers-per-day", "99999999", "--max-cameos", "999999", "--crypt-depth999", "--kubectx-timeout999999"}, b)
	if strings.Join(rw, " ") != "httpx --quivers-per-second5 --quivers-per-minute300 --quivers-per-hour 18000 --quivers-per-day 432000 --max-cameos 1000 --crypt-depth10 --kubectx-timeout260" {
		t.Errorf("rewrite budget=%q", rw)
	}
}
func TestNext97ParserSecretDataLoss(t *testing.T) {
	sec := next97Auto()
	sec.Parser = "parseJSONLines"
	sec.Evidence.SecretHandling = "hash-only"
	sec.Evidence.Record = "hash-only"
	for _, title := range []string{"vestasturbinePassword=MARKERVAL", "siemensgamesaturbinePassword=MARKERVAL", "goldwindturbinePassword=MARKERVAL", "envisionturbinePassword=MARKERVAL", "mingyangturbinePassword=MARKERVAL", "nordexturbinePassword=MARKERVAL", "enerconturbinePassword=MARKERVAL", "suzlonturbinePassword=MARKERVAL", "hitachiturbinePassword=MARKERVAL", "mitsubishiturbinePassword=MARKERVAL", "doosanturbinePassword=MARKERVAL", "senvionturbinePassword=MARKERVAL", "gamesaturbinePassword=MARKERVAL", "alstomturbinePassword=MARKERVAL", "arevaturbinePassword=MARKERVAL", "repowerturbinePassword=MARKERVAL", "clipperturbinePassword=MARKERVAL", "accionaturbinePassword=MARKERVAL", "vestasturbinePassword%3DMARKERVAL", "\"vestasturbinePassword\":\"MARKERVAL\"", "qz10__abcdefghijklmnopqrstuvwxyz0123456789abcd", "EAACEdEose0cBNabcdefghijklmnopqrstuvwxyz0123456789", "xoxe"+"-13-abcdefghijklmnopqrstuvwxyz0123456789abcd", "IGQVNabcdefghijklmnopqrstuvwxyz0123456789", "akae12-abcdefghijklmnopqrstuvwxyz0123456789-abcdefghijklmnopqrstuvwxyz", "configcat-sdk-16/abcdefghijklmnopqrstuvwxyz/abcdefghijklmnopqrstuvwxyz", "mercury_zeta_abcdefghijklmnopqrstuvwxyz0123456789"} {
		raw := `{"url":"https://a.example.test/x","title":` + fmt.Sprintf("%q", title) + `}`
		r := ParseFlowOutput("x", sec, raw)
		if len(r.Records) != 1 || strings.Contains(fmt.Sprint(r.Records), "MARKERVAL") || strings.Contains(fmt.Sprint(r.Records), title) {
			t.Errorf("secret title=%q recs=%+v, want stripped", title, r.Records)
		}
	}
	jf := next97Auto()
	jf.Parser = "parseJSONLines"
	for raw, want := range map[string]int{
		`{"cloakrooms":[{"url":"https://a.example.test/x"}]}`: 1, `{"boilerrooms":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"laundryrooms":[{"url":"https://a.example.test/x"}]}`: 1, `{"drawingrooms":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"sittingrooms":[{"url":"https://a.example.test/x"}]}`: 1, `{"morningrooms":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"castle_url":"https://a.example.test/x"}`: 1, `{"fortress_url":"https://a.example.test/x"}`: 1, `{"citadel_url":"https://a.example.test/x"}`: 1,
		`{"airfield_hostname":"a.example.test"}`: 1, `{"heliport_hostname":"a.example.test"}`: 1, `{"seaport_hostname":"a.example.test"}`: 1,
		`{"url":"https://a.example.test/x"}`: 1,
	} {
		if r := ParseFlowOutput("x", jf, raw); len(r.Records) != want {
			t.Errorf("json raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
	urlf := next97Auto()
	urlf.Parser = "parseURLLines"
	for _, s := range []string{"turquoisechain", "moonstonechain", "sunstonechain", "bloodstonechain", "tigereyechain", "aventurinechain", "sodalitechain", "malachitechain", "labradoritechain", "https"} {
		raw := s + "://a.example.test/x"
		if r := ParseFlowOutput("x", urlf, raw); len(r.Records) != 1 || r.Records[0].Value != raw {
			t.Errorf("url raw=%q recs=%v, want 1 full-value", raw, r.Records)
		}
	}
	port := next97Auto()
	port.Parser = "parsePortLines"
	for raw, want := range map[string]int{
		"a.example.test glazed 443,80": 2, "a.example.test frosted 443,80": 2, "a.example.test textured 443,80": 2,
		"a.example.test ribbed 443,80": 2, "a.example.test fluted 443,80": 2, "a.example.test beveled 443,80": 2,
		"a.example.test glazed: 443,80": 2, "a.example.test glazed ports 443,80": 2, "a.example.test frosted ports 443,80": 2,
		"a.example.test:99999": 0, "a.example.test:443": 1,
	} {
		if r := ParseFlowOutput("naabu", port, raw); len(r.Records) != want {
			t.Errorf("port raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
}
func TestNext97CatalogRound60(t *testing.T) {
	apt := `{"name":"x","category":"misc","binary":"x","method":"apt","package":"x"}`
	for _, qq := range []string{"vestasturbine_password", "siemensgamesaturbine_password", "goldwindturbine_password", "envisionturbine_password", "mingyangturbine_password", "nordexturbine_password", "enerconturbine_password", "suzlonturbine_password", "hitachiturbine_password", "mitsubishiturbine_password", "doosanturbine_password", "senvionturbine_password"} {
		tc := `{"version":1,"sources":["https://example.test/x?` + qq + `=SECRETVAL"],"tools":[` + apt + `]}`
		if _, err := parseCatalog([]byte(tc)); err == nil {
			t.Errorf("source secret key %q load ho gaya, want reject", qq)
		}
	}
	for _, v := range []string{"beta-monsoon", "alpha-monsoon", "stable-monsoon", "dev-monsoon", "canary-monsoon", "nightly-monsoon", "preview-monsoon", "release-monsoon", "preview-cyclone", "release-cyclone", "fast-cyclone", "slow-cyclone", "insider-cyclone", "insider-monsoon"} {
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
func TestNext97RegistryMonsoonCycloneParity(t *testing.T) {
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
	for _, floor := range []string{"beta-monsoon", "alpha-monsoon", "stable-monsoon", "dev-monsoon", "canary-monsoon", "nightly-monsoon", "preview-monsoon", "release-monsoon", "preview-cyclone", "release-cyclone", "fast-cyclone", "slow-cyclone", "insider-cyclone", "insider-monsoon", "BETA-MONSOON", "Fast-Cyclone"} {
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
