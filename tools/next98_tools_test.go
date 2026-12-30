package tools

// NEXT98 tools correctness (28 Dec 2026, VM lab only):
// generic-only 24 move 0 sach (128/152 specific waisa
// hi, title-guess/census-gaming 0, external ran
// 28/152 fake se nahi). Fix classes jo specific
// count nahi badhate, har class pehle probe-FAIL
// sabit:
//  1. Argv secret round-55 (sungrowinverter/
//     solaredgeinverter/froniusinverter/
//     growattinverter/goodweinverter/
//     huaweiinverter/deyeinverter/
//     solisinverter/ginlonginverter/
//     victroninverter/outbackinverter/
//     midniteinverter/schneiderinverter/
//     danfossinverter/kacoinverter/
//     stecainverter/mastervoltinverter/
//     studerinverter-password) + header
//     x-sungrowinverter/x-solaredgeinverter/
//     x-froniusinverter/x-growattinverter/
//     x-goodweinverter/x-huaweiinverter/
//     x-deyeinverter/x-solisinverter-
//     password + URL-query/quoted-body
//     sungrowinverter/solaredgeinverter/
//     froniusinverter/growattinverter/
//     goodweinverter/huaweiinverter/
//     deyeinverter/solisinverter/
//     ginlonginverter/victroninverter/
//     outbackinverter/midniteinverter_password.
//  2. Argv budget naye unit families: flutters/
//     tremors/shakes-per-second/minute/hour/day,
//     max-corsages/corsage-limit/max-signets/
//     signet-limit/max-bangles/bangle-limit/
//     max-girdles/girdle-limit, tomb-depth/
//     max-tomb-depth, kubebuilder/kubegres/
//     kubesphere/kubefate-timeout, glued samet.
//  3. Parser secret round-56 camelCase
//     (sungrowinverter/solaredgeinverter/
//     froniusinverter/growattinverter/
//     goodweinverter/huaweiinverter/
//     deyeinverter/solisinverter/
//     ginlonginverter/victroninverter/
//     outbackinverter/midniteinverter/
//     schneiderinverter/danfossinverter/
//     kacoinverter/stecainverter/
//     mastervoltinverter/studerinverterPassword,
//     encoded/quoted parity) + provider qz11__,
//     EAACEdEose0cBO, xoxe-14-, IGQVO, akae13-,
//     configcat-sdk-17/, mercury_eta_ roop +
//     schoolrooms/courtrooms/guardrooms/staterooms/sickrooms/
//     workrooms wrapper + palace/mansion/villa_url
//     + depot/terminal/station_hostname key +
//     kyanitechain/azuritechain/peridotchain/
//     aquamarinechain/sapphirechain/emeraldchain/
//     rubychain/diamondchain/iolitechain URL +
//     port pleated/quilted/woven/knitted/
//     molded/paneled label + pleated-colon/
//     pleated-ports/quilted-ports do-label.
//  4. Catalog round-61: source secret query key
//     sungrowinverter/solaredgeinverter/
//     froniusinverter/growattinverter/
//     goodweinverter/huaweiinverter/
//     deyeinverter/solisinverter/
//     ginlonginverter/victroninverter/
//     outbackinverter/midniteinverter_password
//     + float beta/alpha/stable/dev/canary/nightly/
//     preview/release-typhoon + preview/release/fast/
//     slow/insider-hurricane + insider-typhoon.
//     Ga/final/recommended float policy named baki.
//  5. Registry version_floor parity agla roop:
//     float typhoon/hurricane roop (shared map, case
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

func TestNext98CensusSach(t *testing.T) {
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
func next98Auto() ToolFlow {
	return ToolFlow{ID: "x.f1", Title: "t", Phase: "hunt", Gate: "auto", Consumer: "evidence", Parser: "parseURLLines"}
}
func TestNext98ArgvSecretRound55(t *testing.T) {
	auto := next98Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, fl := range []string{"sungrowinverter-password", "solaredgeinverter-password", "froniusinverter-password", "growattinverter-password", "goodweinverter-password", "huaweiinverter-password", "deyeinverter-password", "solisinverter-password", "ginlonginverter-password", "victroninverter-password", "outbackinverter-password", "midniteinverter-password", "schneiderinverter-password", "danfossinverter-password", "kacoinverter-password", "stecainverter-password", "mastervoltinverter-password", "studerinverter-password"} {
		argv := []string{"httpx", "--" + fl, "SECRETVAL", "-u", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want reject", argv)
		}
	}
	for _, h := range []string{"X-Sungrowinverter-Password", "X-Solaredgeinverter-Password", "X-Froniusinverter-Password", "X-Growattinverter-Password", "X-Goodweinverter-Password", "X-Huaweiinverter-Password", "X-Deyeinverter-Password", "X-Solisinverter-Password"} {
		argv := []string{"curl", "-H", h + ": SECRETVAL", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want reject", argv)
		}
	}
	for _, qq := range []string{"sungrowinverter_password", "solaredgeinverter_password", "froniusinverter_password", "growattinverter_password", "goodweinverter_password", "huaweiinverter_password", "deyeinverter_password", "solisinverter_password", "ginlonginverter_password", "victroninverter_password", "outbackinverter_password", "midniteinverter_password"} {
		for _, argv := range [][]string{{"curl", "https://lab.example.test/x?" + qq + "=SECRETVAL"}, {"curl", "--json", `{"` + qq + `":"SECRETVAL"}`, "https://lab.example.test/"}} {
			if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
				t.Errorf("argv=%q clean, want reject", argv)
			}
		}
	}
	for _, argv := range [][]string{
		{"httpx", "--sungrowinverter-password", "env:SUNGROWINVERTER_PASSWORD", "-u", "https://lab.example.test/"},
		{"httpx", "--studerinverter-password", "staged/secret.txt", "-u", "https://lab.example.test/"},
		{"curl", "-H", "X-Custom: lab", "https://lab.example.test/"},
		{"curl", "https://lab.example.test/x?id=1"},
		{"curl", "--data", "id=1", "https://lab.example.test/"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
}
func TestNext98ArgvBudgetRound(t *testing.T) {
	auto := next98Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, tc := range [][2]string{
		{"--flutters-per-second", "999999"},
		{"--tremors-per-second", "999999"},
		{"--shakes-per-second", "999999"},
		{"--flutters-per-minute", "999999"},
		{"--tremors-per-minute", "999999"},
		{"--shakes-per-minute", "999999"},
		{"--flutters-per-hour", "99999999"},
		{"--tremors-per-hour", "99999999"},
		{"--shakes-per-hour", "99999999"},
		{"--flutters-per-day", "99999999"},
		{"--tremors-per-day", "99999999"},
		{"--shakes-per-day", "99999999"},
		{"--max-corsages", "999999"},
		{"--corsage-limit", "999999"},
		{"--max-signets", "999999"},
		{"--signet-limit", "999999"},
		{"--max-bangles", "999999"},
		{"--bangle-limit", "999999"},
		{"--max-girdles", "999999"},
		{"--girdle-limit", "999999"},
		{"--tomb-depth", "999"},
		{"--max-tomb-depth", "999"},
		{"--kubebuilder-timeout", "999999"},
		{"--kubegres-timeout", "999999"},
		{"--kubesphere-timeout", "999999"},
		{"--kubefate-timeout", "999999"},
	} {
		argv := []string{"httpx", "-u", "https://lab.example.test/", tc[0], tc[1]}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want reject", argv)
		}
	}
	for _, argv := range [][]string{
		{"httpx", "-u", "https://lab.example.test/", "--flutters-per-second", "5"},
		{"httpx", "-u", "https://lab.example.test/", "--flutters-per-minute", "300"},
		{"httpx", "-u", "https://lab.example.test/", "--flutters-per-hour", "18000"},
		{"httpx", "-u", "https://lab.example.test/", "--flutters-per-day", "432000"},
		{"kyanitechain", "-u", "https://lab.example.test/", "--max-corsages", "100"},
		{"kyanitechain", "-u", "https://lab.example.test/", "--tomb-depth", "3"},
		{"httpx", "-u", "https://lab.example.test/", "--kubebuilder-timeout", "10"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
	rw := rewriteRateAndParallelism("httpx", []string{"httpx", "--flutters-per-second999999", "--flutters-per-minute999999", "--flutters-per-hour", "99999999", "--flutters-per-day", "99999999", "--max-corsages", "999999", "--tomb-depth999", "--kubebuilder-timeout999999"}, b)
	if strings.Join(rw, " ") != "httpx --flutters-per-second5 --flutters-per-minute300 --flutters-per-hour 18000 --flutters-per-day 432000 --max-corsages 1000 --tomb-depth10 --kubebuilder-timeout260" {
		t.Errorf("rewrite budget=%q", rw)
	}
}
func TestNext98ParserSecretDataLoss(t *testing.T) {
	sec := next98Auto()
	sec.Parser = "parseJSONLines"
	sec.Evidence.SecretHandling = "hash-only"
	sec.Evidence.Record = "hash-only"
	for _, title := range []string{"sungrowinverterPassword=MARKERVAL", "solaredgeinverterPassword=MARKERVAL", "froniusinverterPassword=MARKERVAL", "growattinverterPassword=MARKERVAL", "goodweinverterPassword=MARKERVAL", "huaweiinverterPassword=MARKERVAL", "deyeinverterPassword=MARKERVAL", "solisinverterPassword=MARKERVAL", "ginlonginverterPassword=MARKERVAL", "victroninverterPassword=MARKERVAL", "outbackinverterPassword=MARKERVAL", "midniteinverterPassword=MARKERVAL", "schneiderinverterPassword=MARKERVAL", "danfossinverterPassword=MARKERVAL", "kacoinverterPassword=MARKERVAL", "stecainverterPassword=MARKERVAL", "mastervoltinverterPassword=MARKERVAL", "studerinverterPassword=MARKERVAL", "sungrowinverterPassword%3DMARKERVAL", "\"sungrowinverterPassword\":\"MARKERVAL\"", "qz11__abcdefghijklmnopqrstuvwxyz0123456789abcd", "EAACEdEose0cBOabcdefghijklmnopqrstuvwxyz0123456789", "xoxe"+"-14-abcdefghijklmnopqrstuvwxyz0123456789abcd", "IGQVOabcdefghijklmnopqrstuvwxyz0123456789", "akae13-abcdefghijklmnopqrstuvwxyz0123456789-abcdefghijklmnopqrstuvwxyz", "configcat-sdk-17/abcdefghijklmnopqrstuvwxyz/abcdefghijklmnopqrstuvwxyz", "mercury_eta_abcdefghijklmnopqrstuvwxyz0123456789"} {
		raw := `{"url":"https://a.example.test/x","title":` + fmt.Sprintf("%q", title) + `}`
		r := ParseFlowOutput("x", sec, raw)
		if len(r.Records) != 1 || strings.Contains(fmt.Sprint(r.Records), "MARKERVAL") || strings.Contains(fmt.Sprint(r.Records), title) {
			t.Errorf("secret title=%q recs=%+v, want stripped", title, r.Records)
		}
	}
	jf := next98Auto()
	jf.Parser = "parseJSONLines"
	for raw, want := range map[string]int{
		`{"schoolrooms":[{"url":"https://a.example.test/x"}]}`: 1, `{"courtrooms":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"guardrooms":[{"url":"https://a.example.test/x"}]}`: 1, `{"staterooms":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"sickrooms":[{"url":"https://a.example.test/x"}]}`: 1, `{"workrooms":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"palace_url":"https://a.example.test/x"}`: 1, `{"mansion_url":"https://a.example.test/x"}`: 1, `{"villa_url":"https://a.example.test/x"}`: 1,
		`{"depot_hostname":"a.example.test"}`: 1, `{"terminal_hostname":"a.example.test"}`: 1, `{"station_hostname":"a.example.test"}`: 1,
		`{"url":"https://a.example.test/x"}`: 1,
	} {
		if r := ParseFlowOutput("x", jf, raw); len(r.Records) != want {
			t.Errorf("json raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
	urlf := next98Auto()
	urlf.Parser = "parseURLLines"
	for _, s := range []string{"kyanitechain", "azuritechain", "peridotchain", "aquamarinechain", "sapphirechain", "emeraldchain", "rubychain", "diamondchain", "iolitechain", "https"} {
		raw := s + "://a.example.test/x"
		if r := ParseFlowOutput("x", urlf, raw); len(r.Records) != 1 || r.Records[0].Value != raw {
			t.Errorf("url raw=%q recs=%v, want 1 full-value", raw, r.Records)
		}
	}
	port := next98Auto()
	port.Parser = "parsePortLines"
	for raw, want := range map[string]int{
		"a.example.test pleated 443,80": 2, "a.example.test quilted 443,80": 2, "a.example.test woven 443,80": 2,
		"a.example.test knitted 443,80": 2, "a.example.test molded 443,80": 2, "a.example.test paneled 443,80": 2,
		"a.example.test pleated: 443,80": 2, "a.example.test pleated ports 443,80": 2, "a.example.test quilted ports 443,80": 2,
		"a.example.test:99999": 0, "a.example.test:443": 1,
	} {
		if r := ParseFlowOutput("naabu", port, raw); len(r.Records) != want {
			t.Errorf("port raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
}
func TestNext98CatalogRound61(t *testing.T) {
	apt := `{"name":"x","category":"misc","binary":"x","method":"apt","package":"x"}`
	for _, qq := range []string{"sungrowinverter_password", "solaredgeinverter_password", "froniusinverter_password", "growattinverter_password", "goodweinverter_password", "huaweiinverter_password", "deyeinverter_password", "solisinverter_password", "ginlonginverter_password", "victroninverter_password", "outbackinverter_password", "midniteinverter_password"} {
		tc := `{"version":1,"sources":["https://example.test/x?` + qq + `=SECRETVAL"],"tools":[` + apt + `]}`
		if _, err := parseCatalog([]byte(tc)); err == nil {
			t.Errorf("source secret key %q load ho gaya, want reject", qq)
		}
	}
	for _, v := range []string{"beta-typhoon", "alpha-typhoon", "stable-typhoon", "dev-typhoon", "canary-typhoon", "nightly-typhoon", "preview-typhoon", "release-typhoon", "preview-hurricane", "release-hurricane", "fast-hurricane", "slow-hurricane", "insider-hurricane", "insider-typhoon"} {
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
func TestNext98RegistryTyphoonHurricaneParity(t *testing.T) {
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
	for _, floor := range []string{"beta-typhoon", "alpha-typhoon", "stable-typhoon", "dev-typhoon", "canary-typhoon", "nightly-typhoon", "preview-typhoon", "release-typhoon", "preview-hurricane", "release-hurricane", "fast-hurricane", "slow-hurricane", "insider-hurricane", "insider-typhoon", "BETA-TYPHOON", "Fast-Hurricane"} {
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
