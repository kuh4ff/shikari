package tools

// NEXT102 tools correctness (28 Dec 2026, VM lab only):
// generic-only 24 move 0 sach (128/152 specific waisa
// hi, title-guess/census-gaming 0, external ran
// 28/152 fake se nahi). Fix classes jo specific
// count nahi badhate, har class pehle probe-FAIL
// sabit:
//  1. Argv secret round-59 (wallboxevcharger/
//     easeeevcharger/zaptecevcharger/
//     podpointevcharger/ohmeevcharger/
//     hypervoltevcharger/andersenevcharger/
//     indraevcharger/myenergievcharger/
//     chargepointevcharger/blinkevcharger/
//     evgoevcharger/ionityevcharger/
//     fastnedevcharger/allegoevcharger/
//     shellrechargeevcharger/bppulseevcharger/
//     gridserveevcharger-password) + header
//     x-wallboxevcharger/x-easeeevcharger/
//     x-zaptecevcharger/x-podpointevcharger/
//     x-ohmeevcharger/x-hypervoltevcharger/
//     x-andersenevcharger/x-indraevcharger-
//     password + URL-query/quoted-body
//     wallboxevcharger/easeeevcharger/
//     zaptecevcharger/podpointevcharger/
//     ohmeevcharger/hypervoltevcharger/
//     andersenevcharger/indraevcharger/
//     myenergievcharger/chargepointevcharger/
//     blinkevcharger/evgoevcharger_password.
//  2. Argv budget naye unit families: grunts/
//     moans/whines-per-second/minute/hour/day,
//     max-emeralds/emerald-limit/max-sapphires/
//     sapphire-limit/max-diamonds/diamond-limit/
//     max-topazes/topaz-limit, chasm-depth/
//     max-chasm-depth, kubedb/kubepath/
//     kubelogin/kubeoidc-timeout, glued samet.
//  3. Parser secret round-60 camelCase
//     (wallboxevcharger/easeeevcharger/
//     zaptecevcharger/podpointevcharger/
//     ohmeevcharger/hypervoltevcharger/
//     andersenevcharger/indraevcharger/
//     myenergievcharger/chargepointevcharger/
//     blinkevcharger/evgoevcharger/
//     ionityevcharger/fastnedevcharger/
//     allegoevcharger/shellrechargeevcharger/
//     bppulseevcharger/gridserveevchargerPassword,
//     encoded/quoted parity) + provider qz15__,
//     EAACEdEose0cBS, xoxe-18-, IGQVS, akae17-,
//     configcat-sdk-21/, jupiter_eta_ roop +
//     deckrooms/patiorooms/terracerooms/balconyrooms/conservatoryrooms/
//     orangeryrooms wrapper + bastion/stronghold/lodge_url
//     + drydock/buoy/strait_hostname key +
//     plancheitechain/papagoitechain/ajoitechain/
//     cavansitechain/pentagonitechain/boleitechain/
//     diaboleitechain/cumengitechain/pseudoboleitechain URL +
//     port overlocked/topstitched/buttoned/belted/
//     bowed/ribboned label + overlocked-colon/
//     overlocked-ports/topstitched-ports do-label.
//  4. Catalog round-65: source secret query key
//     wallboxevcharger/easeeevcharger/
//     zaptecevcharger/podpointevcharger/
//     ohmeevcharger/hypervoltevcharger/
//     andersenevcharger/indraevcharger/
//     myenergievcharger/chargepointevcharger/
//     blinkevcharger/evgoevcharger_password
//     + float beta/alpha/stable/dev/canary/nightly/
//     preview/release-wildfire + preview/release/fast/
//     slow/insider-drought + insider-wildfire.
//     Ga/final/recommended float policy named baki.
//  5. Registry version_floor parity agla roop:
//     float wildfire/drought roop (shared map, case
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

func TestNext102CensusSach(t *testing.T) {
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
func next102Auto() ToolFlow {
	return ToolFlow{ID: "x.f1", Title: "t", Phase: "hunt", Gate: "auto", Consumer: "evidence", Parser: "parseURLLines"}
}
func TestNext102ArgvSecretRound59(t *testing.T) {
	auto := next102Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, fl := range []string{"wallboxevcharger-password", "easeeevcharger-password", "zaptecevcharger-password", "podpointevcharger-password", "ohmeevcharger-password", "hypervoltevcharger-password", "andersenevcharger-password", "indraevcharger-password", "myenergievcharger-password", "chargepointevcharger-password", "blinkevcharger-password", "evgoevcharger-password", "ionityevcharger-password", "fastnedevcharger-password", "allegoevcharger-password", "shellrechargeevcharger-password", "bppulseevcharger-password", "gridserveevcharger-password"} {
		argv := []string{"httpx", "--" + fl, "SECRETVAL", "-u", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want reject", argv)
		}
	}
	for _, h := range []string{"X-Wallboxevcharger-Password", "X-Easeeevcharger-Password", "X-Zaptecevcharger-Password", "X-Podpointevcharger-Password", "X-Ohmeevcharger-Password", "X-Hypervoltevcharger-Password", "X-Andersenevcharger-Password", "X-Indraevcharger-Password"} {
		argv := []string{"curl", "-H", h + ": SECRETVAL", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want reject", argv)
		}
	}
	for _, qq := range []string{"wallboxevcharger_password", "easeeevcharger_password", "zaptecevcharger_password", "podpointevcharger_password", "ohmeevcharger_password", "hypervoltevcharger_password", "andersenevcharger_password", "indraevcharger_password", "myenergievcharger_password", "chargepointevcharger_password", "blinkevcharger_password", "evgoevcharger_password"} {
		for _, argv := range [][]string{{"curl", "https://lab.example.test/x?" + qq + "=SECRETVAL"}, {"curl", "--json", `{"` + qq + `":"SECRETVAL"}`, "https://lab.example.test/"}} {
			if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
				t.Errorf("argv=%q clean, want reject", argv)
			}
		}
	}
	for _, argv := range [][]string{
		{"httpx", "--wallboxevcharger-password", "env:WALLBOXEVCHARGER_PASSWORD", "-u", "https://lab.example.test/"},
		{"httpx", "--gridserveevcharger-password", "staged/secret.txt", "-u", "https://lab.example.test/"},
		{"curl", "-H", "X-Custom: lab", "https://lab.example.test/"},
		{"curl", "https://lab.example.test/x?id=1"},
		{"curl", "--data", "id=1", "https://lab.example.test/"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
}
func TestNext102ArgvBudgetRound(t *testing.T) {
	auto := next102Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, tc := range [][2]string{
		{"--grunts-per-second", "999999"},
		{"--moans-per-second", "999999"},
		{"--whines-per-second", "999999"},
		{"--grunts-per-minute", "999999"},
		{"--moans-per-minute", "999999"},
		{"--whines-per-minute", "999999"},
		{"--grunts-per-hour", "99999999"},
		{"--moans-per-hour", "99999999"},
		{"--whines-per-hour", "99999999"},
		{"--grunts-per-day", "99999999"},
		{"--moans-per-day", "99999999"},
		{"--whines-per-day", "99999999"},
		{"--max-emeralds", "999999"},
		{"--emerald-limit", "999999"},
		{"--max-sapphires", "999999"},
		{"--sapphire-limit", "999999"},
		{"--max-diamonds", "999999"},
		{"--diamond-limit", "999999"},
		{"--max-topazes", "999999"},
		{"--topaz-limit", "999999"},
		{"--chasm-depth", "999"},
		{"--max-chasm-depth", "999"},
		{"--kubedb-timeout", "999999"},
		{"--kubepath-timeout", "999999"},
		{"--kubelogin-timeout", "999999"},
		{"--kubeoidc-timeout", "999999"},
	} {
		argv := []string{"httpx", "-u", "https://lab.example.test/", tc[0], tc[1]}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want reject", argv)
		}
	}
	for _, argv := range [][]string{
		{"httpx", "-u", "https://lab.example.test/", "--grunts-per-second", "5"},
		{"httpx", "-u", "https://lab.example.test/", "--grunts-per-minute", "300"},
		{"httpx", "-u", "https://lab.example.test/", "--grunts-per-hour", "18000"},
		{"httpx", "-u", "https://lab.example.test/", "--grunts-per-day", "432000"},
		{"plancheitechain", "-u", "https://lab.example.test/", "--max-emeralds", "100"},
		{"plancheitechain", "-u", "https://lab.example.test/", "--chasm-depth", "3"},
		{"httpx", "-u", "https://lab.example.test/", "--kubedb-timeout", "10"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
	rw := rewriteRateAndParallelism("httpx", []string{"httpx", "--grunts-per-second999999", "--grunts-per-minute999999", "--grunts-per-hour", "99999999", "--grunts-per-day", "99999999", "--max-emeralds", "999999", "--chasm-depth999", "--kubedb-timeout999999"}, b)
	if strings.Join(rw, " ") != "httpx --grunts-per-second5 --grunts-per-minute300 --grunts-per-hour 18000 --grunts-per-day 432000 --max-emeralds 1000 --chasm-depth10 --kubedb-timeout260" {
		t.Errorf("rewrite budget=%q", rw)
	}
}
func TestNext102ParserSecretDataLoss(t *testing.T) {
	sec := next102Auto()
	sec.Parser = "parseJSONLines"
	sec.Evidence.SecretHandling = "hash-only"
	sec.Evidence.Record = "hash-only"
	for _, title := range []string{"wallboxevchargerPassword=MARKERVAL", "easeeevchargerPassword=MARKERVAL", "zaptecevchargerPassword=MARKERVAL", "podpointevchargerPassword=MARKERVAL", "ohmeevchargerPassword=MARKERVAL", "hypervoltevchargerPassword=MARKERVAL", "andersenevchargerPassword=MARKERVAL", "indraevchargerPassword=MARKERVAL", "myenergievchargerPassword=MARKERVAL", "chargepointevchargerPassword=MARKERVAL", "blinkevchargerPassword=MARKERVAL", "evgoevchargerPassword=MARKERVAL", "ionityevchargerPassword=MARKERVAL", "fastnedevchargerPassword=MARKERVAL", "allegoevchargerPassword=MARKERVAL", "shellrechargeevchargerPassword=MARKERVAL", "bppulseevchargerPassword=MARKERVAL", "gridserveevchargerPassword=MARKERVAL", "wallboxevchargerPassword%3DMARKERVAL", "\"wallboxevchargerPassword\":\"MARKERVAL\"", "qz15__abcdefghijklmnopqrstuvwxyz0123456789abcd", "EAACEdEose0cBSabcdefghijklmnopqrstuvwxyz0123456789", "xoxe"+"-18-abcdefghijklmnopqrstuvwxyz0123456789abcd", "IGQVSabcdefghijklmnopqrstuvwxyz0123456789", "akae17-abcdefghijklmnopqrstuvwxyz0123456789-abcdefghijklmnopqrstuvwxyz", "configcat-sdk-21/abcdefghijklmnopqrstuvwxyz/abcdefghijklmnopqrstuvwxyz", "jupiter_eta_abcdefghijklmnopqrstuvwxyz0123456789"} {
		raw := `{"url":"https://a.example.test/x","title":` + fmt.Sprintf("%q", title) + `}`
		r := ParseFlowOutput("x", sec, raw)
		if len(r.Records) != 1 || strings.Contains(fmt.Sprint(r.Records), "MARKERVAL") || strings.Contains(fmt.Sprint(r.Records), title) {
			t.Errorf("secret title=%q recs=%+v, want stripped", title, r.Records)
		}
	}
	jf := next102Auto()
	jf.Parser = "parseJSONLines"
	for raw, want := range map[string]int{
		`{"deckrooms":[{"url":"https://a.example.test/x"}]}`: 1, `{"patiorooms":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"terracerooms":[{"url":"https://a.example.test/x"}]}`: 1, `{"balconyrooms":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"conservatoryrooms":[{"url":"https://a.example.test/x"}]}`: 1, `{"orangeryrooms":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"bastion_url":"https://a.example.test/x"}`: 1, `{"stronghold_url":"https://a.example.test/x"}`: 1, `{"lodge_url":"https://a.example.test/x"}`: 1,
		`{"drydock_hostname":"a.example.test"}`: 1, `{"buoy_hostname":"a.example.test"}`: 1, `{"strait_hostname":"a.example.test"}`: 1,
		`{"url":"https://a.example.test/x"}`: 1,
	} {
		if r := ParseFlowOutput("x", jf, raw); len(r.Records) != want {
			t.Errorf("json raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
	urlf := next102Auto()
	urlf.Parser = "parseURLLines"
	for _, s := range []string{"plancheitechain", "papagoitechain", "ajoitechain", "cavansitechain", "pentagonitechain", "boleitechain", "diaboleitechain", "cumengitechain", "pseudoboleitechain", "https"} {
		raw := s + "://a.example.test/x"
		if r := ParseFlowOutput("x", urlf, raw); len(r.Records) != 1 || r.Records[0].Value != raw {
			t.Errorf("url raw=%q recs=%v, want 1 full-value", raw, r.Records)
		}
	}
	port := next102Auto()
	port.Parser = "parsePortLines"
	for raw, want := range map[string]int{
		"a.example.test overlocked 443,80": 2, "a.example.test topstitched 443,80": 2, "a.example.test buttoned 443,80": 2,
		"a.example.test belted 443,80": 2, "a.example.test bowed 443,80": 2, "a.example.test ribboned 443,80": 2,
		"a.example.test overlocked: 443,80": 2, "a.example.test overlocked ports 443,80": 2, "a.example.test topstitched ports 443,80": 2,
		"a.example.test:99999": 0, "a.example.test:443": 1,
	} {
		if r := ParseFlowOutput("naabu", port, raw); len(r.Records) != want {
			t.Errorf("port raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
}
func TestNext102CatalogRound65(t *testing.T) {
	apt := `{"name":"x","category":"misc","binary":"x","method":"apt","package":"x"}`
	for _, qq := range []string{"wallboxevcharger_password", "easeeevcharger_password", "zaptecevcharger_password", "podpointevcharger_password", "ohmeevcharger_password", "hypervoltevcharger_password", "andersenevcharger_password", "indraevcharger_password", "myenergievcharger_password", "chargepointevcharger_password", "blinkevcharger_password", "evgoevcharger_password"} {
		tc := `{"version":1,"sources":["https://example.test/x?` + qq + `=SECRETVAL"],"tools":[` + apt + `]}`
		if _, err := parseCatalog([]byte(tc)); err == nil {
			t.Errorf("source secret key %q load ho gaya, want reject", qq)
		}
	}
	for _, v := range []string{"beta-wildfire", "alpha-wildfire", "stable-wildfire", "dev-wildfire", "canary-wildfire", "nightly-wildfire", "preview-wildfire", "release-wildfire", "preview-drought", "release-drought", "fast-drought", "slow-drought", "insider-drought", "insider-wildfire"} {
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
func TestNext102RegistryWildfireDroughtParity(t *testing.T) {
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
	for _, floor := range []string{"beta-wildfire", "alpha-wildfire", "stable-wildfire", "dev-wildfire", "canary-wildfire", "nightly-wildfire", "preview-wildfire", "release-wildfire", "preview-drought", "release-drought", "fast-drought", "slow-drought", "insider-drought", "insider-wildfire", "BETA-WILDFIRE", "Fast-Drought"} {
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
