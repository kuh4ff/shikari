package tools

// NEXT109 tools correctness (28 Dec 2026, VM lab only):
// generic-only 24 move 0 sach (128/152 specific waisa
// hi, title-guess/census-gaming 0, external ran
// 28/152 fake se nahi). Fix classes jo specific
// count nahi badhate, har class pehle probe-FAIL
// sabit:
//  1. Argv secret round-66 (boschsmartfreezer/
//     mielesmartfreezer/siemenssmartfreezer/
//     neffsmartfreezer/aegsmartfreezer/
//     electroluxsmartfreezer/zanussismartfreezer/
//     hotpointsmartfreezer/indesitsmartfreezer/
//     bekosmartfreezer/candysmartfreezer/
//     hooversmartfreezer/smegsmartfreezer/
//     baumaticsmartfreezer/rangemastersmartfreezer/
//     stovessmartfreezer/bellingsmartfreezer/
//     leisuresmartfreezer-password) + header
//     x-boschsmartfreezer/x-mielesmartfreezer/
//     x-siemenssmartfreezer/x-neffsmartfreezer/
//     x-aegsmartfreezer/x-electroluxsmartfreezer/
//     x-zanussismartfreezer/x-hotpointsmartfreezer-
//     password + URL-query/quoted-body
//     boschsmartfreezer/mielesmartfreezer/
//     siemenssmartfreezer/neffsmartfreezer/
//     aegsmartfreezer/electroluxsmartfreezer/
//     zanussismartfreezer/hotpointsmartfreezer/
//     indesitsmartfreezer/bekosmartfreezer/
//     candysmartfreezer/hooversmartfreezer_password.
//  2. Argv budget naye unit families: laughs/
//     smiles/grins-per-second/minute/hour/day,
//     max-sugilites/sugilite-limit/max-larimars/
//     larimar-limit/max-charoites/charoite-limit/
//     max-kyanites/kyanite-limit, trench-depth/
//     max-trench-depth, firebase/heroku/
//     cyclic/koyeb-timeout, glued samet.
//  3. Parser secret round-67 camelCase
//     (boschsmartfreezer/mielesmartfreezer/
//     siemenssmartfreezer/neffsmartfreezer/
//     aegsmartfreezer/electroluxsmartfreezer/
//     zanussismartfreezer/hotpointsmartfreezer/
//     indesitsmartfreezer/bekosmartfreezer/
//     candysmartfreezer/hooversmartfreezer/
//     smegsmartfreezer/baumaticsmartfreezer/
//     rangemastersmartfreezer/stovessmartfreezer/
//     bellingsmartfreezer/leisuresmartfreezerPassword,
//     encoded/quoted parity) + provider qz22__,
//     EAACEdEose0cBZ, xoxe-25-, IGQV0, akae24-,
//     configcat-sdk-28/, vesta_eta_ roop +
//     oriels/stables/kennels/aviaries/hothouses/
//     cowsheds wrapper + hermitage/ashram/zendo_url
//     + summit/ridge/cliff_hostname key +
//     molybdenitechain/scheelitechain/wolframitechain/
//     cassiteritechain/bornitechain/chalcocitechain/
//     covellitechain/enargitechain/tetrahedritechain URL +
//     port runningstitched/frenchseamed/flatfelled/overcasted/
//     boundhemmed/rolledhemmed label + runningstitched-colon/
//     runningstitched-ports/frenchseamed-ports do-label.
//  4. Catalog round-72: source secret query key
//     boschsmartfreezer/mielesmartfreezer/
//     siemenssmartfreezer/neffsmartfreezer/
//     aegsmartfreezer/electroluxsmartfreezer/
//     zanussismartfreezer/hotpointsmartfreezer/
//     indesitsmartfreezer/bekosmartfreezer/
//     candysmartfreezer/hooversmartfreezer_password
//     + float beta/alpha/stable/dev/canary/nightly/
//     preview/release-downburst + preview/release/fast/
//     slow/insider-rainstorm + insider-downburst.
//     Ga/final/recommended float policy named baki.
//  5. Registry version_floor parity agla roop:
//     float downburst/rainstorm roop (shared map, case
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

func TestNext109CensusSach(t *testing.T) {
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
func next109Auto() ToolFlow {
	return ToolFlow{ID: "x.f1", Title: "t", Phase: "hunt", Gate: "auto", Consumer: "evidence", Parser: "parseURLLines"}
}
func TestNext109ArgvSecretRound66(t *testing.T) {
	auto := next109Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, fl := range []string{"boschsmartfreezer-password", "mielesmartfreezer-password", "siemenssmartfreezer-password", "neffsmartfreezer-password", "aegsmartfreezer-password", "electroluxsmartfreezer-password", "zanussismartfreezer-password", "hotpointsmartfreezer-password", "indesitsmartfreezer-password", "bekosmartfreezer-password", "candysmartfreezer-password", "hooversmartfreezer-password", "smegsmartfreezer-password", "baumaticsmartfreezer-password", "rangemastersmartfreezer-password", "stovessmartfreezer-password", "bellingsmartfreezer-password", "leisuresmartfreezer-password"} {
		argv := []string{"httpx", "--" + fl, "SECRETVAL", "-u", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want reject", argv)
		}
	}
	for _, h := range []string{"X-Boschsmartfreezer-Password", "X-Mielesmartfreezer-Password", "X-Siemenssmartfreezer-Password", "X-Neffsmartfreezer-Password", "X-Aegsmartfreezer-Password", "X-Electroluxsmartfreezer-Password", "X-Zanussismartfreezer-Password", "X-Hotpointsmartfreezer-Password"} {
		argv := []string{"curl", "-H", h + ": SECRETVAL", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want reject", argv)
		}
	}
	for _, qq := range []string{"boschsmartfreezer_password", "mielesmartfreezer_password", "siemenssmartfreezer_password", "neffsmartfreezer_password", "aegsmartfreezer_password", "electroluxsmartfreezer_password", "zanussismartfreezer_password", "hotpointsmartfreezer_password", "indesitsmartfreezer_password", "bekosmartfreezer_password", "candysmartfreezer_password", "hooversmartfreezer_password"} {
		for _, argv := range [][]string{{"curl", "https://lab.example.test/x?" + qq + "=SECRETVAL"}, {"curl", "--json", `{"` + qq + `":"SECRETVAL"}`, "https://lab.example.test/"}} {
			if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
				t.Errorf("argv=%q clean, want reject", argv)
			}
		}
	}
	for _, argv := range [][]string{
		{"httpx", "--boschsmartfreezer-password", "env:BOSCHSMARTFREEZER_PASSWORD", "-u", "https://lab.example.test/"},
		{"httpx", "--leisuresmartfreezer-password", "staged/secret.txt", "-u", "https://lab.example.test/"},
		{"curl", "-H", "X-Custom: lab", "https://lab.example.test/"},
		{"curl", "https://lab.example.test/x?id=1"},
		{"curl", "--data", "id=1", "https://lab.example.test/"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
}
func TestNext109ArgvBudgetRound(t *testing.T) {
	auto := next109Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, tc := range [][2]string{
		{"--laughs-per-second", "999999"},
		{"--smiles-per-second", "999999"},
		{"--grins-per-second", "999999"},
		{"--laughs-per-minute", "999999"},
		{"--smiles-per-minute", "999999"},
		{"--grins-per-minute", "999999"},
		{"--laughs-per-hour", "99999999"},
		{"--smiles-per-hour", "99999999"},
		{"--grins-per-hour", "99999999"},
		{"--laughs-per-day", "99999999"},
		{"--smiles-per-day", "99999999"},
		{"--grins-per-day", "99999999"},
		{"--max-sugilites", "999999"},
		{"--sugilite-limit", "999999"},
		{"--max-larimars", "999999"},
		{"--larimar-limit", "999999"},
		{"--max-charoites", "999999"},
		{"--charoite-limit", "999999"},
		{"--max-kyanites", "999999"},
		{"--kyanite-limit", "999999"},
		{"--trench-depth", "999"},
		{"--max-trench-depth", "999"},
		{"--firebase-timeout", "999999"},
		{"--heroku-timeout", "999999"},
		{"--cyclic-timeout", "999999"},
		{"--koyeb-timeout", "999999"},
	} {
		argv := []string{"httpx", "-u", "https://lab.example.test/", tc[0], tc[1]}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want reject", argv)
		}
	}
	for _, argv := range [][]string{
		{"httpx", "-u", "https://lab.example.test/", "--laughs-per-second", "5"},
		{"httpx", "-u", "https://lab.example.test/", "--laughs-per-minute", "300"},
		{"httpx", "-u", "https://lab.example.test/", "--laughs-per-hour", "18000"},
		{"httpx", "-u", "https://lab.example.test/", "--laughs-per-day", "432000"},
		{"molybdenitechain", "-u", "https://lab.example.test/", "--max-sugilites", "100"},
		{"molybdenitechain", "-u", "https://lab.example.test/", "--trench-depth", "3"},
		{"httpx", "-u", "https://lab.example.test/", "--firebase-timeout", "10"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
	rw := rewriteRateAndParallelism("httpx", []string{"httpx", "--laughs-per-second999999", "--laughs-per-minute999999", "--laughs-per-hour", "99999999", "--laughs-per-day", "99999999", "--max-sugilites", "999999", "--trench-depth999", "--firebase-timeout999999"}, b)
	if strings.Join(rw, " ") != "httpx --laughs-per-second5 --laughs-per-minute300 --laughs-per-hour 18000 --laughs-per-day 432000 --max-sugilites 1000 --trench-depth10 --firebase-timeout260" {
		t.Errorf("rewrite budget=%q", rw)
	}
}
func TestNext109ParserSecretDataLoss(t *testing.T) {
	sec := next109Auto()
	sec.Parser = "parseJSONLines"
	sec.Evidence.SecretHandling = "hash-only"
	sec.Evidence.Record = "hash-only"
	for _, title := range []string{"boschsmartfreezerPassword=MARKERVAL", "mielesmartfreezerPassword=MARKERVAL", "siemenssmartfreezerPassword=MARKERVAL", "neffsmartfreezerPassword=MARKERVAL", "aegsmartfreezerPassword=MARKERVAL", "electroluxsmartfreezerPassword=MARKERVAL", "zanussismartfreezerPassword=MARKERVAL", "hotpointsmartfreezerPassword=MARKERVAL", "indesitsmartfreezerPassword=MARKERVAL", "bekosmartfreezerPassword=MARKERVAL", "candysmartfreezerPassword=MARKERVAL", "hooversmartfreezerPassword=MARKERVAL", "smegsmartfreezerPassword=MARKERVAL", "baumaticsmartfreezerPassword=MARKERVAL", "rangemastersmartfreezerPassword=MARKERVAL", "stovessmartfreezerPassword=MARKERVAL", "bellingsmartfreezerPassword=MARKERVAL", "leisuresmartfreezerPassword=MARKERVAL", "boschsmartfreezerPassword%3DMARKERVAL", "\"boschsmartfreezerPassword\":\"MARKERVAL\"", "qz22__abcdefghijklmnopqrstuvwxyz0123456789abcd", "EAACEdEose0cBZabcdefghijklmnopqrstuvwxyz0123456789", "xoxe"+"-25-abcdefghijklmnopqrstuvwxyz0123456789abcd", "IGQV0abcdefghijklmnopqrstuvwxyz0123456789", "akae24-abcdefghijklmnopqrstuvwxyz0123456789-abcdefghijklmnopqrstuvwxyz", "configcat-sdk-28/abcdefghijklmnopqrstuvwxyz/abcdefghijklmnopqrstuvwxyz", "vesta_eta_abcdefghijklmnopqrstuvwxyz0123456789"} {
		raw := `{"url":"https://a.example.test/x","title":` + fmt.Sprintf("%q", title) + `}`
		r := ParseFlowOutput("x", sec, raw)
		if len(r.Records) != 1 || strings.Contains(fmt.Sprint(r.Records), "MARKERVAL") || strings.Contains(fmt.Sprint(r.Records), title) {
			t.Errorf("secret title=%q recs=%+v, want stripped", title, r.Records)
		}
	}
	jf := next109Auto()
	jf.Parser = "parseJSONLines"
	for raw, want := range map[string]int{
		`{"oriels":[{"url":"https://a.example.test/x"}]}`: 1, `{"stables":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"kennels":[{"url":"https://a.example.test/x"}]}`: 1, `{"aviaries":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"hothouses":[{"url":"https://a.example.test/x"}]}`: 1, `{"cowsheds":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"hermitage_url":"https://a.example.test/x"}`: 1, `{"ashram_url":"https://a.example.test/x"}`: 1, `{"zendo_url":"https://a.example.test/x"}`: 1,
		`{"summit_hostname":"a.example.test"}`: 1, `{"ridge_hostname":"a.example.test"}`: 1, `{"cliff_hostname":"a.example.test"}`: 1,
		`{"url":"https://a.example.test/x"}`: 1,
	} {
		if r := ParseFlowOutput("x", jf, raw); len(r.Records) != want {
			t.Errorf("json raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
	urlf := next109Auto()
	urlf.Parser = "parseURLLines"
	for _, s := range []string{"molybdenitechain", "scheelitechain", "wolframitechain", "cassiteritechain", "bornitechain", "chalcocitechain", "covellitechain", "enargitechain", "tetrahedritechain", "https"} {
		raw := s + "://a.example.test/x"
		if r := ParseFlowOutput("x", urlf, raw); len(r.Records) != 1 || r.Records[0].Value != raw {
			t.Errorf("url raw=%q recs=%v, want 1 full-value", raw, r.Records)
		}
	}
	port := next109Auto()
	port.Parser = "parsePortLines"
	for raw, want := range map[string]int{
		"a.example.test runningstitched 443,80": 2, "a.example.test frenchseamed 443,80": 2, "a.example.test flatfelled 443,80": 2,
		"a.example.test overcasted 443,80": 2, "a.example.test boundhemmed 443,80": 2, "a.example.test rolledhemmed 443,80": 2,
		"a.example.test runningstitched: 443,80": 2, "a.example.test runningstitched ports 443,80": 2, "a.example.test frenchseamed ports 443,80": 2,
		"a.example.test:99999": 0, "a.example.test:443": 1,
	} {
		if r := ParseFlowOutput("naabu", port, raw); len(r.Records) != want {
			t.Errorf("port raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
}
func TestNext109CatalogRound72(t *testing.T) {
	apt := `{"name":"x","category":"misc","binary":"x","method":"apt","package":"x"}`
	for _, qq := range []string{"boschsmartfreezer_password", "mielesmartfreezer_password", "siemenssmartfreezer_password", "neffsmartfreezer_password", "aegsmartfreezer_password", "electroluxsmartfreezer_password", "zanussismartfreezer_password", "hotpointsmartfreezer_password", "indesitsmartfreezer_password", "bekosmartfreezer_password", "candysmartfreezer_password", "hooversmartfreezer_password"} {
		tc := `{"version":1,"sources":["https://example.test/x?` + qq + `=SECRETVAL"],"tools":[` + apt + `]}`
		if _, err := parseCatalog([]byte(tc)); err == nil {
			t.Errorf("source secret key %q load ho gaya, want reject", qq)
		}
	}
	for _, v := range []string{"beta-downburst", "alpha-downburst", "stable-downburst", "dev-downburst", "canary-downburst", "nightly-downburst", "preview-downburst", "release-downburst", "preview-rainstorm", "release-rainstorm", "fast-rainstorm", "slow-rainstorm", "insider-rainstorm", "insider-downburst"} {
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
func TestNext109RegistryDownburstRainstormParity(t *testing.T) {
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
	for _, floor := range []string{"beta-downburst", "alpha-downburst", "stable-downburst", "dev-downburst", "canary-downburst", "nightly-downburst", "preview-downburst", "release-downburst", "preview-rainstorm", "release-rainstorm", "fast-rainstorm", "slow-rainstorm", "insider-rainstorm", "insider-downburst", "BETA-DOWNBURST", "Fast-Rainstorm"} {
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
