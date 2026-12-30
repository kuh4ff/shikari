package tools

// NEXT108 tools correctness (28 Dec 2026, VM lab only):
// generic-only 24 move 0 sach (128/152 specific waisa
// hi, title-guess/census-gaming 0, external ran
// 28/152 fake se nahi). Fix classes jo specific
// count nahi badhate, har class pehle probe-FAIL
// sabit:
//  1. Argv secret round-65 (boschsmartdryer/
//     mielesmartdryer/siemenssmartdryer/
//     neffsmartdryer/aegsmartdryer/
//     electroluxsmartdryer/zanussismartdryer/
//     hotpointsmartdryer/indesitsmartdryer/
//     bekosmartdryer/candysmartdryer/
//     hooversmartdryer/smegsmartdryer/
//     baumaticsmartdryer/rangemastersmartdryer/
//     stovessmartdryer/bellingsmartdryer/
//     leisuresmartdryer-password) + header
//     x-boschsmartdryer/x-mielesmartdryer/
//     x-siemenssmartdryer/x-neffsmartdryer/
//     x-aegsmartdryer/x-electroluxsmartdryer/
//     x-zanussismartdryer/x-hotpointsmartdryer-
//     password + URL-query/quoted-body
//     boschsmartdryer/mielesmartdryer/
//     siemenssmartdryer/neffsmartdryer/
//     aegsmartdryer/electroluxsmartdryer/
//     zanussismartdryer/hotpointsmartdryer/
//     indesitsmartdryer/bekosmartdryer/
//     candysmartdryer/hooversmartdryer_password.
//  2. Argv budget naye unit families: whistles/
//     hums/buzzes-per-second/minute/hour/day,
//     max-sardonyxes/sardonyx-limit/max-carnelians/
//     carnelian-limit/max-bloodstones/bloodstone-limit/
//     max-moonstones/moonstone-limit, fjord-depth/
//     max-fjord-depth, flyio/deno/
//     netlify/vercel-timeout, glued samet.
//  3. Parser secret round-66 camelCase
//     (boschsmartdryer/mielesmartdryer/
//     siemenssmartdryer/neffsmartdryer/
//     aegsmartdryer/electroluxsmartdryer/
//     zanussismartdryer/hotpointsmartdryer/
//     indesitsmartdryer/bekosmartdryer/
//     candysmartdryer/hooversmartdryer/
//     smegsmartdryer/baumaticsmartdryer/
//     rangemastersmartdryer/stovessmartdryer/
//     bellingsmartdryer/leisuresmartdryerPassword,
//     encoded/quoted parity) + provider qz21__,
//     EAACEdEose0cBY, xoxe-24-, IGQVY, akae23-,
//     configcat-sdk-27/, pallas_eta_ roop +
//     lanais/sundecks/roofdecks/widowwalks/minarets/
//     pagodas wrapper + church/cathedral/basilica_url
//     + glacier/volcano/plateau_hostname key +
//     anhydritechain/antleritechain/apophyllitechain/
//     arsenopyritechain/artinitechain/astrophyllitechain/
//     atacamitechain/aurichalcitechain/autunitechain URL +
//     port lockstitched/blindstitched/satinstitched/understitched/
//     barstitched/catchstitched label + lockstitched-colon/
//     lockstitched-ports/blindstitched-ports do-label.
//  4. Catalog round-71: source secret query key
//     boschsmartdryer/mielesmartdryer/
//     siemenssmartdryer/neffsmartdryer/
//     aegsmartdryer/electroluxsmartdryer/
//     zanussismartdryer/hotpointsmartdryer/
//     indesitsmartdryer/bekosmartdryer/
//     candysmartdryer/hooversmartdryer_password
//     + float beta/alpha/stable/dev/canary/nightly/
//     preview/release-whirlwind + preview/release/fast/
//     slow/insider-downpour + insider-whirlwind.
//     Ga/final/recommended float policy named baki.
//  5. Registry version_floor parity agla roop:
//     float whirlwind/downpour roop (shared map, case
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

func TestNext108CensusSach(t *testing.T) {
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
func next108Auto() ToolFlow {
	return ToolFlow{ID: "x.f1", Title: "t", Phase: "hunt", Gate: "auto", Consumer: "evidence", Parser: "parseURLLines"}
}
func TestNext108ArgvSecretRound65(t *testing.T) {
	auto := next108Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, fl := range []string{"boschsmartdryer-password", "mielesmartdryer-password", "siemenssmartdryer-password", "neffsmartdryer-password", "aegsmartdryer-password", "electroluxsmartdryer-password", "zanussismartdryer-password", "hotpointsmartdryer-password", "indesitsmartdryer-password", "bekosmartdryer-password", "candysmartdryer-password", "hooversmartdryer-password", "smegsmartdryer-password", "baumaticsmartdryer-password", "rangemastersmartdryer-password", "stovessmartdryer-password", "bellingsmartdryer-password", "leisuresmartdryer-password"} {
		argv := []string{"httpx", "--" + fl, "SECRETVAL", "-u", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want reject", argv)
		}
	}
	for _, h := range []string{"X-Boschsmartdryer-Password", "X-Mielesmartdryer-Password", "X-Siemenssmartdryer-Password", "X-Neffsmartdryer-Password", "X-Aegsmartdryer-Password", "X-Electroluxsmartdryer-Password", "X-Zanussismartdryer-Password", "X-Hotpointsmartdryer-Password"} {
		argv := []string{"curl", "-H", h + ": SECRETVAL", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want reject", argv)
		}
	}
	for _, qq := range []string{"boschsmartdryer_password", "mielesmartdryer_password", "siemenssmartdryer_password", "neffsmartdryer_password", "aegsmartdryer_password", "electroluxsmartdryer_password", "zanussismartdryer_password", "hotpointsmartdryer_password", "indesitsmartdryer_password", "bekosmartdryer_password", "candysmartdryer_password", "hooversmartdryer_password"} {
		for _, argv := range [][]string{{"curl", "https://lab.example.test/x?" + qq + "=SECRETVAL"}, {"curl", "--json", `{"` + qq + `":"SECRETVAL"}`, "https://lab.example.test/"}} {
			if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
				t.Errorf("argv=%q clean, want reject", argv)
			}
		}
	}
	for _, argv := range [][]string{
		{"httpx", "--boschsmartdryer-password", "env:BOSCHSMARTDRYER_PASSWORD", "-u", "https://lab.example.test/"},
		{"httpx", "--leisuresmartdryer-password", "staged/secret.txt", "-u", "https://lab.example.test/"},
		{"curl", "-H", "X-Custom: lab", "https://lab.example.test/"},
		{"curl", "https://lab.example.test/x?id=1"},
		{"curl", "--data", "id=1", "https://lab.example.test/"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
}
func TestNext108ArgvBudgetRound(t *testing.T) {
	auto := next108Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, tc := range [][2]string{
		{"--whistles-per-second", "999999"},
		{"--hums-per-second", "999999"},
		{"--buzzes-per-second", "999999"},
		{"--whistles-per-minute", "999999"},
		{"--hums-per-minute", "999999"},
		{"--buzzes-per-minute", "999999"},
		{"--whistles-per-hour", "99999999"},
		{"--hums-per-hour", "99999999"},
		{"--buzzes-per-hour", "99999999"},
		{"--whistles-per-day", "99999999"},
		{"--hums-per-day", "99999999"},
		{"--buzzes-per-day", "99999999"},
		{"--max-sardonyxes", "999999"},
		{"--sardonyx-limit", "999999"},
		{"--max-carnelians", "999999"},
		{"--carnelian-limit", "999999"},
		{"--max-bloodstones", "999999"},
		{"--bloodstone-limit", "999999"},
		{"--max-moonstones", "999999"},
		{"--moonstone-limit", "999999"},
		{"--fjord-depth", "999"},
		{"--max-fjord-depth", "999"},
		{"--flyio-timeout", "999999"},
		{"--deno-timeout", "999999"},
		{"--netlify-timeout", "999999"},
		{"--vercel-timeout", "999999"},
	} {
		argv := []string{"httpx", "-u", "https://lab.example.test/", tc[0], tc[1]}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want reject", argv)
		}
	}
	for _, argv := range [][]string{
		{"httpx", "-u", "https://lab.example.test/", "--whistles-per-second", "5"},
		{"httpx", "-u", "https://lab.example.test/", "--whistles-per-minute", "300"},
		{"httpx", "-u", "https://lab.example.test/", "--whistles-per-hour", "18000"},
		{"httpx", "-u", "https://lab.example.test/", "--whistles-per-day", "432000"},
		{"anhydritechain", "-u", "https://lab.example.test/", "--max-sardonyxes", "100"},
		{"anhydritechain", "-u", "https://lab.example.test/", "--fjord-depth", "3"},
		{"httpx", "-u", "https://lab.example.test/", "--flyio-timeout", "10"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
	rw := rewriteRateAndParallelism("httpx", []string{"httpx", "--whistles-per-second999999", "--whistles-per-minute999999", "--whistles-per-hour", "99999999", "--whistles-per-day", "99999999", "--max-sardonyxes", "999999", "--fjord-depth999", "--flyio-timeout999999"}, b)
	if strings.Join(rw, " ") != "httpx --whistles-per-second5 --whistles-per-minute300 --whistles-per-hour 18000 --whistles-per-day 432000 --max-sardonyxes 1000 --fjord-depth10 --flyio-timeout260" {
		t.Errorf("rewrite budget=%q", rw)
	}
}
func TestNext108ParserSecretDataLoss(t *testing.T) {
	sec := next108Auto()
	sec.Parser = "parseJSONLines"
	sec.Evidence.SecretHandling = "hash-only"
	sec.Evidence.Record = "hash-only"
	for _, title := range []string{"boschsmartdryerPassword=MARKERVAL", "mielesmartdryerPassword=MARKERVAL", "siemenssmartdryerPassword=MARKERVAL", "neffsmartdryerPassword=MARKERVAL", "aegsmartdryerPassword=MARKERVAL", "electroluxsmartdryerPassword=MARKERVAL", "zanussismartdryerPassword=MARKERVAL", "hotpointsmartdryerPassword=MARKERVAL", "indesitsmartdryerPassword=MARKERVAL", "bekosmartdryerPassword=MARKERVAL", "candysmartdryerPassword=MARKERVAL", "hooversmartdryerPassword=MARKERVAL", "smegsmartdryerPassword=MARKERVAL", "baumaticsmartdryerPassword=MARKERVAL", "rangemastersmartdryerPassword=MARKERVAL", "stovessmartdryerPassword=MARKERVAL", "bellingsmartdryerPassword=MARKERVAL", "leisuresmartdryerPassword=MARKERVAL", "boschsmartdryerPassword%3DMARKERVAL", "\"boschsmartdryerPassword\":\"MARKERVAL\"", "qz21__abcdefghijklmnopqrstuvwxyz0123456789abcd", "EAACEdEose0cBYabcdefghijklmnopqrstuvwxyz0123456789", "xoxe"+"-24-abcdefghijklmnopqrstuvwxyz0123456789abcd", "IGQVYabcdefghijklmnopqrstuvwxyz0123456789", "akae23-abcdefghijklmnopqrstuvwxyz0123456789-abcdefghijklmnopqrstuvwxyz", "configcat-sdk-27/abcdefghijklmnopqrstuvwxyz/abcdefghijklmnopqrstuvwxyz", "pallas_eta_abcdefghijklmnopqrstuvwxyz0123456789"} {
		raw := `{"url":"https://a.example.test/x","title":` + fmt.Sprintf("%q", title) + `}`
		r := ParseFlowOutput("x", sec, raw)
		if len(r.Records) != 1 || strings.Contains(fmt.Sprint(r.Records), "MARKERVAL") || strings.Contains(fmt.Sprint(r.Records), title) {
			t.Errorf("secret title=%q recs=%+v, want stripped", title, r.Records)
		}
	}
	jf := next108Auto()
	jf.Parser = "parseJSONLines"
	for raw, want := range map[string]int{
		`{"lanais":[{"url":"https://a.example.test/x"}]}`: 1, `{"sundecks":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"roofdecks":[{"url":"https://a.example.test/x"}]}`: 1, `{"widowwalks":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"minarets":[{"url":"https://a.example.test/x"}]}`: 1, `{"pagodas":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"church_url":"https://a.example.test/x"}`: 1, `{"cathedral_url":"https://a.example.test/x"}`: 1, `{"basilica_url":"https://a.example.test/x"}`: 1,
		`{"glacier_hostname":"a.example.test"}`: 1, `{"volcano_hostname":"a.example.test"}`: 1, `{"plateau_hostname":"a.example.test"}`: 1,
		`{"url":"https://a.example.test/x"}`: 1,
	} {
		if r := ParseFlowOutput("x", jf, raw); len(r.Records) != want {
			t.Errorf("json raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
	urlf := next108Auto()
	urlf.Parser = "parseURLLines"
	for _, s := range []string{"anhydritechain", "antleritechain", "apophyllitechain", "arsenopyritechain", "artinitechain", "astrophyllitechain", "atacamitechain", "aurichalcitechain", "autunitechain", "https"} {
		raw := s + "://a.example.test/x"
		if r := ParseFlowOutput("x", urlf, raw); len(r.Records) != 1 || r.Records[0].Value != raw {
			t.Errorf("url raw=%q recs=%v, want 1 full-value", raw, r.Records)
		}
	}
	port := next108Auto()
	port.Parser = "parsePortLines"
	for raw, want := range map[string]int{
		"a.example.test lockstitched 443,80": 2, "a.example.test blindstitched 443,80": 2, "a.example.test satinstitched 443,80": 2,
		"a.example.test understitched 443,80": 2, "a.example.test barstitched 443,80": 2, "a.example.test catchstitched 443,80": 2,
		"a.example.test lockstitched: 443,80": 2, "a.example.test lockstitched ports 443,80": 2, "a.example.test blindstitched ports 443,80": 2,
		"a.example.test:99999": 0, "a.example.test:443": 1,
	} {
		if r := ParseFlowOutput("naabu", port, raw); len(r.Records) != want {
			t.Errorf("port raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
}
func TestNext108CatalogRound71(t *testing.T) {
	apt := `{"name":"x","category":"misc","binary":"x","method":"apt","package":"x"}`
	for _, qq := range []string{"boschsmartdryer_password", "mielesmartdryer_password", "siemenssmartdryer_password", "neffsmartdryer_password", "aegsmartdryer_password", "electroluxsmartdryer_password", "zanussismartdryer_password", "hotpointsmartdryer_password", "indesitsmartdryer_password", "bekosmartdryer_password", "candysmartdryer_password", "hooversmartdryer_password"} {
		tc := `{"version":1,"sources":["https://example.test/x?` + qq + `=SECRETVAL"],"tools":[` + apt + `]}`
		if _, err := parseCatalog([]byte(tc)); err == nil {
			t.Errorf("source secret key %q load ho gaya, want reject", qq)
		}
	}
	for _, v := range []string{"beta-whirlwind", "alpha-whirlwind", "stable-whirlwind", "dev-whirlwind", "canary-whirlwind", "nightly-whirlwind", "preview-whirlwind", "release-whirlwind", "preview-downpour", "release-downpour", "fast-downpour", "slow-downpour", "insider-downpour", "insider-whirlwind"} {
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
func TestNext108RegistryWhirlwindDownpourParity(t *testing.T) {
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
	for _, floor := range []string{"beta-whirlwind", "alpha-whirlwind", "stable-whirlwind", "dev-whirlwind", "canary-whirlwind", "nightly-whirlwind", "preview-whirlwind", "release-whirlwind", "preview-downpour", "release-downpour", "fast-downpour", "slow-downpour", "insider-downpour", "insider-whirlwind", "BETA-WHIRLWIND", "Fast-Downpour"} {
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
