package tools

// NEXT91 tools correctness (28 Dec 2026, VM lab only):
// generic-only 24 move 0 sach (128/152 specific waisa
// hi, title-guess/census-gaming 0, external ran
// 28/152 fake se nahi). Fix classes jo specific
// count nahi badhate, har class pehle probe-FAIL
// sabit:
//  1. Argv secret round-48 (invisaligndental/straumanndental/
//     nobelbiocaredental/dentsplydental/burkhartdental/
//     safcodental/ultradentdental/glidewelldental/
//     planmecadental/midmarkdental/adecdental/
//     kavodental/zimmerdental/biometdental/camlogdental/
//     osstemdental/megagendental/dentiumdental-password)
//     + header x-invisaligndental/x-straumanndental/x-nobelbiocaredental/
//     x-dentsplydental/x-burkhartdental/
//     x-safcodental/x-ultradentdental/x-glidewelldental-
//     password + URL-query/quoted-body invisaligndental/
//     straumanndental/nobelbiocaredental/dentsplydental/
//     burkhartdental/safcodental/ultradentdental/
//     glidewelldental/planmecadental/midmarkdental/adecdental/
//     kavodental_password.
//  2. Argv budget naye unit families: chirps/
//     tones/chimes-per-second/minute/hour/day,
//     max-pamphlets/pamphlet-limit/max-brochures/
//     brochure-limit/max-leaflets/leaflet-limit/
//     max-booklets/booklet-limit, playbook-depth/
//     max-playbook-depth, kubecost/opencost/
//     goldilocks/polaris-timeout, glued samet.
//  3. Parser secret round-49 camelCase (invisaligndental/
//     straumanndental/nobelbiocaredental/dentsplydental/
//     burkhartdental/safcodental/ultradentdental/
//     glidewelldental/planmecadental/midmarkdental/adecdental/
//     kavodental/zimmerdental/biometdental/camlogdental/
//     osstemdental/megagendental/dentiumdentalPassword,
//     encoded/quoted parity) + provider ls7__,
//     EAACEdEose0cBG, xoxe-7-, IGQVG, akae6-,
//     configcat-sdk-10/, mercury_canary_ roop +
//     weathervanes/chimneys/spires/pinnacles/
//     finials/gargoyles wrapper + patio/deck/
//     porch_url + rampart/bulwark/
//     redoubt_hostname key + modechain/
//     fraxchain/mantachain/kromachain/
//     metischain/bobachain/fusechain/zetachain/
//     seichain URL + port enfolded/cocooned/
//     nestled/hushed/sheltered/capped label +
//     enfolded-colon/enfolded-ports/cocooned-ports
//     do-label.
//  4. Catalog round-54: source secret query key
//     invisaligndental/straumanndental/nobelbiocaredental/dentsplydental/
//     burkhartdental/safcodental/ultradentdental/
//     glidewelldental/planmecadental/midmarkdental/adecdental/
//     kavodental_password + float beta/alpha/
//     stable/dev/canary/nightly/preview/release-eclipse
//     + preview/release/fast/slow/insider-solstice +
//     insider-eclipse. Ga/final/recommended float
//     policy named baki.
//  5. Registry version_floor parity agla roop:
//     float eclipse/solstice roop (shared map, case samet)
//     validator reject + select named blocked.
//     Bina-digit token policy aur duplicate-signal
//     select pin named baki.
import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"testing"
)

func TestNext91CensusSach(t *testing.T) {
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
func next91Auto() ToolFlow {
	return ToolFlow{ID: "x.f1", Title: "t", Phase: "hunt", Gate: "auto", Consumer: "evidence", Parser: "parseURLLines"}
}
func TestNext91ArgvSecretRound48(t *testing.T) {
	auto := next91Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, fl := range []string{"invisaligndental-password", "straumanndental-password", "nobelbiocaredental-password", "dentsplydental-password", "burkhartdental-password", "safcodental-password", "ultradentdental-password", "glidewelldental-password", "planmecadental-password", "midmarkdental-password", "adecdental-password", "kavodental-password", "zimmerdental-password", "biometdental-password", "camlogdental-password", "osstemdental-password", "megagendental-password", "dentiumdental-password"} {
		argv := []string{"httpx", "--" + fl, "SECRETVAL", "-u", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want reject", argv)
		}
	}
	for _, h := range []string{"X-Invisaligndental-Password", "X-Straumanndental-Password", "X-Nobelbiocaredental-Password", "X-Dentsplydental-Password", "X-Burkhartdental-Password", "X-Safcodental-Password", "X-Ultradentdental-Password", "X-Glidewelldental-Password"} {
		argv := []string{"curl", "-H", h + ": SECRETVAL", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want reject", argv)
		}
	}
	for _, qq := range []string{"invisaligndental_password", "straumanndental_password", "nobelbiocaredental_password", "dentsplydental_password", "burkhartdental_password", "safcodental_password", "ultradentdental_password", "glidewelldental_password", "planmecadental_password", "midmarkdental_password", "adecdental_password", "kavodental_password"} {
		for _, argv := range [][]string{{"curl", "https://lab.example.test/x?" + qq + "=SECRETVAL"}, {"curl", "--json", `{"` + qq + `":"SECRETVAL"}`, "https://lab.example.test/"}} {
			if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
				t.Errorf("argv=%q clean, want reject", argv)
			}
		}
	}
	for _, argv := range [][]string{
		{"httpx", "--invisaligndental-password", "env:INVISALIGNDENTAL_PASSWORD", "-u", "https://lab.example.test/"},
		{"httpx", "--dentiumdental-password", "staged/secret.txt", "-u", "https://lab.example.test/"},
		{"curl", "-H", "X-Custom: lab", "https://lab.example.test/"},
		{"curl", "https://lab.example.test/x?id=1"},
		{"curl", "--data", "id=1", "https://lab.example.test/"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
}
func TestNext91ArgvBudgetRound(t *testing.T) {
	auto := next91Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, tc := range [][2]string{
		{"--chirps-per-second", "999999"},
		{"--tones-per-second", "999999"},
		{"--chimes-per-second", "999999"},
		{"--chirps-per-minute", "999999"},
		{"--tones-per-minute", "999999"},
		{"--chimes-per-minute", "999999"},
		{"--chirps-per-hour", "99999999"},
		{"--tones-per-hour", "99999999"},
		{"--chimes-per-hour", "99999999"},
		{"--chirps-per-day", "99999999"},
		{"--tones-per-day", "99999999"},
		{"--chimes-per-day", "99999999"},
		{"--max-pamphlets", "999999"},
		{"--pamphlet-limit", "999999"},
		{"--max-brochures", "999999"},
		{"--brochure-limit", "999999"},
		{"--max-leaflets", "999999"},
		{"--leaflet-limit", "999999"},
		{"--max-booklets", "999999"},
		{"--booklet-limit", "999999"},
		{"--playbook-depth", "999"},
		{"--max-playbook-depth", "999"},
		{"--kubecost-timeout", "999999"},
		{"--opencost-timeout", "999999"},
		{"--goldilocks-timeout", "999999"},
		{"--polaris-timeout", "999999"},
	} {
		argv := []string{"httpx", "-u", "https://lab.example.test/", tc[0], tc[1]}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want reject", argv)
		}
	}
	for _, argv := range [][]string{
		{"httpx", "-u", "https://lab.example.test/", "--chirps-per-second", "5"},
		{"httpx", "-u", "https://lab.example.test/", "--chirps-per-minute", "300"},
		{"httpx", "-u", "https://lab.example.test/", "--chirps-per-hour", "18000"},
		{"httpx", "-u", "https://lab.example.test/", "--chirps-per-day", "432000"},
		{"modechain", "-u", "https://lab.example.test/", "--max-pamphlets", "100"},
		{"modechain", "-u", "https://lab.example.test/", "--playbook-depth", "3"},
		{"httpx", "-u", "https://lab.example.test/", "--kubecost-timeout", "10"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
	rw := rewriteRateAndParallelism("httpx", []string{"httpx", "--chirps-per-second999999", "--chirps-per-minute999999", "--chirps-per-hour", "99999999", "--chirps-per-day", "99999999", "--max-pamphlets", "999999", "--playbook-depth999", "--kubecost-timeout999999"}, b)
	if strings.Join(rw, " ") != "httpx --chirps-per-second5 --chirps-per-minute300 --chirps-per-hour 18000 --chirps-per-day 432000 --max-pamphlets 1000 --playbook-depth10 --kubecost-timeout260" {
		t.Errorf("rewrite budget=%q", rw)
	}
}
func TestNext91ParserSecretDataLoss(t *testing.T) {
	sec := next91Auto()
	sec.Parser = "parseJSONLines"
	sec.Evidence.SecretHandling = "hash-only"
	sec.Evidence.Record = "hash-only"
	for _, title := range []string{"invisaligndentalPassword=MARKERVAL", "straumanndentalPassword=MARKERVAL", "nobelbiocaredentalPassword=MARKERVAL", "dentsplydentalPassword=MARKERVAL", "burkhartdentalPassword=MARKERVAL", "safcodentalPassword=MARKERVAL", "ultradentdentalPassword=MARKERVAL", "glidewelldentalPassword=MARKERVAL", "planmecadentalPassword=MARKERVAL", "midmarkdentalPassword=MARKERVAL", "adecdentalPassword=MARKERVAL", "kavodentalPassword=MARKERVAL", "zimmerdentalPassword=MARKERVAL", "biometdentalPassword=MARKERVAL", "camlogdentalPassword=MARKERVAL", "osstemdentalPassword=MARKERVAL", "megagendentalPassword=MARKERVAL", "dentiumdentalPassword=MARKERVAL", "invisaligndentalPassword%3DMARKERVAL", "\"invisaligndentalPassword\":\"MARKERVAL\"", "ls7__abcdefghijklmnopqrstuvwxyz0123456789abcd", "EAACEdEose0cBGabcdefghijklmnopqrstuvwxyz0123456789", "xoxe"+"-7-abcdefghijklmnopqrstuvwxyz0123456789abcd", "IGQVGabcdefghijklmnopqrstuvwxyz0123456789", "akae6-abcdefghijklmnopqrstuvwxyz0123456789-abcdefghijklmnopqrstuvwxyz", "configcat-sdk-10/abcdefghijklmnopqrstuvwxyz/abcdefghijklmnopqrstuvwxyz", "mercury_canary_abcdefghijklmnopqrstuvwxyz0123456789"} {
		raw := `{"url":"https://a.example.test/x","title":` + fmt.Sprintf("%q", title) + `}`
		r := ParseFlowOutput("x", sec, raw)
		if len(r.Records) != 1 || strings.Contains(fmt.Sprint(r.Records), "MARKERVAL") || strings.Contains(fmt.Sprint(r.Records), title) {
			t.Errorf("secret title=%q recs=%+v, want stripped", title, r.Records)
		}
	}
	jf := next91Auto()
	jf.Parser = "parseJSONLines"
	for raw, want := range map[string]int{
		`{"weathervanes":[{"url":"https://a.example.test/x"}]}`: 1, `{"chimneys":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"spires":[{"url":"https://a.example.test/x"}]}`: 1, `{"pinnacles":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"finials":[{"url":"https://a.example.test/x"}]}`: 1, `{"gargoyles":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"patio_url":"https://a.example.test/x"}`: 1, `{"deck_url":"https://a.example.test/x"}`: 1, `{"porch_url":"https://a.example.test/x"}`: 1,
		`{"rampart_hostname":"a.example.test"}`: 1, `{"bulwark_hostname":"a.example.test"}`: 1, `{"redoubt_hostname":"a.example.test"}`: 1,
		`{"url":"https://a.example.test/x"}`: 1,
	} {
		if r := ParseFlowOutput("x", jf, raw); len(r.Records) != want {
			t.Errorf("json raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
	urlf := next91Auto()
	urlf.Parser = "parseURLLines"
	for _, s := range []string{"modechain", "fraxchain", "mantachain", "kromachain", "metischain", "bobachain", "fusechain", "zetachain", "seichain", "https"} {
		raw := s + "://a.example.test/x"
		if r := ParseFlowOutput("x", urlf, raw); len(r.Records) != 1 || r.Records[0].Value != raw {
			t.Errorf("url raw=%q recs=%v, want 1 full-value", raw, r.Records)
		}
	}
	port := next91Auto()
	port.Parser = "parsePortLines"
	for raw, want := range map[string]int{
		"a.example.test enfolded 443,80": 2, "a.example.test cocooned 443,80": 2, "a.example.test nestled 443,80": 2,
		"a.example.test hushed 443,80": 2, "a.example.test sheltered 443,80": 2, "a.example.test capped 443,80": 2,
		"a.example.test enfolded: 443,80": 2, "a.example.test enfolded ports 443,80": 2, "a.example.test cocooned ports 443,80": 2,
		"a.example.test:99999": 0, "a.example.test:443": 1,
	} {
		if r := ParseFlowOutput("naabu", port, raw); len(r.Records) != want {
			t.Errorf("port raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
}
func TestNext91CatalogRound54(t *testing.T) {
	apt := `{"name":"x","category":"misc","binary":"x","method":"apt","package":"x"}`
	for _, qq := range []string{"invisaligndental_password", "straumanndental_password", "nobelbiocaredental_password", "dentsplydental_password", "burkhartdental_password", "safcodental_password", "ultradentdental_password", "glidewelldental_password", "planmecadental_password", "midmarkdental_password", "adecdental_password", "kavodental_password"} {
		tc := `{"version":1,"sources":["https://example.test/x?` + qq + `=SECRETVAL"],"tools":[` + apt + `]}`
		if _, err := parseCatalog([]byte(tc)); err == nil {
			t.Errorf("source secret key %q load ho gaya, want reject", qq)
		}
	}
	for _, v := range []string{"beta-eclipse", "alpha-eclipse", "stable-eclipse", "dev-eclipse", "canary-eclipse", "nightly-eclipse", "preview-eclipse", "release-eclipse", "preview-solstice", "release-solstice", "fast-solstice", "slow-solstice", "insider-solstice", "insider-eclipse"} {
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
func TestNext91RegistryEclipseSolsticeParity(t *testing.T) {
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
	for _, floor := range []string{"beta-eclipse", "alpha-eclipse", "stable-eclipse", "dev-eclipse", "canary-eclipse", "nightly-eclipse", "preview-eclipse", "release-eclipse", "preview-solstice", "release-solstice", "fast-solstice", "slow-solstice", "insider-solstice", "insider-eclipse", "BETA-ECLIPSE", "Fast-Solstice"} {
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
