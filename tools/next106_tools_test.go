package tools

// NEXT106 tools correctness (28 Dec 2026, VM lab only):
// generic-only 24 move 0 sach (128/152 specific waisa
// hi, title-guess/census-gaming 0, external ran
// 28/152 fake se nahi). Fix classes jo specific
// count nahi badhate, har class pehle probe-FAIL
// sabit:
//  1. Argv secret round-63 (brevillesmartoven/
//     cuisinartsmartoven/ninjasmartoven/
//     instantpotsmartoven/vitamixsmartoven/
//     blendtecsmartoven/nutribulletsmartoven/
//     magimixsmartoven/kenwoodsmartoven/
//     delonghismartoven/wolfsmartoven/
//     dacorsmartoven/monogramsmartoven/
//     signaturesmartoven/jennairsmartoven/
//     vikingsmartoven/bertazzonismartoven/
//     ilvesmartoven-password) + header
//     x-brevillesmartoven/x-cuisinartsmartoven/
//     x-ninjasmartoven/x-instantpotsmartoven/
//     x-vitamixsmartoven/x-blendtecsmartoven/
//     x-nutribulletsmartoven/x-magimixsmartoven-
//     password + URL-query/quoted-body
//     brevillesmartoven/cuisinartsmartoven/
//     ninjasmartoven/instantpotsmartoven/
//     vitamixsmartoven/blendtecsmartoven/
//     nutribulletsmartoven/magimixsmartoven/
//     kenwoodsmartoven/delonghismartoven/
//     wolfsmartoven/dacorsmartoven_password.
//  2. Argv budget naye unit families: chuckles/
//     titters/chortles-per-second/minute/hour/day,
//     max-tourmalines/tourmaline-limit/max-aquamarines/
//     aquamarine-limit/max-morganites/morganite-limit/
//     max-kunzites/kunzite-limit, crevasse-depth/
//     max-crevasse-depth, gitpod/coder/
//     codespaces/stackblitz-timeout, glued samet.
//  3. Parser secret round-64 camelCase
//     (brevillesmartoven/cuisinartsmartoven/
//     ninjasmartoven/instantpotsmartoven/
//     vitamixsmartoven/blendtecsmartoven/
//     nutribulletsmartoven/magimixsmartoven/
//     kenwoodsmartoven/delonghismartoven/
//     wolfsmartoven/dacorsmartoven/
//     monogramsmartoven/signaturesmartoven/
//     jennairsmartoven/vikingsmartoven/
//     bertazzonismartoven/ilvesmartovenPassword,
//     encoded/quoted parity) + provider qz19__,
//     EAACEdEose0cBW, xoxe-22-, IGQVW, akae21-,
//     configcat-sdk-25/, pluto_eta_ roop +
//     smokingrooms/waitingrooms/mailrooms/newsrooms/greenhouses/
//     glasshouses wrapper + mosque/synagogue/pagoda_url
//     + bight/firth/loch_hostname key +
//     wulfenitechain/vanadinitechain/crocoitechain/
//     cerussitechain/vivianitechain/erythritechain/
//     annabergitechain/adamitechain/olivenitechain URL +
//     port gusseted/yoked/interfaced/basted/
//     staystitched/edgestitched label + gusseted-colon/
//     gusseted-ports/yoked-ports do-label.
//  4. Catalog round-69: source secret query key
//     brevillesmartoven/cuisinartsmartoven/
//     ninjasmartoven/instantpotsmartoven/
//     vitamixsmartoven/blendtecsmartoven/
//     nutribulletsmartoven/magimixsmartoven/
//     kenwoodsmartoven/delonghismartoven/
//     wolfsmartoven/dacorsmartoven_password
//     + float beta/alpha/stable/dev/canary/nightly/
//     preview/release-duststorm + preview/release/fast/
//     slow/insider-sandstorm + insider-duststorm.
//     Ga/final/recommended float policy named baki.
//  5. Registry version_floor parity agla roop:
//     float duststorm/sandstorm roop (shared map, case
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

func TestNext106CensusSach(t *testing.T) {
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
func next106Auto() ToolFlow {
	return ToolFlow{ID: "x.f1", Title: "t", Phase: "hunt", Gate: "auto", Consumer: "evidence", Parser: "parseURLLines"}
}
func TestNext106ArgvSecretRound63(t *testing.T) {
	auto := next106Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, fl := range []string{"brevillesmartoven-password", "cuisinartsmartoven-password", "ninjasmartoven-password", "instantpotsmartoven-password", "vitamixsmartoven-password", "blendtecsmartoven-password", "nutribulletsmartoven-password", "magimixsmartoven-password", "kenwoodsmartoven-password", "delonghismartoven-password", "wolfsmartoven-password", "dacorsmartoven-password", "monogramsmartoven-password", "signaturesmartoven-password", "jennairsmartoven-password", "vikingsmartoven-password", "bertazzonismartoven-password", "ilvesmartoven-password"} {
		argv := []string{"httpx", "--" + fl, "SECRETVAL", "-u", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want reject", argv)
		}
	}
	for _, h := range []string{"X-Brevillesmartoven-Password", "X-Cuisinartsmartoven-Password", "X-Ninjasmartoven-Password", "X-Instantpotsmartoven-Password", "X-Vitamixsmartoven-Password", "X-Blendtecsmartoven-Password", "X-Nutribulletsmartoven-Password", "X-Magimixsmartoven-Password"} {
		argv := []string{"curl", "-H", h + ": SECRETVAL", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want reject", argv)
		}
	}
	for _, qq := range []string{"brevillesmartoven_password", "cuisinartsmartoven_password", "ninjasmartoven_password", "instantpotsmartoven_password", "vitamixsmartoven_password", "blendtecsmartoven_password", "nutribulletsmartoven_password", "magimixsmartoven_password", "kenwoodsmartoven_password", "delonghismartoven_password", "wolfsmartoven_password", "dacorsmartoven_password"} {
		for _, argv := range [][]string{{"curl", "https://lab.example.test/x?" + qq + "=SECRETVAL"}, {"curl", "--json", `{"` + qq + `":"SECRETVAL"}`, "https://lab.example.test/"}} {
			if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
				t.Errorf("argv=%q clean, want reject", argv)
			}
		}
	}
	for _, argv := range [][]string{
		{"httpx", "--brevillesmartoven-password", "env:BREVILLESMARTOVEN_PASSWORD", "-u", "https://lab.example.test/"},
		{"httpx", "--ilvesmartoven-password", "staged/secret.txt", "-u", "https://lab.example.test/"},
		{"curl", "-H", "X-Custom: lab", "https://lab.example.test/"},
		{"curl", "https://lab.example.test/x?id=1"},
		{"curl", "--data", "id=1", "https://lab.example.test/"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
}
func TestNext106ArgvBudgetRound(t *testing.T) {
	auto := next106Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, tc := range [][2]string{
		{"--chuckles-per-second", "999999"},
		{"--titters-per-second", "999999"},
		{"--chortles-per-second", "999999"},
		{"--chuckles-per-minute", "999999"},
		{"--titters-per-minute", "999999"},
		{"--chortles-per-minute", "999999"},
		{"--chuckles-per-hour", "99999999"},
		{"--titters-per-hour", "99999999"},
		{"--chortles-per-hour", "99999999"},
		{"--chuckles-per-day", "99999999"},
		{"--titters-per-day", "99999999"},
		{"--chortles-per-day", "99999999"},
		{"--max-tourmalines", "999999"},
		{"--tourmaline-limit", "999999"},
		{"--max-aquamarines", "999999"},
		{"--aquamarine-limit", "999999"},
		{"--max-morganites", "999999"},
		{"--morganite-limit", "999999"},
		{"--max-kunzites", "999999"},
		{"--kunzite-limit", "999999"},
		{"--crevasse-depth", "999"},
		{"--max-crevasse-depth", "999"},
		{"--gitpod-timeout", "999999"},
		{"--coder-timeout", "999999"},
		{"--codespaces-timeout", "999999"},
		{"--stackblitz-timeout", "999999"},
	} {
		argv := []string{"httpx", "-u", "https://lab.example.test/", tc[0], tc[1]}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want reject", argv)
		}
	}
	for _, argv := range [][]string{
		{"httpx", "-u", "https://lab.example.test/", "--chuckles-per-second", "5"},
		{"httpx", "-u", "https://lab.example.test/", "--chuckles-per-minute", "300"},
		{"httpx", "-u", "https://lab.example.test/", "--chuckles-per-hour", "18000"},
		{"httpx", "-u", "https://lab.example.test/", "--chuckles-per-day", "432000"},
		{"wulfenitechain", "-u", "https://lab.example.test/", "--max-tourmalines", "100"},
		{"wulfenitechain", "-u", "https://lab.example.test/", "--crevasse-depth", "3"},
		{"httpx", "-u", "https://lab.example.test/", "--gitpod-timeout", "10"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
	rw := rewriteRateAndParallelism("httpx", []string{"httpx", "--chuckles-per-second999999", "--chuckles-per-minute999999", "--chuckles-per-hour", "99999999", "--chuckles-per-day", "99999999", "--max-tourmalines", "999999", "--crevasse-depth999", "--gitpod-timeout999999"}, b)
	if strings.Join(rw, " ") != "httpx --chuckles-per-second5 --chuckles-per-minute300 --chuckles-per-hour 18000 --chuckles-per-day 432000 --max-tourmalines 1000 --crevasse-depth10 --gitpod-timeout260" {
		t.Errorf("rewrite budget=%q", rw)
	}
}
func TestNext106ParserSecretDataLoss(t *testing.T) {
	sec := next106Auto()
	sec.Parser = "parseJSONLines"
	sec.Evidence.SecretHandling = "hash-only"
	sec.Evidence.Record = "hash-only"
	for _, title := range []string{"brevillesmartovenPassword=MARKERVAL", "cuisinartsmartovenPassword=MARKERVAL", "ninjasmartovenPassword=MARKERVAL", "instantpotsmartovenPassword=MARKERVAL", "vitamixsmartovenPassword=MARKERVAL", "blendtecsmartovenPassword=MARKERVAL", "nutribulletsmartovenPassword=MARKERVAL", "magimixsmartovenPassword=MARKERVAL", "kenwoodsmartovenPassword=MARKERVAL", "delonghismartovenPassword=MARKERVAL", "wolfsmartovenPassword=MARKERVAL", "dacorsmartovenPassword=MARKERVAL", "monogramsmartovenPassword=MARKERVAL", "signaturesmartovenPassword=MARKERVAL", "jennairsmartovenPassword=MARKERVAL", "vikingsmartovenPassword=MARKERVAL", "bertazzonismartovenPassword=MARKERVAL", "ilvesmartovenPassword=MARKERVAL", "brevillesmartovenPassword%3DMARKERVAL", "\"brevillesmartovenPassword\":\"MARKERVAL\"", "qz19__abcdefghijklmnopqrstuvwxyz0123456789abcd", "EAACEdEose0cBWabcdefghijklmnopqrstuvwxyz0123456789", "xoxe"+"-22-abcdefghijklmnopqrstuvwxyz0123456789abcd", "IGQVWabcdefghijklmnopqrstuvwxyz0123456789", "akae21-abcdefghijklmnopqrstuvwxyz0123456789-abcdefghijklmnopqrstuvwxyz", "configcat-sdk-25/abcdefghijklmnopqrstuvwxyz/abcdefghijklmnopqrstuvwxyz", "pluto_eta_abcdefghijklmnopqrstuvwxyz0123456789"} {
		raw := `{"url":"https://a.example.test/x","title":` + fmt.Sprintf("%q", title) + `}`
		r := ParseFlowOutput("x", sec, raw)
		if len(r.Records) != 1 || strings.Contains(fmt.Sprint(r.Records), "MARKERVAL") || strings.Contains(fmt.Sprint(r.Records), title) {
			t.Errorf("secret title=%q recs=%+v, want stripped", title, r.Records)
		}
	}
	jf := next106Auto()
	jf.Parser = "parseJSONLines"
	for raw, want := range map[string]int{
		`{"smokingrooms":[{"url":"https://a.example.test/x"}]}`: 1, `{"waitingrooms":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"mailrooms":[{"url":"https://a.example.test/x"}]}`: 1, `{"newsrooms":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"greenhouses":[{"url":"https://a.example.test/x"}]}`: 1, `{"glasshouses":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"mosque_url":"https://a.example.test/x"}`: 1, `{"synagogue_url":"https://a.example.test/x"}`: 1, `{"pagoda_url":"https://a.example.test/x"}`: 1,
		`{"bight_hostname":"a.example.test"}`: 1, `{"firth_hostname":"a.example.test"}`: 1, `{"loch_hostname":"a.example.test"}`: 1,
		`{"url":"https://a.example.test/x"}`: 1,
	} {
		if r := ParseFlowOutput("x", jf, raw); len(r.Records) != want {
			t.Errorf("json raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
	urlf := next106Auto()
	urlf.Parser = "parseURLLines"
	for _, s := range []string{"wulfenitechain", "vanadinitechain", "crocoitechain", "cerussitechain", "vivianitechain", "erythritechain", "annabergitechain", "adamitechain", "olivenitechain", "https"} {
		raw := s + "://a.example.test/x"
		if r := ParseFlowOutput("x", urlf, raw); len(r.Records) != 1 || r.Records[0].Value != raw {
			t.Errorf("url raw=%q recs=%v, want 1 full-value", raw, r.Records)
		}
	}
	port := next106Auto()
	port.Parser = "parsePortLines"
	for raw, want := range map[string]int{
		"a.example.test gusseted 443,80": 2, "a.example.test yoked 443,80": 2, "a.example.test interfaced 443,80": 2,
		"a.example.test basted 443,80": 2, "a.example.test staystitched 443,80": 2, "a.example.test edgestitched 443,80": 2,
		"a.example.test gusseted: 443,80": 2, "a.example.test gusseted ports 443,80": 2, "a.example.test yoked ports 443,80": 2,
		"a.example.test:99999": 0, "a.example.test:443": 1,
	} {
		if r := ParseFlowOutput("naabu", port, raw); len(r.Records) != want {
			t.Errorf("port raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
}
func TestNext106CatalogRound69(t *testing.T) {
	apt := `{"name":"x","category":"misc","binary":"x","method":"apt","package":"x"}`
	for _, qq := range []string{"brevillesmartoven_password", "cuisinartsmartoven_password", "ninjasmartoven_password", "instantpotsmartoven_password", "vitamixsmartoven_password", "blendtecsmartoven_password", "nutribulletsmartoven_password", "magimixsmartoven_password", "kenwoodsmartoven_password", "delonghismartoven_password", "wolfsmartoven_password", "dacorsmartoven_password"} {
		tc := `{"version":1,"sources":["https://example.test/x?` + qq + `=SECRETVAL"],"tools":[` + apt + `]}`
		if _, err := parseCatalog([]byte(tc)); err == nil {
			t.Errorf("source secret key %q load ho gaya, want reject", qq)
		}
	}
	for _, v := range []string{"beta-duststorm", "alpha-duststorm", "stable-duststorm", "dev-duststorm", "canary-duststorm", "nightly-duststorm", "preview-duststorm", "release-duststorm", "preview-sandstorm", "release-sandstorm", "fast-sandstorm", "slow-sandstorm", "insider-sandstorm", "insider-duststorm"} {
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
func TestNext106RegistryDuststormSandstormParity(t *testing.T) {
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
	for _, floor := range []string{"beta-duststorm", "alpha-duststorm", "stable-duststorm", "dev-duststorm", "canary-duststorm", "nightly-duststorm", "preview-duststorm", "release-duststorm", "preview-sandstorm", "release-sandstorm", "fast-sandstorm", "slow-sandstorm", "insider-sandstorm", "insider-duststorm", "BETA-DUSTSTORM", "Fast-Sandstorm"} {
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
