package tools

// NEXT87 tools correctness (28 Dec 2026, VM lab only):
// generic-only 24 move 0 sach (128/152 specific waisa
// hi, title-guess/census-gaming 0, external ran
// 28/152 fake se nahi). Fix classes jo specific
// count nahi badhate, har class pehle probe-FAIL
// sabit:
//  1. Argv secret round-45TEMP (provetcloud/evetpractice/
//     shepherdvet/allivet/petmeds/
//     fetchpet/kinship/vetcloud/
//     pawlicy/lemonade/trupanion/
//     embracepet/healthypaws/petplan/nationwidepet/
//     spotpet/fetchbytheodo/petassure-password)
//     + header x-provetcloud/x-evetpractice/x-shepherdvet/
//     x-allivet/x-petmeds/
//     x-fetchpet/x-kinship/x-vetcloud-
//     password + URL-query/quoted-body provetcloud/
//     evetpractice/shepherdvet/allivet/
//     petmeds/fetchpet/kinship/
//     vetcloud/pawlicy/lemonade/trupanion/
//     embracepet_password.
//  2. Argv budget naye unit families: deployments/
//     rollouts/failovers-per-second/minute/hour/day,
//     max-tutorials/tutorial-limit/max-exercises/
//     exercise-limit/max-practicals/practical-limit/
//     max-drills/drill-limit, curriculum-depth/
//     max-curriculum-depth, signalfx/wavefront/
//     chronosphere/kentik-timeout, glued samet.
//  3. Parser secret round-45 camelCase (provetcloud/
//     evetpractice/shepherdvet/allivet/
//     petmeds/fetchpet/kinship/
//     vetcloud/pawlicy/lemonade/trupanion/
//     embracepet/healthypaws/petplan/nationwidepet/
//     spotpet/fetchbytheodo/petassurePassword,
//     encoded/quoted parity) + provider ls3__,
//     EAACEdEose0cBC, xoxe-3-, IGQVC, akae2-,
//     configcat-sdk-6/, mercury_test_ roop +
//     pavilions/rotundas/cupolas/turrets/
//     dormers/parapets wrapper + stage/panel/
//     audience_url + frontend/gateway/
//     proxy_hostname key + flowchain/
//     icpchain/eoschain/atomchain/
//     linkchain/ltcchain/bchchain/etcchain/
//     zilichain URL + port padlocked/barred/
//     shuttered/curtained/draped/veiled label +
//     padlocked-colon/padlocked-ports/barred-ports
//     do-label.
//  4. Catalog round-50: source secret query key
//     provetcloud/evetpractice/shepherdvet/allivet/
//     petmeds/fetchpet/kinship/
//     vetcloud/pawlicy/lemonade/trupanion/
//     embracepet_password + float beta/alpha/
//     stable/dev/canary/nightly/preview/release-orbit
//     + preview/release/fast/slow/insider-belt +
//     insider-orbit. Ga/final/recommended float
//     policy named baki.
//  5. Registry version_floor parity agla roop:
//     float orbit/belt roop (shared map, case samet)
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

func TestNext87CensusSach(t *testing.T) {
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
func next87Auto() ToolFlow {
	return ToolFlow{ID: "x.f1", Title: "t", Phase: "hunt", Gate: "auto", Consumer: "evidence", Parser: "parseURLLines"}
}
func TestNext87ArgvSecretRound44(t *testing.T) {
	auto := next87Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, fl := range []string{"provetcloud-password", "evetpractice-password", "shepherdvet-password", "allivet-password", "petmeds-password", "fetchpet-password", "kinship-password", "vetcloud-password", "pawlicy-password", "lemonade-password", "trupanion-password", "embracepet-password", "healthypaws-password", "petplan-password", "nationwidepet-password", "spotpet-password", "fetchbytheodo-password", "petassure-password"} {
		argv := []string{"httpx", "--" + fl, "SECRETVAL", "-u", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want reject", argv)
		}
	}
	for _, h := range []string{"X-Provetcloud-Password", "X-Evetpractice-Password", "X-Shepherdvet-Password", "X-Allivet-Password", "X-Petmeds-Password", "X-Fetchpet-Password", "X-Kinship-Password", "X-Vetcloud-Password"} {
		argv := []string{"curl", "-H", h + ": SECRETVAL", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want reject", argv)
		}
	}
	for _, qq := range []string{"provetcloud_password", "evetpractice_password", "shepherdvet_password", "allivet_password", "petmeds_password", "fetchpet_password", "kinship_password", "vetcloud_password", "pawlicy_password", "lemonade_password", "trupanion_password", "embracepet_password"} {
		for _, argv := range [][]string{{"curl", "https://lab.example.test/x?" + qq + "=SECRETVAL"}, {"curl", "--json", `{"` + qq + `":"SECRETVAL"}`, "https://lab.example.test/"}} {
			if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
				t.Errorf("argv=%q clean, want reject", argv)
			}
		}
	}
	for _, argv := range [][]string{
		{"httpx", "--provetcloud-password", "env:PROVETCLOUD_PASSWORD", "-u", "https://lab.example.test/"},
		{"httpx", "--petassure-password", "staged/secret.txt", "-u", "https://lab.example.test/"},
		{"curl", "-H", "X-Custom: lab", "https://lab.example.test/"},
		{"curl", "https://lab.example.test/x?id=1"},
		{"curl", "--data", "id=1", "https://lab.example.test/"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
}
func TestNext87ArgvBudgetRound(t *testing.T) {
	auto := next87Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, tc := range [][2]string{
		{"--deployments-per-second", "999999"},
		{"--rollouts-per-second", "999999"},
		{"--failovers-per-second", "999999"},
		{"--deployments-per-minute", "999999"},
		{"--rollouts-per-minute", "999999"},
		{"--failovers-per-minute", "999999"},
		{"--deployments-per-hour", "99999999"},
		{"--rollouts-per-hour", "99999999"},
		{"--failovers-per-hour", "99999999"},
		{"--deployments-per-day", "99999999"},
		{"--rollouts-per-day", "99999999"},
		{"--failovers-per-day", "99999999"},
		{"--max-tutorials", "999999"},
		{"--tutorial-limit", "999999"},
		{"--max-exercises", "999999"},
		{"--exercise-limit", "999999"},
		{"--max-practicals", "999999"},
		{"--practical-limit", "999999"},
		{"--max-drills", "999999"},
		{"--drill-limit", "999999"},
		{"--curriculum-depth", "999"},
		{"--max-curriculum-depth", "999"},
		{"--signalfx-timeout", "999999"},
		{"--wavefront-timeout", "999999"},
		{"--chronosphere-timeout", "999999"},
		{"--kentik-timeout", "999999"},
	} {
		argv := []string{"httpx", "-u", "https://lab.example.test/", tc[0], tc[1]}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want reject", argv)
		}
	}
	for _, argv := range [][]string{
		{"httpx", "-u", "https://lab.example.test/", "--deployments-per-second", "5"},
		{"httpx", "-u", "https://lab.example.test/", "--deployments-per-minute", "300"},
		{"httpx", "-u", "https://lab.example.test/", "--deployments-per-hour", "18000"},
		{"httpx", "-u", "https://lab.example.test/", "--deployments-per-day", "432000"},
		{"flowchain", "-u", "https://lab.example.test/", "--max-tutorials", "100"},
		{"flowchain", "-u", "https://lab.example.test/", "--curriculum-depth", "3"},
		{"httpx", "-u", "https://lab.example.test/", "--signalfx-timeout", "10"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
	rw := rewriteRateAndParallelism("httpx", []string{"httpx", "--deployments-per-second999999", "--deployments-per-minute999999", "--deployments-per-hour", "99999999", "--deployments-per-day", "99999999", "--max-tutorials", "999999", "--curriculum-depth999", "--signalfx-timeout999999"}, b)
	if strings.Join(rw, " ") != "httpx --deployments-per-second5 --deployments-per-minute300 --deployments-per-hour 18000 --deployments-per-day 432000 --max-tutorials 1000 --curriculum-depth10 --signalfx-timeout260" {
		t.Errorf("rewrite budget=%q", rw)
	}
}
func TestNext87ParserSecretDataLoss(t *testing.T) {
	sec := next87Auto()
	sec.Parser = "parseJSONLines"
	sec.Evidence.SecretHandling = "hash-only"
	sec.Evidence.Record = "hash-only"
	for _, title := range []string{"provetcloudPassword=MARKERVAL", "evetpracticePassword=MARKERVAL", "shepherdvetPassword=MARKERVAL", "allivetPassword=MARKERVAL", "petmedsPassword=MARKERVAL", "fetchpetPassword=MARKERVAL", "kinshipPassword=MARKERVAL", "vetcloudPassword=MARKERVAL", "pawlicyPassword=MARKERVAL", "lemonadePassword=MARKERVAL", "trupanionPassword=MARKERVAL", "embracepetPassword=MARKERVAL", "healthypawsPassword=MARKERVAL", "petplanPassword=MARKERVAL", "nationwidepetPassword=MARKERVAL", "spotpetPassword=MARKERVAL", "fetchbytheodoPassword=MARKERVAL", "petassurePassword=MARKERVAL", "provetcloudPassword%3DMARKERVAL", "\"provetcloudPassword\":\"MARKERVAL\"", "ls3__abcdefghijklmnopqrstuvwxyz0123456789abcd", "EAACEdEose0cBCabcdefghijklmnopqrstuvwxyz0123456789", "xoxe"+"-3-abcdefghijklmnopqrstuvwxyz0123456789abcd", "IGQVCabcdefghijklmnopqrstuvwxyz0123456789", "akae2-abcdefghijklmnopqrstuvwxyz0123456789-abcdefghijklmnopqrstuvwxyz", "configcat-sdk-6/abcdefghijklmnopqrstuvwxyz/abcdefghijklmnopqrstuvwxyz", "mercury_test_abcdefghijklmnopqrstuvwxyz0123456789"} {
		raw := `{"url":"https://a.example.test/x","title":` + fmt.Sprintf("%q", title) + `}`
		r := ParseFlowOutput("x", sec, raw)
		if len(r.Records) != 1 || strings.Contains(fmt.Sprint(r.Records), "MARKERVAL") || strings.Contains(fmt.Sprint(r.Records), title) {
			t.Errorf("secret title=%q recs=%+v, want stripped", title, r.Records)
		}
	}
	jf := next87Auto()
	jf.Parser = "parseJSONLines"
	for raw, want := range map[string]int{
		`{"pavilions":[{"url":"https://a.example.test/x"}]}`: 1, `{"rotundas":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"cupolas":[{"url":"https://a.example.test/x"}]}`: 1, `{"turrets":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"dormers":[{"url":"https://a.example.test/x"}]}`: 1, `{"parapets":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"stage_url":"https://a.example.test/x"}`: 1, `{"panel_url":"https://a.example.test/x"}`: 1, `{"audience_url":"https://a.example.test/x"}`: 1,
		`{"frontend_hostname":"a.example.test"}`: 1, `{"gateway_hostname":"a.example.test"}`: 1, `{"proxy_hostname":"a.example.test"}`: 1,
		`{"url":"https://a.example.test/x"}`: 1,
	} {
		if r := ParseFlowOutput("x", jf, raw); len(r.Records) != want {
			t.Errorf("json raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
	urlf := next87Auto()
	urlf.Parser = "parseURLLines"
	for _, s := range []string{"flowchain", "icpchain", "eoschain", "atomchain", "linkchain", "ltcchain", "bchchain", "etcchain", "zilichain", "https"} {
		raw := s + "://a.example.test/x"
		if r := ParseFlowOutput("x", urlf, raw); len(r.Records) != 1 || r.Records[0].Value != raw {
			t.Errorf("url raw=%q recs=%v, want 1 full-value", raw, r.Records)
		}
	}
	port := next87Auto()
	port.Parser = "parsePortLines"
	for raw, want := range map[string]int{
		"a.example.test padlocked 443,80": 2, "a.example.test barred 443,80": 2, "a.example.test shuttered 443,80": 2,
		"a.example.test curtained 443,80": 2, "a.example.test draped 443,80": 2, "a.example.test veiled 443,80": 2,
		"a.example.test padlocked: 443,80": 2, "a.example.test padlocked ports 443,80": 2, "a.example.test barred ports 443,80": 2,
		"a.example.test:99999": 0, "a.example.test:443": 1,
	} {
		if r := ParseFlowOutput("naabu", port, raw); len(r.Records) != want {
			t.Errorf("port raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
}
func TestNext87CatalogRound50(t *testing.T) {
	apt := `{"name":"x","category":"misc","binary":"x","method":"apt","package":"x"}`
	for _, qq := range []string{"provetcloud_password", "evetpractice_password", "shepherdvet_password", "allivet_password", "petmeds_password", "fetchpet_password", "kinship_password", "vetcloud_password", "pawlicy_password", "lemonade_password", "trupanion_password", "embracepet_password"} {
		tc := `{"version":1,"sources":["https://example.test/x?` + qq + `=SECRETVAL"],"tools":[` + apt + `]}`
		if _, err := parseCatalog([]byte(tc)); err == nil {
			t.Errorf("source secret key %q load ho gaya, want reject", qq)
		}
	}
	for _, v := range []string{"beta-orbit", "alpha-orbit", "stable-orbit", "dev-orbit", "canary-orbit", "nightly-orbit", "preview-orbit", "release-orbit", "preview-belt", "release-belt", "fast-belt", "slow-belt", "insider-belt", "insider-orbit"} {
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
func TestNext87RegistryOrbitBeltParity(t *testing.T) {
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
	for _, floor := range []string{"beta-orbit", "alpha-orbit", "stable-orbit", "dev-orbit", "canary-orbit", "nightly-orbit", "preview-orbit", "release-orbit", "preview-belt", "release-belt", "fast-belt", "slow-belt", "insider-belt", "insider-orbit", "BETA-ORBIT", "Fast-Belt"} {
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
