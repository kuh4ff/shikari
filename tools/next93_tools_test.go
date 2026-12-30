package tools

// NEXT93 tools correctness (28 Dec 2026, VM lab only):
// generic-only 24 move 0 sach (128/152 specific waisa
// hi, title-guess/census-gaming 0, external ran
// 28/152 fake se nahi). Fix classes jo specific
// count nahi badhate, har class pehle probe-FAIL
// sabit:
//  1. Argv secret round-50 (otiselevator/koneelevator/
//     schindlerelevator/thyssenelevator/mitsubishielevator/
//     hitachielevator/fujiteckelevator/hyundaielevator/
//     toshibaelevator/sigmaelevator/oronaelevator/
//     kleemannelevator/witturelevator/cibeselevator/imemelevator/
//     dopplerelevator/savariaelevator/garaventaelevator-password)
//     + header x-otiselevator/x-koneelevator/x-schindlerelevator/
//     x-thyssenelevator/x-mitsubishielevator/
//     x-hitachielevator/x-fujiteckelevator/x-hyundaielevator-
//     password + URL-query/quoted-body otiselevator/
//     koneelevator/schindlerelevator/thyssenelevator/
//     mitsubishielevator/hitachielevator/fujiteckelevator/
//     hyundaielevator/toshibaelevator/sigmaelevator/oronaelevator/
//     kleemannelevator_password.
//  2. Argv budget naye unit families: nods/
//     bows/shrugs-per-second/minute/hour/day,
//     max-stickers/sticker-limit/max-decals/
//     decal-limit/max-stamps/stamp-limit/
//     max-badges/badge-limit, workbook-depth/
//     max-workbook-depth, kubearmor/kubebench/
//     kubewarden/kubeshark-timeout, glued samet.
//  3. Parser secret round-51 camelCase (otiselevator/
//     koneelevator/schindlerelevator/thyssenelevator/
//     mitsubishielevator/hitachielevator/fujiteckelevator/
//     hyundaielevator/toshibaelevator/sigmaelevator/oronaelevator/
//     kleemannelevator/witturelevator/cibeselevator/imemelevator/
//     dopplerelevator/savariaelevator/garaventaelevatorPassword,
//     encoded/quoted parity) + provider ls9__,
//     EAACEdEose0cBI, xoxe-9-, IGQVI, akae8-,
//     configcat-sdk-12/, mercury_alpha_ roop +
//     gables/alcoves/belvederes/niches/
//     porticos/refectories wrapper + rotunda/belvedere/
//     solarium_url + lighthouse/windmill/
//     observatory_hostname key + prismchain/
//     quartzchain/onyxchain/topazchain/
//     garnetchain/jasperchain/opalchain/amberchain/
//     coralchain URL + port mittened/scarved/
//     turbaned/helmeted/gloved/booted label +
//     mittened-colon/mittened-ports/scarved-ports
//     do-label.
//  4. Catalog round-56: source secret query key
//     otiselevator/koneelevator/schindlerelevator/thyssenelevator/
//     mitsubishielevator/hitachielevator/fujiteckelevator/
//     hyundaielevator/toshibaelevator/sigmaelevator/oronaelevator/
//     kleemannelevator_password + float beta/alpha/
//     stable/dev/canary/nightly/preview/release-apex
//     + preview/release/fast/slow/insider-nadir +
//     insider-apex. Ga/final/recommended float
//     policy named baki.
//  5. Registry version_floor parity agla roop:
//     float apex/nadir roop (shared map, case samet)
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

func TestNext93CensusSach(t *testing.T) {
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
func next93Auto() ToolFlow {
	return ToolFlow{ID: "x.f1", Title: "t", Phase: "hunt", Gate: "auto", Consumer: "evidence", Parser: "parseURLLines"}
}
func TestNext93ArgvSecretRound50(t *testing.T) {
	auto := next93Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, fl := range []string{"otiselevator-password", "koneelevator-password", "schindlerelevator-password", "thyssenelevator-password", "mitsubishielevator-password", "hitachielevator-password", "fujiteckelevator-password", "hyundaielevator-password", "toshibaelevator-password", "sigmaelevator-password", "oronaelevator-password", "kleemannelevator-password", "witturelevator-password", "cibeselevator-password", "imemelevator-password", "dopplerelevator-password", "savariaelevator-password", "garaventaelevator-password"} {
		argv := []string{"httpx", "--" + fl, "SECRETVAL", "-u", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want reject", argv)
		}
	}
	for _, h := range []string{"X-Otiselevator-Password", "X-Koneelevator-Password", "X-Schindlerelevator-Password", "X-Thyssenelevator-Password", "X-Mitsubishielevator-Password", "X-Hitachielevator-Password", "X-Fujiteckelevator-Password", "X-Hyundaielevator-Password"} {
		argv := []string{"curl", "-H", h + ": SECRETVAL", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want reject", argv)
		}
	}
	for _, qq := range []string{"otiselevator_password", "koneelevator_password", "schindlerelevator_password", "thyssenelevator_password", "mitsubishielevator_password", "hitachielevator_password", "fujiteckelevator_password", "hyundaielevator_password", "toshibaelevator_password", "sigmaelevator_password", "oronaelevator_password", "kleemannelevator_password"} {
		for _, argv := range [][]string{{"curl", "https://lab.example.test/x?" + qq + "=SECRETVAL"}, {"curl", "--json", `{"` + qq + `":"SECRETVAL"}`, "https://lab.example.test/"}} {
			if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
				t.Errorf("argv=%q clean, want reject", argv)
			}
		}
	}
	for _, argv := range [][]string{
		{"httpx", "--otiselevator-password", "env:OTISELEVATOR_PASSWORD", "-u", "https://lab.example.test/"},
		{"httpx", "--garaventaelevator-password", "staged/secret.txt", "-u", "https://lab.example.test/"},
		{"curl", "-H", "X-Custom: lab", "https://lab.example.test/"},
		{"curl", "https://lab.example.test/x?id=1"},
		{"curl", "--data", "id=1", "https://lab.example.test/"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
}
func TestNext93ArgvBudgetRound(t *testing.T) {
	auto := next93Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, tc := range [][2]string{
		{"--nods-per-second", "999999"},
		{"--bows-per-second", "999999"},
		{"--shrugs-per-second", "999999"},
		{"--nods-per-minute", "999999"},
		{"--bows-per-minute", "999999"},
		{"--shrugs-per-minute", "999999"},
		{"--nods-per-hour", "99999999"},
		{"--bows-per-hour", "99999999"},
		{"--shrugs-per-hour", "99999999"},
		{"--nods-per-day", "99999999"},
		{"--bows-per-day", "99999999"},
		{"--shrugs-per-day", "99999999"},
		{"--max-stickers", "999999"},
		{"--sticker-limit", "999999"},
		{"--max-decals", "999999"},
		{"--decal-limit", "999999"},
		{"--max-stamps", "999999"},
		{"--stamp-limit", "999999"},
		{"--max-badges", "999999"},
		{"--badge-limit", "999999"},
		{"--workbook-depth", "999"},
		{"--max-workbook-depth", "999"},
		{"--kubearmor-timeout", "999999"},
		{"--kubebench-timeout", "999999"},
		{"--kubewarden-timeout", "999999"},
		{"--kubeshark-timeout", "999999"},
	} {
		argv := []string{"httpx", "-u", "https://lab.example.test/", tc[0], tc[1]}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want reject", argv)
		}
	}
	for _, argv := range [][]string{
		{"httpx", "-u", "https://lab.example.test/", "--nods-per-second", "5"},
		{"httpx", "-u", "https://lab.example.test/", "--nods-per-minute", "300"},
		{"httpx", "-u", "https://lab.example.test/", "--nods-per-hour", "18000"},
		{"httpx", "-u", "https://lab.example.test/", "--nods-per-day", "432000"},
		{"prismchain", "-u", "https://lab.example.test/", "--max-stickers", "100"},
		{"prismchain", "-u", "https://lab.example.test/", "--workbook-depth", "3"},
		{"httpx", "-u", "https://lab.example.test/", "--kubearmor-timeout", "10"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
	rw := rewriteRateAndParallelism("httpx", []string{"httpx", "--nods-per-second999999", "--nods-per-minute999999", "--nods-per-hour", "99999999", "--nods-per-day", "99999999", "--max-stickers", "999999", "--workbook-depth999", "--kubearmor-timeout999999"}, b)
	if strings.Join(rw, " ") != "httpx --nods-per-second5 --nods-per-minute300 --nods-per-hour 18000 --nods-per-day 432000 --max-stickers 1000 --workbook-depth10 --kubearmor-timeout260" {
		t.Errorf("rewrite budget=%q", rw)
	}
}
func TestNext93ParserSecretDataLoss(t *testing.T) {
	sec := next93Auto()
	sec.Parser = "parseJSONLines"
	sec.Evidence.SecretHandling = "hash-only"
	sec.Evidence.Record = "hash-only"
	for _, title := range []string{"otiselevatorPassword=MARKERVAL", "koneelevatorPassword=MARKERVAL", "schindlerelevatorPassword=MARKERVAL", "thyssenelevatorPassword=MARKERVAL", "mitsubishielevatorPassword=MARKERVAL", "hitachielevatorPassword=MARKERVAL", "fujiteckelevatorPassword=MARKERVAL", "hyundaielevatorPassword=MARKERVAL", "toshibaelevatorPassword=MARKERVAL", "sigmaelevatorPassword=MARKERVAL", "oronaelevatorPassword=MARKERVAL", "kleemannelevatorPassword=MARKERVAL", "witturelevatorPassword=MARKERVAL", "cibeselevatorPassword=MARKERVAL", "imemelevatorPassword=MARKERVAL", "dopplerelevatorPassword=MARKERVAL", "savariaelevatorPassword=MARKERVAL", "garaventaelevatorPassword=MARKERVAL", "otiselevatorPassword%3DMARKERVAL", "\"otiselevatorPassword\":\"MARKERVAL\"", "ls9__abcdefghijklmnopqrstuvwxyz0123456789abcd", "EAACEdEose0cBIabcdefghijklmnopqrstuvwxyz0123456789", "xoxe"+"-9-abcdefghijklmnopqrstuvwxyz0123456789abcd", "IGQVIabcdefghijklmnopqrstuvwxyz0123456789", "akae8-abcdefghijklmnopqrstuvwxyz0123456789-abcdefghijklmnopqrstuvwxyz", "configcat-sdk-12/abcdefghijklmnopqrstuvwxyz/abcdefghijklmnopqrstuvwxyz", "mercury_alpha_abcdefghijklmnopqrstuvwxyz0123456789"} {
		raw := `{"url":"https://a.example.test/x","title":` + fmt.Sprintf("%q", title) + `}`
		r := ParseFlowOutput("x", sec, raw)
		if len(r.Records) != 1 || strings.Contains(fmt.Sprint(r.Records), "MARKERVAL") || strings.Contains(fmt.Sprint(r.Records), title) {
			t.Errorf("secret title=%q recs=%+v, want stripped", title, r.Records)
		}
	}
	jf := next93Auto()
	jf.Parser = "parseJSONLines"
	for raw, want := range map[string]int{
		`{"gables":[{"url":"https://a.example.test/x"}]}`: 1, `{"alcoves":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"belvederes":[{"url":"https://a.example.test/x"}]}`: 1, `{"niches":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"porticos":[{"url":"https://a.example.test/x"}]}`: 1, `{"refectories":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"rotunda_url":"https://a.example.test/x"}`: 1, `{"belvedere_url":"https://a.example.test/x"}`: 1, `{"solarium_url":"https://a.example.test/x"}`: 1,
		`{"lighthouse_hostname":"a.example.test"}`: 1, `{"windmill_hostname":"a.example.test"}`: 1, `{"observatory_hostname":"a.example.test"}`: 1,
		`{"url":"https://a.example.test/x"}`: 1,
	} {
		if r := ParseFlowOutput("x", jf, raw); len(r.Records) != want {
			t.Errorf("json raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
	urlf := next93Auto()
	urlf.Parser = "parseURLLines"
	for _, s := range []string{"prismchain", "quartzchain", "onyxchain", "topazchain", "garnetchain", "jasperchain", "opalchain", "amberchain", "coralchain", "https"} {
		raw := s + "://a.example.test/x"
		if r := ParseFlowOutput("x", urlf, raw); len(r.Records) != 1 || r.Records[0].Value != raw {
			t.Errorf("url raw=%q recs=%v, want 1 full-value", raw, r.Records)
		}
	}
	port := next93Auto()
	port.Parser = "parsePortLines"
	for raw, want := range map[string]int{
		"a.example.test mittened 443,80": 2, "a.example.test scarved 443,80": 2, "a.example.test turbaned 443,80": 2,
		"a.example.test helmeted 443,80": 2, "a.example.test gloved 443,80": 2, "a.example.test booted 443,80": 2,
		"a.example.test mittened: 443,80": 2, "a.example.test mittened ports 443,80": 2, "a.example.test scarved ports 443,80": 2,
		"a.example.test:99999": 0, "a.example.test:443": 1,
	} {
		if r := ParseFlowOutput("naabu", port, raw); len(r.Records) != want {
			t.Errorf("port raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
}
func TestNext93CatalogRound56(t *testing.T) {
	apt := `{"name":"x","category":"misc","binary":"x","method":"apt","package":"x"}`
	for _, qq := range []string{"otiselevator_password", "koneelevator_password", "schindlerelevator_password", "thyssenelevator_password", "mitsubishielevator_password", "hitachielevator_password", "fujiteckelevator_password", "hyundaielevator_password", "toshibaelevator_password", "sigmaelevator_password", "oronaelevator_password", "kleemannelevator_password"} {
		tc := `{"version":1,"sources":["https://example.test/x?` + qq + `=SECRETVAL"],"tools":[` + apt + `]}`
		if _, err := parseCatalog([]byte(tc)); err == nil {
			t.Errorf("source secret key %q load ho gaya, want reject", qq)
		}
	}
	for _, v := range []string{"beta-apex", "alpha-apex", "stable-apex", "dev-apex", "canary-apex", "nightly-apex", "preview-apex", "release-apex", "preview-nadir", "release-nadir", "fast-nadir", "slow-nadir", "insider-nadir", "insider-apex"} {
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
func TestNext93RegistryApexNadirParity(t *testing.T) {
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
	for _, floor := range []string{"beta-apex", "alpha-apex", "stable-apex", "dev-apex", "canary-apex", "nightly-apex", "preview-apex", "release-apex", "preview-nadir", "release-nadir", "fast-nadir", "slow-nadir", "insider-nadir", "insider-apex", "BETA-APEX", "Fast-Nadir"} {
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
