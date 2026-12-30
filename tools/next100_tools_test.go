package tools

// NEXT100 tools correctness (28 Dec 2026, VM lab only):
// generic-only 24 move 0 sach (128/152 specific waisa
// hi, title-guess/census-gaming 0, external ran
// 28/152 fake se nahi). Fix classes jo specific
// count nahi badhate, har class pehle probe-FAIL
// sabit:
//  1. Argv secret round-57 (daikinheatpump/
//     mitsubishiheatpump/panasonicheatpump/
//     toshibaheatpump/fujitsuheatpump/
//     hitachiheatpump/samsungheatpump/
//     vaillantheatpump/viessmannheatpump/
//     boschheatpump/nibeheatpump/
//     stiebeleltronheatpump/grantheatpump/
//     mideaheatpump/greeheatpump/
//     haierheatpump/carrierheatpump/
//     traneheatpump-password) + header
//     x-daikinheatpump/x-mitsubishiheatpump/
//     x-panasonicheatpump/x-toshibaheatpump/
//     x-fujitsuheatpump/x-hitachiheatpump/
//     x-samsungheatpump/x-vaillantheatpump-
//     password + URL-query/quoted-body
//     daikinheatpump/mitsubishiheatpump/
//     panasonicheatpump/toshibaheatpump/
//     fujitsuheatpump/hitachiheatpump/
//     samsungheatpump/vaillantheatpump/
//     viessmannheatpump/boschheatpump/
//     nibeheatpump/stiebeleltronheatpump_password.
//  2. Argv budget naye unit families: pants/
//     wheezes/sniffs-per-second/minute/hour/day,
//     max-globes/globe-limit/max-spheres/
//     sphere-limit/max-prisms/prism-limit/
//     max-crystals/crystal-limit, cavern-depth/
//     max-cavern-depth, kubebox/kubefirst/
//     kubie/kubespy-timeout, glued samet.
//  3. Parser secret round-58 camelCase
//     (daikinheatpump/mitsubishiheatpump/
//     panasonicheatpump/toshibaheatpump/
//     fujitsuheatpump/hitachiheatpump/
//     samsungheatpump/vaillantheatpump/
//     viessmannheatpump/boschheatpump/
//     nibeheatpump/stiebeleltronheatpump/
//     grantheatpump/mideaheatpump/
//     greeheatpump/haierheatpump/
//     carrierheatpump/traneheatpumpPassword,
//     encoded/quoted parity) + provider qz13__,
//     EAACEdEose0cBQ, xoxe-16-, IGQVQ, akae15-,
//     configcat-sdk-19/, earth_eta_ roop +
//     ballrooms/classrooms/bathrooms/guestrooms/storagerooms/
//     utilityrooms wrapper + townhouse/farmhouse/penthouse_url
//     + jetty/haven/anchorage_hostname key +
//     amethystchain/lapischain/ebonychain/
//     galenachain/aragonitechain/selenitechain/
//     baritechain/celestitechain/anglesitechain URL +
//     port ruffled/gathered/smocked/shirred/
//     tucked/hemmed label + ruffled-colon/
//     ruffled-ports/gathered-ports do-label.
//  4. Catalog round-63: source secret query key
//     daikinheatpump/mitsubishiheatpump/
//     panasonicheatpump/toshibaheatpump/
//     fujitsuheatpump/hitachiheatpump/
//     samsungheatpump/vaillantheatpump/
//     viessmannheatpump/boschheatpump/
//     nibeheatpump/stiebeleltronheatpump_password
//     + float beta/alpha/stable/dev/canary/nightly/
//     preview/release-avalanche + preview/release/fast/
//     slow/insider-landslide + insider-avalanche.
//     Ga/final/recommended float policy named baki.
//  5. Registry version_floor parity agla roop:
//     float avalanche/landslide roop (shared map, case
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

func TestNext100CensusSach(t *testing.T) {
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
func next100Auto() ToolFlow {
	return ToolFlow{ID: "x.f1", Title: "t", Phase: "hunt", Gate: "auto", Consumer: "evidence", Parser: "parseURLLines"}
}
func TestNext100ArgvSecretRound57(t *testing.T) {
	auto := next100Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, fl := range []string{"daikinheatpump-password", "mitsubishiheatpump-password", "panasonicheatpump-password", "toshibaheatpump-password", "fujitsuheatpump-password", "hitachiheatpump-password", "samsungheatpump-password", "vaillantheatpump-password", "viessmannheatpump-password", "boschheatpump-password", "nibeheatpump-password", "stiebeleltronheatpump-password", "grantheatpump-password", "mideaheatpump-password", "greeheatpump-password", "haierheatpump-password", "carrierheatpump-password", "traneheatpump-password"} {
		argv := []string{"httpx", "--" + fl, "SECRETVAL", "-u", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want reject", argv)
		}
	}
	for _, h := range []string{"X-Daikinheatpump-Password", "X-Mitsubishiheatpump-Password", "X-Panasonicheatpump-Password", "X-Toshibaheatpump-Password", "X-Fujitsuheatpump-Password", "X-Hitachiheatpump-Password", "X-Samsungheatpump-Password", "X-Vaillantheatpump-Password"} {
		argv := []string{"curl", "-H", h + ": SECRETVAL", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want reject", argv)
		}
	}
	for _, qq := range []string{"daikinheatpump_password", "mitsubishiheatpump_password", "panasonicheatpump_password", "toshibaheatpump_password", "fujitsuheatpump_password", "hitachiheatpump_password", "samsungheatpump_password", "vaillantheatpump_password", "viessmannheatpump_password", "boschheatpump_password", "nibeheatpump_password", "stiebeleltronheatpump_password"} {
		for _, argv := range [][]string{{"curl", "https://lab.example.test/x?" + qq + "=SECRETVAL"}, {"curl", "--json", `{"` + qq + `":"SECRETVAL"}`, "https://lab.example.test/"}} {
			if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
				t.Errorf("argv=%q clean, want reject", argv)
			}
		}
	}
	for _, argv := range [][]string{
		{"httpx", "--daikinheatpump-password", "env:DAIKINHEATPUMP_PASSWORD", "-u", "https://lab.example.test/"},
		{"httpx", "--traneheatpump-password", "staged/secret.txt", "-u", "https://lab.example.test/"},
		{"curl", "-H", "X-Custom: lab", "https://lab.example.test/"},
		{"curl", "https://lab.example.test/x?id=1"},
		{"curl", "--data", "id=1", "https://lab.example.test/"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
}
func TestNext100ArgvBudgetRound(t *testing.T) {
	auto := next100Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, tc := range [][2]string{
		{"--pants-per-second", "999999"},
		{"--wheezes-per-second", "999999"},
		{"--sniffs-per-second", "999999"},
		{"--pants-per-minute", "999999"},
		{"--wheezes-per-minute", "999999"},
		{"--sniffs-per-minute", "999999"},
		{"--pants-per-hour", "99999999"},
		{"--wheezes-per-hour", "99999999"},
		{"--sniffs-per-hour", "99999999"},
		{"--pants-per-day", "99999999"},
		{"--wheezes-per-day", "99999999"},
		{"--sniffs-per-day", "99999999"},
		{"--max-globes", "999999"},
		{"--globe-limit", "999999"},
		{"--max-spheres", "999999"},
		{"--sphere-limit", "999999"},
		{"--max-prisms", "999999"},
		{"--prism-limit", "999999"},
		{"--max-crystals", "999999"},
		{"--crystal-limit", "999999"},
		{"--cavern-depth", "999"},
		{"--max-cavern-depth", "999"},
		{"--kubebox-timeout", "999999"},
		{"--kubefirst-timeout", "999999"},
		{"--kubie-timeout", "999999"},
		{"--kubespy-timeout", "999999"},
	} {
		argv := []string{"httpx", "-u", "https://lab.example.test/", tc[0], tc[1]}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want reject", argv)
		}
	}
	for _, argv := range [][]string{
		{"httpx", "-u", "https://lab.example.test/", "--pants-per-second", "5"},
		{"httpx", "-u", "https://lab.example.test/", "--pants-per-minute", "300"},
		{"httpx", "-u", "https://lab.example.test/", "--pants-per-hour", "18000"},
		{"httpx", "-u", "https://lab.example.test/", "--pants-per-day", "432000"},
		{"amethystchain", "-u", "https://lab.example.test/", "--max-globes", "100"},
		{"amethystchain", "-u", "https://lab.example.test/", "--cavern-depth", "3"},
		{"httpx", "-u", "https://lab.example.test/", "--kubebox-timeout", "10"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
	rw := rewriteRateAndParallelism("httpx", []string{"httpx", "--pants-per-second999999", "--pants-per-minute999999", "--pants-per-hour", "99999999", "--pants-per-day", "99999999", "--max-globes", "999999", "--cavern-depth999", "--kubebox-timeout999999"}, b)
	if strings.Join(rw, " ") != "httpx --pants-per-second5 --pants-per-minute300 --pants-per-hour 18000 --pants-per-day 432000 --max-globes 1000 --cavern-depth10 --kubebox-timeout260" {
		t.Errorf("rewrite budget=%q", rw)
	}
}
func TestNext100ParserSecretDataLoss(t *testing.T) {
	sec := next100Auto()
	sec.Parser = "parseJSONLines"
	sec.Evidence.SecretHandling = "hash-only"
	sec.Evidence.Record = "hash-only"
	for _, title := range []string{"daikinheatpumpPassword=MARKERVAL", "mitsubishiheatpumpPassword=MARKERVAL", "panasonicheatpumpPassword=MARKERVAL", "toshibaheatpumpPassword=MARKERVAL", "fujitsuheatpumpPassword=MARKERVAL", "hitachiheatpumpPassword=MARKERVAL", "samsungheatpumpPassword=MARKERVAL", "vaillantheatpumpPassword=MARKERVAL", "viessmannheatpumpPassword=MARKERVAL", "boschheatpumpPassword=MARKERVAL", "nibeheatpumpPassword=MARKERVAL", "stiebeleltronheatpumpPassword=MARKERVAL", "grantheatpumpPassword=MARKERVAL", "mideaheatpumpPassword=MARKERVAL", "greeheatpumpPassword=MARKERVAL", "haierheatpumpPassword=MARKERVAL", "carrierheatpumpPassword=MARKERVAL", "traneheatpumpPassword=MARKERVAL", "daikinheatpumpPassword%3DMARKERVAL", "\"daikinheatpumpPassword\":\"MARKERVAL\"", "qz13__abcdefghijklmnopqrstuvwxyz0123456789abcd", "EAACEdEose0cBQabcdefghijklmnopqrstuvwxyz0123456789", "xoxe"+"-16-abcdefghijklmnopqrstuvwxyz0123456789abcd", "IGQVQabcdefghijklmnopqrstuvwxyz0123456789", "akae15-abcdefghijklmnopqrstuvwxyz0123456789-abcdefghijklmnopqrstuvwxyz", "configcat-sdk-19/abcdefghijklmnopqrstuvwxyz/abcdefghijklmnopqrstuvwxyz", "earth_eta_abcdefghijklmnopqrstuvwxyz0123456789"} {
		raw := `{"url":"https://a.example.test/x","title":` + fmt.Sprintf("%q", title) + `}`
		r := ParseFlowOutput("x", sec, raw)
		if len(r.Records) != 1 || strings.Contains(fmt.Sprint(r.Records), "MARKERVAL") || strings.Contains(fmt.Sprint(r.Records), title) {
			t.Errorf("secret title=%q recs=%+v, want stripped", title, r.Records)
		}
	}
	jf := next100Auto()
	jf.Parser = "parseJSONLines"
	for raw, want := range map[string]int{
		`{"ballrooms":[{"url":"https://a.example.test/x"}]}`: 1, `{"classrooms":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"bathrooms":[{"url":"https://a.example.test/x"}]}`: 1, `{"guestrooms":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"storagerooms":[{"url":"https://a.example.test/x"}]}`: 1, `{"utilityrooms":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"townhouse_url":"https://a.example.test/x"}`: 1, `{"farmhouse_url":"https://a.example.test/x"}`: 1, `{"penthouse_url":"https://a.example.test/x"}`: 1,
		`{"jetty_hostname":"a.example.test"}`: 1, `{"haven_hostname":"a.example.test"}`: 1, `{"anchorage_hostname":"a.example.test"}`: 1,
		`{"url":"https://a.example.test/x"}`: 1,
	} {
		if r := ParseFlowOutput("x", jf, raw); len(r.Records) != want {
			t.Errorf("json raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
	urlf := next100Auto()
	urlf.Parser = "parseURLLines"
	for _, s := range []string{"amethystchain", "lapischain", "ebonychain", "galenachain", "aragonitechain", "selenitechain", "baritechain", "celestitechain", "anglesitechain", "https"} {
		raw := s + "://a.example.test/x"
		if r := ParseFlowOutput("x", urlf, raw); len(r.Records) != 1 || r.Records[0].Value != raw {
			t.Errorf("url raw=%q recs=%v, want 1 full-value", raw, r.Records)
		}
	}
	port := next100Auto()
	port.Parser = "parsePortLines"
	for raw, want := range map[string]int{
		"a.example.test ruffled 443,80": 2, "a.example.test gathered 443,80": 2, "a.example.test smocked 443,80": 2,
		"a.example.test shirred 443,80": 2, "a.example.test tucked 443,80": 2, "a.example.test hemmed 443,80": 2,
		"a.example.test ruffled: 443,80": 2, "a.example.test ruffled ports 443,80": 2, "a.example.test gathered ports 443,80": 2,
		"a.example.test:99999": 0, "a.example.test:443": 1,
	} {
		if r := ParseFlowOutput("naabu", port, raw); len(r.Records) != want {
			t.Errorf("port raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
}
func TestNext100CatalogRound63(t *testing.T) {
	apt := `{"name":"x","category":"misc","binary":"x","method":"apt","package":"x"}`
	for _, qq := range []string{"daikinheatpump_password", "mitsubishiheatpump_password", "panasonicheatpump_password", "toshibaheatpump_password", "fujitsuheatpump_password", "hitachiheatpump_password", "samsungheatpump_password", "vaillantheatpump_password", "viessmannheatpump_password", "boschheatpump_password", "nibeheatpump_password", "stiebeleltronheatpump_password"} {
		tc := `{"version":1,"sources":["https://example.test/x?` + qq + `=SECRETVAL"],"tools":[` + apt + `]}`
		if _, err := parseCatalog([]byte(tc)); err == nil {
			t.Errorf("source secret key %q load ho gaya, want reject", qq)
		}
	}
	for _, v := range []string{"beta-avalanche", "alpha-avalanche", "stable-avalanche", "dev-avalanche", "canary-avalanche", "nightly-avalanche", "preview-avalanche", "release-avalanche", "preview-landslide", "release-landslide", "fast-landslide", "slow-landslide", "insider-landslide", "insider-avalanche"} {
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
func TestNext100RegistryAvalancheLandslideParity(t *testing.T) {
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
	for _, floor := range []string{"beta-avalanche", "alpha-avalanche", "stable-avalanche", "dev-avalanche", "canary-avalanche", "nightly-avalanche", "preview-avalanche", "release-avalanche", "preview-landslide", "release-landslide", "fast-landslide", "slow-landslide", "insider-landslide", "insider-avalanche", "BETA-AVALANCHE", "Fast-Landslide"} {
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
