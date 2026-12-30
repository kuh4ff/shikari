package tools

// NEXT94 tools correctness (28 Dec 2026, VM lab only):
// generic-only 24 move 0 sach (128/152 specific waisa
// hi, title-guess/census-gaming 0, external ran
// 28/152 fake se nahi). Fix classes jo specific
// count nahi badhate, har class pehle probe-FAIL
// sabit:
//  1. Argv secret round-51 (vestaswindturbine/
//     nordexwindturbine/enerconwindturbine/
//     suzlonwindturbine/gamesawindturbine/
//     goldwindwindturbine/mingyangwindturbine/
//     envisionwindturbine/sanywindturbine/
//     xcmgwindturbine/dongfangwindturbine/
//     crrcwindturbine/windeywindturbine/
//     sewindwindturbine/haizhuangwindturbine/
//     repowerwindturbine/fuhrlanderwindturbine/
//     dewindwindturbine-password) + header
//     x-vestaswindturbine/x-nordexwindturbine/
//     x-enerconwindturbine/x-suzlonwindturbine/
//     x-gamesawindturbine/x-goldwindwindturbine/
//     x-mingyangwindturbine/x-envisionwindturbine-
//     password + URL-query/quoted-body
//     vestaswindturbine/nordexwindturbine/
//     enerconwindturbine/suzlonwindturbine/
//     gamesawindturbine/goldwindwindturbine/
//     mingyangwindturbine/envisionwindturbine/
//     sanywindturbine/xcmgwindturbine/
//     dongfangwindturbine/crrcwindturbine_password.
//  2. Argv budget naye unit families: yawns/
//     sneezes/hiccups-per-second/minute/hour/day,
//     max-ribbons/ribbon-limit/max-rosettes/
//     rosette-limit/max-medallions/medallion-limit/
//     max-pendants/pendant-limit, ledger-depth/
//     max-ledger-depth, kubelinter/kubehound/
//     kubepug/kubecolor-timeout, glued samet.
//  3. Parser secret round-52 camelCase
//     (vestaswindturbine/nordexwindturbine/
//     enerconwindturbine/suzlonwindturbine/
//     gamesawindturbine/goldwindwindturbine/
//     mingyangwindturbine/envisionwindturbine/
//     sanywindturbine/xcmgwindturbine/
//     dongfangwindturbine/crrcwindturbine/
//     windeywindturbine/sewindwindturbine/
//     haizhuangwindturbine/repowerwindturbine/
//     fuhrlanderwindturbine/dewindwindturbinePassword,
//     encoded/quoted parity) + provider qz7__,
//     EAACEdEose0cBJ, xoxe-10-, IGQVK, akae9-,
//     configcat-sdk-13/, mercury_gamma_ roop +
//     crypts/vaults/cellars/attics/dungeons/
//     storerooms wrapper + minaret/spire/cupola_url
//     + belfry/steeple/pagoda_hostname key +
//     basaltchain/granitechain/marblechain/
//     slatechain/flintchain/pumicechain/
//     obsidianchain/gabbrochain/schistchain URL +
//     port bearded/mustached/freckled/dimpled/
//     tanned/sunburnt label + bearded-colon/
//     bearded-ports/mustached-ports do-label.
//  4. Catalog round-57: source secret query key
//     vestaswindturbine/nordexwindturbine/
//     enerconwindturbine/suzlonwindturbine/
//     gamesawindturbine/goldwindwindturbine/
//     mingyangwindturbine/envisionwindturbine/
//     sanywindturbine/xcmgwindturbine/
//     dongfangwindturbine/crrcwindturbine_password
//     + float beta/alpha/stable/dev/canary/nightly/
//     preview/release-apogee + preview/release/fast/
//     slow/insider-perigee + insider-apogee.
//     Ga/final/recommended float policy named baki.
//  5. Registry version_floor parity agla roop:
//     float apogee/perigee roop (shared map, case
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

func TestNext94CensusSach(t *testing.T) {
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
func next94Auto() ToolFlow {
	return ToolFlow{ID: "x.f1", Title: "t", Phase: "hunt", Gate: "auto", Consumer: "evidence", Parser: "parseURLLines"}
}
func TestNext94ArgvSecretRound51(t *testing.T) {
	auto := next94Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, fl := range []string{"vestaswindturbine-password", "nordexwindturbine-password", "enerconwindturbine-password", "suzlonwindturbine-password", "gamesawindturbine-password", "goldwindwindturbine-password", "mingyangwindturbine-password", "envisionwindturbine-password", "sanywindturbine-password", "xcmgwindturbine-password", "dongfangwindturbine-password", "crrcwindturbine-password", "windeywindturbine-password", "sewindwindturbine-password", "haizhuangwindturbine-password", "repowerwindturbine-password", "fuhrlanderwindturbine-password", "dewindwindturbine-password"} {
		argv := []string{"httpx", "--" + fl, "SECRETVAL", "-u", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want reject", argv)
		}
	}
	for _, h := range []string{"X-Vestaswindturbine-Password", "X-Nordexwindturbine-Password", "X-Enerconwindturbine-Password", "X-Suzlonwindturbine-Password", "X-Gamesawindturbine-Password", "X-Goldwindwindturbine-Password", "X-Mingyangwindturbine-Password", "X-Envisionwindturbine-Password"} {
		argv := []string{"curl", "-H", h + ": SECRETVAL", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want reject", argv)
		}
	}
	for _, qq := range []string{"vestaswindturbine_password", "nordexwindturbine_password", "enerconwindturbine_password", "suzlonwindturbine_password", "gamesawindturbine_password", "goldwindwindturbine_password", "mingyangwindturbine_password", "envisionwindturbine_password", "sanywindturbine_password", "xcmgwindturbine_password", "dongfangwindturbine_password", "crrcwindturbine_password"} {
		for _, argv := range [][]string{{"curl", "https://lab.example.test/x?" + qq + "=SECRETVAL"}, {"curl", "--json", `{"` + qq + `":"SECRETVAL"}`, "https://lab.example.test/"}} {
			if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
				t.Errorf("argv=%q clean, want reject", argv)
			}
		}
	}
	for _, argv := range [][]string{
		{"httpx", "--vestaswindturbine-password", "env:VESTASWINDTURBINE_PASSWORD", "-u", "https://lab.example.test/"},
		{"httpx", "--dewindwindturbine-password", "staged/secret.txt", "-u", "https://lab.example.test/"},
		{"curl", "-H", "X-Custom: lab", "https://lab.example.test/"},
		{"curl", "https://lab.example.test/x?id=1"},
		{"curl", "--data", "id=1", "https://lab.example.test/"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
}
func TestNext94ArgvBudgetRound(t *testing.T) {
	auto := next94Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, tc := range [][2]string{
		{"--yawns-per-second", "999999"},
		{"--sneezes-per-second", "999999"},
		{"--hiccups-per-second", "999999"},
		{"--yawns-per-minute", "999999"},
		{"--sneezes-per-minute", "999999"},
		{"--hiccups-per-minute", "999999"},
		{"--yawns-per-hour", "99999999"},
		{"--sneezes-per-hour", "99999999"},
		{"--hiccups-per-hour", "99999999"},
		{"--yawns-per-day", "99999999"},
		{"--sneezes-per-day", "99999999"},
		{"--hiccups-per-day", "99999999"},
		{"--max-ribbons", "999999"},
		{"--ribbon-limit", "999999"},
		{"--max-rosettes", "999999"},
		{"--rosette-limit", "999999"},
		{"--max-medallions", "999999"},
		{"--medallion-limit", "999999"},
		{"--max-pendants", "999999"},
		{"--pendant-limit", "999999"},
		{"--ledger-depth", "999"},
		{"--max-ledger-depth", "999"},
		{"--kubelinter-timeout", "999999"},
		{"--kubehound-timeout", "999999"},
		{"--kubepug-timeout", "999999"},
		{"--kubecolor-timeout", "999999"},
	} {
		argv := []string{"httpx", "-u", "https://lab.example.test/", tc[0], tc[1]}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want reject", argv)
		}
	}
	for _, argv := range [][]string{
		{"httpx", "-u", "https://lab.example.test/", "--yawns-per-second", "5"},
		{"httpx", "-u", "https://lab.example.test/", "--yawns-per-minute", "300"},
		{"httpx", "-u", "https://lab.example.test/", "--yawns-per-hour", "18000"},
		{"httpx", "-u", "https://lab.example.test/", "--yawns-per-day", "432000"},
		{"basaltchain", "-u", "https://lab.example.test/", "--max-ribbons", "100"},
		{"basaltchain", "-u", "https://lab.example.test/", "--ledger-depth", "3"},
		{"httpx", "-u", "https://lab.example.test/", "--kubelinter-timeout", "10"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
	rw := rewriteRateAndParallelism("httpx", []string{"httpx", "--yawns-per-second999999", "--yawns-per-minute999999", "--yawns-per-hour", "99999999", "--yawns-per-day", "99999999", "--max-ribbons", "999999", "--ledger-depth999", "--kubelinter-timeout999999"}, b)
	if strings.Join(rw, " ") != "httpx --yawns-per-second5 --yawns-per-minute300 --yawns-per-hour 18000 --yawns-per-day 432000 --max-ribbons 1000 --ledger-depth10 --kubelinter-timeout260" {
		t.Errorf("rewrite budget=%q", rw)
	}
}
func TestNext94ParserSecretDataLoss(t *testing.T) {
	sec := next94Auto()
	sec.Parser = "parseJSONLines"
	sec.Evidence.SecretHandling = "hash-only"
	sec.Evidence.Record = "hash-only"
	for _, title := range []string{"vestaswindturbinePassword=MARKERVAL", "nordexwindturbinePassword=MARKERVAL", "enerconwindturbinePassword=MARKERVAL", "suzlonwindturbinePassword=MARKERVAL", "gamesawindturbinePassword=MARKERVAL", "goldwindwindturbinePassword=MARKERVAL", "mingyangwindturbinePassword=MARKERVAL", "envisionwindturbinePassword=MARKERVAL", "sanywindturbinePassword=MARKERVAL", "xcmgwindturbinePassword=MARKERVAL", "dongfangwindturbinePassword=MARKERVAL", "crrcwindturbinePassword=MARKERVAL", "windeywindturbinePassword=MARKERVAL", "sewindwindturbinePassword=MARKERVAL", "haizhuangwindturbinePassword=MARKERVAL", "repowerwindturbinePassword=MARKERVAL", "fuhrlanderwindturbinePassword=MARKERVAL", "dewindwindturbinePassword=MARKERVAL", "vestaswindturbinePassword%3DMARKERVAL", "\"vestaswindturbinePassword\":\"MARKERVAL\"", "qz7__abcdefghijklmnopqrstuvwxyz0123456789abcd", "EAACEdEose0cBJabcdefghijklmnopqrstuvwxyz0123456789", "xoxe"+"-10-abcdefghijklmnopqrstuvwxyz0123456789abcd", "IGQVKabcdefghijklmnopqrstuvwxyz0123456789", "akae9-abcdefghijklmnopqrstuvwxyz0123456789-abcdefghijklmnopqrstuvwxyz", "configcat-sdk-13/abcdefghijklmnopqrstuvwxyz/abcdefghijklmnopqrstuvwxyz", "mercury_gamma_abcdefghijklmnopqrstuvwxyz0123456789"} {
		raw := `{"url":"https://a.example.test/x","title":` + fmt.Sprintf("%q", title) + `}`
		r := ParseFlowOutput("x", sec, raw)
		if len(r.Records) != 1 || strings.Contains(fmt.Sprint(r.Records), "MARKERVAL") || strings.Contains(fmt.Sprint(r.Records), title) {
			t.Errorf("secret title=%q recs=%+v, want stripped", title, r.Records)
		}
	}
	jf := next94Auto()
	jf.Parser = "parseJSONLines"
	for raw, want := range map[string]int{
		`{"crypts":[{"url":"https://a.example.test/x"}]}`: 1, `{"vaults":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"cellars":[{"url":"https://a.example.test/x"}]}`: 1, `{"attics":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"dungeons":[{"url":"https://a.example.test/x"}]}`: 1, `{"storerooms":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"minaret_url":"https://a.example.test/x"}`: 1, `{"spire_url":"https://a.example.test/x"}`: 1, `{"cupola_url":"https://a.example.test/x"}`: 1,
		`{"belfry_hostname":"a.example.test"}`: 1, `{"steeple_hostname":"a.example.test"}`: 1, `{"pagoda_hostname":"a.example.test"}`: 1,
		`{"url":"https://a.example.test/x"}`: 1,
	} {
		if r := ParseFlowOutput("x", jf, raw); len(r.Records) != want {
			t.Errorf("json raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
	urlf := next94Auto()
	urlf.Parser = "parseURLLines"
	for _, s := range []string{"basaltchain", "granitechain", "marblechain", "slatechain", "flintchain", "pumicechain", "obsidianchain", "gabbrochain", "schistchain", "https"} {
		raw := s + "://a.example.test/x"
		if r := ParseFlowOutput("x", urlf, raw); len(r.Records) != 1 || r.Records[0].Value != raw {
			t.Errorf("url raw=%q recs=%v, want 1 full-value", raw, r.Records)
		}
	}
	port := next94Auto()
	port.Parser = "parsePortLines"
	for raw, want := range map[string]int{
		"a.example.test bearded 443,80": 2, "a.example.test mustached 443,80": 2, "a.example.test freckled 443,80": 2,
		"a.example.test dimpled 443,80": 2, "a.example.test tanned 443,80": 2, "a.example.test sunburnt 443,80": 2,
		"a.example.test bearded: 443,80": 2, "a.example.test bearded ports 443,80": 2, "a.example.test mustached ports 443,80": 2,
		"a.example.test:99999": 0, "a.example.test:443": 1,
	} {
		if r := ParseFlowOutput("naabu", port, raw); len(r.Records) != want {
			t.Errorf("port raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
}
func TestNext94CatalogRound57(t *testing.T) {
	apt := `{"name":"x","category":"misc","binary":"x","method":"apt","package":"x"}`
	for _, qq := range []string{"vestaswindturbine_password", "nordexwindturbine_password", "enerconwindturbine_password", "suzlonwindturbine_password", "gamesawindturbine_password", "goldwindwindturbine_password", "mingyangwindturbine_password", "envisionwindturbine_password", "sanywindturbine_password", "xcmgwindturbine_password", "dongfangwindturbine_password", "crrcwindturbine_password"} {
		tc := `{"version":1,"sources":["https://example.test/x?` + qq + `=SECRETVAL"],"tools":[` + apt + `]}`
		if _, err := parseCatalog([]byte(tc)); err == nil {
			t.Errorf("source secret key %q load ho gaya, want reject", qq)
		}
	}
	for _, v := range []string{"beta-apogee", "alpha-apogee", "stable-apogee", "dev-apogee", "canary-apogee", "nightly-apogee", "preview-apogee", "release-apogee", "preview-perigee", "release-perigee", "fast-perigee", "slow-perigee", "insider-perigee", "insider-apogee"} {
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
func TestNext94RegistryApogeePerigeeParity(t *testing.T) {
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
	for _, floor := range []string{"beta-apogee", "alpha-apogee", "stable-apogee", "dev-apogee", "canary-apogee", "nightly-apogee", "preview-apogee", "release-apogee", "preview-perigee", "release-perigee", "fast-perigee", "slow-perigee", "insider-perigee", "insider-apogee", "BETA-APOGEE", "Fast-Perigee"} {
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
