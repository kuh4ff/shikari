package tools

// NEXT110 tools correctness (28 Dec 2026, VM lab only):
// generic-only 24 move 0 sach (128/152 specific waisa
// hi, title-guess/census-gaming 0, external ran
// 28/152 fake se nahi). Fix classes jo specific
// count nahi badhate, har class pehle probe-FAIL
// sabit:
//  1. Argv secret round-67 (boschsmarttoaster/
//     mielesmarttoaster/siemenssmarttoaster/
//     neffsmarttoaster/aegsmarttoaster/
//     electroluxsmarttoaster/zanussismarttoaster/
//     hotpointsmarttoaster/indesitsmarttoaster/
//     bekosmarttoaster/candysmarttoaster/
//     hooversmarttoaster/smegsmarttoaster/
//     baumaticsmarttoaster/rangemastersmarttoaster/
//     stovessmarttoaster/bellingsmarttoaster/
//     leisuresmarttoaster-password) + header
//     x-boschsmarttoaster/x-mielesmarttoaster/
//     x-siemenssmarttoaster/x-neffsmarttoaster/
//     x-aegsmarttoaster/x-electroluxsmarttoaster/
//     x-zanussismarttoaster/x-hotpointsmarttoaster-
//     password + URL-query/quoted-body
//     boschsmarttoaster/mielesmarttoaster/
//     siemenssmarttoaster/neffsmarttoaster/
//     aegsmarttoaster/electroluxsmarttoaster/
//     zanussismarttoaster/hotpointsmarttoaster/
//     indesitsmarttoaster/bekosmarttoaster/
//     candysmarttoaster/hooversmarttoaster_password.
//  2. Argv budget naye unit families: snores/
//     dozes/dreams-per-second/minute/hour/day,
//     max-apatites/apatite-limit/max-fluorites/
//     fluorite-limit/max-hematites/hematite-limit/
//     max-magnetites/magnetite-limit, gully-depth/
//     max-gully-depth, planetscale/turso/
//     neon/upstash-timeout, glued samet.
//  3. Parser secret round-68 camelCase
//     (boschsmarttoaster/mielesmarttoaster/
//     siemenssmarttoaster/neffsmarttoaster/
//     aegsmarttoaster/electroluxsmarttoaster/
//     zanussismarttoaster/hotpointsmarttoaster/
//     indesitsmarttoaster/bekosmarttoaster/
//     candysmarttoaster/hooversmarttoaster/
//     smegsmarttoaster/baumaticsmarttoaster/
//     rangemastersmarttoaster/stovessmarttoaster/
//     bellingsmarttoaster/leisuresmarttoasterPassword,
//     encoded/quoted parity) + provider qz23__,
//     EAACEdEose0cB0, xoxe-26-, IGQV1, akae25-,
//     configcat-sdk-29/, juno_eta_ roop +
//     dovecotes/apiaries/piggeries/sheepfolds/henhouses/
//     duckponds wrapper + friary/vicarage/parsonage_url
//     + mesa/butte/canyon_hostname key +
//     rutilechain/ilmenitechain/sphaleritechain/
//     olivinechain/pyroxenechain/amphibolechain/
//     sylvitechain/carnallitechain/kainitechain URL +
//     port saddlestitched/herringbonestitched/interlined/underlined/
//     corseted/eyeletted label + saddlestitched-colon/
//     saddlestitched-ports/herringbonestitched-ports do-label.
//  4. Catalog round-73: source secret query key
//     boschsmarttoaster/mielesmarttoaster/
//     siemenssmarttoaster/neffsmarttoaster/
//     aegsmarttoaster/electroluxsmarttoaster/
//     zanussismarttoaster/hotpointsmarttoaster/
//     indesitsmarttoaster/bekosmarttoaster/
//     candysmarttoaster/hooversmarttoaster_password
//     + float beta/alpha/stable/dev/canary/nightly/
//     preview/release-thunderstorm + preview/release/fast/
//     slow/insider-waterspout + insider-thunderstorm.
//     Ga/final/recommended float policy named baki.
//  5. Registry version_floor parity agla roop:
//     float thunderstorm/waterspout roop (shared map, case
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

func TestNext110CensusSach(t *testing.T) {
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
func next110Auto() ToolFlow {
	return ToolFlow{ID: "x.f1", Title: "t", Phase: "hunt", Gate: "auto", Consumer: "evidence", Parser: "parseURLLines"}
}
func TestNext110ArgvSecretRound67(t *testing.T) {
	auto := next110Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, fl := range []string{"boschsmarttoaster-password", "mielesmarttoaster-password", "siemenssmarttoaster-password", "neffsmarttoaster-password", "aegsmarttoaster-password", "electroluxsmarttoaster-password", "zanussismarttoaster-password", "hotpointsmarttoaster-password", "indesitsmarttoaster-password", "bekosmarttoaster-password", "candysmarttoaster-password", "hooversmarttoaster-password", "smegsmarttoaster-password", "baumaticsmarttoaster-password", "rangemastersmarttoaster-password", "stovessmarttoaster-password", "bellingsmarttoaster-password", "leisuresmarttoaster-password"} {
		argv := []string{"httpx", "--" + fl, "SECRETVAL", "-u", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want reject", argv)
		}
	}
	for _, h := range []string{"X-Boschsmarttoaster-Password", "X-Mielesmarttoaster-Password", "X-Siemenssmarttoaster-Password", "X-Neffsmarttoaster-Password", "X-Aegsmarttoaster-Password", "X-Electroluxsmarttoaster-Password", "X-Zanussismarttoaster-Password", "X-Hotpointsmarttoaster-Password"} {
		argv := []string{"curl", "-H", h + ": SECRETVAL", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want reject", argv)
		}
	}
	for _, qq := range []string{"boschsmarttoaster_password", "mielesmarttoaster_password", "siemenssmarttoaster_password", "neffsmarttoaster_password", "aegsmarttoaster_password", "electroluxsmarttoaster_password", "zanussismarttoaster_password", "hotpointsmarttoaster_password", "indesitsmarttoaster_password", "bekosmarttoaster_password", "candysmarttoaster_password", "hooversmarttoaster_password"} {
		for _, argv := range [][]string{{"curl", "https://lab.example.test/x?" + qq + "=SECRETVAL"}, {"curl", "--json", `{"` + qq + `":"SECRETVAL"}`, "https://lab.example.test/"}} {
			if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
				t.Errorf("argv=%q clean, want reject", argv)
			}
		}
	}
	for _, argv := range [][]string{
		{"httpx", "--boschsmarttoaster-password", "env:BOSCHSMARTTOASTER_PASSWORD", "-u", "https://lab.example.test/"},
		{"httpx", "--leisuresmarttoaster-password", "staged/secret.txt", "-u", "https://lab.example.test/"},
		{"curl", "-H", "X-Custom: lab", "https://lab.example.test/"},
		{"curl", "https://lab.example.test/x?id=1"},
		{"curl", "--data", "id=1", "https://lab.example.test/"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
}
func TestNext110ArgvBudgetRound(t *testing.T) {
	auto := next110Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, tc := range [][2]string{
		{"--snores-per-second", "999999"},
		{"--dozes-per-second", "999999"},
		{"--dreams-per-second", "999999"},
		{"--snores-per-minute", "999999"},
		{"--dozes-per-minute", "999999"},
		{"--dreams-per-minute", "999999"},
		{"--snores-per-hour", "99999999"},
		{"--dozes-per-hour", "99999999"},
		{"--dreams-per-hour", "99999999"},
		{"--snores-per-day", "99999999"},
		{"--dozes-per-day", "99999999"},
		{"--dreams-per-day", "99999999"},
		{"--max-apatites", "999999"},
		{"--apatite-limit", "999999"},
		{"--max-fluorites", "999999"},
		{"--fluorite-limit", "999999"},
		{"--max-hematites", "999999"},
		{"--hematite-limit", "999999"},
		{"--max-magnetites", "999999"},
		{"--magnetite-limit", "999999"},
		{"--gully-depth", "999"},
		{"--max-gully-depth", "999"},
		{"--planetscale-timeout", "999999"},
		{"--turso-timeout", "999999"},
		{"--neon-timeout", "999999"},
		{"--upstash-timeout", "999999"},
	} {
		argv := []string{"httpx", "-u", "https://lab.example.test/", tc[0], tc[1]}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want reject", argv)
		}
	}
	for _, argv := range [][]string{
		{"httpx", "-u", "https://lab.example.test/", "--snores-per-second", "5"},
		{"httpx", "-u", "https://lab.example.test/", "--snores-per-minute", "300"},
		{"httpx", "-u", "https://lab.example.test/", "--snores-per-hour", "18000"},
		{"httpx", "-u", "https://lab.example.test/", "--snores-per-day", "432000"},
		{"rutilechain", "-u", "https://lab.example.test/", "--max-apatites", "100"},
		{"rutilechain", "-u", "https://lab.example.test/", "--gully-depth", "3"},
		{"httpx", "-u", "https://lab.example.test/", "--planetscale-timeout", "10"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
	rw := rewriteRateAndParallelism("httpx", []string{"httpx", "--snores-per-second999999", "--snores-per-minute999999", "--snores-per-hour", "99999999", "--snores-per-day", "99999999", "--max-apatites", "999999", "--gully-depth999", "--planetscale-timeout999999"}, b)
	if strings.Join(rw, " ") != "httpx --snores-per-second5 --snores-per-minute300 --snores-per-hour 18000 --snores-per-day 432000 --max-apatites 1000 --gully-depth10 --planetscale-timeout260" {
		t.Errorf("rewrite budget=%q", rw)
	}
}
func TestNext110ParserSecretDataLoss(t *testing.T) {
	sec := next110Auto()
	sec.Parser = "parseJSONLines"
	sec.Evidence.SecretHandling = "hash-only"
	sec.Evidence.Record = "hash-only"
	for _, title := range []string{"boschsmarttoasterPassword=MARKERVAL", "mielesmarttoasterPassword=MARKERVAL", "siemenssmarttoasterPassword=MARKERVAL", "neffsmarttoasterPassword=MARKERVAL", "aegsmarttoasterPassword=MARKERVAL", "electroluxsmarttoasterPassword=MARKERVAL", "zanussismarttoasterPassword=MARKERVAL", "hotpointsmarttoasterPassword=MARKERVAL", "indesitsmarttoasterPassword=MARKERVAL", "bekosmarttoasterPassword=MARKERVAL", "candysmarttoasterPassword=MARKERVAL", "hooversmarttoasterPassword=MARKERVAL", "smegsmarttoasterPassword=MARKERVAL", "baumaticsmarttoasterPassword=MARKERVAL", "rangemastersmarttoasterPassword=MARKERVAL", "stovessmarttoasterPassword=MARKERVAL", "bellingsmarttoasterPassword=MARKERVAL", "leisuresmarttoasterPassword=MARKERVAL", "boschsmarttoasterPassword%3DMARKERVAL", "\"boschsmarttoasterPassword\":\"MARKERVAL\"", "qz23__abcdefghijklmnopqrstuvwxyz0123456789abcd", "EAACEdEose0cB0abcdefghijklmnopqrstuvwxyz0123456789", "xoxe"+"-26-abcdefghijklmnopqrstuvwxyz0123456789abcd", "IGQV1abcdefghijklmnopqrstuvwxyz0123456789", "akae25-abcdefghijklmnopqrstuvwxyz0123456789-abcdefghijklmnopqrstuvwxyz", "configcat-sdk-29/abcdefghijklmnopqrstuvwxyz/abcdefghijklmnopqrstuvwxyz", "juno_eta_abcdefghijklmnopqrstuvwxyz0123456789"} {
		raw := `{"url":"https://a.example.test/x","title":` + fmt.Sprintf("%q", title) + `}`
		r := ParseFlowOutput("x", sec, raw)
		if len(r.Records) != 1 || strings.Contains(fmt.Sprint(r.Records), "MARKERVAL") || strings.Contains(fmt.Sprint(r.Records), title) {
			t.Errorf("secret title=%q recs=%+v, want stripped", title, r.Records)
		}
	}
	jf := next110Auto()
	jf.Parser = "parseJSONLines"
	for raw, want := range map[string]int{
		`{"dovecotes":[{"url":"https://a.example.test/x"}]}`: 1, `{"apiaries":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"piggeries":[{"url":"https://a.example.test/x"}]}`: 1, `{"sheepfolds":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"henhouses":[{"url":"https://a.example.test/x"}]}`: 1, `{"duckponds":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"friary_url":"https://a.example.test/x"}`: 1, `{"vicarage_url":"https://a.example.test/x"}`: 1, `{"parsonage_url":"https://a.example.test/x"}`: 1,
		`{"mesa_hostname":"a.example.test"}`: 1, `{"butte_hostname":"a.example.test"}`: 1, `{"canyon_hostname":"a.example.test"}`: 1,
		`{"url":"https://a.example.test/x"}`: 1,
	} {
		if r := ParseFlowOutput("x", jf, raw); len(r.Records) != want {
			t.Errorf("json raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
	urlf := next110Auto()
	urlf.Parser = "parseURLLines"
	for _, s := range []string{"rutilechain", "ilmenitechain", "sphaleritechain", "olivinechain", "pyroxenechain", "amphibolechain", "sylvitechain", "carnallitechain", "kainitechain", "https"} {
		raw := s + "://a.example.test/x"
		if r := ParseFlowOutput("x", urlf, raw); len(r.Records) != 1 || r.Records[0].Value != raw {
			t.Errorf("url raw=%q recs=%v, want 1 full-value", raw, r.Records)
		}
	}
	port := next110Auto()
	port.Parser = "parsePortLines"
	for raw, want := range map[string]int{
		"a.example.test saddlestitched 443,80": 2, "a.example.test herringbonestitched 443,80": 2, "a.example.test interlined 443,80": 2,
		"a.example.test underlined 443,80": 2, "a.example.test corseted 443,80": 2, "a.example.test eyeletted 443,80": 2,
		"a.example.test saddlestitched: 443,80": 2, "a.example.test saddlestitched ports 443,80": 2, "a.example.test herringbonestitched ports 443,80": 2,
		"a.example.test:99999": 0, "a.example.test:443": 1,
	} {
		if r := ParseFlowOutput("naabu", port, raw); len(r.Records) != want {
			t.Errorf("port raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
}
func TestNext110CatalogRound73(t *testing.T) {
	apt := `{"name":"x","category":"misc","binary":"x","method":"apt","package":"x"}`
	for _, qq := range []string{"boschsmarttoaster_password", "mielesmarttoaster_password", "siemenssmarttoaster_password", "neffsmarttoaster_password", "aegsmarttoaster_password", "electroluxsmarttoaster_password", "zanussismarttoaster_password", "hotpointsmarttoaster_password", "indesitsmarttoaster_password", "bekosmarttoaster_password", "candysmarttoaster_password", "hooversmarttoaster_password"} {
		tc := `{"version":1,"sources":["https://example.test/x?` + qq + `=SECRETVAL"],"tools":[` + apt + `]}`
		if _, err := parseCatalog([]byte(tc)); err == nil {
			t.Errorf("source secret key %q load ho gaya, want reject", qq)
		}
	}
	for _, v := range []string{"beta-thunderstorm", "alpha-thunderstorm", "stable-thunderstorm", "dev-thunderstorm", "canary-thunderstorm", "nightly-thunderstorm", "preview-thunderstorm", "release-thunderstorm", "preview-waterspout", "release-waterspout", "fast-waterspout", "slow-waterspout", "insider-waterspout", "insider-thunderstorm"} {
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
func TestNext110RegistryThunderstormWaterspoutParity(t *testing.T) {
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
	for _, floor := range []string{"beta-thunderstorm", "alpha-thunderstorm", "stable-thunderstorm", "dev-thunderstorm", "canary-thunderstorm", "nightly-thunderstorm", "preview-thunderstorm", "release-thunderstorm", "preview-waterspout", "release-waterspout", "fast-waterspout", "slow-waterspout", "insider-waterspout", "insider-thunderstorm", "BETA-THUNDERSTORM", "Fast-Waterspout"} {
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
