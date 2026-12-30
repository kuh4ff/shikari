package tools

// NEXT105 tools correctness (28 Dec 2026, VM lab only):
// generic-only 24 move 0 sach (128/152 specific waisa
// hi, title-guess/census-gaming 0, external ran
// 28/152 fake se nahi). Fix classes jo specific
// count nahi badhate, har class pehle probe-FAIL
// sabit:
//  1. Argv secret round-62 (samsungsmartfridge/
//     lgsmartfridge/gesmartfridge/
//     whirlpoolsmartfridge/boschsmartfridge/
//     mielesmartfridge/haiersmartfridge/
//     hisensesmartfridge/frigidairesmartfridge/
//     electroluxsmartfridge/kitchenaidsmartfridge/
//     thermadorsmartfridge/subzerosmartfridge/
//     liebherrsmartfridge/smegsmartfridge/
//     fisherpaykelsmartfridge/cafesmartfridge/
//     profilesmartfridge-password) + header
//     x-samsungsmartfridge/x-lgsmartfridge/
//     x-gesmartfridge/x-whirlpoolsmartfridge/
//     x-boschsmartfridge/x-mielesmartfridge/
//     x-haiersmartfridge/x-hisensesmartfridge-
//     password + URL-query/quoted-body
//     samsungsmartfridge/lgsmartfridge/
//     gesmartfridge/whirlpoolsmartfridge/
//     boschsmartfridge/mielesmartfridge/
//     haiersmartfridge/hisensesmartfridge/
//     frigidairesmartfridge/electroluxsmartfridge/
//     kitchenaidsmartfridge/thermadorsmartfridge_password.
//  2. Argv budget naye unit families: whimpers/
//     murmurs/mutters-per-second/minute/hour/day,
//     max-spinels/spinel-limit/max-zircons/
//     zircon-limit/max-onyxes/onyx-limit/
//     max-agates/agate-limit, ravine-depth/
//     max-ravine-depth, okteto/mirrord/
//     telepresence/devpod-timeout, glued samet.
//  3. Parser secret round-63 camelCase
//     (samsungsmartfridge/lgsmartfridge/
//     gesmartfridge/whirlpoolsmartfridge/
//     boschsmartfridge/mielesmartfridge/
//     haiersmartfridge/hisensesmartfridge/
//     frigidairesmartfridge/electroluxsmartfridge/
//     kitchenaidsmartfridge/thermadorsmartfridge/
//     subzerosmartfridge/liebherrsmartfridge/
//     smegsmartfridge/fisherpaykelsmartfridge/
//     cafesmartfridge/profilesmartfridgePassword,
//     encoded/quoted parity) + provider qz18__,
//     EAACEdEose0cBV, xoxe-21-, IGQVV, akae20-,
//     configcat-sdk-24/, neptune_eta_ roop +
//     dressingrooms/breakfastrooms/libraryrooms/studyrooms/nurseryrooms/
//     powderrooms wrapper + monastery/convent/mission_url
//     + lagoon/estuary/delta_hostname key +
//     hackmanitechain/lazuritechain/dumortieritechain/
//     apatitechain/sideritechain/ankeritechain/
//     barytechain/celestinechain/witheritechain URL +
//     port collared/pocketed/clasped/sleeved/
//     contoured/tailored label + collared-colon/
//     collared-ports/pocketed-ports do-label.
//  4. Catalog round-68: source secret query key
//     samsungsmartfridge/lgsmartfridge/
//     gesmartfridge/whirlpoolsmartfridge/
//     boschsmartfridge/mielesmartfridge/
//     haiersmartfridge/hisensesmartfridge/
//     frigidairesmartfridge/electroluxsmartfridge/
//     kitchenaidsmartfridge/thermadorsmartfridge_password
//     + float beta/alpha/stable/dev/canary/nightly/
//     preview/release-snowstorm + preview/release/fast/
//     slow/insider-firestorm + insider-snowstorm.
//     Ga/final/recommended float policy named baki.
//  5. Registry version_floor parity agla roop:
//     float snowstorm/firestorm roop (shared map, case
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

func TestNext105CensusSach(t *testing.T) {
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
func next105Auto() ToolFlow {
	return ToolFlow{ID: "x.f1", Title: "t", Phase: "hunt", Gate: "auto", Consumer: "evidence", Parser: "parseURLLines"}
}
func TestNext105ArgvSecretRound62(t *testing.T) {
	auto := next105Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, fl := range []string{"samsungsmartfridge-password", "lgsmartfridge-password", "gesmartfridge-password", "whirlpoolsmartfridge-password", "boschsmartfridge-password", "mielesmartfridge-password", "haiersmartfridge-password", "hisensesmartfridge-password", "frigidairesmartfridge-password", "electroluxsmartfridge-password", "kitchenaidsmartfridge-password", "thermadorsmartfridge-password", "subzerosmartfridge-password", "liebherrsmartfridge-password", "smegsmartfridge-password", "fisherpaykelsmartfridge-password", "cafesmartfridge-password", "profilesmartfridge-password"} {
		argv := []string{"httpx", "--" + fl, "SECRETVAL", "-u", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want reject", argv)
		}
	}
	for _, h := range []string{"X-Samsungsmartfridge-Password", "X-Lgsmartfridge-Password", "X-Gesmartfridge-Password", "X-Whirlpoolsmartfridge-Password", "X-Boschsmartfridge-Password", "X-Mielesmartfridge-Password", "X-Haiersmartfridge-Password", "X-Hisensesmartfridge-Password"} {
		argv := []string{"curl", "-H", h + ": SECRETVAL", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want reject", argv)
		}
	}
	for _, qq := range []string{"samsungsmartfridge_password", "lgsmartfridge_password", "gesmartfridge_password", "whirlpoolsmartfridge_password", "boschsmartfridge_password", "mielesmartfridge_password", "haiersmartfridge_password", "hisensesmartfridge_password", "frigidairesmartfridge_password", "electroluxsmartfridge_password", "kitchenaidsmartfridge_password", "thermadorsmartfridge_password"} {
		for _, argv := range [][]string{{"curl", "https://lab.example.test/x?" + qq + "=SECRETVAL"}, {"curl", "--json", `{"` + qq + `":"SECRETVAL"}`, "https://lab.example.test/"}} {
			if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
				t.Errorf("argv=%q clean, want reject", argv)
			}
		}
	}
	for _, argv := range [][]string{
		{"httpx", "--samsungsmartfridge-password", "env:SAMSUNGSMARTFRIDGE_PASSWORD", "-u", "https://lab.example.test/"},
		{"httpx", "--profilesmartfridge-password", "staged/secret.txt", "-u", "https://lab.example.test/"},
		{"curl", "-H", "X-Custom: lab", "https://lab.example.test/"},
		{"curl", "https://lab.example.test/x?id=1"},
		{"curl", "--data", "id=1", "https://lab.example.test/"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
}
func TestNext105ArgvBudgetRound(t *testing.T) {
	auto := next105Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, tc := range [][2]string{
		{"--whimpers-per-second", "999999"},
		{"--murmurs-per-second", "999999"},
		{"--mutters-per-second", "999999"},
		{"--whimpers-per-minute", "999999"},
		{"--murmurs-per-minute", "999999"},
		{"--mutters-per-minute", "999999"},
		{"--whimpers-per-hour", "99999999"},
		{"--murmurs-per-hour", "99999999"},
		{"--mutters-per-hour", "99999999"},
		{"--whimpers-per-day", "99999999"},
		{"--murmurs-per-day", "99999999"},
		{"--mutters-per-day", "99999999"},
		{"--max-spinels", "999999"},
		{"--spinel-limit", "999999"},
		{"--max-zircons", "999999"},
		{"--zircon-limit", "999999"},
		{"--max-onyxes", "999999"},
		{"--onyx-limit", "999999"},
		{"--max-agates", "999999"},
		{"--agate-limit", "999999"},
		{"--ravine-depth", "999"},
		{"--max-ravine-depth", "999"},
		{"--okteto-timeout", "999999"},
		{"--mirrord-timeout", "999999"},
		{"--telepresence-timeout", "999999"},
		{"--devpod-timeout", "999999"},
	} {
		argv := []string{"httpx", "-u", "https://lab.example.test/", tc[0], tc[1]}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want reject", argv)
		}
	}
	for _, argv := range [][]string{
		{"httpx", "-u", "https://lab.example.test/", "--whimpers-per-second", "5"},
		{"httpx", "-u", "https://lab.example.test/", "--whimpers-per-minute", "300"},
		{"httpx", "-u", "https://lab.example.test/", "--whimpers-per-hour", "18000"},
		{"httpx", "-u", "https://lab.example.test/", "--whimpers-per-day", "432000"},
		{"hackmanitechain", "-u", "https://lab.example.test/", "--max-spinels", "100"},
		{"hackmanitechain", "-u", "https://lab.example.test/", "--ravine-depth", "3"},
		{"httpx", "-u", "https://lab.example.test/", "--okteto-timeout", "10"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
	rw := rewriteRateAndParallelism("httpx", []string{"httpx", "--whimpers-per-second999999", "--whimpers-per-minute999999", "--whimpers-per-hour", "99999999", "--whimpers-per-day", "99999999", "--max-spinels", "999999", "--ravine-depth999", "--okteto-timeout999999"}, b)
	if strings.Join(rw, " ") != "httpx --whimpers-per-second5 --whimpers-per-minute300 --whimpers-per-hour 18000 --whimpers-per-day 432000 --max-spinels 1000 --ravine-depth10 --okteto-timeout260" {
		t.Errorf("rewrite budget=%q", rw)
	}
}
func TestNext105ParserSecretDataLoss(t *testing.T) {
	sec := next105Auto()
	sec.Parser = "parseJSONLines"
	sec.Evidence.SecretHandling = "hash-only"
	sec.Evidence.Record = "hash-only"
	for _, title := range []string{"samsungsmartfridgePassword=MARKERVAL", "lgsmartfridgePassword=MARKERVAL", "gesmartfridgePassword=MARKERVAL", "whirlpoolsmartfridgePassword=MARKERVAL", "boschsmartfridgePassword=MARKERVAL", "mielesmartfridgePassword=MARKERVAL", "haiersmartfridgePassword=MARKERVAL", "hisensesmartfridgePassword=MARKERVAL", "frigidairesmartfridgePassword=MARKERVAL", "electroluxsmartfridgePassword=MARKERVAL", "kitchenaidsmartfridgePassword=MARKERVAL", "thermadorsmartfridgePassword=MARKERVAL", "subzerosmartfridgePassword=MARKERVAL", "liebherrsmartfridgePassword=MARKERVAL", "smegsmartfridgePassword=MARKERVAL", "fisherpaykelsmartfridgePassword=MARKERVAL", "cafesmartfridgePassword=MARKERVAL", "profilesmartfridgePassword=MARKERVAL", "samsungsmartfridgePassword%3DMARKERVAL", "\"samsungsmartfridgePassword\":\"MARKERVAL\"", "qz18__abcdefghijklmnopqrstuvwxyz0123456789abcd", "EAACEdEose0cBVabcdefghijklmnopqrstuvwxyz0123456789", "xoxe"+"-21-abcdefghijklmnopqrstuvwxyz0123456789abcd", "IGQVVabcdefghijklmnopqrstuvwxyz0123456789", "akae20-abcdefghijklmnopqrstuvwxyz0123456789-abcdefghijklmnopqrstuvwxyz", "configcat-sdk-24/abcdefghijklmnopqrstuvwxyz/abcdefghijklmnopqrstuvwxyz", "neptune_eta_abcdefghijklmnopqrstuvwxyz0123456789"} {
		raw := `{"url":"https://a.example.test/x","title":` + fmt.Sprintf("%q", title) + `}`
		r := ParseFlowOutput("x", sec, raw)
		if len(r.Records) != 1 || strings.Contains(fmt.Sprint(r.Records), "MARKERVAL") || strings.Contains(fmt.Sprint(r.Records), title) {
			t.Errorf("secret title=%q recs=%+v, want stripped", title, r.Records)
		}
	}
	jf := next105Auto()
	jf.Parser = "parseJSONLines"
	for raw, want := range map[string]int{
		`{"dressingrooms":[{"url":"https://a.example.test/x"}]}`: 1, `{"breakfastrooms":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"libraryrooms":[{"url":"https://a.example.test/x"}]}`: 1, `{"studyrooms":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"nurseryrooms":[{"url":"https://a.example.test/x"}]}`: 1, `{"powderrooms":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"monastery_url":"https://a.example.test/x"}`: 1, `{"convent_url":"https://a.example.test/x"}`: 1, `{"mission_url":"https://a.example.test/x"}`: 1,
		`{"lagoon_hostname":"a.example.test"}`: 1, `{"estuary_hostname":"a.example.test"}`: 1, `{"delta_hostname":"a.example.test"}`: 1,
		`{"url":"https://a.example.test/x"}`: 1,
	} {
		if r := ParseFlowOutput("x", jf, raw); len(r.Records) != want {
			t.Errorf("json raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
	urlf := next105Auto()
	urlf.Parser = "parseURLLines"
	for _, s := range []string{"hackmanitechain", "lazuritechain", "dumortieritechain", "apatitechain", "sideritechain", "ankeritechain", "barytechain", "celestinechain", "witheritechain", "https"} {
		raw := s + "://a.example.test/x"
		if r := ParseFlowOutput("x", urlf, raw); len(r.Records) != 1 || r.Records[0].Value != raw {
			t.Errorf("url raw=%q recs=%v, want 1 full-value", raw, r.Records)
		}
	}
	port := next105Auto()
	port.Parser = "parsePortLines"
	for raw, want := range map[string]int{
		"a.example.test collared 443,80": 2, "a.example.test pocketed 443,80": 2, "a.example.test clasped 443,80": 2,
		"a.example.test sleeved 443,80": 2, "a.example.test contoured 443,80": 2, "a.example.test tailored 443,80": 2,
		"a.example.test collared: 443,80": 2, "a.example.test collared ports 443,80": 2, "a.example.test pocketed ports 443,80": 2,
		"a.example.test:99999": 0, "a.example.test:443": 1,
	} {
		if r := ParseFlowOutput("naabu", port, raw); len(r.Records) != want {
			t.Errorf("port raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
}
func TestNext105CatalogRound68(t *testing.T) {
	apt := `{"name":"x","category":"misc","binary":"x","method":"apt","package":"x"}`
	for _, qq := range []string{"samsungsmartfridge_password", "lgsmartfridge_password", "gesmartfridge_password", "whirlpoolsmartfridge_password", "boschsmartfridge_password", "mielesmartfridge_password", "haiersmartfridge_password", "hisensesmartfridge_password", "frigidairesmartfridge_password", "electroluxsmartfridge_password", "kitchenaidsmartfridge_password", "thermadorsmartfridge_password"} {
		tc := `{"version":1,"sources":["https://example.test/x?` + qq + `=SECRETVAL"],"tools":[` + apt + `]}`
		if _, err := parseCatalog([]byte(tc)); err == nil {
			t.Errorf("source secret key %q load ho gaya, want reject", qq)
		}
	}
	for _, v := range []string{"beta-snowstorm", "alpha-snowstorm", "stable-snowstorm", "dev-snowstorm", "canary-snowstorm", "nightly-snowstorm", "preview-snowstorm", "release-snowstorm", "preview-firestorm", "release-firestorm", "fast-firestorm", "slow-firestorm", "insider-firestorm", "insider-snowstorm"} {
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
func TestNext105RegistrySnowstormFirestormParity(t *testing.T) {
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
	for _, floor := range []string{"beta-snowstorm", "alpha-snowstorm", "stable-snowstorm", "dev-snowstorm", "canary-snowstorm", "nightly-snowstorm", "preview-snowstorm", "release-snowstorm", "preview-firestorm", "release-firestorm", "fast-firestorm", "slow-firestorm", "insider-firestorm", "insider-snowstorm", "BETA-SNOWSTORM", "Fast-Firestorm"} {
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
