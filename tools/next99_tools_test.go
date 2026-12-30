package tools

// NEXT99 tools correctness (28 Dec 2026, VM lab only):
// generic-only 24 move 0 sach (128/152 specific waisa
// hi, title-guess/census-gaming 0, external ran
// 28/152 fake se nahi). Fix classes jo specific
// count nahi badhate, har class pehle probe-FAIL
// sabit:
//  1. Argv secret round-56 (wallboxcharger/
//     easeecharger/zapteccharger/
//     ohmecharger/podpointcharger/
//     indracharger/alfencharger/
//     evboxcharger/chargepointcharger/
//     blinkcharger/flocharger/
//     semacharger/autelcharger/
//     emporiacharger/webastocharger/
//     kebacharger/mennekescharger/
//     vestelcharger-password) + header
//     x-wallboxcharger/x-easeecharger/
//     x-zapteccharger/x-ohmecharger/
//     x-podpointcharger/x-indracharger/
//     x-alfencharger/x-evboxcharger-
//     password + URL-query/quoted-body
//     wallboxcharger/easeecharger/
//     zapteccharger/ohmecharger/
//     podpointcharger/indracharger/
//     alfencharger/evboxcharger/
//     chargepointcharger/blinkcharger/
//     flocharger/semacharger_password.
//  2. Argv budget naye unit families: coughs/
//     giggles/snorts-per-second/minute/hour/day,
//     max-crowns/crown-limit/max-scepters/
//     scepter-limit/max-orbs/orb-limit/
//     max-thrones/throne-limit, grotto-depth/
//     max-grotto-depth, kubens/kubeval/
//     kubeconform/kubenav-timeout, glued samet.
//  3. Parser secret round-57 camelCase
//     (wallboxcharger/easeecharger/
//     zapteccharger/ohmecharger/
//     podpointcharger/indracharger/
//     alfencharger/evboxcharger/
//     chargepointcharger/blinkcharger/
//     flocharger/semacharger/
//     autelcharger/emporiacharger/
//     webastocharger/kebacharger/
//     mennekescharger/vestelchargerPassword,
//     encoded/quoted parity) + provider qz12__,
//     EAACEdEose0cBP, xoxe-15-, IGQVP, akae14-,
//     configcat-sdk-18/, venus_eta_ roop +
//     boardrooms/showrooms/washrooms/bedrooms/livingrooms/
//     diningrooms wrapper + cottage/cabin/bungalow_url
//     + dock/wharf/quay_hostname key +
//     tourmalinechain/kunzitechain/morganitechain/
//     tanzanitechain/alexandritechain/chrysoprasechain/
//     heliotropechain/sardonyxchain/rhodonitechain URL +
//     port braided/fringed/tasseled/beaded/
//     sequined/embroidered label + braided-colon/
//     braided-ports/fringed-ports do-label.
//  4. Catalog round-62: source secret query key
//     wallboxcharger/easeecharger/
//     zapteccharger/ohmecharger/
//     podpointcharger/indracharger/
//     alfencharger/evboxcharger/
//     chargepointcharger/blinkcharger/
//     flocharger/semacharger_password
//     + float beta/alpha/stable/dev/canary/nightly/
//     preview/release-tornado + preview/release/fast/
//     slow/insider-blizzard + insider-tornado.
//     Ga/final/recommended float policy named baki.
//  5. Registry version_floor parity agla roop:
//     float tornado/blizzard roop (shared map, case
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

func TestNext99CensusSach(t *testing.T) {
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
func next99Auto() ToolFlow {
	return ToolFlow{ID: "x.f1", Title: "t", Phase: "hunt", Gate: "auto", Consumer: "evidence", Parser: "parseURLLines"}
}
func TestNext99ArgvSecretRound56(t *testing.T) {
	auto := next99Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, fl := range []string{"wallboxcharger-password", "easeecharger-password", "zapteccharger-password", "ohmecharger-password", "podpointcharger-password", "indracharger-password", "alfencharger-password", "evboxcharger-password", "chargepointcharger-password", "blinkcharger-password", "flocharger-password", "semacharger-password", "autelcharger-password", "emporiacharger-password", "webastocharger-password", "kebacharger-password", "mennekescharger-password", "vestelcharger-password"} {
		argv := []string{"httpx", "--" + fl, "SECRETVAL", "-u", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want reject", argv)
		}
	}
	for _, h := range []string{"X-Wallboxcharger-Password", "X-Easeecharger-Password", "X-Zapteccharger-Password", "X-Ohmecharger-Password", "X-Podpointcharger-Password", "X-Indracharger-Password", "X-Alfencharger-Password", "X-Evboxcharger-Password"} {
		argv := []string{"curl", "-H", h + ": SECRETVAL", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want reject", argv)
		}
	}
	for _, qq := range []string{"wallboxcharger_password", "easeecharger_password", "zapteccharger_password", "ohmecharger_password", "podpointcharger_password", "indracharger_password", "alfencharger_password", "evboxcharger_password", "chargepointcharger_password", "blinkcharger_password", "flocharger_password", "semacharger_password"} {
		for _, argv := range [][]string{{"curl", "https://lab.example.test/x?" + qq + "=SECRETVAL"}, {"curl", "--json", `{"` + qq + `":"SECRETVAL"}`, "https://lab.example.test/"}} {
			if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
				t.Errorf("argv=%q clean, want reject", argv)
			}
		}
	}
	for _, argv := range [][]string{
		{"httpx", "--wallboxcharger-password", "env:WALLBOXCHARGER_PASSWORD", "-u", "https://lab.example.test/"},
		{"httpx", "--vestelcharger-password", "staged/secret.txt", "-u", "https://lab.example.test/"},
		{"curl", "-H", "X-Custom: lab", "https://lab.example.test/"},
		{"curl", "https://lab.example.test/x?id=1"},
		{"curl", "--data", "id=1", "https://lab.example.test/"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
}
func TestNext99ArgvBudgetRound(t *testing.T) {
	auto := next99Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, tc := range [][2]string{
		{"--coughs-per-second", "999999"},
		{"--giggles-per-second", "999999"},
		{"--snorts-per-second", "999999"},
		{"--coughs-per-minute", "999999"},
		{"--giggles-per-minute", "999999"},
		{"--snorts-per-minute", "999999"},
		{"--coughs-per-hour", "99999999"},
		{"--giggles-per-hour", "99999999"},
		{"--snorts-per-hour", "99999999"},
		{"--coughs-per-day", "99999999"},
		{"--giggles-per-day", "99999999"},
		{"--snorts-per-day", "99999999"},
		{"--max-crowns", "999999"},
		{"--crown-limit", "999999"},
		{"--max-scepters", "999999"},
		{"--scepter-limit", "999999"},
		{"--max-orbs", "999999"},
		{"--orb-limit", "999999"},
		{"--max-thrones", "999999"},
		{"--throne-limit", "999999"},
		{"--grotto-depth", "999"},
		{"--max-grotto-depth", "999"},
		{"--kubens-timeout", "999999"},
		{"--kubeval-timeout", "999999"},
		{"--kubeconform-timeout", "999999"},
		{"--kubenav-timeout", "999999"},
	} {
		argv := []string{"httpx", "-u", "https://lab.example.test/", tc[0], tc[1]}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want reject", argv)
		}
	}
	for _, argv := range [][]string{
		{"httpx", "-u", "https://lab.example.test/", "--coughs-per-second", "5"},
		{"httpx", "-u", "https://lab.example.test/", "--coughs-per-minute", "300"},
		{"httpx", "-u", "https://lab.example.test/", "--coughs-per-hour", "18000"},
		{"httpx", "-u", "https://lab.example.test/", "--coughs-per-day", "432000"},
		{"tourmalinechain", "-u", "https://lab.example.test/", "--max-crowns", "100"},
		{"tourmalinechain", "-u", "https://lab.example.test/", "--grotto-depth", "3"},
		{"httpx", "-u", "https://lab.example.test/", "--kubens-timeout", "10"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
	rw := rewriteRateAndParallelism("httpx", []string{"httpx", "--coughs-per-second999999", "--coughs-per-minute999999", "--coughs-per-hour", "99999999", "--coughs-per-day", "99999999", "--max-crowns", "999999", "--grotto-depth999", "--kubens-timeout999999"}, b)
	if strings.Join(rw, " ") != "httpx --coughs-per-second5 --coughs-per-minute300 --coughs-per-hour 18000 --coughs-per-day 432000 --max-crowns 1000 --grotto-depth10 --kubens-timeout260" {
		t.Errorf("rewrite budget=%q", rw)
	}
}
func TestNext99ParserSecretDataLoss(t *testing.T) {
	sec := next99Auto()
	sec.Parser = "parseJSONLines"
	sec.Evidence.SecretHandling = "hash-only"
	sec.Evidence.Record = "hash-only"
	for _, title := range []string{"wallboxchargerPassword=MARKERVAL", "easeechargerPassword=MARKERVAL", "zaptecchargerPassword=MARKERVAL", "ohmechargerPassword=MARKERVAL", "podpointchargerPassword=MARKERVAL", "indrachargerPassword=MARKERVAL", "alfenchargerPassword=MARKERVAL", "evboxchargerPassword=MARKERVAL", "chargepointchargerPassword=MARKERVAL", "blinkchargerPassword=MARKERVAL", "flochargerPassword=MARKERVAL", "semachargerPassword=MARKERVAL", "autelchargerPassword=MARKERVAL", "emporiachargerPassword=MARKERVAL", "webastochargerPassword=MARKERVAL", "kebachargerPassword=MARKERVAL", "mennekeschargerPassword=MARKERVAL", "vestelchargerPassword=MARKERVAL", "wallboxchargerPassword%3DMARKERVAL", "\"wallboxchargerPassword\":\"MARKERVAL\"", "qz12__abcdefghijklmnopqrstuvwxyz0123456789abcd", "EAACEdEose0cBPabcdefghijklmnopqrstuvwxyz0123456789", "xoxe"+"-15-abcdefghijklmnopqrstuvwxyz0123456789abcd", "IGQVPabcdefghijklmnopqrstuvwxyz0123456789", "akae14-abcdefghijklmnopqrstuvwxyz0123456789-abcdefghijklmnopqrstuvwxyz", "configcat-sdk-18/abcdefghijklmnopqrstuvwxyz/abcdefghijklmnopqrstuvwxyz", "venus_eta_abcdefghijklmnopqrstuvwxyz0123456789"} {
		raw := `{"url":"https://a.example.test/x","title":` + fmt.Sprintf("%q", title) + `}`
		r := ParseFlowOutput("x", sec, raw)
		if len(r.Records) != 1 || strings.Contains(fmt.Sprint(r.Records), "MARKERVAL") || strings.Contains(fmt.Sprint(r.Records), title) {
			t.Errorf("secret title=%q recs=%+v, want stripped", title, r.Records)
		}
	}
	jf := next99Auto()
	jf.Parser = "parseJSONLines"
	for raw, want := range map[string]int{
		`{"boardrooms":[{"url":"https://a.example.test/x"}]}`: 1, `{"showrooms":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"washrooms":[{"url":"https://a.example.test/x"}]}`: 1, `{"bedrooms":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"livingrooms":[{"url":"https://a.example.test/x"}]}`: 1, `{"diningrooms":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"cottage_url":"https://a.example.test/x"}`: 1, `{"cabin_url":"https://a.example.test/x"}`: 1, `{"bungalow_url":"https://a.example.test/x"}`: 1,
		`{"dock_hostname":"a.example.test"}`: 1, `{"wharf_hostname":"a.example.test"}`: 1, `{"quay_hostname":"a.example.test"}`: 1,
		`{"url":"https://a.example.test/x"}`: 1,
	} {
		if r := ParseFlowOutput("x", jf, raw); len(r.Records) != want {
			t.Errorf("json raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
	urlf := next99Auto()
	urlf.Parser = "parseURLLines"
	for _, s := range []string{"tourmalinechain", "kunzitechain", "morganitechain", "tanzanitechain", "alexandritechain", "chrysoprasechain", "heliotropechain", "sardonyxchain", "rhodonitechain", "https"} {
		raw := s + "://a.example.test/x"
		if r := ParseFlowOutput("x", urlf, raw); len(r.Records) != 1 || r.Records[0].Value != raw {
			t.Errorf("url raw=%q recs=%v, want 1 full-value", raw, r.Records)
		}
	}
	port := next99Auto()
	port.Parser = "parsePortLines"
	for raw, want := range map[string]int{
		"a.example.test braided 443,80": 2, "a.example.test fringed 443,80": 2, "a.example.test tasseled 443,80": 2,
		"a.example.test beaded 443,80": 2, "a.example.test sequined 443,80": 2, "a.example.test embroidered 443,80": 2,
		"a.example.test braided: 443,80": 2, "a.example.test braided ports 443,80": 2, "a.example.test fringed ports 443,80": 2,
		"a.example.test:99999": 0, "a.example.test:443": 1,
	} {
		if r := ParseFlowOutput("naabu", port, raw); len(r.Records) != want {
			t.Errorf("port raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
}
func TestNext99CatalogRound62(t *testing.T) {
	apt := `{"name":"x","category":"misc","binary":"x","method":"apt","package":"x"}`
	for _, qq := range []string{"wallboxcharger_password", "easeecharger_password", "zapteccharger_password", "ohmecharger_password", "podpointcharger_password", "indracharger_password", "alfencharger_password", "evboxcharger_password", "chargepointcharger_password", "blinkcharger_password", "flocharger_password", "semacharger_password"} {
		tc := `{"version":1,"sources":["https://example.test/x?` + qq + `=SECRETVAL"],"tools":[` + apt + `]}`
		if _, err := parseCatalog([]byte(tc)); err == nil {
			t.Errorf("source secret key %q load ho gaya, want reject", qq)
		}
	}
	for _, v := range []string{"beta-tornado", "alpha-tornado", "stable-tornado", "dev-tornado", "canary-tornado", "nightly-tornado", "preview-tornado", "release-tornado", "preview-blizzard", "release-blizzard", "fast-blizzard", "slow-blizzard", "insider-blizzard", "insider-tornado"} {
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
func TestNext99RegistryTornadoBlizzardParity(t *testing.T) {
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
	for _, floor := range []string{"beta-tornado", "alpha-tornado", "stable-tornado", "dev-tornado", "canary-tornado", "nightly-tornado", "preview-tornado", "release-tornado", "preview-blizzard", "release-blizzard", "fast-blizzard", "slow-blizzard", "insider-blizzard", "insider-tornado", "BETA-TORNADO", "Fast-Blizzard"} {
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
