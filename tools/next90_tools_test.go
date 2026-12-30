package tools

// NEXT90 tools correctness (28 Dec 2026, VM lab only):
// generic-only 24 move 0 sach (128/152 specific waisa
// hi, title-guess/census-gaming 0, external ran
// 28/152 fake se nahi). Fix classes jo specific
// count nahi badhate, har class pehle probe-FAIL
// sabit:
//  1. Argv secret round-47 (starkeyhearing/phonakhearing/
//     oticonhearing/widexhearing/resoundhearing/
//     signiahearing/beltonehearing/miracleearhearing/
//     audibelhearing/nuhearahearing/eargohearing/
//     lucidsoundhearing/jabrahearing/sonovahearing/demanthearing/
//     amplifonhearing/audikahearing/cochlearhearing-password)
//     + header x-starkeyhearing/x-phonakhearing/x-oticonhearing/
//     x-widexhearing/x-resoundhearing/
//     x-signiahearing/x-beltonehearing/x-miracleearhearing-
//     password + URL-query/quoted-body starkeyhearing/
//     phonakhearing/oticonhearing/widexhearing/
//     resoundhearing/signiahearing/beltonehearing/
//     miracleearhearing/audibelhearing/nuhearahearing/eargohearing/
//     lucidsoundhearing_password.
//  2. Argv budget naye unit families: pulses/
//     beeps/flashes-per-second/minute/hour/day,
//     max-manuals/manual-limit/max-guides/
//     guide-limit/max-handouts/handout-limit/
//     max-briefings/briefing-limit, guidebook-depth/
//     max-guidebook-depth, coroot/groundcover/
//     odigos/kubescape-timeout, glued samet.
//  3. Parser secret round-48 camelCase (starkeyhearing/
//     phonakhearing/oticonhearing/widexhearing/
//     resoundhearing/signiahearing/beltonehearing/
//     miracleearhearing/audibelhearing/nuhearahearing/eargohearing/
//     lucidsoundhearing/jabrahearing/sonovahearing/demanthearing/
//     amplifonhearing/audikahearing/cochlearhearingPassword,
//     encoded/quoted parity) + provider ls6__,
//     EAACEdEose0cBF, xoxe-6-, IGQVF, akae5-,
//     configcat-sdk-9/, mercury_stage_ roop +
//     vaultings/cornices/balustrades/pilasters/
//     mezzanines/clerestories wrapper + balcony/veranda/
//     loggia_url + bastion/citadel/
//     fortress_hostname key + hyperchain/
//     soneiumchain/blastchain/lenschain/
//     lineachain/starknetchain/roninchain/moonbeamchain/
//     astarchain URL + port masked/wrapped/
//     enveloped/hidden/packaged/enclosed label +
//     masked-colon/masked-ports/wrapped-ports
//     do-label.
//  4. Catalog round-53: source secret query key
//     starkeyhearing/phonakhearing/oticonhearing/widexhearing/
//     resoundhearing/signiahearing/beltonehearing/
//     miracleearhearing/audibelhearing/nuhearahearing/eargohearing/
//     lucidsoundhearing_password + float beta/alpha/
//     stable/dev/canary/nightly/preview/release-quasar
//     + preview/release/fast/slow/insider-pulsar +
//     insider-quasar. Ga/final/recommended float
//     policy named baki.
//  5. Registry version_floor parity agla roop:
//     float quasar/pulsar roop (shared map, case samet)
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

func TestNext90CensusSach(t *testing.T) {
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
func next90Auto() ToolFlow {
	return ToolFlow{ID: "x.f1", Title: "t", Phase: "hunt", Gate: "auto", Consumer: "evidence", Parser: "parseURLLines"}
}
func TestNext90ArgvSecretRound47(t *testing.T) {
	auto := next90Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, fl := range []string{"starkeyhearing-password", "phonakhearing-password", "oticonhearing-password", "widexhearing-password", "resoundhearing-password", "signiahearing-password", "beltonehearing-password", "miracleearhearing-password", "audibelhearing-password", "nuhearahearing-password", "eargohearing-password", "lucidsoundhearing-password", "jabrahearing-password", "sonovahearing-password", "demanthearing-password", "amplifonhearing-password", "audikahearing-password", "cochlearhearing-password"} {
		argv := []string{"httpx", "--" + fl, "SECRETVAL", "-u", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want reject", argv)
		}
	}
	for _, h := range []string{"X-Starkeyhearing-Password", "X-Phonakhearing-Password", "X-Oticonhearing-Password", "X-Widexhearing-Password", "X-Resoundhearing-Password", "X-Signiahearing-Password", "X-Beltonehearing-Password", "X-Miracleearhearing-Password"} {
		argv := []string{"curl", "-H", h + ": SECRETVAL", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want reject", argv)
		}
	}
	for _, qq := range []string{"starkeyhearing_password", "phonakhearing_password", "oticonhearing_password", "widexhearing_password", "resoundhearing_password", "signiahearing_password", "beltonehearing_password", "miracleearhearing_password", "audibelhearing_password", "nuhearahearing_password", "eargohearing_password", "lucidsoundhearing_password"} {
		for _, argv := range [][]string{{"curl", "https://lab.example.test/x?" + qq + "=SECRETVAL"}, {"curl", "--json", `{"` + qq + `":"SECRETVAL"}`, "https://lab.example.test/"}} {
			if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
				t.Errorf("argv=%q clean, want reject", argv)
			}
		}
	}
	for _, argv := range [][]string{
		{"httpx", "--starkeyhearing-password", "env:STARKEYHEARING_PASSWORD", "-u", "https://lab.example.test/"},
		{"httpx", "--cochlearhearing-password", "staged/secret.txt", "-u", "https://lab.example.test/"},
		{"curl", "-H", "X-Custom: lab", "https://lab.example.test/"},
		{"curl", "https://lab.example.test/x?id=1"},
		{"curl", "--data", "id=1", "https://lab.example.test/"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
}
func TestNext90ArgvBudgetRound(t *testing.T) {
	auto := next90Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, tc := range [][2]string{
		{"--pulses-per-second", "999999"},
		{"--beeps-per-second", "999999"},
		{"--flashes-per-second", "999999"},
		{"--pulses-per-minute", "999999"},
		{"--beeps-per-minute", "999999"},
		{"--flashes-per-minute", "999999"},
		{"--pulses-per-hour", "99999999"},
		{"--beeps-per-hour", "99999999"},
		{"--flashes-per-hour", "99999999"},
		{"--pulses-per-day", "99999999"},
		{"--beeps-per-day", "99999999"},
		{"--flashes-per-day", "99999999"},
		{"--max-manuals", "999999"},
		{"--manual-limit", "999999"},
		{"--max-guides", "999999"},
		{"--guide-limit", "999999"},
		{"--max-handouts", "999999"},
		{"--handout-limit", "999999"},
		{"--max-briefings", "999999"},
		{"--briefing-limit", "999999"},
		{"--guidebook-depth", "999"},
		{"--max-guidebook-depth", "999"},
		{"--coroot-timeout", "999999"},
		{"--groundcover-timeout", "999999"},
		{"--odigos-timeout", "999999"},
		{"--kubescape-timeout", "999999"},
	} {
		argv := []string{"httpx", "-u", "https://lab.example.test/", tc[0], tc[1]}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want reject", argv)
		}
	}
	for _, argv := range [][]string{
		{"httpx", "-u", "https://lab.example.test/", "--pulses-per-second", "5"},
		{"httpx", "-u", "https://lab.example.test/", "--pulses-per-minute", "300"},
		{"httpx", "-u", "https://lab.example.test/", "--pulses-per-hour", "18000"},
		{"httpx", "-u", "https://lab.example.test/", "--pulses-per-day", "432000"},
		{"hyperchain", "-u", "https://lab.example.test/", "--max-manuals", "100"},
		{"hyperchain", "-u", "https://lab.example.test/", "--guidebook-depth", "3"},
		{"httpx", "-u", "https://lab.example.test/", "--coroot-timeout", "10"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
	rw := rewriteRateAndParallelism("httpx", []string{"httpx", "--pulses-per-second999999", "--pulses-per-minute999999", "--pulses-per-hour", "99999999", "--pulses-per-day", "99999999", "--max-manuals", "999999", "--guidebook-depth999", "--coroot-timeout999999"}, b)
	if strings.Join(rw, " ") != "httpx --pulses-per-second5 --pulses-per-minute300 --pulses-per-hour 18000 --pulses-per-day 432000 --max-manuals 1000 --guidebook-depth10 --coroot-timeout260" {
		t.Errorf("rewrite budget=%q", rw)
	}
}
func TestNext90ParserSecretDataLoss(t *testing.T) {
	sec := next90Auto()
	sec.Parser = "parseJSONLines"
	sec.Evidence.SecretHandling = "hash-only"
	sec.Evidence.Record = "hash-only"
	for _, title := range []string{"starkeyhearingPassword=MARKERVAL", "phonakhearingPassword=MARKERVAL", "oticonhearingPassword=MARKERVAL", "widexhearingPassword=MARKERVAL", "resoundhearingPassword=MARKERVAL", "signiahearingPassword=MARKERVAL", "beltonehearingPassword=MARKERVAL", "miracleearhearingPassword=MARKERVAL", "audibelhearingPassword=MARKERVAL", "nuhearahearingPassword=MARKERVAL", "eargohearingPassword=MARKERVAL", "lucidsoundhearingPassword=MARKERVAL", "jabrahearingPassword=MARKERVAL", "sonovahearingPassword=MARKERVAL", "demanthearingPassword=MARKERVAL", "amplifonhearingPassword=MARKERVAL", "audikahearingPassword=MARKERVAL", "cochlearhearingPassword=MARKERVAL", "starkeyhearingPassword%3DMARKERVAL", "\"starkeyhearingPassword\":\"MARKERVAL\"", "ls6__abcdefghijklmnopqrstuvwxyz0123456789abcd", "EAACEdEose0cBFabcdefghijklmnopqrstuvwxyz0123456789", "xoxe"+"-6-abcdefghijklmnopqrstuvwxyz0123456789abcd", "IGQVFabcdefghijklmnopqrstuvwxyz0123456789", "akae5-abcdefghijklmnopqrstuvwxyz0123456789-abcdefghijklmnopqrstuvwxyz", "configcat-sdk-9/abcdefghijklmnopqrstuvwxyz/abcdefghijklmnopqrstuvwxyz", "mercury_stage_abcdefghijklmnopqrstuvwxyz0123456789"} {
		raw := `{"url":"https://a.example.test/x","title":` + fmt.Sprintf("%q", title) + `}`
		r := ParseFlowOutput("x", sec, raw)
		if len(r.Records) != 1 || strings.Contains(fmt.Sprint(r.Records), "MARKERVAL") || strings.Contains(fmt.Sprint(r.Records), title) {
			t.Errorf("secret title=%q recs=%+v, want stripped", title, r.Records)
		}
	}
	jf := next90Auto()
	jf.Parser = "parseJSONLines"
	for raw, want := range map[string]int{
		`{"vaultings":[{"url":"https://a.example.test/x"}]}`: 1, `{"cornices":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"balustrades":[{"url":"https://a.example.test/x"}]}`: 1, `{"pilasters":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"mezzanines":[{"url":"https://a.example.test/x"}]}`: 1, `{"clerestories":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"balcony_url":"https://a.example.test/x"}`: 1, `{"veranda_url":"https://a.example.test/x"}`: 1, `{"loggia_url":"https://a.example.test/x"}`: 1,
		`{"bastion_hostname":"a.example.test"}`: 1, `{"citadel_hostname":"a.example.test"}`: 1, `{"fortress_hostname":"a.example.test"}`: 1,
		`{"url":"https://a.example.test/x"}`: 1,
	} {
		if r := ParseFlowOutput("x", jf, raw); len(r.Records) != want {
			t.Errorf("json raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
	urlf := next90Auto()
	urlf.Parser = "parseURLLines"
	for _, s := range []string{"hyperchain", "soneiumchain", "blastchain", "lenschain", "lineachain", "starknetchain", "roninchain", "moonbeamchain", "astarchain", "https"} {
		raw := s + "://a.example.test/x"
		if r := ParseFlowOutput("x", urlf, raw); len(r.Records) != 1 || r.Records[0].Value != raw {
			t.Errorf("url raw=%q recs=%v, want 1 full-value", raw, r.Records)
		}
	}
	port := next90Auto()
	port.Parser = "parsePortLines"
	for raw, want := range map[string]int{
		"a.example.test masked 443,80": 2, "a.example.test wrapped 443,80": 2, "a.example.test enveloped 443,80": 2,
		"a.example.test hidden 443,80": 2, "a.example.test packaged 443,80": 2, "a.example.test enclosed 443,80": 2,
		"a.example.test masked: 443,80": 2, "a.example.test masked ports 443,80": 2, "a.example.test wrapped ports 443,80": 2,
		"a.example.test:99999": 0, "a.example.test:443": 1,
	} {
		if r := ParseFlowOutput("naabu", port, raw); len(r.Records) != want {
			t.Errorf("port raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
}
func TestNext90CatalogRound53(t *testing.T) {
	apt := `{"name":"x","category":"misc","binary":"x","method":"apt","package":"x"}`
	for _, qq := range []string{"starkeyhearing_password", "phonakhearing_password", "oticonhearing_password", "widexhearing_password", "resoundhearing_password", "signiahearing_password", "beltonehearing_password", "miracleearhearing_password", "audibelhearing_password", "nuhearahearing_password", "eargohearing_password", "lucidsoundhearing_password"} {
		tc := `{"version":1,"sources":["https://example.test/x?` + qq + `=SECRETVAL"],"tools":[` + apt + `]}`
		if _, err := parseCatalog([]byte(tc)); err == nil {
			t.Errorf("source secret key %q load ho gaya, want reject", qq)
		}
	}
	for _, v := range []string{"beta-quasar", "alpha-quasar", "stable-quasar", "dev-quasar", "canary-quasar", "nightly-quasar", "preview-quasar", "release-quasar", "preview-pulsar", "release-pulsar", "fast-pulsar", "slow-pulsar", "insider-pulsar", "insider-quasar"} {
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
func TestNext90RegistryQuasarPulsarParity(t *testing.T) {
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
	for _, floor := range []string{"beta-quasar", "alpha-quasar", "stable-quasar", "dev-quasar", "canary-quasar", "nightly-quasar", "preview-quasar", "release-quasar", "preview-pulsar", "release-pulsar", "fast-pulsar", "slow-pulsar", "insider-pulsar", "insider-quasar", "BETA-QUASAR", "Fast-Pulsar"} {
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
