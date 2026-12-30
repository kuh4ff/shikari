package tools

// NEXT103 tools correctness (28 Dec 2026, VM lab only):
// generic-only 24 move 0 sach (128/152 specific waisa
// hi, title-guess/census-gaming 0, external ran
// 28/152 fake se nahi). Fix classes jo specific
// count nahi badhate, har class pehle probe-FAIL
// sabit:
//  1. Argv secret round-60 (augustsmartlock/
//     schlagesmartlock/kwiksetsmartlock/
//     yalesmartlock/locklysmartlock/
//     ultraloqsmartlock/levelsmartlock/
//     eufysmartlock/wyzesmartlock/
//     ringsmartlock/arlosmartlock/
//     nestsmartlock/ecobeesmartlock/
//     honeywellsmartlock/sensismartlock/
//     venstarsmartlock/luxsmartlock/
//     emersonsmartlock-password) + header
//     x-augustsmartlock/x-schlagesmartlock/
//     x-kwiksetsmartlock/x-yalesmartlock/
//     x-locklysmartlock/x-ultraloqsmartlock/
//     x-levelsmartlock/x-eufysmartlock-
//     password + URL-query/quoted-body
//     augustsmartlock/schlagesmartlock/
//     kwiksetsmartlock/yalesmartlock/
//     locklysmartlock/ultraloqsmartlock/
//     levelsmartlock/eufysmartlock/
//     wyzesmartlock/ringsmartlock/
//     arlosmartlock/nestsmartlock_password.
//  2. Argv budget naye unit families: squeals/
//     yelps/howls-per-second/minute/hour/day,
//     max-opals/opal-limit/max-garnets/
//     garnet-limit/max-amethysts/amethyst-limit/
//     max-turquoises/turquoise-limit, gorge-depth/
//     max-gorge-depth, helmfile/argocd/
//     fluxcd/tekton-timeout, glued samet.
//  3. Parser secret round-61 camelCase
//     (augustsmartlock/schlagesmartlock/
//     kwiksetsmartlock/yalesmartlock/
//     locklysmartlock/ultraloqsmartlock/
//     levelsmartlock/eufysmartlock/
//     wyzesmartlock/ringsmartlock/
//     arlosmartlock/nestsmartlock/
//     ecobeesmartlock/honeywellsmartlock/
//     sensismartlock/venstarsmartlock/
//     luxsmartlock/emersonsmartlockPassword,
//     encoded/quoted parity) + provider qz16__,
//     EAACEdEose0cBT, xoxe-19-, IGQVT, akae18-,
//     configcat-sdk-22/, saturn_eta_ roop +
//     greenhouserooms/solariumrooms/atriumrooms/vestibulerooms/foyerrooms/
//     hallwayrooms wrapper + keep/tower/chalet_url
//     + channel/sound/bay_hostname key +
//     benitoitechain/painitechain/taaffeitechain/
//     musgravitechain/jeremejevitechain/grandidieritechain/
//     serendibitechain/hibonitechain/larimarchain URL +
//     port sashed/girdled/frilled/padded/
//     cuffed/appliqued label + sashed-colon/
//     sashed-ports/girdled-ports do-label.
//  4. Catalog round-66: source secret query key
//     augustsmartlock/schlagesmartlock/
//     kwiksetsmartlock/yalesmartlock/
//     locklysmartlock/ultraloqsmartlock/
//     levelsmartlock/eufysmartlock/
//     wyzesmartlock/ringsmartlock/
//     arlosmartlock/nestsmartlock_password
//     + float beta/alpha/stable/dev/canary/nightly/
//     preview/release-heatwave + preview/release/fast/
//     slow/insider-coldwave + insider-heatwave.
//     Ga/final/recommended float policy named baki.
//  5. Registry version_floor parity agla roop:
//     float heatwave/coldwave roop (shared map, case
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

func TestNext103CensusSach(t *testing.T) {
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
func next103Auto() ToolFlow {
	return ToolFlow{ID: "x.f1", Title: "t", Phase: "hunt", Gate: "auto", Consumer: "evidence", Parser: "parseURLLines"}
}
func TestNext103ArgvSecretRound60(t *testing.T) {
	auto := next103Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, fl := range []string{"augustsmartlock-password", "schlagesmartlock-password", "kwiksetsmartlock-password", "yalesmartlock-password", "locklysmartlock-password", "ultraloqsmartlock-password", "levelsmartlock-password", "eufysmartlock-password", "wyzesmartlock-password", "ringsmartlock-password", "arlosmartlock-password", "nestsmartlock-password", "ecobeesmartlock-password", "honeywellsmartlock-password", "sensismartlock-password", "venstarsmartlock-password", "luxsmartlock-password", "emersonsmartlock-password"} {
		argv := []string{"httpx", "--" + fl, "SECRETVAL", "-u", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want reject", argv)
		}
	}
	for _, h := range []string{"X-Augustsmartlock-Password", "X-Schlagesmartlock-Password", "X-Kwiksetsmartlock-Password", "X-Yalesmartlock-Password", "X-Locklysmartlock-Password", "X-Ultraloqsmartlock-Password", "X-Levelsmartlock-Password", "X-Eufysmartlock-Password"} {
		argv := []string{"curl", "-H", h + ": SECRETVAL", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want reject", argv)
		}
	}
	for _, qq := range []string{"augustsmartlock_password", "schlagesmartlock_password", "kwiksetsmartlock_password", "yalesmartlock_password", "locklysmartlock_password", "ultraloqsmartlock_password", "levelsmartlock_password", "eufysmartlock_password", "wyzesmartlock_password", "ringsmartlock_password", "arlosmartlock_password", "nestsmartlock_password"} {
		for _, argv := range [][]string{{"curl", "https://lab.example.test/x?" + qq + "=SECRETVAL"}, {"curl", "--json", `{"` + qq + `":"SECRETVAL"}`, "https://lab.example.test/"}} {
			if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
				t.Errorf("argv=%q clean, want reject", argv)
			}
		}
	}
	for _, argv := range [][]string{
		{"httpx", "--augustsmartlock-password", "env:AUGUSTSMARTLOCK_PASSWORD", "-u", "https://lab.example.test/"},
		{"httpx", "--emersonsmartlock-password", "staged/secret.txt", "-u", "https://lab.example.test/"},
		{"curl", "-H", "X-Custom: lab", "https://lab.example.test/"},
		{"curl", "https://lab.example.test/x?id=1"},
		{"curl", "--data", "id=1", "https://lab.example.test/"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
}
func TestNext103ArgvBudgetRound(t *testing.T) {
	auto := next103Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, tc := range [][2]string{
		{"--squeals-per-second", "999999"},
		{"--yelps-per-second", "999999"},
		{"--howls-per-second", "999999"},
		{"--squeals-per-minute", "999999"},
		{"--yelps-per-minute", "999999"},
		{"--howls-per-minute", "999999"},
		{"--squeals-per-hour", "99999999"},
		{"--yelps-per-hour", "99999999"},
		{"--howls-per-hour", "99999999"},
		{"--squeals-per-day", "99999999"},
		{"--yelps-per-day", "99999999"},
		{"--howls-per-day", "99999999"},
		{"--max-opals", "999999"},
		{"--opal-limit", "999999"},
		{"--max-garnets", "999999"},
		{"--garnet-limit", "999999"},
		{"--max-amethysts", "999999"},
		{"--amethyst-limit", "999999"},
		{"--max-turquoises", "999999"},
		{"--turquoise-limit", "999999"},
		{"--gorge-depth", "999"},
		{"--max-gorge-depth", "999"},
		{"--helmfile-timeout", "999999"},
		{"--argocd-timeout", "999999"},
		{"--fluxcd-timeout", "999999"},
		{"--tekton-timeout", "999999"},
	} {
		argv := []string{"httpx", "-u", "https://lab.example.test/", tc[0], tc[1]}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want reject", argv)
		}
	}
	for _, argv := range [][]string{
		{"httpx", "-u", "https://lab.example.test/", "--squeals-per-second", "5"},
		{"httpx", "-u", "https://lab.example.test/", "--squeals-per-minute", "300"},
		{"httpx", "-u", "https://lab.example.test/", "--squeals-per-hour", "18000"},
		{"httpx", "-u", "https://lab.example.test/", "--squeals-per-day", "432000"},
		{"benitoitechain", "-u", "https://lab.example.test/", "--max-opals", "100"},
		{"benitoitechain", "-u", "https://lab.example.test/", "--gorge-depth", "3"},
		{"httpx", "-u", "https://lab.example.test/", "--helmfile-timeout", "10"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
	rw := rewriteRateAndParallelism("httpx", []string{"httpx", "--squeals-per-second999999", "--squeals-per-minute999999", "--squeals-per-hour", "99999999", "--squeals-per-day", "99999999", "--max-opals", "999999", "--gorge-depth999", "--helmfile-timeout999999"}, b)
	if strings.Join(rw, " ") != "httpx --squeals-per-second5 --squeals-per-minute300 --squeals-per-hour 18000 --squeals-per-day 432000 --max-opals 1000 --gorge-depth10 --helmfile-timeout260" {
		t.Errorf("rewrite budget=%q", rw)
	}
}
func TestNext103ParserSecretDataLoss(t *testing.T) {
	sec := next103Auto()
	sec.Parser = "parseJSONLines"
	sec.Evidence.SecretHandling = "hash-only"
	sec.Evidence.Record = "hash-only"
	for _, title := range []string{"augustsmartlockPassword=MARKERVAL", "schlagesmartlockPassword=MARKERVAL", "kwiksetsmartlockPassword=MARKERVAL", "yalesmartlockPassword=MARKERVAL", "locklysmartlockPassword=MARKERVAL", "ultraloqsmartlockPassword=MARKERVAL", "levelsmartlockPassword=MARKERVAL", "eufysmartlockPassword=MARKERVAL", "wyzesmartlockPassword=MARKERVAL", "ringsmartlockPassword=MARKERVAL", "arlosmartlockPassword=MARKERVAL", "nestsmartlockPassword=MARKERVAL", "ecobeesmartlockPassword=MARKERVAL", "honeywellsmartlockPassword=MARKERVAL", "sensismartlockPassword=MARKERVAL", "venstarsmartlockPassword=MARKERVAL", "luxsmartlockPassword=MARKERVAL", "emersonsmartlockPassword=MARKERVAL", "augustsmartlockPassword%3DMARKERVAL", "\"augustsmartlockPassword\":\"MARKERVAL\"", "qz16__abcdefghijklmnopqrstuvwxyz0123456789abcd", "EAACEdEose0cBTabcdefghijklmnopqrstuvwxyz0123456789", "xoxe"+"-19-abcdefghijklmnopqrstuvwxyz0123456789abcd", "IGQVTabcdefghijklmnopqrstuvwxyz0123456789", "akae18-abcdefghijklmnopqrstuvwxyz0123456789-abcdefghijklmnopqrstuvwxyz", "configcat-sdk-22/abcdefghijklmnopqrstuvwxyz/abcdefghijklmnopqrstuvwxyz", "saturn_eta_abcdefghijklmnopqrstuvwxyz0123456789"} {
		raw := `{"url":"https://a.example.test/x","title":` + fmt.Sprintf("%q", title) + `}`
		r := ParseFlowOutput("x", sec, raw)
		if len(r.Records) != 1 || strings.Contains(fmt.Sprint(r.Records), "MARKERVAL") || strings.Contains(fmt.Sprint(r.Records), title) {
			t.Errorf("secret title=%q recs=%+v, want stripped", title, r.Records)
		}
	}
	jf := next103Auto()
	jf.Parser = "parseJSONLines"
	for raw, want := range map[string]int{
		`{"greenhouserooms":[{"url":"https://a.example.test/x"}]}`: 1, `{"solariumrooms":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"atriumrooms":[{"url":"https://a.example.test/x"}]}`: 1, `{"vestibulerooms":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"foyerrooms":[{"url":"https://a.example.test/x"}]}`: 1, `{"hallwayrooms":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"keep_url":"https://a.example.test/x"}`: 1, `{"tower_url":"https://a.example.test/x"}`: 1, `{"chalet_url":"https://a.example.test/x"}`: 1,
		`{"channel_hostname":"a.example.test"}`: 1, `{"sound_hostname":"a.example.test"}`: 1, `{"bay_hostname":"a.example.test"}`: 1,
		`{"url":"https://a.example.test/x"}`: 1,
	} {
		if r := ParseFlowOutput("x", jf, raw); len(r.Records) != want {
			t.Errorf("json raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
	urlf := next103Auto()
	urlf.Parser = "parseURLLines"
	for _, s := range []string{"benitoitechain", "painitechain", "taaffeitechain", "musgravitechain", "jeremejevitechain", "grandidieritechain", "serendibitechain", "hibonitechain", "larimarchain", "https"} {
		raw := s + "://a.example.test/x"
		if r := ParseFlowOutput("x", urlf, raw); len(r.Records) != 1 || r.Records[0].Value != raw {
			t.Errorf("url raw=%q recs=%v, want 1 full-value", raw, r.Records)
		}
	}
	port := next103Auto()
	port.Parser = "parsePortLines"
	for raw, want := range map[string]int{
		"a.example.test sashed 443,80": 2, "a.example.test girdled 443,80": 2, "a.example.test frilled 443,80": 2,
		"a.example.test padded 443,80": 2, "a.example.test cuffed 443,80": 2, "a.example.test appliqued 443,80": 2,
		"a.example.test sashed: 443,80": 2, "a.example.test sashed ports 443,80": 2, "a.example.test girdled ports 443,80": 2,
		"a.example.test:99999": 0, "a.example.test:443": 1,
	} {
		if r := ParseFlowOutput("naabu", port, raw); len(r.Records) != want {
			t.Errorf("port raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
}
func TestNext103CatalogRound66(t *testing.T) {
	apt := `{"name":"x","category":"misc","binary":"x","method":"apt","package":"x"}`
	for _, qq := range []string{"augustsmartlock_password", "schlagesmartlock_password", "kwiksetsmartlock_password", "yalesmartlock_password", "locklysmartlock_password", "ultraloqsmartlock_password", "levelsmartlock_password", "eufysmartlock_password", "wyzesmartlock_password", "ringsmartlock_password", "arlosmartlock_password", "nestsmartlock_password"} {
		tc := `{"version":1,"sources":["https://example.test/x?` + qq + `=SECRETVAL"],"tools":[` + apt + `]}`
		if _, err := parseCatalog([]byte(tc)); err == nil {
			t.Errorf("source secret key %q load ho gaya, want reject", qq)
		}
	}
	for _, v := range []string{"beta-heatwave", "alpha-heatwave", "stable-heatwave", "dev-heatwave", "canary-heatwave", "nightly-heatwave", "preview-heatwave", "release-heatwave", "preview-coldwave", "release-coldwave", "fast-coldwave", "slow-coldwave", "insider-coldwave", "insider-heatwave"} {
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
func TestNext103RegistryHeatwaveColdwaveParity(t *testing.T) {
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
	for _, floor := range []string{"beta-heatwave", "alpha-heatwave", "stable-heatwave", "dev-heatwave", "canary-heatwave", "nightly-heatwave", "preview-heatwave", "release-heatwave", "preview-coldwave", "release-coldwave", "fast-coldwave", "slow-coldwave", "insider-coldwave", "insider-heatwave", "BETA-HEATWAVE", "Fast-Coldwave"} {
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
