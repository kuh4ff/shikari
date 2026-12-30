package tools

// NEXT95 tools correctness (28 Dec 2026, VM lab only):
// generic-only 24 move 0 sach (128/152 specific waisa
// hi, title-guess/census-gaming 0, external ran
// 28/152 fake se nahi). Fix classes jo specific
// count nahi badhate, har class pehle probe-FAIL
// sabit:
//  1. Argv secret round-52 (jinkosolarpanel/
//     trinasolarpanel/longisolarpanel/
//     canadiansolarpanel/jasolarpanel/
//     risensolarpanel/tongweisolarpanel/
//     aikosolarpanel/maxeonsolarpanel/
//     sunpowersolarpanel/firstsolarpanel/
//     hanwhasolarpanel/qcellssolarpanel/
//     recsolarpanel/seraphimsolarpanel/
//     dasolarpanel/yinglisolarpanel/
//     meyerburgersolarpanel-password) + header
//     x-jinkosolarpanel/x-trinasolarpanel/
//     x-longisolarpanel/x-canadiansolarpanel/
//     x-jasolarpanel/x-risensolarpanel/
//     x-tongweisolarpanel/x-aikosolarpanel-
//     password + URL-query/quoted-body
//     jinkosolarpanel/trinasolarpanel/
//     longisolarpanel/canadiansolarpanel/
//     jasolarpanel/risensolarpanel/
//     tongweisolarpanel/aikosolarpanel/
//     maxeonsolarpanel/sunpowersolarpanel/
//     firstsolarpanel/hanwhasolarpanel_password.
//  2. Argv budget naye unit families: gasps/
//     sighs/groans-per-second/minute/hour/day,
//     max-brooches/brooch-limit/max-earrings/
//     earring-limit/max-bracelets/bracelet-limit/
//     max-necklaces/necklace-limit, archive-depth/
//     max-archive-depth, kubeaudit/kubedog/
//     kubeclarity/kubeseal-timeout, glued samet.
//  3. Parser secret round-53 camelCase
//     (jinkosolarpanel/trinasolarpanel/
//     longisolarpanel/canadiansolarpanel/
//     jasolarpanel/risensolarpanel/
//     tongweisolarpanel/aikosolarpanel/
//     maxeonsolarpanel/sunpowersolarpanel/
//     firstsolarpanel/hanwhasolarpanel/
//     qcellssolarpanel/recsolarpanel/
//     seraphimsolarpanel/dasolarpanel/
//     yinglisolarpanel/meyerburgersolarpanelPassword,
//     encoded/quoted parity) + provider qz8__,
//     EAACEdEose0cBL, xoxe-11-, IGQVL, akae10-,
//     configcat-sdk-14/, mercury_delta_ roop +
//     pantries/larders/sculleries/playrooms/nurseries/
//     foyers wrapper + beacon/semaphore/flagpole_url
//     + harbor/marina/pier_hostname key +
//     feldsparchain/micachain/gypsumchain/
//     calcitechain/dolomitechain/hematitechain/
//     magnetitechain/pyritechain/fluoritechain URL +
//     port scarred/tattooed/pierced/painted/
//     polished/varnished label + scarred-colon/
//     scarred-ports/tattooed-ports do-label.
//  4. Catalog round-58: source secret query key
//     jinkosolarpanel/trinasolarpanel/
//     longisolarpanel/canadiansolarpanel/
//     jasolarpanel/risensolarpanel/
//     tongweisolarpanel/aikosolarpanel/
//     maxeonsolarpanel/sunpowersolarpanel/
//     firstsolarpanel/hanwhasolarpanel_password
//     + float beta/alpha/stable/dev/canary/nightly/
//     preview/release-meridian + preview/release/fast/
//     slow/insider-horizon + insider-meridian.
//     Ga/final/recommended float policy named baki.
//  5. Registry version_floor parity agla roop:
//     float meridian/horizon roop (shared map, case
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

func TestNext95CensusSach(t *testing.T) {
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
func next95Auto() ToolFlow {
	return ToolFlow{ID: "x.f1", Title: "t", Phase: "hunt", Gate: "auto", Consumer: "evidence", Parser: "parseURLLines"}
}
func TestNext95ArgvSecretRound52(t *testing.T) {
	auto := next95Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, fl := range []string{"jinkosolarpanel-password", "trinasolarpanel-password", "longisolarpanel-password", "canadiansolarpanel-password", "jasolarpanel-password", "risensolarpanel-password", "tongweisolarpanel-password", "aikosolarpanel-password", "maxeonsolarpanel-password", "sunpowersolarpanel-password", "firstsolarpanel-password", "hanwhasolarpanel-password", "qcellssolarpanel-password", "recsolarpanel-password", "seraphimsolarpanel-password", "dasolarpanel-password", "yinglisolarpanel-password", "meyerburgersolarpanel-password"} {
		argv := []string{"httpx", "--" + fl, "SECRETVAL", "-u", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want reject", argv)
		}
	}
	for _, h := range []string{"X-Jinkosolarpanel-Password", "X-Trinasolarpanel-Password", "X-Longisolarpanel-Password", "X-Canadiansolarpanel-Password", "X-Jasolarpanel-Password", "X-Risensolarpanel-Password", "X-Tongweisolarpanel-Password", "X-Aikosolarpanel-Password"} {
		argv := []string{"curl", "-H", h + ": SECRETVAL", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want reject", argv)
		}
	}
	for _, qq := range []string{"jinkosolarpanel_password", "trinasolarpanel_password", "longisolarpanel_password", "canadiansolarpanel_password", "jasolarpanel_password", "risensolarpanel_password", "tongweisolarpanel_password", "aikosolarpanel_password", "maxeonsolarpanel_password", "sunpowersolarpanel_password", "firstsolarpanel_password", "hanwhasolarpanel_password"} {
		for _, argv := range [][]string{{"curl", "https://lab.example.test/x?" + qq + "=SECRETVAL"}, {"curl", "--json", `{"` + qq + `":"SECRETVAL"}`, "https://lab.example.test/"}} {
			if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
				t.Errorf("argv=%q clean, want reject", argv)
			}
		}
	}
	for _, argv := range [][]string{
		{"httpx", "--jinkosolarpanel-password", "env:JINKOSOLARPANEL_PASSWORD", "-u", "https://lab.example.test/"},
		{"httpx", "--meyerburgersolarpanel-password", "staged/secret.txt", "-u", "https://lab.example.test/"},
		{"curl", "-H", "X-Custom: lab", "https://lab.example.test/"},
		{"curl", "https://lab.example.test/x?id=1"},
		{"curl", "--data", "id=1", "https://lab.example.test/"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
}
func TestNext95ArgvBudgetRound(t *testing.T) {
	auto := next95Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, tc := range [][2]string{
		{"--gasps-per-second", "999999"},
		{"--sighs-per-second", "999999"},
		{"--groans-per-second", "999999"},
		{"--gasps-per-minute", "999999"},
		{"--sighs-per-minute", "999999"},
		{"--groans-per-minute", "999999"},
		{"--gasps-per-hour", "99999999"},
		{"--sighs-per-hour", "99999999"},
		{"--groans-per-hour", "99999999"},
		{"--gasps-per-day", "99999999"},
		{"--sighs-per-day", "99999999"},
		{"--groans-per-day", "99999999"},
		{"--max-brooches", "999999"},
		{"--brooch-limit", "999999"},
		{"--max-earrings", "999999"},
		{"--earring-limit", "999999"},
		{"--max-bracelets", "999999"},
		{"--bracelet-limit", "999999"},
		{"--max-necklaces", "999999"},
		{"--necklace-limit", "999999"},
		{"--archive-depth", "999"},
		{"--max-archive-depth", "999"},
		{"--kubeaudit-timeout", "999999"},
		{"--kubedog-timeout", "999999"},
		{"--kubeclarity-timeout", "999999"},
		{"--kubeseal-timeout", "999999"},
	} {
		argv := []string{"httpx", "-u", "https://lab.example.test/", tc[0], tc[1]}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want reject", argv)
		}
	}
	for _, argv := range [][]string{
		{"httpx", "-u", "https://lab.example.test/", "--gasps-per-second", "5"},
		{"httpx", "-u", "https://lab.example.test/", "--gasps-per-minute", "300"},
		{"httpx", "-u", "https://lab.example.test/", "--gasps-per-hour", "18000"},
		{"httpx", "-u", "https://lab.example.test/", "--gasps-per-day", "432000"},
		{"feldsparchain", "-u", "https://lab.example.test/", "--max-brooches", "100"},
		{"feldsparchain", "-u", "https://lab.example.test/", "--archive-depth", "3"},
		{"httpx", "-u", "https://lab.example.test/", "--kubeaudit-timeout", "10"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
	rw := rewriteRateAndParallelism("httpx", []string{"httpx", "--gasps-per-second999999", "--gasps-per-minute999999", "--gasps-per-hour", "99999999", "--gasps-per-day", "99999999", "--max-brooches", "999999", "--archive-depth999", "--kubeaudit-timeout999999"}, b)
	if strings.Join(rw, " ") != "httpx --gasps-per-second5 --gasps-per-minute300 --gasps-per-hour 18000 --gasps-per-day 432000 --max-brooches 1000 --archive-depth10 --kubeaudit-timeout260" {
		t.Errorf("rewrite budget=%q", rw)
	}
}
func TestNext95ParserSecretDataLoss(t *testing.T) {
	sec := next95Auto()
	sec.Parser = "parseJSONLines"
	sec.Evidence.SecretHandling = "hash-only"
	sec.Evidence.Record = "hash-only"
	for _, title := range []string{"jinkosolarpanelPassword=MARKERVAL", "trinasolarpanelPassword=MARKERVAL", "longisolarpanelPassword=MARKERVAL", "canadiansolarpanelPassword=MARKERVAL", "jasolarpanelPassword=MARKERVAL", "risensolarpanelPassword=MARKERVAL", "tongweisolarpanelPassword=MARKERVAL", "aikosolarpanelPassword=MARKERVAL", "maxeonsolarpanelPassword=MARKERVAL", "sunpowersolarpanelPassword=MARKERVAL", "firstsolarpanelPassword=MARKERVAL", "hanwhasolarpanelPassword=MARKERVAL", "qcellssolarpanelPassword=MARKERVAL", "recsolarpanelPassword=MARKERVAL", "seraphimsolarpanelPassword=MARKERVAL", "dasolarpanelPassword=MARKERVAL", "yinglisolarpanelPassword=MARKERVAL", "meyerburgersolarpanelPassword=MARKERVAL", "jinkosolarpanelPassword%3DMARKERVAL", "\"jinkosolarpanelPassword\":\"MARKERVAL\"", "qz8__abcdefghijklmnopqrstuvwxyz0123456789abcd", "EAACEdEose0cBLabcdefghijklmnopqrstuvwxyz0123456789", "xoxe"+"-11-abcdefghijklmnopqrstuvwxyz0123456789abcd", "IGQVLabcdefghijklmnopqrstuvwxyz0123456789", "akae10-abcdefghijklmnopqrstuvwxyz0123456789-abcdefghijklmnopqrstuvwxyz", "configcat-sdk-14/abcdefghijklmnopqrstuvwxyz/abcdefghijklmnopqrstuvwxyz", "mercury_delta_abcdefghijklmnopqrstuvwxyz0123456789"} {
		raw := `{"url":"https://a.example.test/x","title":` + fmt.Sprintf("%q", title) + `}`
		r := ParseFlowOutput("x", sec, raw)
		if len(r.Records) != 1 || strings.Contains(fmt.Sprint(r.Records), "MARKERVAL") || strings.Contains(fmt.Sprint(r.Records), title) {
			t.Errorf("secret title=%q recs=%+v, want stripped", title, r.Records)
		}
	}
	jf := next95Auto()
	jf.Parser = "parseJSONLines"
	for raw, want := range map[string]int{
		`{"pantries":[{"url":"https://a.example.test/x"}]}`: 1, `{"larders":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"sculleries":[{"url":"https://a.example.test/x"}]}`: 1, `{"playrooms":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"nurseries":[{"url":"https://a.example.test/x"}]}`: 1, `{"foyers":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"beacon_url":"https://a.example.test/x"}`: 1, `{"semaphore_url":"https://a.example.test/x"}`: 1, `{"flagpole_url":"https://a.example.test/x"}`: 1,
		`{"harbor_hostname":"a.example.test"}`: 1, `{"marina_hostname":"a.example.test"}`: 1, `{"pier_hostname":"a.example.test"}`: 1,
		`{"url":"https://a.example.test/x"}`: 1,
	} {
		if r := ParseFlowOutput("x", jf, raw); len(r.Records) != want {
			t.Errorf("json raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
	urlf := next95Auto()
	urlf.Parser = "parseURLLines"
	for _, s := range []string{"feldsparchain", "micachain", "gypsumchain", "calcitechain", "dolomitechain", "hematitechain", "magnetitechain", "pyritechain", "fluoritechain", "https"} {
		raw := s + "://a.example.test/x"
		if r := ParseFlowOutput("x", urlf, raw); len(r.Records) != 1 || r.Records[0].Value != raw {
			t.Errorf("url raw=%q recs=%v, want 1 full-value", raw, r.Records)
		}
	}
	port := next95Auto()
	port.Parser = "parsePortLines"
	for raw, want := range map[string]int{
		"a.example.test scarred 443,80": 2, "a.example.test tattooed 443,80": 2, "a.example.test pierced 443,80": 2,
		"a.example.test painted 443,80": 2, "a.example.test polished 443,80": 2, "a.example.test varnished 443,80": 2,
		"a.example.test scarred: 443,80": 2, "a.example.test scarred ports 443,80": 2, "a.example.test tattooed ports 443,80": 2,
		"a.example.test:99999": 0, "a.example.test:443": 1,
	} {
		if r := ParseFlowOutput("naabu", port, raw); len(r.Records) != want {
			t.Errorf("port raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
}
func TestNext95CatalogRound58(t *testing.T) {
	apt := `{"name":"x","category":"misc","binary":"x","method":"apt","package":"x"}`
	for _, qq := range []string{"jinkosolarpanel_password", "trinasolarpanel_password", "longisolarpanel_password", "canadiansolarpanel_password", "jasolarpanel_password", "risensolarpanel_password", "tongweisolarpanel_password", "aikosolarpanel_password", "maxeonsolarpanel_password", "sunpowersolarpanel_password", "firstsolarpanel_password", "hanwhasolarpanel_password"} {
		tc := `{"version":1,"sources":["https://example.test/x?` + qq + `=SECRETVAL"],"tools":[` + apt + `]}`
		if _, err := parseCatalog([]byte(tc)); err == nil {
			t.Errorf("source secret key %q load ho gaya, want reject", qq)
		}
	}
	for _, v := range []string{"beta-meridian", "alpha-meridian", "stable-meridian", "dev-meridian", "canary-meridian", "nightly-meridian", "preview-meridian", "release-meridian", "preview-horizon", "release-horizon", "fast-horizon", "slow-horizon", "insider-horizon", "insider-meridian"} {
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
func TestNext95RegistryMeridianHorizonParity(t *testing.T) {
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
	for _, floor := range []string{"beta-meridian", "alpha-meridian", "stable-meridian", "dev-meridian", "canary-meridian", "nightly-meridian", "preview-meridian", "release-meridian", "preview-horizon", "release-horizon", "fast-horizon", "slow-horizon", "insider-horizon", "insider-meridian", "BETA-MERIDIAN", "Fast-Horizon"} {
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
