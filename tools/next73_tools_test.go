package tools

// NEXT73 tools correctness (28 Dec 2026, VM lab only):
// generic-only 24 move 0 sach (128/152 specific waisa
// hi, title-guess/census-gaming 0, external ran
// 28/152 fake se nahi). Fix classes jo specific
// count nahi badhate, har class pehle probe-FAIL
// sabit (kul 192 probe error line, census PASS):
//  1. Argv secret round-30 (procore/bluebeam/
//     fieldwire/buildertrend/jobnimbus/acculynx/housecallpro/
//     servicetitan/jobber/workiz/simpro/
//     tradify/commusoft/kickserv/gorilladesk/
//     pestpac/briostack/fieldroutes-password)
//     + header x-procore/x-bluebeam/x-fieldwire/
//     x-buildertrend/x-jobnimbus/x-acculynx/x-housecallpro/
//     x-servicetitan-password + URL-query/quoted-body
//     procore/bluebeam/fieldwire/buildertrend/
//     jobnimbus/acculynx/housecallpro/servicetitan/
//     jobber/workiz/simpro/tradify_password.
//  2. Argv budget naye unit families: values/
//     elements/segments-per-second/minute/hour/day,
//     max-alerts/alert-limit/max-incidents/
//     incident-limit/max-tickets/ticket-limit/
//     max-cases/case-limit, thread-depth/
//     max-thread-depth, flink/kafka/
//     nifi/airflow-timeout, glued samet.
//  3. Parser secret round-31 camelCase (procore/
//     bluebeam/fieldwire/buildertrend/jobnimbus/
//     acculynx/housecallpro/servicetitan/jobber/workiz/
//     simpro/tradify/commusoft/kickserv/
//     gorilladesk/pestpac/briostack/fieldroutesPassword,
//     encoded/quoted parity) + provider gitlab-glptt/slack-xoxd/
//     linear-lin_wh/turnstile-0x4AAAAAA/
//     sentry-dsn/rocketchat-hook/gitlab-glagent roop + replies/mentions/
//     followers/following/subscribers/bookmarks wrapper +
//     youtube/twitch/discord_url + internal/node/
//     pod_host key + near/terra/mina/radix/
//     kusama/thorchain/oasis/harmony/moonbeam URL + port
//     verified/confirmed/observed/found/
//     present/identified label + verified-colon/
//     verified-ports/confirmed-ports do-label.
//     (Provider roop sab fresh chune, probe
//     FAIL se sabit hoga.)
//  4. Catalog round-36: source secret query key
//     procore/bluebeam/fieldwire/buildertrend/
//     jobnimbus/acculynx/housecallpro/servicetitan/
//     jobber/workiz/simpro/tradify_password
//     + float beta/alpha/stable/dev/canary/nightly/
//     preview/release-cell + preview/release/
//     fast/slow/insider-slot + insider-cell.
//     Ga/final/recommended float policy named baki.
//  5. Registry runtime parity agla roop:
//     version_floor float cell/slot roop
//     (shared map, case samet) validator reject +
//     select named blocked. Bina-digit token
//     policy aur duplicate-signal select pin
//     named baki.
import (
	"fmt"
	"regexp"
	"sort"
	"strings"
	"testing"
)

func TestNext73CensusSach(t *testing.T) {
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
func next73Auto() ToolFlow {
	return ToolFlow{ID: "x.f1", Title: "t", Phase: "hunt", Gate: "auto", Consumer: "evidence", Parser: "parseURLLines"}
}
func TestNext73ArgvSecretRound30(t *testing.T) {
	auto := next73Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, fl := range []string{"procore-password", "bluebeam-password", "fieldwire-password", "buildertrend-password", "jobnimbus-password", "acculynx-password", "housecallpro-password", "servicetitan-password", "jobber-password", "workiz-password", "simpro-password", "tradify-password", "commusoft-password", "kickserv-password", "gorilladesk-password", "pestpac-password", "briostack-password", "fieldroutes-password"} {
		argv := []string{"httpx", "--" + fl, "SECRETVAL", "-u", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, h := range []string{"X-Procore-Password", "X-Bluebeam-Password", "X-Fieldwire-Password", "X-Buildertrend-Password", "X-Jobnimbus-Password", "X-Acculynx-Password", "X-Housecallpro-Password", "X-Servicetitan-Password"} {
		argv := []string{"curl", "-H", h + ": SECRETVAL", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, qq := range []string{"procore_password", "bluebeam_password", "fieldwire_password", "buildertrend_password", "jobnimbus_password", "acculynx_password", "housecallpro_password", "servicetitan_password", "jobber_password", "workiz_password", "simpro_password", "tradify_password"} {
		for _, argv := range [][]string{{"curl", "https://lab.example.test/x?" + qq + "=SECRETVAL"}, {"curl", "--json", `{"` + qq + `":"SECRETVAL"}`, "https://lab.example.test/"}} {
			if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
				t.Errorf("argv=%q clean, want refuse", argv)
			}
		}
	}
	for _, argv := range [][]string{
		{"httpx", "--procore-password", "env:PROCORE_PASSWORD", "-u", "https://lab.example.test/"},
		{"httpx", "--fieldroutes-password", "staged/secret.txt", "-u", "https://lab.example.test/"},
		{"curl", "-H", "X-Custom: lab", "https://lab.example.test/"},
		{"curl", "https://lab.example.test/x?id=1"},
		{"curl", "--data", "id=1", "https://lab.example.test/"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
}
func TestNext73ArgvBudgetRound(t *testing.T) {
	auto := next73Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, tc := range [][2]string{
		{"--values-per-second", "999999"}, {"--elements-per-second", "999999"}, {"--segments-per-second", "999999"},
		{"--values-per-minute", "999999"}, {"--elements-per-minute", "999999"}, {"--segments-per-minute", "999999"},
		{"--values-per-hour", "99999999"}, {"--elements-per-hour", "99999999"}, {"--segments-per-hour", "99999999"},
		{"--values-per-day", "99999999"}, {"--elements-per-day", "99999999"}, {"--segments-per-day", "99999999"},
		{"--max-alerts", "999999"}, {"--alert-limit", "999999"}, {"--max-incidents", "999999"}, {"--incident-limit", "999999"},
		{"--max-tickets", "999999"}, {"--ticket-limit", "999999"}, {"--max-cases", "999999"}, {"--case-limit", "999999"},
		{"--thread-depth", "999"}, {"--max-thread-depth", "999"},
		{"--flink-timeout", "999999"}, {"--kafka-timeout", "999999"}, {"--nifi-timeout", "999999"}, {"--airflow-timeout", "999999"},
	} {
		argv := []string{"httpx", "-u", "https://lab.example.test/", tc[0], tc[1]}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, argv := range [][]string{
		{"httpx", "-u", "https://lab.example.test/", "--values-per-second", "5"},
		{"httpx", "-u", "https://lab.example.test/", "--values-per-minute", "300"},
		{"httpx", "-u", "https://lab.example.test/", "--values-per-hour", "18000"},
		{"httpx", "-u", "https://lab.example.test/", "--values-per-day", "432000"},
		{"katana", "-u", "https://lab.example.test/", "--max-alerts", "100"},
		{"katana", "-u", "https://lab.example.test/", "--thread-depth", "3"},
		{"httpx", "-u", "https://lab.example.test/", "--flink-timeout", "10"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
	rw := rewriteRateAndParallelism("httpx", []string{"httpx", "--values-per-second999999", "--values-per-minute999999", "--values-per-hour", "99999999", "--values-per-day", "99999999", "--max-alerts", "999999", "--thread-depth999", "--flink-timeout999999"}, b)
	if strings.Join(rw, " ") != "httpx --values-per-second5 --values-per-minute300 --values-per-hour 18000 --values-per-day 432000 --max-alerts 1000 --thread-depth10 --flink-timeout260" {
		t.Errorf("rewrite budget=%q", rw)
	}
}
func TestNext73ParserSecretDataLoss(t *testing.T) {
	sec := next73Auto()
	sec.Parser = "parseJSONLines"
	sec.Evidence.SecretHandling = "hash-only"
	sec.Evidence.Record = "hash-only"
	for _, title := range []string{"procorePassword=MARKERVAL", "bluebeamPassword=MARKERVAL", "fieldwirePassword=MARKERVAL", "buildertrendPassword=MARKERVAL", "jobnimbusPassword=MARKERVAL", "acculynxPassword=MARKERVAL", "housecallproPassword=MARKERVAL", "servicetitanPassword=MARKERVAL", "jobberPassword=MARKERVAL", "workizPassword=MARKERVAL", "simproPassword=MARKERVAL", "tradifyPassword=MARKERVAL", "commusoftPassword=MARKERVAL", "kickservPassword=MARKERVAL", "gorilladeskPassword=MARKERVAL", "pestpacPassword=MARKERVAL", "briostackPassword=MARKERVAL", "fieldroutesPassword=MARKERVAL", "procorePassword%3DMARKERVAL", `"procorePassword":"MARKERVAL"`,
		"glptt-abcdefghijklmnopqrstuvwxyz012345", "xoxd-123456789012-123456789012-abcdefghijklmnopqrstuvwxyz0123456789",
		"lin_wh_abcdefghijklmnopqrstuvwxyz012345", "0x4AAAAAAabcdefghijklmnopqrstuvwxyz0123456789",
		"0123456789abcdef0123456789abcdef@o123456.ingest.sentry.io/1234567",
		"lab.rocket.chat/hooks/abcdefghijklmnopqrstuvwx/abcdefghijklmnopqrstuvwxyz0123456789ABCDEFGHIJ", "glagent-abcdefghijklmnopqrstuvwxyz012345"} {
		raw := `{"url":"https://a.example.test/x","title":` + fmt.Sprintf("%q", title) + `}`
		r := ParseFlowOutput("x", sec, raw)
		if len(r.Records) != 1 || strings.Contains(fmt.Sprint(r.Records), "MARKERVAL") || strings.Contains(fmt.Sprint(r.Records), title) {
			t.Errorf("secret title=%q recs=%+v, want stripped", title, r.Records)
		}
	}
	jf := next73Auto()
	jf.Parser = "parseJSONLines"
	for raw, want := range map[string]int{
		`{"replies":[{"url":"https://a.example.test/x"}]}`: 1, `{"mentions":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"followers":[{"url":"https://a.example.test/x"}]}`: 1, `{"following":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"subscribers":[{"url":"https://a.example.test/x"}]}`: 1, `{"bookmarks":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"youtube_url":"https://a.example.test/x"}`: 1, `{"twitch_url":"https://a.example.test/x"}`: 1, `{"discord_url":"https://a.example.test/x"}`: 1,
		`{"internal_host":"a.example.test"}`: 1, `{"node_host":"a.example.test"}`: 1, `{"pod_host":"a.example.test"}`: 1,
		`{"url":"https://a.example.test/x"}`: 1,
	} {
		if r := ParseFlowOutput("x", jf, raw); len(r.Records) != want {
			t.Errorf("json raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
	urlf := next73Auto()
	urlf.Parser = "parseURLLines"
	for _, s := range []string{"near", "terra", "mina", "radix", "kusama", "thorchain", "oasis", "harmony", "moonbeam", "https"} {
		raw := s + "://a.example.test/x"
		if r := ParseFlowOutput("x", urlf, raw); len(r.Records) != 1 || r.Records[0].Value != raw {
			t.Errorf("url raw=%q recs=%v, want 1 full-value", raw, r.Records)
		}
	}
	port := next73Auto()
	port.Parser = "parsePortLines"
	for raw, want := range map[string]int{
		"a.example.test verified 443,80": 2, "a.example.test confirmed 443,80": 2, "a.example.test observed 443,80": 2,
		"a.example.test found 443,80": 2, "a.example.test present 443,80": 2, "a.example.test identified 443,80": 2,
		"a.example.test verified: 443,80": 2, "a.example.test verified ports 443,80": 2, "a.example.test confirmed ports 443,80": 2,
		"a.example.test:99999": 0, "a.example.test:443": 1,
	} {
		if r := ParseFlowOutput("naabu", port, raw); len(r.Records) != want {
			t.Errorf("port raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
}
func TestNext73CatalogRound36(t *testing.T) {
	apt := `{"name":"x","category":"misc","binary":"x","method":"apt","package":"x"}`
	for _, qq := range []string{"procore_password", "bluebeam_password", "fieldwire_password", "buildertrend_password", "jobnimbus_password", "acculynx_password", "housecallpro_password", "servicetitan_password", "jobber_password", "workiz_password", "simpro_password", "tradify_password"} {
		tc := `{"version":1,"sources":["https://example.test/x?` + qq + `=SECRETVAL"],"tools":[` + apt + `]}`
		if _, err := parseCatalog([]byte(tc)); err == nil {
			t.Errorf("source secret key %q load ho gaya, want reject", qq)
		}
	}
	for _, v := range []string{"beta-cell", "alpha-cell", "stable-cell", "dev-cell", "canary-cell", "nightly-cell", "preview-cell", "release-cell", "preview-slot", "release-slot", "fast-slot", "slow-slot", "insider-slot", "insider-cell"} {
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
func TestNext73RegistryRuntimeParity(t *testing.T) {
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
	for _, floor := range []string{"beta-cell", "alpha-cell", "stable-cell", "dev-cell", "canary-cell", "nightly-cell", "preview-cell", "release-cell", "preview-slot", "release-slot", "fast-slot", "slow-slot", "insider-slot", "insider-cell", "BETA-CELL", "Fast-Slot"} {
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
