package tools

// NEXT71 tools correctness (28 Dec 2026, VM lab only):
// generic-only 24 move 0 sach (128/152 specific waisa
// hi, title-guess/census-gaming 0, external ran
// 28/152 fake se nahi). Fix classes jo specific
// count nahi badhate, har class pehle probe-FAIL
// sabit (kul 192 probe error line, census PASS):
//  1. Argv secret round-28 (docebo/talentlms/
//     teachable/thinkific/kajabi/learnworlds/absorb/
//     litmos/cornerstone/degreed/edcast/
//     learnupon/ispring/articulate/captivate/
//     moodle/canvas/blackboard-password)
//     + header x-docebo/x-talentlms/x-teachable/
//     x-thinkific/x-kajabi/x-learnworlds/x-absorb/
//     x-litmos-password + URL-query/quoted-body
//     docebo/talentlms/teachable/thinkific/
//     kajabi/learnworlds/absorb/litmos/
//     cornerstone/degreed/edcast/learnupon_password.
//  2. Argv budget naye unit families: columns/
//     schemas/databases-per-second/minute/hour/day,
//     max-schemas/file-limit/max-schemas/
//     schema-limit/max-databases/database-limit/
//     max-collections/collection-limit, join-depth/
//     max-join-depth, pinot/starrocks/
//     doris/greenplum-timeout, glued samet.
//  3. Parser secret round-29 camelCase (docebo/
//     talentlms/teachable/thinkific/kajabi/
//     learnworlds/absorb/litmos/cornerstone/degreed/
//     edcast/learnupon/ispring/articulate/
//     captivate/moodle/canvas/blackboardPassword,
//     encoded/quoted parity) + provider pipedream-endpoint/webhook-site/
//     airtable-hook/n8n-webhook/pabbly-hook/
//     integromat-hook/infisical-st URL roop + servers/guilds/
//     roles/permissions/policies/rules wrapper +
//     twitter/rss/feed_url + local/virtual/
//     physical_host key + aptos/tron/tezos/stellar/
//     ripple/dogecoin/litecoin/zcash/filecoin URL + port
//     listening/exposed/services/svc/tcp/udp
//     label + listening-colon/ports-listening/
//     open-tcp label.
//     (Zoho zapikey + retool workflowApiKey probe
//     me pehle se generic-redacted the, aur
//     ports-listening/open-tcp pehle se sach
//     the -- pabbly/integromat + listening-/
//     exposed-ports swap kiye.)
//  4. Catalog round-34: source secret query key
//     docebo/talentlms/teachable/thinkific/
//     kajabi/learnworlds/absorb/litmos/
//     cornerstone/degreed/edcast/learnupon_password
//     + float beta/alpha/stable/dev/canary/nightly/
//     preview/release-volume + preview/release/
//     fast/slow/insider-tenant + insider-volume.
//     Ga/final/recommended float policy named baki.
//  5. Registry runtime parity agla roop:
//     version_floor float cluster/node roop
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

func TestNext71CensusSach(t *testing.T) {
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
func next71Auto() ToolFlow {
	return ToolFlow{ID: "x.f1", Title: "t", Phase: "hunt", Gate: "auto", Consumer: "evidence", Parser: "parseURLLines"}
}
func TestNext71ArgvSecretRound28(t *testing.T) {
	auto := next71Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, fl := range []string{"docebo-password", "talentlms-password", "teachable-password", "thinkific-password", "kajabi-password", "learnworlds-password", "absorb-password", "litmos-password", "cornerstone-password", "degreed-password", "edcast-password", "learnupon-password", "ispring-password", "articulate-password", "captivate-password", "moodle-password", "canvas-password", "blackboard-password"} {
		argv := []string{"httpx", "--" + fl, "SECRETVAL", "-u", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, h := range []string{"X-Docebo-Password", "X-Talentlms-Password", "X-Teachable-Password", "X-Thinkific-Password", "X-Kajabi-Password", "X-Learnworlds-Password", "X-Absorb-Password", "X-Litmos-Password"} {
		argv := []string{"curl", "-H", h + ": SECRETVAL", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, qq := range []string{"docebo_password", "talentlms_password", "teachable_password", "thinkific_password", "kajabi_password", "learnworlds_password", "absorb_password", "litmos_password", "cornerstone_password", "degreed_password", "edcast_password", "learnupon_password"} {
		for _, argv := range [][]string{{"curl", "https://lab.example.test/x?" + qq + "=SECRETVAL"}, {"curl", "--json", `{"` + qq + `":"SECRETVAL"}`, "https://lab.example.test/"}} {
			if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
				t.Errorf("argv=%q clean, want refuse", argv)
			}
		}
	}
	for _, argv := range [][]string{
		{"httpx", "--docebo-password", "env:DOCEBO_PASSWORD", "-u", "https://lab.example.test/"},
		{"httpx", "--blackboard-password", "staged/secret.txt", "-u", "https://lab.example.test/"},
		{"curl", "-H", "X-Custom: lab", "https://lab.example.test/"},
		{"curl", "https://lab.example.test/x?id=1"},
		{"curl", "--data", "id=1", "https://lab.example.test/"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
}
func TestNext71ArgvBudgetRound(t *testing.T) {
	auto := next71Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, tc := range [][2]string{
		{"--columns-per-second", "999999"}, {"--schemas-per-second", "999999"}, {"--databases-per-second", "999999"},
		{"--columns-per-minute", "999999"}, {"--schemas-per-minute", "999999"}, {"--databases-per-minute", "999999"},
		{"--columns-per-hour", "99999999"}, {"--schemas-per-hour", "99999999"}, {"--databases-per-hour", "99999999"},
		{"--columns-per-day", "99999999"}, {"--schemas-per-day", "99999999"}, {"--databases-per-day", "99999999"},
		{"--max-files", "999999"}, {"--file-limit", "999999"}, {"--max-schemas", "999999"}, {"--schema-limit", "999999"},
		{"--max-databases", "999999"}, {"--database-limit", "999999"}, {"--max-collections", "999999"}, {"--collection-limit", "999999"},
		{"--join-depth", "999"}, {"--max-join-depth", "999"},
		{"--pinot-timeout", "999999"}, {"--starrocks-timeout", "999999"}, {"--doris-timeout", "999999"}, {"--greenplum-timeout", "999999"},
	} {
		argv := []string{"httpx", "-u", "https://lab.example.test/", tc[0], tc[1]}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, argv := range [][]string{
		{"httpx", "-u", "https://lab.example.test/", "--columns-per-second", "5"},
		{"httpx", "-u", "https://lab.example.test/", "--columns-per-minute", "300"},
		{"httpx", "-u", "https://lab.example.test/", "--columns-per-hour", "18000"},
		{"httpx", "-u", "https://lab.example.test/", "--columns-per-day", "432000"},
		{"katana", "-u", "https://lab.example.test/", "--max-files", "100"},
		{"katana", "-u", "https://lab.example.test/", "--join-depth", "3"},
		{"httpx", "-u", "https://lab.example.test/", "--pinot-timeout", "10"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
	rw := rewriteRateAndParallelism("httpx", []string{"httpx", "--columns-per-second999999", "--columns-per-minute999999", "--columns-per-hour", "99999999", "--columns-per-day", "99999999", "--max-files", "999999", "--join-depth999", "--pinot-timeout999999"}, b)
	if strings.Join(rw, " ") != "httpx --columns-per-second5 --columns-per-minute300 --columns-per-hour 18000 --columns-per-day 432000 --max-files 1000 --join-depth10 --pinot-timeout260" {
		t.Errorf("rewrite budget=%q", rw)
	}
}
func TestNext71ParserSecretDataLoss(t *testing.T) {
	sec := next71Auto()
	sec.Parser = "parseJSONLines"
	sec.Evidence.SecretHandling = "hash-only"
	sec.Evidence.Record = "hash-only"
	for _, title := range []string{"doceboPassword=MARKERVAL", "talentlmsPassword=MARKERVAL", "teachablePassword=MARKERVAL", "thinkificPassword=MARKERVAL", "kajabiPassword=MARKERVAL", "learnworldsPassword=MARKERVAL", "absorbPassword=MARKERVAL", "litmosPassword=MARKERVAL", "cornerstonePassword=MARKERVAL", "degreedPassword=MARKERVAL", "edcastPassword=MARKERVAL", "learnuponPassword=MARKERVAL", "ispringPassword=MARKERVAL", "articulatePassword=MARKERVAL", "captivatePassword=MARKERVAL", "moodlePassword=MARKERVAL", "canvasPassword=MARKERVAL", "blackboardPassword=MARKERVAL", "doceboPassword%3DMARKERVAL", `"doceboPassword":"MARKERVAL"`,
		"eo1234567890abcd.m.pipedream.net", "webhook.site/123e4567-e89b-12d3-a456-426614174000",
		"hooks.airtable.com/workflows/v1/genericWebhook/appABCDEFGHIJKLMN/wflABCDEFGHIJKLMN", "lab.app.n8n.cloud/webhook/123e4567-e89b-12d3-a456-426614174000",
		"connect.pabbly.com/workflow/sendwebhookdata/abcdefghijklmnopqrstuvwxyz012345",
		"hook.integromat.com/abcdefghijklmnopqrstuvwxyz012345", "st.123e4567-e89b-12d3-a456-426614174000.abcdefghijklmnopqrstuvwxyz"} {
		raw := `{"url":"https://a.example.test/x","title":` + fmt.Sprintf("%q", title) + `}`
		r := ParseFlowOutput("x", sec, raw)
		if len(r.Records) != 1 || strings.Contains(fmt.Sprint(r.Records), "MARKERVAL") || strings.Contains(fmt.Sprint(r.Records), title) {
			t.Errorf("secret title=%q recs=%+v, want stripped", title, r.Records)
		}
	}
	jf := next71Auto()
	jf.Parser = "parseJSONLines"
	for raw, want := range map[string]int{
		`{"servers":[{"url":"https://a.example.test/x"}]}`: 1, `{"guilds":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"roles":[{"url":"https://a.example.test/x"}]}`: 1, `{"permissions":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"policies":[{"url":"https://a.example.test/x"}]}`: 1, `{"rules":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"twitter_url":"https://a.example.test/x"}`: 1, `{"rss_url":"https://a.example.test/x"}`: 1, `{"feed_url":"https://a.example.test/x"}`: 1,
		`{"local_host":"a.example.test"}`: 1, `{"virtual_host":"a.example.test"}`: 1, `{"physical_host":"a.example.test"}`: 1,
		`{"url":"https://a.example.test/x"}`: 1,
	} {
		if r := ParseFlowOutput("x", jf, raw); len(r.Records) != want {
			t.Errorf("json raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
	urlf := next71Auto()
	urlf.Parser = "parseURLLines"
	for _, s := range []string{"aptos", "tron", "tezos", "stellar", "ripple", "dogecoin", "litecoin", "zcash", "filecoin", "https"} {
		raw := s + "://a.example.test/x"
		if r := ParseFlowOutput("x", urlf, raw); len(r.Records) != 1 || r.Records[0].Value != raw {
			t.Errorf("url raw=%q recs=%v, want 1 full-value", raw, r.Records)
		}
	}
	port := next71Auto()
	port.Parser = "parsePortLines"
	for raw, want := range map[string]int{
		"a.example.test listening 443,80": 2, "a.example.test exposed 443,80": 2, "a.example.test services 443,80": 2,
		"a.example.test svc 443,80": 2, "a.example.test tcp 443,80": 2, "a.example.test udp 443,80": 2,
		"a.example.test listening: 443,80": 2, "a.example.test listening ports 443,80": 2, "a.example.test exposed ports 443,80": 2,
		"a.example.test:99999": 0, "a.example.test:443": 1,
	} {
		if r := ParseFlowOutput("naabu", port, raw); len(r.Records) != want {
			t.Errorf("port raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
}
func TestNext71CatalogRound34(t *testing.T) {
	apt := `{"name":"x","category":"misc","binary":"x","method":"apt","package":"x"}`
	for _, qq := range []string{"docebo_password", "talentlms_password", "teachable_password", "thinkific_password", "kajabi_password", "learnworlds_password", "absorb_password", "litmos_password", "cornerstone_password", "degreed_password", "edcast_password", "learnupon_password"} {
		tc := `{"version":1,"sources":["https://example.test/x?` + qq + `=SECRETVAL"],"tools":[` + apt + `]}`
		if _, err := parseCatalog([]byte(tc)); err == nil {
			t.Errorf("source secret key %q load ho gaya, want reject", qq)
		}
	}
	for _, v := range []string{"beta-volume", "alpha-volume", "stable-volume", "dev-volume", "canary-volume", "nightly-volume", "preview-volume", "release-volume", "preview-tenant", "release-tenant", "fast-tenant", "slow-tenant", "insider-tenant", "insider-volume"} {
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
func TestNext71RegistryRuntimeParity(t *testing.T) {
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
	for _, floor := range []string{"beta-volume", "alpha-volume", "stable-volume", "dev-volume", "canary-volume", "nightly-volume", "preview-volume", "release-volume", "preview-tenant", "release-tenant", "fast-tenant", "slow-tenant", "insider-tenant", "insider-volume", "BETA-VOLUME", "Fast-Tenant"} {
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
