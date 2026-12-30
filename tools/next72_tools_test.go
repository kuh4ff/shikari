package tools

// NEXT72 tools correctness (28 Dec 2026, VM lab only):
// generic-only 24 move 0 sach (128/152 specific waisa
// hi, title-guess/census-gaming 0, external ran
// 28/152 fake se nahi). Fix classes jo specific
// count nahi badhate, har class pehle probe-FAIL
// sabit (kul 192 probe error line, census PASS):
//  1. Argv secret round-29 (clio/mycase/
//     practicepanther/smokeball/cosmolex/filevine/litify/
//     rocketmatter/centerbase/actionstep/casetext/
//     westlaw/lexisnexis/everlaw/relativity/
//     logikcull/concord/ironclad-password)
//     + header x-clio/x-mycase/x-practicepanther/
//     x-smokeball/x-cosmolex/x-filevine/x-litify/
//     x-rocketmatter-password + URL-query/quoted-body
//     clio/mycase/practicepanther/smokeball/
//     cosmolex/filevine/litify/rocketmatter/
//     centerbase/actionstep/casetext/westlaw_password.
//  2. Argv budget naye unit families: fields/
//     attributes/properties-per-second/minute/hour/day,
//     max-offsets/offset-limit/max-tuples/
//     tuple-limit/max-samples/sample-limit/
//     max-metrics/metric-limit, comment-depth/
//     max-comment-depth, spark/hive/
//     impala/kudu-timeout, glued samet.
//  3. Parser secret round-30 camelCase (clio/
//     mycase/practicepanther/smokeball/cosmolex/
//     filevine/litify/rocketmatter/centerbase/actionstep/
//     casetext/westlaw/lexisnexis/everlaw/
//     relativity/logikcull/concord/ironcladPassword,
//     encoded/quoted parity) + provider netlify-build-hook/vercel-deploy/
//     teams-webhookb2/dockerhub-trigger/
//     victorops-alert/xoxc-token/recaptcha-6L roop + categories/tags/
//     ratings/votes/likes/shares wrapper +
//     github/gitlab/linkedin_url + public/private/
//     external_host key + hedera/sei/injective/celestia/
//     osmosis/juno/stargaze/kava/evmos URL + port
//     active/bound/reachable/available/
//     responding/detected label + active-colon/
//     active-ports/bound-ports do-label.
//     (GoogleChat key/token probe me pehle se
//     generic-redacted tha -- recaptcha-6L swap
//     kiya.)
//  4. Catalog round-35: source secret query key
//     clio/mycase/practicepanther/smokeball/
//     cosmolex/filevine/litify/rocketmatter/
//     centerbase/actionstep/casetext/westlaw_password
//     + float beta/alpha/stable/dev/canary/nightly/
//     preview/release-region + preview/release/
//     fast/slow/insider-zone + insider-region.
//     Ga/final/recommended float policy named baki.
//  5. Registry runtime parity agla roop:
//     version_floor float region/zone roop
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

func TestNext72CensusSach(t *testing.T) {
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
func next72Auto() ToolFlow {
	return ToolFlow{ID: "x.f1", Title: "t", Phase: "hunt", Gate: "auto", Consumer: "evidence", Parser: "parseURLLines"}
}
func TestNext72ArgvSecretRound29(t *testing.T) {
	auto := next72Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, fl := range []string{"clio-password", "mycase-password", "practicepanther-password", "smokeball-password", "cosmolex-password", "filevine-password", "litify-password", "rocketmatter-password", "centerbase-password", "actionstep-password", "casetext-password", "westlaw-password", "lexisnexis-password", "everlaw-password", "relativity-password", "logikcull-password", "concord-password", "ironclad-password"} {
		argv := []string{"httpx", "--" + fl, "SECRETVAL", "-u", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, h := range []string{"X-Clio-Password", "X-Mycase-Password", "X-Practicepanther-Password", "X-Smokeball-Password", "X-Cosmolex-Password", "X-Filevine-Password", "X-Litify-Password", "X-Rocketmatter-Password"} {
		argv := []string{"curl", "-H", h + ": SECRETVAL", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, qq := range []string{"clio_password", "mycase_password", "practicepanther_password", "smokeball_password", "cosmolex_password", "filevine_password", "litify_password", "rocketmatter_password", "centerbase_password", "actionstep_password", "casetext_password", "westlaw_password"} {
		for _, argv := range [][]string{{"curl", "https://lab.example.test/x?" + qq + "=SECRETVAL"}, {"curl", "--json", `{"` + qq + `":"SECRETVAL"}`, "https://lab.example.test/"}} {
			if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
				t.Errorf("argv=%q clean, want refuse", argv)
			}
		}
	}
	for _, argv := range [][]string{
		{"httpx", "--clio-password", "env:CLIO_PASSWORD", "-u", "https://lab.example.test/"},
		{"httpx", "--ironclad-password", "staged/secret.txt", "-u", "https://lab.example.test/"},
		{"curl", "-H", "X-Custom: lab", "https://lab.example.test/"},
		{"curl", "https://lab.example.test/x?id=1"},
		{"curl", "--data", "id=1", "https://lab.example.test/"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
}
func TestNext72ArgvBudgetRound(t *testing.T) {
	auto := next72Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, tc := range [][2]string{
		{"--fields-per-second", "999999"}, {"--attributes-per-second", "999999"}, {"--properties-per-second", "999999"},
		{"--fields-per-minute", "999999"}, {"--attributes-per-minute", "999999"}, {"--properties-per-minute", "999999"},
		{"--fields-per-hour", "99999999"}, {"--attributes-per-hour", "99999999"}, {"--properties-per-hour", "99999999"},
		{"--fields-per-day", "99999999"}, {"--attributes-per-day", "99999999"}, {"--properties-per-day", "99999999"},
		{"--max-offsets", "999999"}, {"--offset-limit", "999999"}, {"--max-tuples", "999999"}, {"--tuple-limit", "999999"},
		{"--max-samples", "999999"}, {"--sample-limit", "999999"}, {"--max-metrics", "999999"}, {"--metric-limit", "999999"},
		{"--comment-depth", "999"}, {"--max-comment-depth", "999"},
		{"--spark-timeout", "999999"}, {"--hive-timeout", "999999"}, {"--impala-timeout", "999999"}, {"--kudu-timeout", "999999"},
	} {
		argv := []string{"httpx", "-u", "https://lab.example.test/", tc[0], tc[1]}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, argv := range [][]string{
		{"httpx", "-u", "https://lab.example.test/", "--fields-per-second", "5"},
		{"httpx", "-u", "https://lab.example.test/", "--fields-per-minute", "300"},
		{"httpx", "-u", "https://lab.example.test/", "--fields-per-hour", "18000"},
		{"httpx", "-u", "https://lab.example.test/", "--fields-per-day", "432000"},
		{"katana", "-u", "https://lab.example.test/", "--max-offsets", "100"},
		{"katana", "-u", "https://lab.example.test/", "--comment-depth", "3"},
		{"httpx", "-u", "https://lab.example.test/", "--spark-timeout", "10"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
	rw := rewriteRateAndParallelism("httpx", []string{"httpx", "--fields-per-second999999", "--fields-per-minute999999", "--fields-per-hour", "99999999", "--fields-per-day", "99999999", "--max-offsets", "999999", "--comment-depth999", "--spark-timeout999999"}, b)
	if strings.Join(rw, " ") != "httpx --fields-per-second5 --fields-per-minute300 --fields-per-hour 18000 --fields-per-day 432000 --max-offsets 1000 --comment-depth10 --spark-timeout260" {
		t.Errorf("rewrite budget=%q", rw)
	}
}
func TestNext72ParserSecretDataLoss(t *testing.T) {
	sec := next72Auto()
	sec.Parser = "parseJSONLines"
	sec.Evidence.SecretHandling = "hash-only"
	sec.Evidence.Record = "hash-only"
	for _, title := range []string{"clioPassword=MARKERVAL", "mycasePassword=MARKERVAL", "practicepantherPassword=MARKERVAL", "smokeballPassword=MARKERVAL", "cosmolexPassword=MARKERVAL", "filevinePassword=MARKERVAL", "litifyPassword=MARKERVAL", "rocketmatterPassword=MARKERVAL", "centerbasePassword=MARKERVAL", "actionstepPassword=MARKERVAL", "casetextPassword=MARKERVAL", "westlawPassword=MARKERVAL", "lexisnexisPassword=MARKERVAL", "everlawPassword=MARKERVAL", "relativityPassword=MARKERVAL", "logikcullPassword=MARKERVAL", "concordPassword=MARKERVAL", "ironcladPassword=MARKERVAL", "clioPassword%3DMARKERVAL", `"clioPassword":"MARKERVAL"`,
		"api.netlify.com/build_hooks/0123456789abcdef01234567", "api.vercel.com/v1/integrations/deploy/prj_abcdefghijklmnopqrstuvwxyz/abcdefghijklmnopqrstuvwxyz012345",
		"lab.webhook.office.com/webhookb2/123e4567-e89b-12d3-a456-426614174000@123e4567-e89b-12d3-a456-426614174000/IncomingWebhook/0123456789abcdef0123456789abcdef/123e4567-e89b-12d3-a456-426614174000", "registry.hub.docker.com/u/labuser/labrepo/trigger/123e4567-e89b-12d3-a456-426614174000/",
		"api.victorops.com/integrations/generic/20131114/alert/123e4567-e89b-12d3-a456-426614174000",
		"xoxc-123456789012-123456789012-abcdefghijklmnopqrstuvwxyz0123456789", "6Labcdefghijklmnopqrstuvwxyz0123456789AB"} {
		raw := `{"url":"https://a.example.test/x","title":` + fmt.Sprintf("%q", title) + `}`
		r := ParseFlowOutput("x", sec, raw)
		if len(r.Records) != 1 || strings.Contains(fmt.Sprint(r.Records), "MARKERVAL") || strings.Contains(fmt.Sprint(r.Records), title) {
			t.Errorf("secret title=%q recs=%+v, want stripped", title, r.Records)
		}
	}
	jf := next72Auto()
	jf.Parser = "parseJSONLines"
	for raw, want := range map[string]int{
		`{"categories":[{"url":"https://a.example.test/x"}]}`: 1, `{"tags":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"ratings":[{"url":"https://a.example.test/x"}]}`: 1, `{"votes":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"likes":[{"url":"https://a.example.test/x"}]}`: 1, `{"shares":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"github_url":"https://a.example.test/x"}`: 1, `{"gitlab_url":"https://a.example.test/x"}`: 1, `{"linkedin_url":"https://a.example.test/x"}`: 1,
		`{"public_host":"a.example.test"}`: 1, `{"private_host":"a.example.test"}`: 1, `{"external_host":"a.example.test"}`: 1,
		`{"url":"https://a.example.test/x"}`: 1,
	} {
		if r := ParseFlowOutput("x", jf, raw); len(r.Records) != want {
			t.Errorf("json raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
	urlf := next72Auto()
	urlf.Parser = "parseURLLines"
	for _, s := range []string{"hedera", "sei", "injective", "celestia", "osmosis", "juno", "stargaze", "kava", "evmos", "https"} {
		raw := s + "://a.example.test/x"
		if r := ParseFlowOutput("x", urlf, raw); len(r.Records) != 1 || r.Records[0].Value != raw {
			t.Errorf("url raw=%q recs=%v, want 1 full-value", raw, r.Records)
		}
	}
	port := next72Auto()
	port.Parser = "parsePortLines"
	for raw, want := range map[string]int{
		"a.example.test active 443,80": 2, "a.example.test bound 443,80": 2, "a.example.test reachable 443,80": 2,
		"a.example.test available 443,80": 2, "a.example.test responding 443,80": 2, "a.example.test detected 443,80": 2,
		"a.example.test active: 443,80": 2, "a.example.test active ports 443,80": 2, "a.example.test bound ports 443,80": 2,
		"a.example.test:99999": 0, "a.example.test:443": 1,
	} {
		if r := ParseFlowOutput("naabu", port, raw); len(r.Records) != want {
			t.Errorf("port raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
}
func TestNext72CatalogRound35(t *testing.T) {
	apt := `{"name":"x","category":"misc","binary":"x","method":"apt","package":"x"}`
	for _, qq := range []string{"clio_password", "mycase_password", "practicepanther_password", "smokeball_password", "cosmolex_password", "filevine_password", "litify_password", "rocketmatter_password", "centerbase_password", "actionstep_password", "casetext_password", "westlaw_password"} {
		tc := `{"version":1,"sources":["https://example.test/x?` + qq + `=SECRETVAL"],"tools":[` + apt + `]}`
		if _, err := parseCatalog([]byte(tc)); err == nil {
			t.Errorf("source secret key %q load ho gaya, want reject", qq)
		}
	}
	for _, v := range []string{"beta-region", "alpha-region", "stable-region", "dev-region", "canary-region", "nightly-region", "preview-region", "release-region", "preview-zone", "release-zone", "fast-zone", "slow-zone", "insider-zone", "insider-region"} {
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
func TestNext72RegistryRuntimeParity(t *testing.T) {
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
	for _, floor := range []string{"beta-region", "alpha-region", "stable-region", "dev-region", "canary-region", "nightly-region", "preview-region", "release-region", "preview-zone", "release-zone", "fast-zone", "slow-zone", "insider-zone", "insider-region", "BETA-REGION", "Fast-Zone"} {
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
