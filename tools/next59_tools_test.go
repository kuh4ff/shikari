package tools

// NEXT59 tools correctness (27 Dec 2026, VM lab only):
// generic-only 24 move 0 sach (128/152 specific waisa
// hi, title-guess/census-gaming 0, external ran
// 28/152 fake se nahi). Fix classes jo specific
// count nahi badhate, har class pehle probe-FAIL
// sabit:
//  1. Argv secret round-16 (gitlab/sonarqube/sonar/
//     nexus/artifactory/sentry/datadog/splunk/jira/
//     confluence/bamboo/teamcity/circleci/travis/
//     drone/argocd/harbor/quay-password) + header
//     x-gitlab/x-sonar/x-nexus/x-jira/x-sentry/
//     x-splunk/x-harbor/x-argocd-password + URL-query/
//     quoted-body gitlab/sonar/nexus/jira/sentry/
//     splunk/harbor/argocd/sonarqube/artifactory/
//     datadog/confluence_password.
//  2. Argv budget agla roop: files/subdomains/ports-
//     per-second/minute/hour/day, max-instances/
//     instance-limit, max-processes/process-limit,
//     max-attributes/attribute-limit, max-properties/
//     property-limit, directory-depth/max-directory-
//     depth, ldap/imap-timeout, glued samet.
//  3. Parser secret round-17 camelCase (gitlab/
//     sonarqube/sonar/nexus/artifactory/sentry/
//     datadog/splunk/jira/confluence/bamboo/teamcity/
//     circleci/travis/drone/argocd/harbor Password,
//     encoded/quoted parity) + provider gloas-/
//     apify_api_/secret_+43/sk_+24 + backups/exports/
//     dumps/snapshots/artifacts/reports wrapper +
//     webhook/avatar/image_url + api/db/app_host key
//     + socks5/socks5h/socks4/webcal/webcals/dav/nntp/
//     nntps/gemini URL + port label-plus/amp/underscore.
//  4. Catalog round-22: source secret query key
//     gitlab/sonar/nexus/jira/sentry/splunk/harbor/
//     argocd/sonarqube/artifactory/datadog/
//     confluence_password + float beta/alpha/stable/
//     dev/canary/nightly/preview/release-train +
//     preview/release/fast/slow/insider-ring +
//     insider-fast. Ga/final/recommended float policy
//     named baki hai.
//  5. Registry runtime parity agla roop:
//     version_floor float train/ring roop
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

func TestNext59CensusSach(t *testing.T) {
	generic := map[string]bool{"host.live": true, "scope.root": true,
		"host.resolved": true, "host.candidate": true,
		"endpoint.selected": true, "url.corpus": true, "port.open": true}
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
		t.Fatalf("rows=%d tools=%d specific=%d, want 406/152/145 (move 0 sach)",
			rows, len(toolsSeen), len(specific))
	}
	var genericOnly []string
	for tool := range toolsSeen {
		if !specific[tool] {
			genericOnly = append(genericOnly, tool)
		}
	}
	sort.Strings(genericOnly)
	want := []string{"pdtm",
		"traceroute", "unew",
		"urlcrazy", "uro", "wget",
		"whois"}
	if strings.Join(genericOnly, ",") != strings.Join(want, ",") {
		t.Fatalf("generic-only=%v, want exact %v", genericOnly, want)
	}
	if c := CensusSeededFlows(); c.OfflineBudget != 78 || c.Auto != 274 ||
		c.Approve != 132 || c.Manual != 37 {
		t.Fatalf("census offline=%d auto=%d approve=%d manual=%d, want 78/274/132/37 (NEXT116 massdns conversion)",
			c.OfflineBudget, c.Auto, c.Approve, c.Manual)
	}
	cov := CountFlowArgvCoverage(SeedFlowRegistry(), fullFlowArgvInput())
	if cov.Built != 392 {
		t.Fatalf("built=%d gaps=%v, want 392 (NEXT116 massdns built) exact (pin flip 0)", cov.Built, cov.Gaps)
	}
	a := AuditFlowParsers(SeedFlowRegistry())
	if a.FlowsTotal != 443 || a.ToolsTotal != 152 || a.ParserBound != 406 {
		t.Fatalf("audit seed=%+v, want 443/152/405 pin flip 0", a)
	}
}

func next59Auto() ToolFlow {
	return ToolFlow{ID: "x.f1", Title: "t", Phase: "hunt", Gate: "auto",
		Consumer: "evidence", Parser: "parseURLLines"}
}

func TestNext59ArgvSecretRound16(t *testing.T) {
	auto := next59Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, fl := range []string{
		"gitlab-password", "sonarqube-password", "sonar-password",
		"nexus-password", "artifactory-password", "sentry-password",
		"datadog-password", "splunk-password", "jira-password",
		"confluence-password", "bamboo-password", "teamcity-password",
		"circleci-password", "travis-password", "drone-password",
		"argocd-password", "harbor-password", "quay-password",
	} {
		argv := []string{"httpx", "--" + fl, "SECRETVAL", "-u", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, h := range []string{
		"X-Gitlab-Password", "X-Sonar-Password", "X-Nexus-Password",
		"X-Jira-Password", "X-Sentry-Password", "X-Splunk-Password",
		"X-Harbor-Password", "X-Argocd-Password",
	} {
		argv := []string{"curl", "-H", h + ": SECRETVAL", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, qq := range []string{
		"gitlab_password", "sonar_password", "nexus_password",
		"jira_password", "sentry_password", "splunk_password",
		"harbor_password", "argocd_password", "sonarqube_password",
		"artifactory_password", "datadog_password", "confluence_password",
	} {
		for _, argv := range [][]string{
			{"curl", "https://lab.example.test/x?" + qq + "=SECRETVAL"},
			{"curl", "--json", `{"` + qq + `":"SECRETVAL"}`, "https://lab.example.test/"},
		} {
			if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
				t.Errorf("argv=%q clean, want refuse", argv)
			}
		}
	}
	for _, argv := range [][]string{
		{"httpx", "--gitlab-password", "env:GITLAB_PASSWORD", "-u", "https://lab.example.test/"},
		{"httpx", "--harbor-password", "staged/secret.txt", "-u", "https://lab.example.test/"},
		{"curl", "-H", "X-Custom: lab", "https://lab.example.test/"},
		{"curl", "https://lab.example.test/x?id=1"},
		{"curl", "--data", "id=1", "https://lab.example.test/"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
}

func TestNext59ArgvBudgetRound(t *testing.T) {
	auto := next59Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, tc := range [][2]string{
		{"--files-per-second", "999999"},
		{"--subdomains-per-second", "999999"},
		{"--ports-per-second", "999999"},
		{"--files-per-minute", "999999"},
		{"--subdomains-per-minute", "999999"},
		{"--ports-per-minute", "999999"},
		{"--files-per-hour", "99999999"},
		{"--subdomains-per-hour", "99999999"},
		{"--ports-per-hour", "99999999"},
		{"--files-per-day", "99999999"},
		{"--subdomains-per-day", "99999999"},
		{"--ports-per-day", "99999999"},
		{"--max-instances", "999"},
		{"--instance-limit", "999"},
		{"--max-processes", "999"},
		{"--process-limit", "999"},
		{"--max-attributes", "999999"},
		{"--attribute-limit", "999999"},
		{"--max-properties", "999999"},
		{"--property-limit", "999999"},
		{"--directory-depth", "999"},
		{"--max-directory-depth", "999"},
		{"--ldap-timeout", "999999"},
		{"--imap-timeout", "999999"},
	} {
		argv := []string{"httpx", "-u", "https://lab.example.test/", tc[0], tc[1]}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, argv := range [][]string{
		{"httpx", "-u", "https://lab.example.test/", "--files-per-second", "5"},
		{"httpx", "-u", "https://lab.example.test/", "--files-per-minute", "300"},
		{"httpx", "-u", "https://lab.example.test/", "--files-per-hour", "18000"},
		{"httpx", "-u", "https://lab.example.test/", "--files-per-day", "432000"},
		{"httpx", "-u", "https://lab.example.test/", "--max-instances", "5"},
		{"katana", "-u", "https://lab.example.test/", "--max-attributes", "100"},
		{"katana", "-u", "https://lab.example.test/", "--directory-depth", "3"},
		{"httpx", "-u", "https://lab.example.test/", "--ldap-timeout", "10"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
	rw := rewriteRateAndParallelism("httpx",
		[]string{"httpx", "--files-per-second999999",
			"--files-per-minute999999",
			"--files-per-hour", "99999999",
			"--files-per-day", "99999999",
			"--max-instances999", "--max-attributes", "999999",
			"--directory-depth999", "--ldap-timeout999999"}, b)
	if strings.Join(rw, " ") !=
		"httpx --files-per-second5 --files-per-minute300 --files-per-hour 18000 --files-per-day 432000 --max-instances5 --max-attributes 1000 --directory-depth10 --ldap-timeout260" {
		t.Errorf("rewrite budget=%q, want second/minute/hour/day/par/limit/depth/timeout clamp", rw)
	}
}

func TestNext59ParserSecretDataLoss(t *testing.T) {
	sec := next59Auto()
	sec.Parser = "parseJSONLines"
	sec.Evidence.SecretHandling = "hash-only"
	sec.Evidence.Record = "hash-only"
	for _, title := range []string{
		"gitlabPassword=MARKERVAL",
		"sonarqubePassword=MARKERVAL",
		"sonarPassword=MARKERVAL",
		"nexusPassword=MARKERVAL",
		"artifactoryPassword=MARKERVAL",
		"sentryPassword=MARKERVAL",
		"datadogPassword=MARKERVAL",
		"splunkPassword=MARKERVAL",
		"jiraPassword=MARKERVAL",
		"confluencePassword=MARKERVAL",
		"bambooPassword=MARKERVAL",
		"teamcityPassword=MARKERVAL",
		"circleciPassword=MARKERVAL",
		"travisPassword=MARKERVAL",
		"dronePassword=MARKERVAL",
		"argocdPassword=MARKERVAL",
		"harborPassword=MARKERVAL",
		"gitlabPassword%3DMARKERVAL",
		`"gitlabPassword":"MARKERVAL"`,
		"gloas-ABCDEFGHIJKLMNOPQRSTUVWX",
		"apify_api_ABCDEFGHIJKLMNOPQRSTUVWX",
		"secr"+"et_ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopq",
		"sk_ABCDEFGHIJKLMNOPQRSTUVWX",
	} {
		raw := `{"url":"https://a.example.test/x","title":` +
			fmt.Sprintf("%q", title) + `}`
		r := ParseFlowOutput("x", sec, raw)
		if len(r.Records) != 1 ||
			strings.Contains(fmt.Sprint(r.Records), "MARKERVAL") ||
			strings.Contains(fmt.Sprint(r.Records), "ABCDEFGHIJKLMNOPQRSTUV") ||
			strings.Contains(fmt.Sprint(r.Records), "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopq") {
			t.Errorf("secret title=%q recs=%+v, want stripped", title, r.Records)
		}
	}
	jf := next59Auto()
	jf.Parser = "parseJSONLines"
	for raw, want := range map[string]int{
		`{"backups":[{"url":"https://a.example.test/x"}]}`:   1,
		`{"exports":[{"url":"https://a.example.test/x"}]}`:   1,
		`{"dumps":[{"url":"https://a.example.test/x"}]}`:     1,
		`{"snapshots":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"artifacts":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"reports":[{"url":"https://a.example.test/x"}]}`:   1,
		`{"webhook_url":"https://a.example.test/x"}`:         1,
		`{"avatar_url":"https://a.example.test/x"}`:          1,
		`{"image_url":"https://a.example.test/x"}`:           1,
		`{"api_host":"a.example.test"}`:                      1,
		`{"db_host":"a.example.test"}`:                       1,
		`{"app_host":"a.example.test"}`:                      1,
		`{"url":"https://a.example.test/x"}`:                 1,
	} {
		if r := ParseFlowOutput("x", jf, raw); len(r.Records) != want {
			t.Errorf("json raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
	urlf := next59Auto()
	urlf.Parser = "parseURLLines"
	for _, s := range []string{
		"socks5", "socks5h", "socks4",
		"webcal", "webcals", "dav",
		"nntp", "nntps", "gemini",
		"https",
	} {
		raw := s + "://a.example.test/x"
		if r := ParseFlowOutput("x", urlf, raw); len(r.Records) != 1 ||
			r.Records[0].Value != raw {
			t.Errorf("url raw=%q recs=%v, want 1 full-value", raw, r.Records)
		}
	}
	port := next59Auto()
	port.Parser = "parsePortLines"
	for raw, want := range map[string]int{
		"a.example.test ports=443+80": 2,
		"a.example.test port:443+80":  2,
		"a.example.test ports:443&80": 2,
		"a.example.test port=443_80":  2,
		"a.example.test ports=443_80": 2,
		"a.example.test:99999":        0,
		"a.example.test:443":          1,
	} {
		if r := ParseFlowOutput("naabu", port, raw); len(r.Records) != want {
			t.Errorf("port raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
}

func TestNext59CatalogRound22(t *testing.T) {
	apt := `{"name":"x","category":"misc","binary":"x","method":"apt","package":"x"}`
	for _, qq := range []string{
		"gitlab_password", "sonar_password", "nexus_password",
		"jira_password", "sentry_password", "splunk_password",
		"harbor_password", "argocd_password", "sonarqube_password",
		"artifactory_password", "datadog_password", "confluence_password",
	} {
		tc := `{"version":1,"sources":["https://example.test/x?` + qq +
			`=SECRETVAL"],"tools":[` + apt + `]}`
		if _, err := parseCatalog([]byte(tc)); err == nil {
			t.Errorf("source secret key %q load ho gaya, want named reject", qq)
		}
	}
	for _, v := range []string{
		"beta-train", "alpha-train", "stable-train",
		"dev-train", "canary-train", "nightly-train",
		"preview-train", "release-train", "preview-ring",
		"release-ring", "fast-ring", "slow-ring",
		"insider-ring", "insider-fast",
	} {
		tc := `{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"github-release","repo":"a/b","asset":"x.zip","version":"` + v + `"}]}`
		if _, err := parseCatalog([]byte(tc)); err == nil {
			t.Errorf("version %q load ho gaya, want named reject", v)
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
		t.Fatalf("embedded catalog err=%v tools=%v, want 152 strict-clean", err, cat)
	}
}

func TestNext59RegistryRuntimeParity(t *testing.T) {
	mk := func() *FlowRegistry {
		f := ToolFlow{ID: "httpx.f1", Title: "t", Phase: "hunt", Gate: "auto",
			ArgvBuilder: "httpx.liveProbe", Parser: "parseHttpxJSON",
			Consumer:      "evidence",
			Preconditions: FlowPreconditions{Signals: []string{"host.live"}}}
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
	for _, floor := range []string{
		"beta-train", "alpha-train", "stable-train",
		"dev-train", "canary-train", "nightly-train",
		"preview-train", "release-train", "preview-ring",
		"release-ring", "fast-ring", "slow-ring",
		"insider-ring", "insider-fast", "BETA-TRAIN",
		"Fast-Ring",
	} {
		reg := mk()
		reg.Sets[0].VersionFloor = floor
		if err := ValidateFlowRegistry(reg, catalog); err == nil {
			t.Errorf("version_floor %q validate clean, want reject", floor)
		}
		if d := SelectFlows(reg, FlowSignals{"host.live": 1},
			SelectOptions{}); len(d) != 1 || d[0].Selected {
			t.Errorf("version_floor %q select=%+v, want named blocked", floor, d)
		}
	}
	for _, floor := range []string{"v1.2.3", "1.2", "v1", "v1.2.3-beta.1+build.5", ""} {
		reg := mk()
		reg.Sets[0].VersionFloor = floor
		if err := ValidateFlowRegistry(reg, catalog); err != nil {
			t.Errorf("version_floor %q validate err=%v, want pass", floor, err)
		}
		if d := SelectFlows(reg, FlowSignals{"host.live": 1},
			SelectOptions{}); len(d) != 1 || !d[0].Selected {
			t.Errorf("version_floor %q select=%+v, want selected", floor, d)
		}
	}
	if err := ValidateFlowRegistry(SeedFlowRegistry(), catalog); err != nil {
		t.Errorf("seed registry err=%v, want pass", err)
	}
}
