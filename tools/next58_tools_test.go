package tools

// NEXT58 tools correctness (27 Dec 2026, VM lab only):
// generic-only 24 move 0 sach (128/152 specific waisa
// hi, title-guess/census-gaming 0, external ran
// 28/152 fake se nahi). Fix classes jo specific
// count nahi badhate, har class pehle probe-FAIL
// sabit:
//  1. Argv secret round-15 (azure/gcp/cloud/docker/
//     kubernetes/jenkins/github/bitbucket/npm/pypi/
//     ansible/terraform/grafana/elasticsearch/kafka/
//     rabbitmq/consul/airflow-password) + header
//     x-azure/x-gcp/x-docker/x-kubernetes/x-jenkins/
//     x-github/x-grafana/x-kafka-password + URL-query/
//     quoted-body azure/gcp/docker/kubernetes/jenkins/
//     github/grafana/kafka/ansible/terraform/npm/
//     pypi_password.
//  2. Argv budget agla roop: hosts/urls/pages-per-
//     second/minute/hour/day, max-replicas/replica-
//     limit, max-fields/field-limit, folder-depth/
//     max-folder-depth, ftp/smtp-timeout, glued samet.
//  3. Parser secret round-16 camelCase (azure/gcp/
//     cloud/docker/kubernetes/jenkins/github/
//     bitbucket/npm/pypi/ansible/terraform/grafana/
//     elasticsearch/kafka/rabbitmq/consul
//     Password, encoded/quoted parity) + provider
//     api_org_/sb_secret_/fm1_/twilio SK-hex +
//     screenshots/recordings/transcripts/thumbnails/
//     previews/captures wrapper + auth/account/
//     profile/settings/billing_url + service_host
//     key + git/svn/webdav/davs/caldav/carddav/
//     pulsar/stomp/snowflake URL + port ports=pipe/
//     port-colon-semicolon/underscore/ports-colon-
//     pipe/port=-semicolon.
//  4. Catalog round-21: source secret query key
//     azure/gcp/docker/kubernetes/jenkins/github/
//     grafana/kafka/ansible/terraform/npm/pypi_
//     password + float beta/alpha/stable/dev/canary/
//     nightly/preview/release-stream + beta/alpha/
//     stable/dev/canary/nightly-ring. Ga/final/
//     recommended float policy named baki hai.
//  5. Registry runtime parity agla roop:
//     version_floor float stream/ring roop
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

func TestNext58CensusSach(t *testing.T) {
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

func next58Auto() ToolFlow {
	return ToolFlow{ID: "x.f1", Title: "t", Phase: "hunt", Gate: "auto",
		Consumer: "evidence", Parser: "parseURLLines"}
}

func TestNext58ArgvSecretRound15(t *testing.T) {
	auto := next58Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, fl := range []string{
		"azure-password", "gcp-password", "cloud-password",
		"docker-password", "kubernetes-password", "jenkins-password",
		"github-password", "bitbucket-password", "npm-password",
		"pypi-password", "ansible-password", "terraform-password",
		"grafana-password", "elasticsearch-password", "kafka-password",
		"rabbitmq-password", "consul-password", "airflow-password",
	} {
		argv := []string{"httpx", "--" + fl, "SECRETVAL", "-u", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, h := range []string{
		"X-Azure-Password", "X-Gcp-Password", "X-Docker-Password",
		"X-Kubernetes-Password", "X-Jenkins-Password", "X-Github-Password",
		"X-Grafana-Password", "X-Kafka-Password",
	} {
		argv := []string{"curl", "-H", h + ": SECRETVAL", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, qq := range []string{
		"azure_password", "gcp_password", "docker_password",
		"kubernetes_password", "jenkins_password", "github_password",
		"grafana_password", "kafka_password", "ansible_password",
		"terraform_password", "npm_password", "pypi_password",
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
		{"httpx", "--azure-password", "env:AZURE_PASSWORD", "-u", "https://lab.example.test/"},
		{"httpx", "--docker-password", "staged/secret.txt", "-u", "https://lab.example.test/"},
		{"curl", "-H", "X-Custom: lab", "https://lab.example.test/"},
		{"curl", "https://lab.example.test/x?id=1"},
		{"curl", "--data", "id=1", "https://lab.example.test/"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
}

func TestNext58ArgvBudgetRound(t *testing.T) {
	auto := next58Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, tc := range [][2]string{
		{"--hosts-per-second", "999999"},
		{"--urls-per-second", "999999"},
		{"--pages-per-second", "999999"},
		{"--hosts-per-minute", "999999"},
		{"--urls-per-minute", "999999"},
		{"--pages-per-minute", "999999"},
		{"--hosts-per-hour", "99999999"},
		{"--urls-per-hour", "99999999"},
		{"--pages-per-hour", "99999999"},
		{"--hosts-per-day", "99999999"},
		{"--urls-per-day", "99999999"},
		{"--pages-per-day", "99999999"},
		{"--max-replicas", "999"},
		{"--replica-limit", "999"},
		{"--max-fields", "999999"},
		{"--field-limit", "999999"},
		{"--folder-depth", "999"},
		{"--max-folder-depth", "999"},
		{"--ftp-timeout", "999999"},
		{"--smtp-timeout", "999999"},
	} {
		argv := []string{"httpx", "-u", "https://lab.example.test/", tc[0], tc[1]}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, argv := range [][]string{
		{"httpx", "-u", "https://lab.example.test/", "--hosts-per-second", "5"},
		{"httpx", "-u", "https://lab.example.test/", "--hosts-per-minute", "300"},
		{"httpx", "-u", "https://lab.example.test/", "--hosts-per-hour", "18000"},
		{"httpx", "-u", "https://lab.example.test/", "--hosts-per-day", "432000"},
		{"httpx", "-u", "https://lab.example.test/", "--max-replicas", "5"},
		{"katana", "-u", "https://lab.example.test/", "--max-fields", "100"},
		{"katana", "-u", "https://lab.example.test/", "--folder-depth", "3"},
		{"httpx", "-u", "https://lab.example.test/", "--ftp-timeout", "10"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
	rw := rewriteRateAndParallelism("httpx",
		[]string{"httpx", "--hosts-per-second999999",
			"--hosts-per-minute999999",
			"--hosts-per-hour", "99999999",
			"--hosts-per-day", "99999999",
			"--max-replicas999", "--max-fields", "999999",
			"--folder-depth999", "--ftp-timeout999999"}, b)
	if strings.Join(rw, " ") !=
		"httpx --hosts-per-second5 --hosts-per-minute300 --hosts-per-hour 18000 --hosts-per-day 432000 --max-replicas5 --max-fields 1000 --folder-depth10 --ftp-timeout260" {
		t.Errorf("rewrite budget=%q, want second/minute/hour/day/par/limit/depth/timeout clamp", rw)
	}
}

func TestNext58ParserSecretDataLoss(t *testing.T) {
	sec := next58Auto()
	sec.Parser = "parseJSONLines"
	sec.Evidence.SecretHandling = "hash-only"
	sec.Evidence.Record = "hash-only"
	for _, title := range []string{
		"azurePassword=MARKERVAL",
		"gcpPassword=MARKERVAL",
		"cloudPassword=MARKERVAL",
		"dockerPassword=MARKERVAL",
		"kubernetesPassword=MARKERVAL",
		"jenkinsPassword=MARKERVAL",
		"githubPassword=MARKERVAL",
		"bitbucketPassword=MARKERVAL",
		"npmPassword=MARKERVAL",
		"pypiPassword=MARKERVAL",
		"ansiblePassword=MARKERVAL",
		"terraformPassword=MARKERVAL",
		"grafanaPassword=MARKERVAL",
		"elasticsearchPassword=MARKERVAL",
		"kafkaPassword=MARKERVAL",
		"rabbitmqPassword=MARKERVAL",
		"consulPassword=MARKERVAL",
		"azurePassword%3DMARKERVAL",
		`"azurePassword":"MARKERVAL"`,
		"api_org_ABCDEFGHIJKLMNOPQRSTUVWX",
		"sb_secret_ABCDEFGHIJKLMNOPQRSTUVWX",
		"fm1_ABCDEFGHIJKLMNOPQRSTUVWX",
		"SK01"+"23456789abcdef0123456789abcdef",
	} {
		raw := `{"url":"https://a.example.test/x","title":` +
			fmt.Sprintf("%q", title) + `}`
		r := ParseFlowOutput("x", sec, raw)
		if len(r.Records) != 1 ||
			strings.Contains(fmt.Sprint(r.Records), "MARKERVAL") ||
			strings.Contains(fmt.Sprint(r.Records), "ABCDEFGHIJKLMNOPQRSTUV") ||
			strings.Contains(fmt.Sprint(r.Records), "0123456789abcdef0123456789abcdef") {
			t.Errorf("secret title=%q recs=%+v, want stripped", title, r.Records)
		}
	}
	jf := next58Auto()
	jf.Parser = "parseJSONLines"
	for raw, want := range map[string]int{
		`{"screenshots":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"recordings":[{"url":"https://a.example.test/x"}]}`:  1,
		`{"transcripts":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"thumbnails":[{"url":"https://a.example.test/x"}]}`:  1,
		`{"previews":[{"url":"https://a.example.test/x"}]}`:    1,
		`{"captures":[{"url":"https://a.example.test/x"}]}`:    1,
		`{"auth_url":"https://a.example.test/x"}`:              1,
		`{"account_url":"https://a.example.test/x"}`:           1,
		`{"profile_url":"https://a.example.test/x"}`:           1,
		`{"settings_url":"https://a.example.test/x"}`:          1,
		`{"billing_url":"https://a.example.test/x"}`:           1,
		`{"service_host":"a.example.test"}`:                    1,
		`{"url":"https://a.example.test/x"}`:                   1,
	} {
		if r := ParseFlowOutput("x", jf, raw); len(r.Records) != want {
			t.Errorf("json raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
	urlf := next58Auto()
	urlf.Parser = "parseURLLines"
	for _, s := range []string{
		"git", "svn", "webdav",
		"davs", "caldav", "carddav",
		"pulsar", "stomp", "snowflake",
		"https",
	} {
		raw := s + "://a.example.test/x"
		if r := ParseFlowOutput("x", urlf, raw); len(r.Records) != 1 ||
			r.Records[0].Value != raw {
			t.Errorf("url raw=%q recs=%v, want 1 full-value", raw, r.Records)
		}
	}
	port := next58Auto()
	port.Parser = "parsePortLines"
	for raw, want := range map[string]int{
		"a.example.test ports=443|80": 2,
		"a.example.test port:443;80":  2,
		"a.example.test 443_80":       2,
		"a.example.test ports:443|80": 2,
		"a.example.test port=443;80":  2,
		"a.example.test:99999":        0,
		"a.example.test:443":          1,
	} {
		if r := ParseFlowOutput("naabu", port, raw); len(r.Records) != want {
			t.Errorf("port raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
}

func TestNext58CatalogRound21(t *testing.T) {
	apt := `{"name":"x","category":"misc","binary":"x","method":"apt","package":"x"}`
	for _, qq := range []string{
		"azure_password", "gcp_password", "docker_password",
		"kubernetes_password", "jenkins_password", "github_password",
		"grafana_password", "kafka_password", "ansible_password",
		"terraform_password", "npm_password", "pypi_password",
	} {
		tc := `{"version":1,"sources":["https://example.test/x?` + qq +
			`=SECRETVAL"],"tools":[` + apt + `]}`
		if _, err := parseCatalog([]byte(tc)); err == nil {
			t.Errorf("source secret key %q load ho gaya, want named reject", qq)
		}
	}
	for _, v := range []string{
		"beta-stream", "alpha-stream", "stable-stream",
		"dev-stream", "canary-stream", "nightly-stream",
		"preview-stream", "release-stream", "beta-ring",
		"alpha-ring", "stable-ring", "dev-ring",
		"canary-ring", "nightly-ring",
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

func TestNext58RegistryRuntimeParity(t *testing.T) {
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
		"beta-stream", "alpha-stream", "stable-stream",
		"dev-stream", "canary-stream", "nightly-stream",
		"preview-stream", "release-stream", "beta-ring",
		"alpha-ring", "stable-ring", "dev-ring",
		"canary-ring", "nightly-ring", "BETA-STREAM",
		"Beta-Ring",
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
