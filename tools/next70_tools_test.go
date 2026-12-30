package tools

// NEXT70 tools correctness (28 Dec 2026, VM lab only):
// generic-only 24 move 0 sach (128/152 specific waisa
// hi, title-guess/census-gaming 0, external ran
// 28/152 fake se nahi). Fix classes jo specific
// count nahi badhate, har class pehle probe-FAIL
// sabit (kul 192 probe error line, census PASS):
//  1. Argv secret round-27 (ashby/smartrecruiters/
//     jazzhr/breezyhr/recruitee/fifteenfive/jobvite/
//     avature/phenom/eightfold/hirevue/
//     codility/hackerrank/karat/mettl/
//     testgorilla/harver/pymetrics-password)
//     + header x-ashby/x-smartrecruiters/x-jazzhr/
//     x-breezyhr/x-recruitee/x-fifteenfive/x-jobvite/
//     x-avature-password + URL-query/quoted-body
//     ashby/smartrecruiters/jazzhr/breezyhr/
//     recruitee/fifteenfive/jobvite/avature/
//     phenom/eightfold/hirevue/codility_password.
//  2. Argv budget naye unit families: buckets/
//     tables/indexes-per-second/minute/hour/day,
//     max-tables/table-limit/max-indexes/
//     index-limit/max-tenants/tenant-limit/
//     max-accounts/account-limit, query-depth/
//     max-query-depth, cockroachdb/spanner/
//     athena/scylladb-timeout, glued samet.
//  3. Parser secret round-28 camelCase (ashby/
//     smartrecruiters/jazzhr/breezyhr/recruitee/
//     fifteenfive/jobvite/avature/phenom/eightfold/
//     hirevue/codility/hackerrank/karat/
//     mettl/testgorilla/harver/pymetricsPassword,
//     encoded/quoted parity) + provider cal_live_/GenieKey +
//     make-hook/slack-trigger/pagerduty/
//     mattermost-hook/rocketchat-hook URL roop + sections/lectures/
//     tutorials/worksheets/flashcards/curricula wrapper +
//     print/share/embed_url + destination/backend/
//     cluster_host key + solana/polygon/arbitrum/optimism/
//     avalanche/cardano/polkadot/cosmos/algorand URL + port
//     label-bracket/paren/brace/angle +
//     label-eq/colon-bracket + open-label/bracket-space.
//     (Sentry-DSN + logic-azure sig probe me pehle
//     se redacted the -- make/slack swap kiya;
//     port label-space-colon/dash/trailing-open
//     pehle se sach the, swap kiye.)
//  4. Catalog round-33: source secret query key
//     ashby/smartrecruiters/jazzhr/breezyhr/
//     recruitee/fifteenfive/jobvite/avature/
//     phenom/eightfold/hirevue/codility_password
//     + float beta/alpha/stable/dev/canary/nightly/
//     preview/release-cluster + preview/release/
//     fast/slow/insider-node + insider-cluster.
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

func TestNext70CensusSach(t *testing.T) {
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
func next70Auto() ToolFlow {
	return ToolFlow{ID: "x.f1", Title: "t", Phase: "hunt", Gate: "auto", Consumer: "evidence", Parser: "parseURLLines"}
}
func TestNext70ArgvSecretRound27(t *testing.T) {
	auto := next70Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, fl := range []string{"ashby-password", "smartrecruiters-password", "jazzhr-password", "breezyhr-password", "recruitee-password", "fifteenfive-password", "jobvite-password", "avature-password", "phenom-password", "eightfold-password", "hirevue-password", "codility-password", "hackerrank-password", "karat-password", "mettl-password", "testgorilla-password", "harver-password", "pymetrics-password"} {
		argv := []string{"httpx", "--" + fl, "SECRETVAL", "-u", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, h := range []string{"X-Ashby-Password", "X-Smartrecruiters-Password", "X-Jazzhr-Password", "X-Breezyhr-Password", "X-Recruitee-Password", "X-Fifteenfive-Password", "X-Jobvite-Password", "X-Avature-Password"} {
		argv := []string{"curl", "-H", h + ": SECRETVAL", "https://lab.example.test/"}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, qq := range []string{"ashby_password", "smartrecruiters_password", "jazzhr_password", "breezyhr_password", "recruitee_password", "fifteenfive_password", "jobvite_password", "avature_password", "phenom_password", "eightfold_password", "hirevue_password", "codility_password"} {
		for _, argv := range [][]string{{"curl", "https://lab.example.test/x?" + qq + "=SECRETVAL"}, {"curl", "--json", `{"` + qq + `":"SECRETVAL"}`, "https://lab.example.test/"}} {
			if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
				t.Errorf("argv=%q clean, want refuse", argv)
			}
		}
	}
	for _, argv := range [][]string{
		{"httpx", "--ashby-password", "env:ASHBY_PASSWORD", "-u", "https://lab.example.test/"},
		{"httpx", "--pymetrics-password", "staged/secret.txt", "-u", "https://lab.example.test/"},
		{"curl", "-H", "X-Custom: lab", "https://lab.example.test/"},
		{"curl", "https://lab.example.test/x?id=1"},
		{"curl", "--data", "id=1", "https://lab.example.test/"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
}
func TestNext70ArgvBudgetRound(t *testing.T) {
	auto := next70Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, tc := range [][2]string{
		{"--buckets-per-second", "999999"}, {"--tables-per-second", "999999"}, {"--indexes-per-second", "999999"},
		{"--buckets-per-minute", "999999"}, {"--tables-per-minute", "999999"}, {"--indexes-per-minute", "999999"},
		{"--buckets-per-hour", "99999999"}, {"--tables-per-hour", "99999999"}, {"--indexes-per-hour", "99999999"},
		{"--buckets-per-day", "99999999"}, {"--tables-per-day", "99999999"}, {"--indexes-per-day", "99999999"},
		{"--max-tables", "999999"}, {"--table-limit", "999999"}, {"--max-indexes", "999999"}, {"--index-limit", "999999"},
		{"--max-tenants", "999999"}, {"--tenant-limit", "999999"}, {"--max-accounts", "999999"}, {"--account-limit", "999999"},
		{"--query-depth", "999"}, {"--max-query-depth", "999"},
		{"--cockroachdb-timeout", "999999"}, {"--spanner-timeout", "999999"}, {"--athena-timeout", "999999"}, {"--scylladb-timeout", "999999"},
	} {
		argv := []string{"httpx", "-u", "https://lab.example.test/", tc[0], tc[1]}
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, argv := range [][]string{
		{"httpx", "-u", "https://lab.example.test/", "--buckets-per-second", "5"},
		{"httpx", "-u", "https://lab.example.test/", "--buckets-per-minute", "300"},
		{"httpx", "-u", "https://lab.example.test/", "--buckets-per-hour", "18000"},
		{"httpx", "-u", "https://lab.example.test/", "--buckets-per-day", "432000"},
		{"katana", "-u", "https://lab.example.test/", "--max-tables", "100"},
		{"katana", "-u", "https://lab.example.test/", "--query-depth", "3"},
		{"httpx", "-u", "https://lab.example.test/", "--cockroachdb-timeout", "10"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
	rw := rewriteRateAndParallelism("httpx", []string{"httpx", "--buckets-per-second999999", "--buckets-per-minute999999", "--buckets-per-hour", "99999999", "--buckets-per-day", "99999999", "--max-tables", "999999", "--query-depth999", "--cockroachdb-timeout999999"}, b)
	if strings.Join(rw, " ") != "httpx --buckets-per-second5 --buckets-per-minute300 --buckets-per-hour 18000 --buckets-per-day 432000 --max-tables 1000 --query-depth10 --cockroachdb-timeout260" {
		t.Errorf("rewrite budget=%q", rw)
	}
}
func TestNext70ParserSecretDataLoss(t *testing.T) {
	sec := next70Auto()
	sec.Parser = "parseJSONLines"
	sec.Evidence.SecretHandling = "hash-only"
	sec.Evidence.Record = "hash-only"
	for _, title := range []string{"ashbyPassword=MARKERVAL", "smartrecruitersPassword=MARKERVAL", "jazzhrPassword=MARKERVAL", "breezyhrPassword=MARKERVAL", "recruiteePassword=MARKERVAL", "fifteenfivePassword=MARKERVAL", "jobvitePassword=MARKERVAL", "avaturePassword=MARKERVAL", "phenomPassword=MARKERVAL", "eightfoldPassword=MARKERVAL", "hirevuePassword=MARKERVAL", "codilityPassword=MARKERVAL", "hackerrankPassword=MARKERVAL", "karatPassword=MARKERVAL", "mettlPassword=MARKERVAL", "testgorillaPassword=MARKERVAL", "harverPassword=MARKERVAL", "pymetricsPassword=MARKERVAL", "ashbyPassword%3DMARKERVAL", `"ashbyPassword":"MARKERVAL"`,
		"cal_live_abcdefghijklmnopqrstuvwxyz012345", "GenieKey 123e4567-e89b-12d3-a456-426614174000",
		"hook.eu1.make.com/abcdefghijklmnopqrstuvwxyz012345", "events.pagerduty.com/integration/0123456789abcdef0123456789abcdef/enqueue",
		"hooks.slack.com/triggers/T0123456789/123456789012/abcdefghijklmnopqrstuvwxyz",
		"chat.example.test/hooks/abcdefghijklmnopqrstuvwxyz", "chat.example.test/hooks/abcdefghijklmnopq/abcdefghijklmnopqrstuvwxyz012345"} {
		raw := `{"url":"https://a.example.test/x","title":` + fmt.Sprintf("%q", title) + `}`
		r := ParseFlowOutput("x", sec, raw)
		if len(r.Records) != 1 || strings.Contains(fmt.Sprint(r.Records), "MARKERVAL") || strings.Contains(fmt.Sprint(r.Records), title) {
			t.Errorf("secret title=%q recs=%+v, want stripped", title, r.Records)
		}
	}
	jf := next70Auto()
	jf.Parser = "parseJSONLines"
	for raw, want := range map[string]int{
		`{"sections":[{"url":"https://a.example.test/x"}]}`: 1, `{"lectures":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"tutorials":[{"url":"https://a.example.test/x"}]}`: 1, `{"worksheets":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"flashcards":[{"url":"https://a.example.test/x"}]}`: 1, `{"curricula":[{"url":"https://a.example.test/x"}]}`: 1,
		`{"print_url":"https://a.example.test/x"}`: 1, `{"share_url":"https://a.example.test/x"}`: 1, `{"embed_url":"https://a.example.test/x"}`: 1,
		`{"destination_host":"a.example.test"}`: 1, `{"backend_host":"a.example.test"}`: 1, `{"cluster_host":"a.example.test"}`: 1,
		`{"url":"https://a.example.test/x"}`: 1,
	} {
		if r := ParseFlowOutput("x", jf, raw); len(r.Records) != want {
			t.Errorf("json raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
	urlf := next70Auto()
	urlf.Parser = "parseURLLines"
	for _, s := range []string{"solana", "polygon", "arbitrum", "optimism", "avalanche", "cardano", "polkadot", "cosmos", "algorand", "https"} {
		raw := s + "://a.example.test/x"
		if r := ParseFlowOutput("x", urlf, raw); len(r.Records) != 1 || r.Records[0].Value != raw {
			t.Errorf("url raw=%q recs=%v, want 1 full-value", raw, r.Records)
		}
	}
	port := next70Auto()
	port.Parser = "parsePortLines"
	for raw, want := range map[string]int{
		"a.example.test ports [443,80]": 2, "a.example.test ports (443,80)": 2, "a.example.test ports {443,80}": 2,
		"a.example.test ports <443,80>": 2, "a.example.test port [443,80]": 2, "a.example.test ports= [443,80]": 2,
		"a.example.test port: [443,80]": 2, "a.example.test open 443,80": 2, "a.example.test ports [443 80]": 2,
		"a.example.test:99999": 0, "a.example.test:443": 1,
	} {
		if r := ParseFlowOutput("naabu", port, raw); len(r.Records) != want {
			t.Errorf("port raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
}
func TestNext70CatalogRound33(t *testing.T) {
	apt := `{"name":"x","category":"misc","binary":"x","method":"apt","package":"x"}`
	for _, qq := range []string{"ashby_password", "smartrecruiters_password", "jazzhr_password", "breezyhr_password", "recruitee_password", "fifteenfive_password", "jobvite_password", "avature_password", "phenom_password", "eightfold_password", "hirevue_password", "codility_password"} {
		tc := `{"version":1,"sources":["https://example.test/x?` + qq + `=SECRETVAL"],"tools":[` + apt + `]}`
		if _, err := parseCatalog([]byte(tc)); err == nil {
			t.Errorf("source secret key %q load ho gaya, want reject", qq)
		}
	}
	for _, v := range []string{"beta-cluster", "alpha-cluster", "stable-cluster", "dev-cluster", "canary-cluster", "nightly-cluster", "preview-cluster", "release-cluster", "preview-node", "release-node", "fast-node", "slow-node", "insider-node", "insider-cluster"} {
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
func TestNext70RegistryRuntimeParity(t *testing.T) {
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
	for _, floor := range []string{"beta-cluster", "alpha-cluster", "stable-cluster", "dev-cluster", "canary-cluster", "nightly-cluster", "preview-cluster", "release-cluster", "preview-node", "release-node", "fast-node", "slow-node", "insider-node", "insider-cluster", "BETA-CLUSTER", "Fast-Node"} {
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
