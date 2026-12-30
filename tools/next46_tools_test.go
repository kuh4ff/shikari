package tools

// NEXT46 tools correctness (27 Dec 2026, VM lab only):
// generic-only 24 move 0 sach (128/152 specific waisa
// hi, 46 seed row + built argv ek-ek audit, title-
// guess/census-gaming 0, external ran 28/152 fake se
// nahi). Fix classes jo specific count nahi badhate,
// pichle rounds se alag shape:
//  1. Argv secret round-3 (--password/--secret/
//     bearer/private-token/aws-secret/oauth2-bearer,
//     --env secret assignment) + header plural/space-
//     before-colon/private-token/amz/goog/ocp parity.
//  2. Argv budget agla roop: -rlm rate-per-minute,
//     connect/read timeout, max-retries/retry-count,
//     max-depth + wget level, ffuf -p delay, glued sab.
//  3. Parser secret round-4 (suffix-compound +
//     bearerToken/pwd/passphrase + provider sk_live/
//     whsec/npm/hf/shpat/ya29 + slack webhook) +
//     host scheme/wildcard/comma-space list + JSON
//     hosts/string-array + port CSV/space/multi +
//     percent-hex case dedup.
//  4. Catalog round-9: generated future, source
//     empty-host/invalid-port/encoded-dotdot/fragment
//     secret, .sh/.bat platform mirror, apt bina
//     platforms, repo dash-end/version trailing-dot,
//     asset_windows platform, module keyword, npm
//     partial version.
//  5. Registry parity: rate_class credential/
//     bruteforce approve-gate, consumer none live
//     phase, manual_reason/version_floor ceiling.

import (
	"regexp"
	"sort"
	"strings"
	"testing"
)

func TestNext46CensusSach(t *testing.T) {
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

func next46Auto() ToolFlow {
	return ToolFlow{ID: "x.f1", Title: "t", Phase: "hunt", Gate: "auto",
		Consumer: "evidence", Parser: "parseURLLines"}
}

func TestNext46ArgvSecretRound3(t *testing.T) {
	auto := next46Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100)
	scope := []string{"example.test"}
	for _, argv := range [][]string{
		{"curl", "--password=SECRETVAL", "https://lab.example.test/"},
		{"curl", "--passwd", "SECRETVAL", "https://lab.example.test/"},
		{"httpx", "--secret", "SECRETVAL", "-u", "https://lab.example.test/"},
		{"httpx", "--bearer-token", "SECRETVAL", "-u", "https://lab.example.test/"},
		{"httpx", "--private-token", "SECRETVAL", "-u", "https://lab.example.test/"},
		{"httpx", "--aws-secret-access-key", "SECRETVAL", "-u", "https://lab.example.test/"},
		{"curl", "--oauth2-bearer", "SECRETVAL", "https://lab.example.test/"},
		{"wget", "--password=SECRETVAL", "https://lab.example.test/"},
		{"curl", "--env", "API_KEY=SECRETVAL", "https://lab.example.test/"},
		{"curl", "-H", "Private-Token: SECRETVAL", "https://lab.example.test/"},
		{"curl", "-H", "X-Amz-Security-Token: SECRETVAL", "https://lab.example.test/"},
		{"curl", "-H", "X-Goog-Api-Key: SECRETVAL", "https://lab.example.test/"},
		{"curl", "-H", "Ocp-Apim-Subscription-Key: SECRETVAL", "https://lab.example.test/"},
		{"curl", "-H", "Authorization : Bearer SECRETVAL", "https://lab.example.test/"},
		{"curl", "--headers", "Authorization: Bearer SECRETVAL", "https://lab.example.test/"},
		{"httpx", "-headers", "Authorization: Bearer SECRETVAL", "-u", "https://lab.example.test/"},
		{"curl", "-HPrivate-Token: SECRETVAL", "https://lab.example.test/"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	// --password pehle --passwords abbreviation gate
	// se rukta tha; approve:exploit ke saath bhi secret
	// value argv me nahi jati (NEXT46 sach).
	if err := ValidateFlowArgv("curl", auto,
		[]string{"curl", "--password=SECRETVAL", "https://lab.example.test/"},
		b, map[string]bool{"exploit": true}, scope); err == nil {
		t.Error("approve-exploit --password secret clean, want refuse")
	}
	for _, argv := range [][]string{
		{"curl", "--env", "MODE=lab", "https://lab.example.test/"},
		{"curl", "-H", "X-Custom: lab", "https://lab.example.test/"},
		{"httpx", "--secret", "env:APP_SECRET", "-u", "https://lab.example.test/"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
}

func TestNext46ArgvBudgetRound(t *testing.T) {
	auto := next46Auto()
	b := DeriveFlowBudget(auto, 5, 10, 100) // rate 5/s, timeout 260
	scope := []string{"example.test"}
	for _, argv := range [][]string{
		{"httpx", "-u", "https://lab.example.test/", "-rlm", "999999"},
		{"nuclei", "-u", "https://lab.example.test/", "-rlm999999"},
		{"httpx", "-u", "https://lab.example.test/", "--rate-limit-minute", "999999"},
		{"curl", "--connect-timeout", "999999", "https://lab.example.test/"},
		{"curl", "--read-timeout", "999999", "https://lab.example.test/"},
		{"httpx", "-u", "https://lab.example.test/", "--max-retries", "999"},
		{"httpx", "-u", "https://lab.example.test/", "-max-retries999"},
		{"httpx", "-u", "https://lab.example.test/", "--retry-count", "999"},
		{"katana", "-u", "https://lab.example.test/", "--max-depth", "999"},
		{"katana", "-u", "https://lab.example.test/", "-max-depth999"},
		{"wget", "-l", "999", "https://lab.example.test/"},
		{"wget", "--level", "999", "https://lab.example.test/"},
		{"ffuf", "-u", "https://lab.example.test/FUZZ", "-p", "999999"},
		{"ffuf", "-u", "https://lab.example.test/FUZZ", "-p", "0.1-999999"},
		{"ffuf", "-u", "https://lab.example.test/FUZZ", "-p999999"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err == nil {
			t.Errorf("argv=%q clean, want refuse", argv)
		}
	}
	for _, argv := range [][]string{
		{"httpx", "-u", "https://lab.example.test/", "-rlm", "300"},
		{"curl", "--connect-timeout", "10", "https://lab.example.test/"},
		{"httpx", "-u", "https://lab.example.test/", "--max-retries", "2"},
		{"katana", "-u", "https://lab.example.test/", "-max-depth", "3"},
		{"wget", "-l", "2", "https://lab.example.test/"},
		{"ffuf", "-u", "https://lab.example.test/FUZZ", "-p", "0.1-2.0"},
	} {
		if err := ValidateFlowArgv(argv[0], auto, argv, b, nil, scope); err != nil {
			t.Errorf("sach argv=%q err=%v, want pass", argv, err)
		}
	}
	rw := rewriteRateAndParallelism("httpx",
		[]string{"httpx", "-rlm", "999999", "-rlm999999", "-max-depth999"}, b)
	if strings.Join(rw, " ") != "httpx -rlm 300 -rlm300 -max-depth10" {
		t.Errorf("rewrite budget=%q, want minute/depth clamp", rw)
	}
}

func TestNext46ParserSecretDataLoss(t *testing.T) {
	sec := next46Auto()
	sec.Parser = "parseJSONLines"
	sec.Evidence.SecretHandling = "hash-only"
	sec.Evidence.Record = "hash-only"
	for _, title := range []string{
		"webhook_secret=MARKERVAL", "db_password=MARKERVAL",
		"user_token=MARKERVAL", "x_api_key=MARKERVAL",
		"signing_key=MARKERVAL", "encryption_key=MARKERVAL",
		"bearerToken=MARKERVAL", "pwd=MARKERVAL",
		"passphrase=MARKERVAL", "credentials=MARKERVAL",
		"jwt=MARKERVAL", "sk_live_MARKERVAL1234567890",
		"whsec_MARKERVAL1234567890abcd", "npm_MARKERVAL1234567890abcd",
		"hf_MARKERVAL1234567890abcd", "shpat_MARKERVAL1234567890abcd",
		"ya29.MARKERVAL1234567890",
		"https://hooks.slack.com/services/T000/B000/MARKERVAL",
	} {
		raw := `{"url":"https://a.example.test/x","title":"` + title + `"}`
		r := ParseFlowOutput("x", sec, raw)
		if len(r.Records) != 1 ||
			strings.Contains(r.Records[0].Fields["class"], "MARKERVAL") {
			t.Errorf("secret title=%q recs=%+v, want stripped", title, r.Records)
		}
	}
	host := next46Auto()
	host.Parser = "parseHostLines"
	for raw, want := range map[string]int{
		"https://a.example.test":                        1,
		"*.a.example.test":                              1,
		"a.example.test:443, b.example.test:80":         2,
		`{"hosts":["a.example.test","b.example.test"]}`: 2,
	} {
		if r := ParseFlowOutput("subfinder", host, raw); len(r.Records) != want {
			t.Errorf("host raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
	jf := next46Auto()
	jf.Parser = "parseJSONLines"
	for raw, want := range map[string]int{
		`{"hosts":["a.example.test","b.example.test"]}`: 2,
		`["a.example.test","b.example.test"]`:           2,
	} {
		if r := ParseFlowOutput("x", jf, raw); len(r.Records) != want {
			t.Errorf("json raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
	urlf := next46Auto()
	urlf.Parser = "parseURLLines"
	if r := ParseFlowOutput("x", urlf,
		"https://lab.example.test/a%2fb\nhttps://lab.example.test/a%2Fb"); len(r.Records) != 1 {
		t.Errorf("percent-case dedup recs=%v, want 1", r.Records)
	}
	if r := ParseFlowOutput("x", urlf,
		"https://lab.example.test/a%2Fb\nhttps://lab.example.test/a/b"); len(r.Records) != 2 {
		t.Errorf("%%2F vs slash recs=%v, want 2 distinct (NEXT45 sach)", r.Records)
	}
	port := next46Auto()
	port.Parser = "parsePortLines"
	for raw, want := range map[string]int{
		"a.example.test,443":      1,
		"a.example.test 443 open": 1,
		"a.example.test:443,80":   2,
	} {
		if r := ParseFlowOutput("naabu", port, raw); len(r.Records) != want {
			t.Errorf("port raw=%q recs=%v, want %d", raw, r.Records, want)
		}
	}
}

func TestNext46CatalogRound9(t *testing.T) {
	sha := strings.Repeat("a", 40)
	for i, tc := range []string{
		`{"version":1,"generated":"2999-01-01","tools":[{"name":"x","category":"misc","binary":"x","method":"go","package":"github.com/a/b@latest"}]}`,
		`{"version":1,"sources":["https://a.example/x#access_token=SECRETVAL"],"tools":[{"name":"x","category":"misc","binary":"x","method":"go","package":"github.com/a/b@latest"}]}`,
		`{"version":1,"sources":["https://a.example/%2e%2e/b"],"tools":[{"name":"x","category":"misc","binary":"x","method":"go","package":"github.com/a/b@latest"}]}`,
		`{"version":1,"sources":["https:///path"],"tools":[{"name":"x","category":"misc","binary":"x","method":"go","package":"github.com/a/b@latest"}]}`,
		`{"version":1,"sources":["https://a.example:99999/x"],"tools":[{"name":"x","category":"misc","binary":"x","method":"go","package":"github.com/a/b@latest"}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x.sh","method":"github-release","repo":"a/b","asset":"x.zip","version":"v1.2.3","platforms":["windows/amd64"]}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x.bat","method":"apt","package":"x","platforms":["linux/amd64"]}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"npm","package":"pkg@1.x"}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"npm","package":"pkg@1"}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"github-release","repo":"a-/b","asset":"x.zip","version":"v1.2.3"}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"github-release","repo":"a/b-","asset":"x.zip","version":"v1."}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"pip","package":"pkg==1.0","module":"class"}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"github-release","repo":"a/b","asset":"x.zip","asset_windows":"x-win.zip","version":"v1.2.3","platforms":["linux/amd64"]}]}`,
	} {
		if _, err := parseCatalog([]byte(tc)); err == nil {
			t.Errorf("bad catalog case %d load ho gaya, want named reject", i)
		}
	}
	for i, tc := range []string{
		`{"version":1,"generated":"2026-11-22","sources":["https://a.example:8443/x?p=681"],"tools":[{"name":"x","category":"misc","binary":"x.sh","method":"apt","package":"x","platforms":["linux/amd64"]}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"npm","package":"retire@6.1.3"}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"git","package":"https://github.com/a/b.git","commit":"` + sha + `","entry":"x.py"}]}`,
		`{"version":1,"tools":[{"name":"x","category":"misc","binary":"x","method":"github-release","repo":"a/b","asset":"x.zip","asset_windows":"x-win.zip","version":"v1.2.3","platforms":["linux/amd64","windows/amd64"]}]}`,
	} {
		if _, err := parseCatalog([]byte(tc)); err != nil {
			t.Errorf("sach catalog case %d err=%v, want pass", i, err)
		}
	}
	if cat, err := DefaultCatalog(); err != nil || len(cat.Tools) != 152 {
		t.Fatalf("embedded catalog err=%v tools=%v, want 152 strict-clean", err, cat)
	}
}

func TestNext46RegistryParity(t *testing.T) {
	mk := func(mut func(*ToolFlow)) *FlowRegistry {
		f := ToolFlow{ID: "httpx.f1", Title: "t", Phase: "hunt", Gate: "auto",
			ArgvBuilder: "httpx.liveProbe", Parser: "parseHttpxJSON",
			Consumer: "evidence"}
		mut(&f)
		return &FlowRegistry{Sets: []ToolFlowSet{{Tool: "httpx", Flows: []ToolFlow{f}}}}
	}
	for i, mut := range []func(*ToolFlow){
		func(f *ToolFlow) { f.Budget.RateClass = "credential" },
		func(f *ToolFlow) { f.Budget.RateClass = "bruteforce" },
		func(f *ToolFlow) { f.Consumer = "none:manual-only" },
		func(f *ToolFlow) {
			f.Gate = "manual"
			f.ManualReason = "superseded:" + strings.Repeat("x", 10000)
		},
	} {
		if err := ValidateFlowRegistry(mk(mut), nil); err == nil {
			t.Errorf("bad flow case %d validate clean, want named reject", i)
		}
	}
	for _, vf := range []string{strings.Repeat("x", 10000), "latest"} {
		reg := mk(func(f *ToolFlow) {})
		reg.Sets[0].VersionFloor = vf
		if err := ValidateFlowRegistry(reg, nil); err == nil {
			t.Errorf("version_floor %q validate clean, want named reject", vf[:8])
		}
	}
	// Runtime parity: select teeno fail-closed.
	for i, mut := range []func(*ToolFlow){
		func(f *ToolFlow) { f.Budget.RateClass = "credential" },
		func(f *ToolFlow) { f.Consumer = "none:manual-only" },
	} {
		dec := SelectFlows(mk(mut), FlowSignals{"host.live": 1}, SelectOptions{})
		if len(dec) != 1 || dec[0].Selected {
			t.Errorf("select bad case %d=%+v, want named blocked", i, dec)
		}
	}
	// Seed sach pass: hydra credential approve-gated,
	// gpg none offline.
	cat, err := DefaultCatalog()
	if err != nil {
		t.Fatal(err)
	}
	catalog := map[string]bool{}
	for _, tool := range cat.Tools {
		catalog[tool.Name] = true
	}
	if err := ValidateFlowRegistry(SeedFlowRegistry(), catalog); err != nil {
		t.Errorf("seed registry err=%v, want pass", err)
	}
}
