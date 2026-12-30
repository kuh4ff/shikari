package tools

// NEXT38 tools applicability + honesty parity (27 Dec
// 2026, VM lab only): generic-only 24 ek-ek dobara audit
// -- specific move 0 sach (128/152, generic-only 24 exact,
// title-guess/census-gaming 0, external ran 28/152 fake
// se nahi badhaya). Fix classes jo count nahi badhate:
//  1. Consumer/phase/platform typo runtime parity
//     (NEXT37 named candidate): ledger+bridge+argv+
//     parser chaaro side fail-closed, manual card bacha.
//  2. Presence-precondition confidence invalid (session/
//     tech/param/input/key NaN) ledger fail-closed.
//  3. Validator enum sach: evidence record/secret,
//     rate-class, blank/duplicate precondition, phase
//     manual+gate mismatch.
//  4. Catalog loader sach: duplicate binary, name/binary
//     path, platform typo + apt windows daava, repo/
//     asset placeholder, git commit full-SHA + entry
//     traversal.
//  5. Checksum sach: non-hex entry nahi, duplicate
//     conflict entry girti hai, pin-verified install
//     checksums-no-entry par refuse nahi hota, checksums
//     asset naming tight + exact naam pehle.
//  6. Parser data-loss: dedup case/class sach, secret
//     URL userinfo strip, JSON array salvage + pretty
//     object, mixed JSON+plain host/DNS, MX/SRV value,
//     port range.
//  7. Budget overflow named-unknown, secret-validation
//     rate cap 1 (verify-secret parity).
//  8. Version probe broken markers (exec format/glibc/
//     command-not-found) + firstLine UTF-8 safe.
// Saath me 1 title-sach: getJS.f2 (f1 already --complete).

import (
	"math"
	"regexp"
	"sort"
	"strings"
	"testing"
	"unicode/utf8"
)

func TestNext38CensusSach(t *testing.T) {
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
	// Seed shape sach pin: shape gap 0 har flow par,
	// validator poora seed pass karta hai.
	for _, set := range SeedFlowRegistry().Sets {
		for _, f := range set.Flows {
			if f.Gate == FlowGateManual {
				continue
			}
			if kind, detail := flowShapeGap(f, set.Platform, true); kind != "" {
				t.Errorf("%s seed shape gap %s: %s", f.ID, kind, detail)
			}
		}
	}
	cat, err := DefaultCatalog()
	if err != nil {
		t.Fatalf("catalog load: %v", err)
	}
	catSet := map[string]bool{}
	for _, tool := range cat.Tools {
		catSet[tool.Name] = true
	}
	if err := ValidateFlowRegistry(SeedFlowRegistry(), catSet); err != nil {
		t.Fatalf("seed registry validator fail: %v", err)
	}
	// getJS.f2 title-sach + duplicate argv saboot.
	reg := SeedFlowRegistry()
	toolA, fa := flowByID(t, reg, "getJS.f1-js-extraction-from-page")
	toolB, fb := flowByID(t, reg, "getJS.f2-complete-mode-incl-inline")
	// NEXT114: complete variant distinct argv sach.
	if !strings.Contains(fb.Title, "--complete variant") {
		t.Errorf("getJS.f2 title=%q, want complete-variant sach", fb.Title)
	}
	ra, err := BuildFlowArgv(toolA, fa, fullFlowArgvInput())
	if err != nil {
		t.Fatalf("getJS.f1 argv gap: %v", err)
	}
	rb, err := BuildFlowArgv(toolB, fb, fullFlowArgvInput())
	if err != nil {
		t.Fatalf("getJS.f2 argv gap: %v", err)
	}
	if strings.Join(ra.Argv, " ") == strings.Join(rb.Argv, " ") ||
		strings.Contains(strings.Join(ra.Argv, " "), "--complete") ||
		!strings.Contains(strings.Join(rb.Argv, " "), "--complete") {
		t.Errorf("getJS f1/f2 argv %v vs %v, want distinct complete sirf f2",
			ra.Argv, rb.Argv)
	}
}

func TestNext38ShapeTypoParity(t *testing.T) {
	sig := FlowSignals{"scope.root": 0.9}
	cases := []struct {
		name string
		mut  func(*ToolFlow)
		plat string
		kind string
	}{
		{"phase-typo", func(f *ToolFlow) { f.Phase = "discover-typo" }, "either", "phase-invalid"},
		{"phase-manual-auto", func(f *ToolFlow) { f.Phase = "manual" }, "either", "phase-invalid"},
		{"consumer-typo", func(f *ToolFlow) { f.Consumer = "assetstore" }, "either", "consumer-invalid"},
		{"consumer-blank-class", func(f *ToolFlow) { f.Consumer = "candidate:" }, "either", "consumer-invalid"},
		{"consumer-none-bare", func(f *ToolFlow) { f.Consumer = "none" }, "either", "consumer-invalid"},
		{"platform-typo", func(f *ToolFlow) {}, "windwos", "platform-invalid"},
	}
	for _, tc := range cases {
		reg := next36LabRegistry(tc.mut)
		reg.Sets[0].Platform = tc.plat
		d := SelectFlows(reg, sig, SelectOptions{})[0]
		if d.Selected || !strings.HasPrefix(d.Reason, "skipped:"+tc.kind+":") {
			t.Errorf("%s ledger = %+v, want %s blocked", tc.name, d, tc.kind)
		}
		bridge, c := BridgeVariants(reg, nil)
		wantGate := strings.TrimSuffix(tc.kind, "-invalid") + ":invalid:"
		found := false
		for _, g := range bridge[0].ExtraGates {
			if strings.HasPrefix(g, wantGate) {
				found = true
			}
		}
		if !found {
			t.Errorf("%s bridge Extra=%v, want %s* ungranted", tc.name, bridge[0].ExtraGates, wantGate)
		}
		if c.AuthGated != 0 {
			t.Errorf("%s AuthGated=%d, want 0 (shape auth nahi hai)", tc.name, c.AuthGated)
		}
		if err := VerifyBridgeAccounting(reg, nil, bridge); err != nil {
			t.Errorf("%s verify shape err=%v, want pass", tc.name, err)
		}
		bad := bridge
		bad[0].ExtraGates = nil
		if err := VerifyBridgeAccounting(reg, nil, bad); err == nil {
			t.Errorf("%s shape gate gira verify pass ho gaya, want fail", tc.name)
		}
		// Argv/parser side platform nahi milta; phase/
		// consumer wahan bhi fail-closed hai.
		_, f := flowByID(t, reg, "labtool.f1-x")
		if tc.kind != "platform-invalid" {
			if _, err := BuildFlowArgv("labtool", f, fullFlowArgvInput()); err == nil ||
				!strings.Contains(err.Error(), tc.kind) {
				t.Errorf("%s BuildFlowArgv err=%v, want %s", tc.name, err, tc.kind)
			}
			b := DeriveFlowBudget(f, 5, 10, 100)
			if err := ValidateFlowArgv("labtool", f, []string{"labtool"}, b,
				nil, []string{"example.test"}); err == nil ||
				!strings.Contains(err.Error(), tc.kind) {
				t.Errorf("%s ValidateFlowArgv err=%v, want %s", tc.name, err, tc.kind)
			}
			if err := DangerousFlowArgvCheck("labtool", f,
				[]string{"labtool"}, nil); err == nil ||
				!strings.Contains(err.Error(), tc.kind) {
				t.Errorf("%s DangerousFlowArgvCheck err=%v, want %s", tc.name, err, tc.kind)
			}
			res := ParseFlowOutput("labtool", f, "a.example.test\n")
			if res.Status != FlowParseShapeInvalid || len(res.Records) != 0 {
				t.Errorf("%s parse = %+v, want shape-invalid 0 records", tc.name, res)
			}
			if err := ValidateFlowRegistry(reg, nil); err == nil {
				t.Errorf("%s validator pass ho gaya, want reject", tc.name)
			}
		}
		// Parser audit: shape-typo flow parser-bound nahi.
		if a := AuditFlowParsers(reg); a.ParserBound != 0 || a.UnboundNonManual != 1 {
			t.Errorf("%s audit bound=%d unbound=%d, want 0/1",
				tc.name, a.ParserBound, a.UnboundNonManual)
		}
	}
	// Sach shape waisa hi selected + parsed.
	reg := next36LabRegistry(nil)
	if d := SelectFlows(reg, sig, SelectOptions{})[0]; !d.Selected {
		t.Errorf("sach shape selected nahi: %+v", d)
	}
	_, f := flowByID(t, reg, "labtool.f1-x")
	if res := ParseFlowOutput("labtool", f, "a.example.test\n"); res.Status != FlowParseParsed {
		t.Errorf("sach shape parse = %+v, want parsed", res)
	}
	// Gate typo parser side bhi named gap hai, parsed nahi.
	reg = next36LabRegistry(func(f *ToolFlow) { f.Gate = "auto-typo" })
	_, f = flowByID(t, reg, "labtool.f1-x")
	if res := ParseFlowOutput("labtool", f, "a.example.test\n"); res.Status != FlowParseGateInvalid ||
		len(res.Records) != 0 {
		t.Errorf("gate-typo parse = %+v, want gate-invalid 0 records", res)
	}
	// Manual task card shape typo par bhi accounting me
	// rehta hai (gayab nahi hota).
	reg = next36LabRegistry(func(f *ToolFlow) {
		f.Gate = FlowGateManual
		f.ManualReason = "gui-interactive"
		f.Consumer = "assetstore"
	})
	bridge, _ := BridgeVariants(reg, nil)
	if bridge[0].ManualReason == "" {
		t.Errorf("manual card gayab: %+v", bridge[0])
	}
	if err := VerifyBridgeAccounting(reg, nil, bridge); err != nil {
		t.Errorf("manual card verify err=%v, want pass", err)
	}
}

func TestNext38PresenceConfidenceInvalid(t *testing.T) {
	nan := math.NaN()
	cases := []struct {
		name string
		mut  func(*ToolFlow)
		sig  FlowSignals
		want string
	}{
		{"session", func(f *ToolFlow) { f.Preconditions.Auth = "own-session" },
			FlowSignals{"scope.root": 0.9, "session.own": nan},
			"blocked:session-confidence-invalid"},
		{"tech", func(f *ToolFlow) { f.Preconditions.Tech = []string{"wordpress"} },
			FlowSignals{"scope.root": 0.9, "tech:wordpress": 1.5},
			"skipped:tech-confidence-invalid:wordpress"},
		{"param", func(f *ToolFlow) { f.Preconditions.ParamClass = []string{"id"} },
			FlowSignals{"scope.root": 0.9, "endpoint.param:id": nan},
			"skipped:param-class-confidence-invalid:id"},
		{"input", func(f *ToolFlow) { f.Preconditions.Inputs = []string{"apk"} },
			FlowSignals{"scope.root": 0.9, "input:apk": -0.1},
			"skipped:input-confidence-invalid:apk"},
		{"key", func(f *ToolFlow) { f.Preconditions.Keys = []string{"pdcp"} },
			FlowSignals{"scope.root": 0.9, "key:pdcp": nan},
			"blocked:key-confidence-invalid:pdcp"},
	}
	for _, tc := range cases {
		reg := next36LabRegistry(tc.mut)
		d := SelectFlows(reg, tc.sig, SelectOptions{})[0]
		if d.Selected || d.Reason != tc.want {
			t.Errorf("%s ledger = %+v, want %s", tc.name, d, tc.want)
		}
	}
	// Sach presence confidence waisa hi selected.
	reg := next36LabRegistry(func(f *ToolFlow) {
		f.Preconditions.Auth = "own-session"
		f.Preconditions.Keys = []string{"pdcp"}
	})
	d := SelectFlows(reg, FlowSignals{"scope.root": 0.9,
		"session.own": 0.9, "key:pdcp": 1}, SelectOptions{})[0]
	if !d.Selected {
		t.Errorf("sach presence selected nahi: %+v", d)
	}
	// Duplicate signal score double-count nahi karta.
	reg = next36LabRegistry(func(f *ToolFlow) {
		f.Preconditions.Signals = []string{"scope.root", "scope.root"}
	})
	dup := SelectFlows(reg, FlowSignals{"scope.root": 0.9}, SelectOptions{})[0]
	reg = next36LabRegistry(nil)
	single := SelectFlows(reg, FlowSignals{"scope.root": 0.9}, SelectOptions{})[0]
	if !dup.Selected || dup.Score != single.Score {
		t.Errorf("dup score=%v single=%v, want barabar", dup.Score, single.Score)
	}
	if err := ValidateFlowRegistry(next36LabRegistry(func(f *ToolFlow) {
		f.Preconditions.Signals = []string{"scope.root", "scope.root"}
	}), nil); err == nil {
		t.Error("duplicate signal validator pass ho gaya, want reject")
	}
}

func TestNext38ValidatorEnums(t *testing.T) {
	for name, mut := range map[string]func(*ToolFlow){
		"record-typo":  func(f *ToolFlow) { f.Evidence.Record = "raw-typo" },
		"secret-typo":  func(f *ToolFlow) { f.Evidence.SecretHandling = "never-record-typo" },
		"rate-typo":    func(f *ToolFlow) { f.Budget.RateClass = "passiv" },
		"blank-signal": func(f *ToolFlow) { f.Preconditions.Signals = []string{" "} },
		"dup-key": func(f *ToolFlow) {
			f.Preconditions.Keys = []string{"pdcp", "pdcp"}
		},
	} {
		if err := ValidateFlowRegistry(next36LabRegistry(mut), nil); err == nil {
			t.Errorf("%s validator pass ho gaya, want reject", name)
		}
	}
	// Sach enum values pass.
	reg := next36LabRegistry(func(f *ToolFlow) {
		f.Evidence.Record = "hash-only"
		f.Evidence.SecretHandling = "never-record"
		f.Budget.RateClass = "passive"
	})
	if err := ValidateFlowRegistry(reg, nil); err != nil {
		t.Errorf("sach enum validator fail: %v", err)
	}
}

func TestNext38CatalogLoaderSach(t *testing.T) {
	base := `{"name":"a","category":"dns","binary":"a","method":"go","package":"example.com/a"}`
	bad := map[string]string{
		"dup-binary":     `{"version":1,"tools":[` + base + `,{"name":"b","category":"dns","binary":"a","method":"go","package":"example.com/b"}]}`,
		"binary-path":    `{"version":1,"tools":[{"name":"a","category":"dns","binary":"../a","method":"go","package":"example.com/a"}]}`,
		"name-space":     `{"version":1,"tools":[{"name":"a b","category":"dns","binary":"a","method":"go","package":"example.com/a"}]}`,
		"platform-typo":  `{"version":1,"tools":[{"name":"a","category":"dns","binary":"a","method":"go","package":"example.com/a","platforms":["window/amd64"]}]}`,
		"platform-dup":   `{"version":1,"tools":[{"name":"a","category":"dns","binary":"a","method":"go","package":"example.com/a","platforms":["linux/amd64","linux/amd64"]}]}`,
		"apt-windows":    `{"version":1,"tools":[{"name":"a","category":"dns","binary":"a","method":"apt","package":"a","platforms":["windows/amd64"]}]}`,
		"repo-no-owner":  `{"version":1,"tools":[{"name":"a","category":"dns","binary":"a","method":"github-release","repo":"justname","asset":"a.zip"}]}`,
		"asset-path":     `{"version":1,"tools":[{"name":"a","category":"dns","binary":"a","method":"github-release","repo":"o/r","asset":"dir/a.zip"}]}`,
		"asset-ph-typo":  `{"version":1,"tools":[{"name":"a","category":"dns","binary":"a","method":"github-release","repo":"o/r","asset":"a-{windwos}.zip"}]}`,
		"asset-ph-open":  `{"version":1,"tools":[{"name":"a","category":"dns","binary":"a","method":"github-release","repo":"o/r","asset":"a-{os.zip"}]}`,
		"version-dotdot": `{"version":1,"tools":[{"name":"a","category":"dns","binary":"a","method":"github-release","repo":"o/r","asset":"a.zip","version":"v1..2"}]}`,
		"git-branch-pin": `{"version":1,"tools":[{"name":"a","category":"dns","binary":"a","method":"git","package":"https://example.com/a.git","commit":"main","entry":"main.py"}]}`,
		"git-entry-esc":  `{"version":1,"tools":[{"name":"a","category":"dns","binary":"a","method":"git","package":"https://example.com/a.git","commit":"4901f824140a2da168876412593c213afbdd75fb","entry":"../evil.py"}]}`,
		"git-entry-abs":  `{"version":1,"tools":[{"name":"a","category":"dns","binary":"a","method":"git","package":"https://example.com/a.git","commit":"4901f824140a2da168876412593c213afbdd75fb","entry":"/etc/evil.py"}]}`,
	}
	for name, doc := range bad {
		if _, err := parseCatalog([]byte(doc)); err == nil {
			t.Errorf("%s catalog load pass ho gaya, want reject", name)
		}
	}
	good := map[string]string{
		"base":            `{"version":1,"tools":[` + base + `]}`,
		"gh-placeholders": `{"version":1,"tools":[{"name":"a","category":"dns","binary":"a","method":"github-release","repo":"o/r","asset":"a_{version}_{os}_{arch}.zip","asset_windows":"a-windows.zip","version":"v1.2.3","platforms":["linux/amd64","windows/amd64"]}]}`,
		"git-sach":        `{"version":1,"tools":[{"name":"a","category":"dns","binary":"a","method":"git","package":"https://example.com/a.git","commit":"4901f824140a2da168876412593c213afbdd75fb","entry":"pkg/main.py","platforms":["linux/amd64"]}]}`,
		"apt-linux":       `{"version":1,"tools":[{"name":"a","category":"dns","binary":"a","method":"apt","package":"a","platforms":["linux/amd64"]}]}`,
	}
	for name, doc := range good {
		if _, err := parseCatalog([]byte(doc)); err != nil {
			t.Errorf("%s sach catalog reject: %v", name, err)
		}
	}
	// Embedded catalog sach waisa hi load hota hai.
	if c, err := DefaultCatalog(); err != nil || len(c.Tools) != 152 {
		t.Errorf("embedded catalog err=%v tools=%v, want 152", err, c)
	}
}

func TestNext38ChecksumSach(t *testing.T) {
	sumA := strings.Repeat("a", 64)
	sumB := strings.Repeat("b", 64)
	// Non-hex 64-char entry nahi hai.
	if got := parseChecksums([]byte(strings.Repeat("z", 64) + "  tool.zip\n")); len(got) != 0 {
		t.Errorf("non-hex checksum entry ban gaya: %v", got)
	}
	// Duplicate conflict: entry girti hai, last-wins nahi.
	got := parseChecksums([]byte(sumA + "  tool.zip\n" + sumB + "  tool.zip\n" +
		sumA + "  tool.zip\n"))
	if _, ok := got["tool.zip"]; ok {
		t.Errorf("conflict checksum entry bachi: %v, want giri hui", got)
	}
	// Same sum duplicate sach hai.
	got = parseChecksums([]byte(sumA + "  tool.zip\n" + sumA + " *tool.zip\n"))
	if got["tool.zip"] != sumA {
		t.Errorf("same-sum duplicate = %v, want %s", got, sumA)
	}
	// Naming: notes/backup checksums file nahi hai,
	// known shape hai.
	for name, want := range map[string]bool{
		"sha256-notes.txt":           false,
		"mychecksums-backup.txt":     false,
		"checksums.txt":              true,
		"sha256sum.txt":              true,
		"SHA256SUMS":                 true,
		"trivy_0.77.0_checksums.txt": true,
		"tool-checksums.txt":         true,
		"tool.tar.gz.sha256":         true,
		"checksums.txt.sig":          false,
	} {
		if isChecksumsAssetName(name) != want {
			t.Errorf("isChecksumsAssetName(%q)=%v, want %v",
				name, isChecksumsAssetName(name), want)
		}
	}
	// Exact naam prefixed variant se pehle, order jo bhi ho.
	assets := []githubAsset{{Name: "tool_checksums.txt"}, {Name: "checksums.txt"}}
	if got := findChecksumsAsset(assets); got == nil || got.Name != "checksums.txt" {
		t.Errorf("findChecksumsAsset = %+v, want checksums.txt exact pehle", got)
	}
}

func TestNext38ParserDataLoss(t *testing.T) {
	lab := func(parser, consumer string) ToolFlow {
		return ToolFlow{ID: "labtool.f1-x", Title: "x", Phase: "hunt",
			Gate: FlowGateAuto, ArgvBuilder: "recon.passiveUnion",
			Parser: parser, Consumer: consumer,
			Budget: FlowBudget{MaxRequests: 100}}
	}
	// Dedup: case-sensitive path + alag class dono bachte
	// hain, exact duplicate girta hai.
	f := lab("parseCandidateRows", "candidate:template-match")
	res := ParseFlowOutput("labtool", f,
		"https://example.test/api/Users\nhttps://example.test/api/users\nhttps://example.test/api/users\n")
	if len(res.Records) != 2 {
		t.Errorf("case dedup records=%d %+v, want 2 distinct path", len(res.Records), res.Records)
	}
	f = lab("parseJSONLines", "candidate:template-match")
	res = ParseFlowOutput("labtool", f,
		"{\"url\":\"https://example.test/a\",\"template-id\":\"tpl-a\"}\n"+
			"{\"url\":\"https://example.test/a\",\"template-id\":\"tpl-b\"}\n")
	if len(res.Records) != 2 {
		t.Errorf("class dedup records=%d %+v, want 2 template class", len(res.Records), res.Records)
	}
	// Secret URL userinfo strip, non-secret par bhi.
	f = lab("parseURLLines", "asset-store")
	f.Evidence.SecretHandling = "never-record"
	res = ParseFlowOutput("labtool", f,
		"https://user:s3cr3t@example.test/path?token=abc\n")
	if len(res.Records) != 1 || strings.Contains(res.Records[0].Value, "s3cr3t") ||
		strings.Contains(res.Records[0].Value, "token") {
		t.Errorf("secret URL record = %+v, want userinfo+query gira", res.Records)
	}
	f = lab("parseURLLines", "asset-store")
	res = ParseFlowOutput("labtool", f, "https://user:s3cr3t@example.test/path\n")
	if len(res.Records) != 1 || strings.Contains(res.Records[0].Value, "s3cr3t") {
		t.Errorf("plain URL userinfo record = %+v, want password gira", res.Records)
	}
	// JSON array salvage: ek bad element baaki nahi girata.
	f = lab("parseJSONLines", "asset-store")
	res = ParseFlowOutput("labtool", f,
		"[{\"url\":\"https://example.test/a\"},{\"url\":123},{\"url\":\"https://example.test/b\"}]")
	if len(res.Records) != 2 {
		t.Errorf("array salvage records=%d %+v, want 2", len(res.Records), res.Records)
	}
	// Pretty single object.
	res = ParseFlowOutput("labtool", f,
		"{\n  \"url\": \"https://example.test/pretty\"\n}\n")
	if len(res.Records) != 1 {
		t.Errorf("pretty object records=%d %+v, want 1", len(res.Records), res.Records)
	}
	// Mixed JSON + plain host lines dono.
	f = lab("parseHostLines", "asset-store")
	res = ParseFlowOutput("labtool", f,
		"{\"host\":\"json.example.test\"}\nplain.example.test\n")
	if len(res.Records) != 2 {
		t.Errorf("mixed host records=%d %+v, want 2", len(res.Records), res.Records)
	}
	// MX/SRV value + port range.
	f = lab("parseDNSRecords", "asset-store")
	res = ParseFlowOutput("labtool", f,
		"example.test. 300 IN MX 10 mail.example.test.\n"+
			"_sip._tcp.example.test. 300 IN SRV 10 60 5060 sip.example.test.\n")
	vals := map[string]bool{}
	for _, r := range res.Records {
		vals[r.Fields["value"]] = true
	}
	if !vals["mail.example.test"] || !vals["sip.example.test"] {
		t.Errorf("MX/SRV values=%v records=%+v, want mail/sip target", vals, res.Records)
	}
	f = lab("parsePortLines", "asset-store")
	res = ParseFlowOutput("labtool", f,
		"example.test:443\nexample.test:99999\nexample.test:0\n")
	if len(res.Records) != 1 || res.Records[0].Value != "example.test:443" {
		t.Errorf("port range records=%+v, want sirf 443", res.Records)
	}
}

func TestNext38BudgetOverflowAndSecretCap(t *testing.T) {
	f := ToolFlow{ID: "labtool.f1-x", Phase: "hunt", Gate: FlowGateAuto,
		Consumer: "asset-store", Budget: FlowBudget{MaxRequests: 1000}}
	b := DeriveFlowBudget(f, 5, 1<<40, 1<<40)
	if b.EstimatedRequests != 0 || b.MaxRequests != 1000 ||
		!strings.Contains(b.Reason, "overflow-named") {
		t.Errorf("overflow budget = %+v, want estimate 0 named, ceiling 1000", b)
	}
	// Sach estimate waisa hi.
	b = DeriveFlowBudget(f, 5, 10, 100)
	if b.EstimatedRequests != 1000 || !b.RequestsKnown {
		t.Errorf("sach estimate = %+v, want 1000 known", b)
	}
	// secret-validation cap 1, verify-secret parity.
	f.Gate = "approve:secret-validation"
	f.Budget.MaxRequests = 50
	f.Evidence.Control = "own-secret-only"
	if b := DeriveFlowBudget(f, 5, 1, 10); b.RatePerSec != 1 {
		t.Errorf("secret-validation rate=%d, want cap 1", b.RatePerSec)
	}
}

func TestNext38VersionProbeSach(t *testing.T) {
	for _, broken := range []string{
		"bash: ./tool: cannot execute binary file: Exec format error",
		"/lib/x86_64-linux-gnu/libc.so.6: version `GLIBC_2.34' not found (required by ./tool)",
		"tool: command not found",
		"'tool' is not recognized as an internal or external command",
		"dyld: Library not loaded: /usr/local/lib/libx.dylib",
		"Segmentation fault (core dumped)",
	} {
		if !isBrokenProbeOutput(broken) {
			t.Errorf("broken probe output pass ho gaya: %q", broken)
		}
	}
	if isBrokenProbeOutput("tool version 1.2.3 (built with glibc)") {
		t.Error("sach version broken ban gaya")
	}
	// firstLine UTF-8 boundary par kaat-ta hai.
	line := strings.Repeat("é", 150) + " 1.2.3"
	got := firstLine(line)
	if !utf8.ValidString(got) {
		t.Errorf("firstLine invalid UTF-8: %q", got)
	}
}
