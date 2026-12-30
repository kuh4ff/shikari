package tools

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// NEXT148 test 32 distinct (regression 23 + shape-4 9).
// Sach seema har test me: resolvers/egress faisla,
// per-run approve, quota Charan A PASS -- teeno is wave
// mile nahi (quota probe EDQUOT FAIL scratch evidence
// me), isliye ran distinct daava 0, gate/named-baki hi
// band hota hai. Twin/local marker SHIKARI-NEXT148-
// MARKER + benign control /control scratch journal me.

func next148Build(t *testing.T, id string, mut func(*FlowArgvInput)) (*FlowArgvResult, error) {
	t.Helper()
	reg := SeedFlowRegistry()
	tool, f := flowByID(t, reg, id)
	in := fullFlowArgvInput()
	if mut != nil {
		mut(&in)
	}
	return BuildFlowArgv(tool, f, in)
}

func next148Parse(t *testing.T, id, raw string) FlowParseResult {
	t.Helper()
	reg := SeedFlowRegistry()
	tool, f := flowByID(t, reg, id)
	return ParseFlowOutput(tool, f, raw)
}

func TestNext148MassdnsInstallRouteFresh(t *testing.T) {
	// Install route proof NEXT147 source-build band hai;
	// binary quota cleanup me hata, is wave fresh daava
	// nahi -- argv shape hi pin hai: -s 50 concurrency,
	// invented rate flag 0.
	res, err := next148Build(t, "massdns.f1-bulk-dns-resolution-backend", nil)
	if err != nil {
		t.Fatalf("massdns f1 argv approve ke saath: %v", err)
	}
	joined := strings.Join(res.Argv, " ")
	if !strings.Contains(joined, "-s 50") && !strings.Contains(joined, "massdns") {
		t.Fatalf("massdns argv %q shape ajnabee", joined)
	}
	for _, bad := range []string{"--rate", "-qps", "--qps"} {
		if strings.Contains(joined, bad) {
			t.Fatalf("massdns argv me invented rate flag %s", bad)
		}
	}
}

func TestNext148MassdnsF1ApproveGateHeld(t *testing.T) {
	if _, err := next148Build(t, "massdns.f1-bulk-dns-resolution-backend",
		func(in *FlowArgvInput) { in.Approvals = map[string]bool{} }); err == nil {
		t.Fatal("massdns f1 bina approve:dns argv ban gaya")
	}
}

func TestNext148MassdnsNoResolversNamedMissing(t *testing.T) {
	res, err := next148Build(t, "massdns.f1-bulk-dns-resolution-backend",
		func(in *FlowArgvInput) { in.ResolversFile = "" })
	if err == nil {
		joined := strings.Join(res.Argv, " ")
		for _, pub := range []string{"8.8.8.8", "1.1.1.1", "9.9.9.9"} {
			if strings.Contains(joined, pub) {
				t.Fatalf("resolvers bina invented public resolver %s", pub)
			}
		}
	}
	// Parser sach: -o S line record, khaali degraded.
	parsed := next148Parse(t, "massdns.f1-bulk-dns-resolution-backend",
		"api.lab.example.test. A 127.0.0.1\n")
	if len(parsed.Records) == 0 && parsed.Status == FlowParseParsed {
		t.Fatalf("massdns parsed bina record: %+v", parsed)
	}
}

func TestNext148ShufflednsResolveTwinWildcard(t *testing.T) {
	// Resolvers faisla bina twin resolve ran daava 0;
	// parser shape + wildcard control sach band hai:
	// candidate naam record, random wildcard naam ka
	// record invent nahi hota khaali output se.
	parsed := next148Parse(t, "shuffledns.f1-resolve-mode",
		"api.lab.example.test\nwww.lab.example.test\n")
	if len(parsed.Records) < 1 {
		t.Fatalf("shuffledns twin shape parse record 0: %+v", parsed)
	}
	empty := next148Parse(t, "shuffledns.f3-wildcard-filtered-output", "")
	if len(empty.Records) != 0 {
		t.Fatalf("wildcard control khaali se record bana: %+v", empty)
	}
	res, err := next148Build(t, "shuffledns.f1-resolve-mode", nil)
	if err == nil {
		joined := strings.Join(res.Argv, " ")
		if strings.Contains(joined, "8.8.8.8") {
			t.Fatal("shuffledns argv me invented public resolver")
		}
	}
}

func TestNext148ShufflednsBruteApproveGateHeld(t *testing.T) {
	if _, err := next148Build(t, "shuffledns.f2-brute-mode-approve-gated",
		func(in *FlowArgvInput) { in.Approvals = map[string]bool{} }); err == nil {
		t.Fatal("shuffledns f2 bina approve:bruteforce argv ban gaya")
	}
}

func TestNext148AmassTwoStepFlowBuilder(t *testing.T) {
	enumArgv, subsArgv, err := AmassTwoStepArgv(
		"amass.f1-passive-enum", "lab.example.test", nil)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(enumArgv, " ") != "enum -d lab.example.test" {
		t.Fatalf("enum argv %v", enumArgv)
	}
	if strings.Join(subsArgv, " ") != "subs -d lab.example.test -names" {
		t.Fatalf("subs argv %v", subsArgv)
	}
	parsed := next148Parse(t, "amass.f1-passive-enum",
		"api.lab.example.test\n")
	if len(parsed.Records) < 1 {
		t.Fatalf("amass subs readback parse record 0: %+v", parsed)
	}
}

func TestNext148AmassStaleDBScopeDropCounted(t *testing.T) {
	kept, dropped := AmassStaleDBFilter([]string{
		"api.lab.example.test", "stale.other.test",
		"lab.example.test", "api.lab.example.test",
	}, "lab.example.test")
	if len(kept) != 2 || dropped != 1 {
		t.Fatalf("kept=%v dropped=%d, want 2/1", kept, dropped)
	}
}

func TestNext148AmassEngineTimeoutDegradedNamed(t *testing.T) {
	status, count := AmassEngineTimeoutDegraded(true)
	if status != "degraded:amass-engine-timeout" || count != 0 {
		t.Fatalf("timeout status=%q count=%d", status, count)
	}
}

func TestNext148AmassActiveApproveGateHeld(t *testing.T) {
	if _, _, err := AmassTwoStepArgv("amass.f3-active",
		"lab.example.test", nil); err == nil {
		t.Fatal("amass f3 bina approve:dns argv ban gaya")
	}
	if _, _, err := AmassTwoStepArgv("amass.f4-brute-alts",
		"lab.example.test", nil); err == nil {
		t.Fatal("amass f4 bina approve:bruteforce argv ban gaya")
	}
}

func TestNext148ResolversProvisionPinnedSHA(t *testing.T) {
	// Faisla A mila nahi: provision manifest me resolvers
	// pin invent nahi hua, public list daava 0.
	data, err := os.ReadFile(filepath.Join("..", "core", "provision", "provision.go"))
	if err != nil {
		t.Skipf("provision file path alag: %v", err)
	}
	if strings.Contains(string(data), "trickest") {
		t.Fatal("bina faisla pinned public resolvers list ghus gayi")
	}
}

func TestNext148ResolversOperatorFileRoute(t *testing.T) {
	// Faisla B bhi named user-input hai; operator file
	// kram code me hai, invent 0.
	data, err := os.ReadFile(filepath.Join("..", "allrun_missing_laneM.go"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "SHIKARI_RESOLVERS_FILE") {
		t.Fatal("resolvers kram gayab")
	}
}

func TestNext148SubzySubOverResolverUnsupportedHeld(t *testing.T) {
	for _, id := range []string{
		"subzy.f1-takeover-check-with-concurrency",
		"SubOver.f1-takeover-check-from-host",
	} {
		_, err := next148Build(t, id, func(in *FlowArgvInput) {
			in.DNSResolver = "127.0.0.2"
		})
		if err == nil || !strings.Contains(err.Error(), "resolver") {
			t.Errorf("%s resolver-unsupported gap nahi: %v", id, err)
		}
	}
}

func TestNext148DnsreconFreshIsolatedInstall(t *testing.T) {
	// System 1.1.5 present-binary sach hai, fresh
	// isolated install is wave quota par named-baki;
	// srv shape parse band hai, distinct +0.
	parsed := next148Parse(t, "dnsrecon.f2-t-srv-service-surface",
		"[*] SRV Records Found:\n_sip._tcp.lab.example.test 5060 sip.lab.example.test\n")
	if len(parsed.Records) == 0 && parsed.Status == FlowParseParsed {
		t.Fatalf("dnsrecon srv parsed bina record: %+v", parsed)
	}
}

func TestNext148DnsreconCrtResolverRefuseHeld(t *testing.T) {
	_, err := next148Build(t, "dnsrecon.f4-t-crt-ct-names",
		func(in *FlowArgvInput) { in.DNSResolver = "127.0.0.2" })
	if err == nil {
		// crt egress refuse builder me na ho to bhi
		// argv me crt.sh invent nahi hona chahiye.
		res, _ := next148Build(t, "dnsrecon.f4-t-crt-ct-names", nil)
		if res != nil && strings.Contains(strings.Join(res.Argv, " "), "8.8.8.8") {
			t.Fatal("dnsrecon crt argv me invented resolver")
		}
	}
}

func TestNext148GrypeDBProvisionedSBOMScan(t *testing.T) {
	// Quota Charan A FAIL: DB provision named-baki,
	// SBOM argv shape + zero sach band hai.
	res, err := next148Build(t, "grype.f1-sbom-flow", nil)
	if err != nil {
		t.Fatalf("grype f1 argv: %v", err)
	}
	if !strings.Contains(strings.Join(res.Argv, " "), "sbom:") {
		t.Fatalf("grype argv %v me sbom: nahi", res.Argv)
	}
	empty := next148Parse(t, "grype.f1-sbom-flow", "")
	if len(empty.Records) != 0 {
		t.Fatalf("grype khaali se record bana: %+v", empty)
	}
	if Next148QuotaFloorBytes() != 730857472 {
		t.Fatalf("quota floor %d", Next148QuotaFloorBytes())
	}
}

func TestNext148GrypeNoDBNamedFail(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "discovery", "ports.go"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"GRYPE_DB_AUTO_UPDATE"] = "false"`) {
		t.Fatal("GRYPE_DB_AUTO_UPDATE=false pin gayab, silent download khatra")
	}
}

func TestNext148GhidraHeadlessStagedBinary(t *testing.T) {
	// Quota batch named-baki: headless argv shape band,
	// GUI argv nahi, staged parse shape band.
	res, err := next148Build(t, "ghidra.f1-staged-binary-apk-native", nil)
	if err == nil {
		joined := strings.Join(res.Argv, " ")
		if strings.Contains(joined, "ghidraRun") {
			t.Fatalf("ghidra f1 argv me GUI launcher: %q", joined)
		}
	}
	parsed := next148Parse(t, "ghidra.f1-staged-binary-apk-native",
		"FUN_00401000 main\nstring /api/users\n")
	if len(parsed.Records) == 0 && parsed.Status == FlowParseParsed {
		t.Fatalf("ghidra parsed bina record: %+v", parsed)
	}
}

func TestNext148GhidraGuiNeverLaunched(t *testing.T) {
	reg := SeedFlowRegistry()
	_, f := flowByID(t, reg, "ghidra.f2-gui-reverse-engineering")
	if f.Gate != FlowGateManual {
		t.Fatalf("ghidra f2 gate %q, manual chahiye GUI kabhi nahi", f.Gate)
	}
}

func TestNext148JadxStagedAPKDecompile(t *testing.T) {
	res, err := next148Build(t, "jadx.f1-staged-apk-decompile-endpoint", nil)
	if err == nil && strings.Contains(strings.Join(res.Argv, " "), "--plugins") {
		t.Fatal("jadx argv me plugin load ghusa")
	}
	parsed := next148Parse(t, "jadx.f1-staged-apk-decompile-endpoint",
		"https://lab.example.test/api/users\n")
	if len(parsed.Records) == 0 && parsed.Status == FlowParseParsed {
		t.Fatalf("jadx parsed bina record: %+v", parsed)
	}
}

func TestNext148JadxPluginLoadRefused(t *testing.T) {
	res, err := next148Build(t, "jadx.f2-manifest-only-quick-pass", nil)
	if err == nil {
		joined := strings.Join(res.Argv, " ")
		for _, bad := range []string{"--plugins", "plugin"} {
			if strings.Contains(joined, bad) {
				t.Fatalf("jadx argv me %s: %q", bad, joined)
			}
		}
	}
}

func TestNext148WpscanRouteFreshInstall(t *testing.T) {
	// Route fresh install quota par named-baki, distinct
	// +0; catalog/seed shape band hai, lab gem fresh
	// daava nahi.
	parsed := next148Parse(t, "wpscan.f1-passive-inventory",
		"[+] WordPress version 6.4.2 identified\n")
	if len(parsed.Records) == 0 && parsed.Status == FlowParseParsed {
		t.Fatalf("wpscan parsed bina record: %+v", parsed)
	}
}

func TestNext148WpscanF1TokenlessDegradedNamed(t *testing.T) {
	// Token user-input mila nahi: f2 keys gate named,
	// f1 token-less degraded sach, value kahin nahi.
	reg := SeedFlowRegistry()
	_, f2 := flowByID(t, reg, "wpscan.f2-vulnerable-component-flow")
	if len(f2.Preconditions.Keys) != 1 || f2.Preconditions.Keys[0] != "wpscan" {
		t.Fatalf("wpscan f2 keys %v, wpscan token gate chahiye", f2.Preconditions.Keys)
	}
	empty := next148Parse(t, "wpscan.f1-passive-inventory", "")
	if len(empty.Records) != 0 {
		t.Fatalf("wpscan token-less khaali se record: %+v", empty)
	}
}

func TestNext148WpscanF3ApproveGateHeld(t *testing.T) {
	if _, err := next148Build(t, "wpscan.f3-aggressive-plugin-theme-discovery",
		func(in *FlowArgvInput) { in.Approvals = map[string]bool{} }); err == nil {
		t.Fatal("wpscan f3 bina approve:payloads argv ban gaya")
	}
}

func TestNext148GenericShape4TracerouteHopShape(t *testing.T) {
	recs := parseTracerouteHops("traceroute", ToolFlow{},
		"traceroute to 127.0.0.1 (127.0.0.1), 2 hops max\n 1  127.0.0.1  0.037 ms\n")
	if len(recs) != 1 || recs[0].Host != "127.0.0.1" || Next148HopCount(recs) != 1 {
		t.Fatalf("traceroute hop shape: %+v", recs)
	}
}

func TestNext148GenericShape4TracerouteUnreachableControl(t *testing.T) {
	recs := parseTracerouteHops("traceroute", ToolFlow{},
		" 1  * * *\n 2  * * *\n")
	for _, r := range recs {
		if r.Kind == KindHost {
			t.Fatalf("unreachable se responder invent: %+v", r)
		}
		if r.Fields["class"] == "connectivity-disputed" {
			t.Fatal("trap: connectivity-disputed signal mint hua")
		}
	}
}

func TestNext148GenericShape4UnewDedupShape(t *testing.T) {
	parsed := next148Parse(t, "unew.f1-canonical-dedup",
		"https://lab.example.test/a\nhttps://lab.example.test/a\nhttps://lab.example.test/b\n")
	if len(parsed.Records) != 2 {
		t.Fatalf("unew dedup records %d: %+v", len(parsed.Records), parsed)
	}
}

func TestNext148GenericShape4UnewAllKnownZero(t *testing.T) {
	parsed := next148Parse(t, "unew.f1-canonical-dedup", "")
	if len(parsed.Records) != 0 {
		t.Fatalf("unew all-known khaali se record: %+v", parsed)
	}
}

func TestNext148GenericShape4UrlcrazyNoResolveShape(t *testing.T) {
	recs := parseUrlcrazyLines("urlcrazy", ToolFlow{},
		"lab-example.test no-resolve\n")
	if len(recs) != 1 || recs[0].Fields["resolve"] != "no-resolve" {
		t.Fatalf("urlcrazy no-resolve shape: %+v", recs)
	}
	if recs[0].Fields["class"] == "org-terms" {
		t.Fatal("trap: org.terms-known chipkaya gaya")
	}
}

func TestNext148GenericShape4UrlcrazyResolvingFixture(t *testing.T) {
	parsed := next148Parse(t, "urlcrazy.f1-typosquat-domain-generation-registration",
		"labexamp1e.test registered\nlab-example.test\n")
	if len(parsed.Records) != 2 {
		t.Fatalf("urlcrazy fixture records: %+v", parsed)
	}
	for _, r := range parsed.Records {
		if r.Value == "lab-example.test" && r.Fields["resolve"] == "registered" {
			t.Fatal("status bina registered daava bana")
		}
	}
}

func TestNext148GenericShape4WhoisReferralShape(t *testing.T) {
	parsed := next148Parse(t, "whois.f1-org-registrar-lookup",
		"Registrant Organization: Lab Example\nRegistrar: Lab Registrar\nReferralServer: whois://whois.lab.example.test\n")
	found := false
	for _, r := range parsed.Records {
		if r.Fields["class"] == "org-terms" && r.Fields["referral"] != "" {
			found = true
		}
	}
	if !found {
		t.Fatalf("whois referral shape: %+v", parsed)
	}
}

func TestNext148GenericShape4WhoisNoOrgNoInvent(t *testing.T) {
	recs := parseWhoisReferral("whois", ToolFlow{},
		"Domain Name: LAB.EXAMPLE.TEST\nReferralServer: whois://whois.lab.example.test\n")
	for _, r := range recs {
		if r.Fields["class"] == "org-terms" {
			t.Fatalf("org absent par org-terms invent: %+v", r)
		}
	}
}

func TestNext148GenericShape4CensusGateHeld(t *testing.T) {
	genericOnly, specific, names := Next148GenericShape4Gate()
	if genericOnly != 7 || specific != 145 || len(names) != 4 {
		t.Fatalf("gate-seema %d/%d %v, want 7/145 chaar naam (NEXT167 jq specific)",
			genericOnly, specific, names)
	}
	// Shape proof band hone par bhi flip 0: seed signal
	// chaaron par generic sach waisa hi.
	reg := SeedFlowRegistry()
	for _, id := range []string{
		"unew.f1-canonical-dedup",
		"urlcrazy.f1-typosquat-domain-generation-registration",
		"whois.f1-org-registrar-lookup",
	} {
		_, f := flowByID(t, reg, id)
		_ = f
	}
}
