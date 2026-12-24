package tools

import (
	"strings"
	"testing"
)

// Gaps lane: no-builder keep-tools jinke flags VM binaries ke
// --help se verified hain (dig/whois/dnsrecon/exiftool/hashid/
// apktool, 22 Dec 2026). Har flow ka argv distinct hona chahiye
// -- dup argv wala builder nahi chalega.
func TestFlowArgvGapsBuildersDistinct(t *testing.T) {
	reg := SeedFlowRegistry()
	ids := []string{
		"dig.f1-single-record-proof-queries", "dig.f2-axfr-proof-dig-axfr",
		"dig.f3-resolver-comparison-for-dangling",
		"whois.f1-org-registrar-lookup", "whois.f2-sibling-domain-lead-scope",
		"whois.f3-expiry-transfer-context",
		"dnsrecon.f1-t-std-axfr-records", "dnsrecon.f2-t-srv-service-surface",
		"dnsrecon.f3-t-brt-brute-wildcard", "dnsrecon.f4-t-crt-ct-names",
		"dnsrecon.f5-zonewalk-snoop-never-default",
		"exiftool.f1-staged-file-metadata", "exiftool.f2-batch-over-downloaded-docs",
		"hashid.f1-staged-hash-mode-candidates", "hashid.f2-extended-hashcat-mode-listing",
		"apktool.f1-staged-apk-decode-resources", "apktool.f2-smali-grep-for-hardcoded",
	}
	seen := map[string]string{}
	for _, id := range ids {
		tool, f := flowByID(t, reg, id)
		in := fullFlowArgvInput()
		in.Approvals = map[string]bool{"dns": true, "bruteforce": true, "payloads": true}
		res, err := BuildFlowArgv(tool, f, in)
		if err != nil {
			t.Fatalf("%s: %v", id, err)
		}
		if !res.FlagsVerified {
			t.Fatalf("%s: flags not verified, source=%s", id, res.Source)
		}
		argv := strings.Join(res.Argv, " ")
		if prev, dup := seen[argv]; dup {
			t.Fatalf("%s argv identical to %s: %q", id, prev, argv)
		}
		seen[argv] = id
		t.Logf("%s :: %s", id, argv)
	}
}

// --delay unit per-tool hai: sqlmap/ghauri/xsser seconds,
// dalfox/gobuster ms. Rewrite seconds wale ko ms samajh kar
// 500 (sec) nahi banana chahiye.
func TestFlowArgvDelayUnits(t *testing.T) {
	reg := SeedFlowRegistry()
	for id, wantSub := range map[string]string{
		"ghauri.f1-classic-detect": "--delay=1.000",
		"xsser.f1-reflected-flow":  "--delay=1",
	} {
		tool, _, f, ok := LookupSeededFlow(reg, id)
		if !ok {
			// id naam seed me alag ho sakta hai; pehla flow lo
			for _, set := range reg.Sets {
				if strings.HasPrefix(id, set.Tool+".") && len(set.Flows) > 0 {
					tool, f, ok = set.Tool, set.Flows[0], true
				}
			}
		}
		if !ok {
			t.Fatalf("%s not seeded", id)
		}
		in := fullFlowArgvInput()
		in.Approvals = map[string]bool{"payloads": true, "exploit": true}
		in.HostCapRate = 1
		res, err := BuildFlowArgv(tool, f, in)
		if err != nil {
			t.Fatalf("%s (%s): %v", id, f.ID, err)
		}
		argv := strings.Join(res.Argv, " ")
		if !strings.Contains(argv, wantSub) {
			t.Fatalf("%s argv %q missing %q (delay unit bug)", f.ID, argv, wantSub)
		}
	}
}
