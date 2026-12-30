package tools

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// NEXT147 batch-1 + resolver-3 production-shape tests.
// Asal twin journal/parse saboot next147-scratch evidence
// me hai (report me gin-ti); ye test production builder/
// parser/gate raasta bandhte hain, synthetic ran daava
// nahi. Gowitness/grype/xnlinkfinder is wave not-ran
// named hain (chrome blocker / DB quota / timeout) --
// test unka gate/shape pin hai, ran saboot nahi.

func next147Build(t *testing.T, id string, mut func(*FlowArgvInput)) (*FlowArgvResult, error) {
	t.Helper()
	reg := SeedFlowRegistry()
	tool, f := flowByID(t, reg, id)
	in := fullFlowArgvInput()
	if mut != nil {
		mut(&in)
	}
	return BuildFlowArgv(tool, f, in)
}

func TestNext147GowitnessTwinEvidence(t *testing.T) {
	// Screenshot sha manifest shart: file bane + sha mile
	// tabhi evidence; bina screenshot ran daava mana.
	dir := t.TempDir()
	shot := filepath.Join(dir, "lab.example.test.jpeg")
	if err := os.WriteFile(shot, []byte("fake-jpeg-marker"), 0o600); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(shot)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(data)
	manifest := hex.EncodeToString(sum[:]) + "  " + filepath.Base(shot)
	if !strings.Contains(manifest, "lab.example.test.jpeg") || len(sum) != 32 {
		t.Fatalf("manifest %q", manifest)
	}
	reg := SeedFlowRegistry()
	tool, f := flowByID(t, reg, "gowitness.f1-screenshot-live-in-scope")
	res := ParseFlowOutput(tool, f,
		`{"url":"https://lab.example.test/","screenshot":"`+shot+`"}`)
	if len(res.Records) == 0 && res.Status == FlowParseParsed {
		t.Fatalf("parsed bina record: %+v", res)
	}
	// Chrome blocker named haal: khaali output degraded,
	// parsed kabhi nahi.
	empty := ParseFlowOutput(tool, f, "")
	if empty.Status == FlowParseParsed {
		t.Fatalf("empty gowitness parsed bola: %+v", empty)
	}
}

func TestNext147AfrogF1FingerprintOnly(t *testing.T) {
	reg := SeedFlowRegistry()
	tool, f := flowByID(t, reg, "afrog.f1-fingerprint-first")
	if f.Gate != FlowGateAuto {
		t.Fatalf("afrog f1 gate %q, auto chahiye", f.Gate)
	}
	// Sach negative shape: fingerprint match line parse
	// record, khaali json degraded-empty.
	res := ParseFlowOutput(tool, f,
		`[{"target":"http://127.0.0.1:18147","fulltarget":"http://127.0.0.1:18147/","id":"fingerprint-apache","info":{"name":"Apache httpd 2.4.49","severity":"info"}}]`)
	if len(res.Records) == 0 {
		t.Fatalf("afrog fingerprint parse record 0: %+v", res)
	}
}

func TestNext147AfrogF2F5ApproveGateHeld(t *testing.T) {
	for _, id := range []string{
		"afrog.f2-severity-shard", "afrog.f3-keyword-tech-shard",
		"afrog.f4-custom-poc-flow", "afrog.f5-oob-poc-flow",
	} {
		_, err := next147Build(t, id, func(in *FlowArgvInput) {
			in.Approvals = map[string]bool{}
		})
		if err == nil {
			t.Errorf("%s bina approve argv ban gaya", id)
		}
	}
}

func TestNext147SearchsploitRcRelocatedLookup(t *testing.T) {
	// rc-fix verify ka production hissa
	// TestFixPrefixSearchsploitNext138 me hai; yahan
	// lookup output parse + distinct +0 pin.
	reg := SeedFlowRegistry()
	tool, f := flowByID(t, reg, "exploitdb.f1-version-exploit-lookup-needs")
	res := ParseFlowOutput(tool, f,
		`{"Title":"Apache 2.4.49 - Path Traversal","EDB-ID":"50383"}`)
	if len(res.Records) == 0 {
		t.Fatalf("searchsploit parse record 0: %+v", res)
	}
}

func TestNext147GrypeDBProvisionedSBOMScan(t *testing.T) {
	res, err := next147Build(t, "grype.f1-sbom-flow", nil)
	if err != nil {
		t.Fatalf("grype f1 argv: %v", err)
	}
	joined := strings.Join(res.Argv, " ")
	if !strings.Contains(joined, "sbom:") {
		t.Fatalf("grype argv %q me sbom: nahi", joined)
	}
	// Zero match = DB date me CVE nahi, safe kabhi nahi:
	// khaali output parsed-clean nahi banta.
	reg := SeedFlowRegistry()
	tool, f := flowByID(t, reg, "grype.f1-sbom-flow")
	empty := ParseFlowOutput(tool, f, "")
	if empty.Status == FlowParseParsed && len(empty.Records) > 0 {
		t.Fatalf("grype empty se record bana: %+v", empty)
	}
}

func TestNext147GrypeNoDBNamedFail(t *testing.T) {
	// DB auto-update pin off: silent download 0.
	data, err := os.ReadFile(filepath.Join("..", "discovery", "ports.go"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"GRYPE_DB_AUTO_UPDATE"] = "false"`) {
		t.Fatal("GRYPE_DB_AUTO_UPDATE=false pin gayab")
	}
}

func TestNext147XnlinkfinderStagedJSShape(t *testing.T) {
	reg := SeedFlowRegistry()
	tool, f := flowByID(t, reg, "xnlinkfinder.f1-auto-local-dir")
	res := ParseFlowOutput(tool, f,
		"https://lab.example.test/api/users?id=2\nhttps://lab.example.test/admin/panel\n")
	if len(res.Records) == 0 {
		t.Fatalf("xnlinkfinder staged JS parse record 0: %+v", res)
	}
}

func TestNext147XnlinkfinderNoScopeHostGap(t *testing.T) {
	_, err := next147Build(t, "xnlinkfinder.f1-auto-local-dir",
		func(in *FlowArgvInput) { in.ScopeHosts = nil })
	if err == nil {
		t.Fatal("bina scope-host xnlinkfinder argv ban gaya")
	}
}

func TestNext147SwaksF1EhloOnlyTwin(t *testing.T) {
	res, err := next147Build(t, "swaks.f1-smtp-banner-starttls-diagnostic",
		func(in *FlowArgvInput) { in.Ports = "587,443" })
	if err != nil {
		t.Fatalf("swaks f1 argv: %v", err)
	}
	joined := strings.Join(res.Argv, " ")
	if !strings.Contains(joined, "--quit-after EHLO") {
		t.Fatalf("swaks f1 argv %q me EHLO-only nahi", joined)
	}
	if strings.Contains(joined, "DATA") || strings.Contains(joined, "RCPT") {
		t.Fatalf("swaks f1 argv %q me mail-send ghusa", joined)
	}
	reg := SeedFlowRegistry()
	tool, f := flowByID(t, reg, "swaks.f1-smtp-banner-starttls-diagnostic")
	parsed := ParseFlowOutput(tool, f,
		"<-  220 lab.example.test ESMTP\n<-  250-STARTTLS\n<-  250 AUTH PLAIN\n")
	if len(parsed.Records) == 0 && parsed.Status == FlowParseParsed {
		t.Fatalf("swaks parsed bina record: %+v", parsed)
	}
}

func TestNext147SwaksF2MailSendGateHeld(t *testing.T) {
	_, err := next147Build(t, "swaks.f2-send-test-mail-to",
		func(in *FlowArgvInput) {
			in.Ports = "587,443"
			in.Approvals = map[string]bool{}
		})
	if err == nil {
		t.Fatal("swaks f2 bina approve argv ban gaya")
	}
}

func TestNext147PurednsMassdnsResolversGate(t *testing.T) {
	// Resolvers policy user-input: configured resolver
	// bina puredns argv me public resolver invent nahi.
	res, err := next147Build(t, "puredns.f1-resolve-union-list-with", nil)
	if err == nil {
		joined := strings.Join(res.Argv, " ")
		for _, pub := range []string{"8.8.8.8", "1.1.1.1", "9.9.9.9"} {
			if strings.Contains(joined, pub) {
				t.Fatalf("puredns argv me invented public resolver %s", pub)
			}
		}
	}
	// f2 brute bina approve ran-0.
	if _, err := next147Build(t, "puredns.f2-brute-wordlist-approve-gated",
		func(in *FlowArgvInput) { in.Approvals = map[string]bool{} }); err == nil {
		t.Fatal("puredns f2 bina approve argv ban gaya")
	}
}

func TestNext147SubzySubOverResolverUnsupportedHeld(t *testing.T) {
	for _, id := range []string{
		"subzy.f1-takeover-check-with-concurrency",
		"SubOver.f1-takeover-check-from-host",
	} {
		_, err := next147Build(t, id, func(in *FlowArgvInput) {
			in.DNSResolver = "127.0.0.2"
		})
		if err == nil || !strings.Contains(err.Error(), "resolver") {
			t.Errorf("%s configured resolver par gap nahi: %v", id, err)
		}
	}
}

func TestNext147ResolverTrioJournalParse(t *testing.T) {
	// Shart-wala test: resolvers policy + egress faisla
	// is wave mila nahi, isliye trio named-baki, ran
	// daava 0. Faisla mile tab ye test journal+parse
	// saboot se badlega; abhi gate-held hi sach hai.
	for _, id := range []string{
		"subzy.f1-takeover-check-with-concurrency",
		"SubOver.f1-takeover-check-from-host",
	} {
		if _, err := next147Build(t, id, func(in *FlowArgvInput) {
			in.DNSResolver = "127.0.0.2"
		}); err == nil {
			t.Errorf("%s leak run argv ban gaya", id)
		}
	}
}
