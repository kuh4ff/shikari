package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"shikari/core"
	"shikari/tools"
)

// NEXT16B hunt accounting pins. NEXT15 lab registry (ran 121,
// skipped 41, blocked 62+2+1, degraded 2, starved 3, NA 37)
// ek-ek audit: signal 11 + not-scheduled 11 rows "verdict
// journal me recorded nahi (unknown)" bolti thi, lekin
// multiflow-accounting.jsonl me per-flow scheduling verdict
// recorded tha (443 distinct flow, latest checkpoint
// pre-external) -- registry use padhta hi nahi tha aur bundle
// me ledger ship bhi nahi hota tha. Verdict ke hisaab se
// sslscan/whois/openssl/sigsubs saare flow not-applicable
// (IP-literal plain-http twin), testssl/dnsrecon/puredns
// approve-required, cloud-enum/gotator/s3enum missing-input,
// cewl lease-uncovered, baaki not-triggered/signal-absent.
// Ran isse badhta nahi: verdict sirf non-run ki recorded
// wajah hai, coverage kabhi nahi; approve/manual gates
// sacred, exploit bina approve ran 0 waisa hi.

func next16bVerdict(tool string, flows ...schedulingFlowVerdict) map[string]*schedulingVerdict {
	return map[string]*schedulingVerdict{
		strings.ToLower(tool): {
			Tool: tool, Checkpoint: "pre-external",
			Source: "multiflow-accounting.jsonl", Flows: flows,
		},
	}
}

func next16bClassify(t *testing.T, name string, verdict map[string]*schedulingVerdict) (string, string) {
	t.Helper()
	snap := &resolutionSnapshot{
		Present:         map[string]bool{strings.ToLower(name): true},
		Missing:         map[string]bool{},
		PlatformBlocked: map[string]string{},
		Source:          "install-consent.json",
	}
	tool := tools.Tool{Name: name, Binary: name, Category: "discovery", Platforms: []string{"linux/amd64"}}
	return classifyToolNoEvidence(tool, tools.ToolContract{
		Name: name, FeedsHunt: true, FlowClass: "web-pipeline", Trigger: "signal",
	}, true, runApprovals{Resolution: snap, Scheduling: verdict})
}

func TestNext16bRecordedVerdictStatuses(t *testing.T) {
	// All flows not-applicable -> row not-applicable, unknown
	// claim gayab, per-flow wajah named.
	st, reason := next16bClassify(t, "sslscan", next16bVerdict("sslscan",
		schedulingFlowVerdict{FlowID: "sslscan.f1-cipher-protocol-flow", State: "blocked", Reason: "not-applicable:sslscan: TLS tool, proven origin http://127.0.0.1:12799 is plain http -- no TLS surface"},
		schedulingFlowVerdict{FlowID: "sslscan.f2-cert-flow", State: "blocked", Reason: "not-applicable:sslscan: TLS tool, proven origin http://127.0.0.1:12799 is plain http -- no TLS surface"},
	))
	if st != "not-applicable" || !strings.Contains(reason, "recorded scheduling verdict") ||
		!strings.Contains(reason, "sslscan.f1-cipher-protocol-flow") ||
		strings.Contains(reason, "unknown, guessed nahi") {
		t.Fatalf("sslscan verdict row = %s %q", st, reason)
	}
	if state, _ := core.CannotRunState(reason); state != "cannot-run:no-surface" {
		t.Fatalf("sslscan named_state = %q, want cannot-run:no-surface", state)
	}

	// Approve-required flow -> blocked approve-gated, gate
	// sacred (verdict unlock nahi karta).
	st, reason = next16bClassify(t, "testssl", next16bVerdict("testssl",
		schedulingFlowVerdict{FlowID: "testssl.f1-deep-flow", State: "blocked", Reason: "approve-required:approve:network-enum"},
		schedulingFlowVerdict{FlowID: "testssl.f2-starttls-flow", State: "blocked", Reason: "not-applicable:testssl: TLS tool, plain http -- no TLS surface"},
	))
	if st != "blocked" || !strings.HasPrefix(reason, "blocked: approve-gated") ||
		!strings.Contains(reason, "approve-required:approve:network-enum") {
		t.Fatalf("testssl verdict row = %s %q", st, reason)
	}
	if state, _ := core.CannotRunState(reason); state != "cannot-run:approve-gated" {
		t.Fatalf("testssl named_state = %q, want cannot-run:approve-gated", state)
	}

	// Missing-input -> blocked config-missing, install action
	// kabhi nahi.
	st, reason = next16bClassify(t, "cloud-enum", next16bVerdict("cloud-enum",
		schedulingFlowVerdict{FlowID: "cloud-enum.f1-keyword-based-bucket-app", State: "blocked", Reason: "missing-input:flow argv gap missing-input: cloud-enum.f1 needs placeholder {keyword}"},
	))
	if st != "blocked" || !strings.HasPrefix(reason, "blocked: config-missing") {
		t.Fatalf("cloud-enum verdict row = %s %q", st, reason)
	}
	if state, action := core.CannotRunState(reason); state != "cannot-run:config-missing" ||
		strings.Contains(action, "Install the missing tool") {
		t.Fatalf("cloud-enum named/action = %q / %q", state, action)
	}

	// Lease-uncovered -> skipped, named lease (budget nahi).
	st, reason = next16bClassify(t, "cewl", next16bVerdict("cewl",
		schedulingFlowVerdict{FlowID: "cewl.f1-target-derived-wordlist-from", State: "deferred", Reason: "max-jobs:20"},
		schedulingFlowVerdict{FlowID: "cewl.f2-depth-bounded-spider-wordlist", State: "blocked", Reason: "lease-uncovered:argv carries no derivable (hosts, rate) lease slice"},
		schedulingFlowVerdict{FlowID: "cewl.f3-email-person-extraction-osint", State: "manual", Reason: "manual:task-card:person-osint-privacy"},
	))
	if st != "skipped" || !strings.HasPrefix(reason, "skipped: lease-uncovered") {
		t.Fatalf("cewl verdict row = %s %q", st, reason)
	}
	if state, _ := core.CannotRunState(reason); state != "cannot-run:lease-uncovered" {
		t.Fatalf("cewl named_state = %q, want cannot-run:lease-uncovered", state)
	}

	// Not-triggered -> skipped signal, recorded action
	// "recorded nahi hai" nahi bolta.
	st, reason = next16bClassify(t, "cdnstrip", next16bVerdict("cdnstrip",
		schedulingFlowVerdict{FlowID: "cdnstrip.f1-strip-cdn-ips-from", State: "not-triggered", Reason: "not-triggered:no-trigger-kind-present:ip.resolved"},
	))
	if st != "skipped" || !strings.Contains(reason, "not-triggered:no-trigger-kind-present:ip.resolved") ||
		strings.Contains(reason, "unknown, guessed nahi") {
		t.Fatalf("cdnstrip verdict row = %s %q", st, reason)
	}
	if state, action := core.CannotRunState(reason); state != "cannot-run:signal" ||
		!strings.Contains(action, "Recorded scheduling verdict") ||
		strings.Contains(action, "recorded nahi hai") {
		t.Fatalf("cdnstrip named/action = %q / %q", state, action)
	}
}

func TestNext16bNoVerdictKeepsHonestUnknown(t *testing.T) {
	// Ledger absent (purana run / multiflow off): NEXT15 wala
	// honest-unknown waisa hi, guessed verdict kabhi nahi.
	st, reason := next16bClassify(t, "cdnstrip", nil)
	if st != "skipped" || !strings.Contains(reason, "unknown, guessed nahi") ||
		strings.Contains(reason, "recorded scheduling verdict") {
		t.Fatalf("no-verdict row = %s %q", st, reason)
	}
}

func TestNext16bLoadSchedulingVerdictsLatestPerFlow(t *testing.T) {
	dir := t.TempDir()
	ledger := strings.Join([]string{
		`{"checkpoint":"hunt-start","flow_id":"sslscan.f1-x","tool":"sslscan","state":"blocked","reason":"tool-missing:sslscan","executed":false}`,
		`{"checkpoint":"pre-external","flow_id":"sslscan.f1-x","tool":"sslscan","state":"blocked","reason":"not-applicable:sslscan: plain http","executed":false}`,
		`{"checkpoint":"pre-external","flow_id":"ffuf.f1-y","tool":"ffuf","state":"ran","reason":"ran","executed":true}`,
		`{"checkpoint":"pre-external","flow_id":"ffuf.f2-z","tool":"ffuf","state":"blocked","reason":"approve-required:approve:payloads","executed":false}`,
		`not json`,
		``,
	}, "\n")
	if err := os.WriteFile(filepath.Join(dir, "multiflow-accounting.jsonl"), []byte(ledger), 0o644); err != nil {
		t.Fatal(err)
	}
	got := loadSchedulingVerdicts(dir)
	v := got["sslscan"]
	if v == nil || len(v.Flows) != 1 || v.Checkpoint != "pre-external" ||
		!strings.HasPrefix(v.Flows[0].Reason, "not-applicable:") {
		t.Fatalf("sslscan latest verdict = %+v", v)
	}
	// Executed flow wala tool verdict nahi leta: absence ko
	// scheduling label se paper-over nahi karna.
	if _, ok := got["ffuf"]; ok {
		t.Fatalf("executed tool ko scheduling verdict mila: %+v", got["ffuf"])
	}
	// Bundle journal/ dir se bhi padhta hai (regeneration).
	dir2 := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir2, "journal"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir2, "journal", "multiflow-accounting.jsonl"), []byte(ledger), 0o644); err != nil {
		t.Fatal(err)
	}
	if loadSchedulingVerdicts(dir2)["sslscan"] == nil {
		t.Fatal("bundle journal/ ledger se verdict nahi mila")
	}
	if loadSchedulingVerdicts(t.TempDir()) != nil {
		t.Fatal("ledger absent par verdict invent hua")
	}
}
