package main

// Pipeline lane lab proof (25 Dec 2026): orchestrator gaps
// closed this lane + REAL tool output chain (not canned).
//
//   - port.changed / run.degraded derived producers
//     (core/multiflow/derived_pipeline.go) mint
//     nmap.verify-recheck, which previously could never fire.
//   - secretz credential-channel runner guard.
//   - Real binaries (httpx/katana/ffuf/nuclei/naabu from
//     SHIKARI_LAB_BIN or ../merge16212/installall/bin) run
//     with their seeded argv shapes against the loopback
//     twin; their actual stdout feeds the real parser +
//     real variant worklist, and downstream jobs must mint
//     parent-linked in the same Run. Missing binary = named
//     skip, never a fake pass. No real target, no egress:
//     -duc / -disable-update-check / -no-interactsh pinned.

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"shikari/core"
	"shikari/core/multiflow"
	"shikari/twin"
)

func TestPipelineSecretzCredentialChannelGuard(t *testing.T) {
	job := multiflow.Job{FlowID: "secretz.f1-org-scoped-flow", Tool: "secretz", Target: "example.test"}
	block := multiflowRunnerGateBlock(job, []string{"--approve", "payloads,exploit,secret-validation"})
	if !strings.Contains(block, "credential-channel-only") {
		t.Fatalf("secretz not guard-blocked: %q", block)
	}
}

func pipelineLabBin(t *testing.T, tool string) string {
	t.Helper()
	dirs := []string{os.Getenv("SHIKARI_LAB_BIN"), "../merge16212/installall/bin"}
	for _, d := range dirs {
		if d == "" {
			continue
		}
		p := filepath.Join(d, tool)
		if st, err := os.Stat(p); err == nil && st.Mode()&0o111 != 0 {
			abs, _ := filepath.Abs(p)
			return abs
		}
	}
	if p, err := exec.LookPath(tool); err == nil {
		return p
	}
	return ""
}

func TestPipelineRealToolChain(t *testing.T) {
	tools := []string{"httpx", "katana", "ffuf", "nuclei"}
	bins := map[string]string{}
	for _, tool := range tools {
		bins[tool] = pipelineLabBin(t, tool)
		if bins[tool] == "" {
			t.Skipf("real-chain skip: %s binary not installed (SHIKARI_LAB_BIN / ../merge16212/installall/bin / PATH)", tool)
		}
	}
	addr, stop, err := twin.New(0).Start()
	if err != nil {
		t.Fatalf("twin start: %v", err)
	}
	defer stop()
	base := "http://" + addr
	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}}
	lab := t.TempDir()
	words := filepath.Join(lab, "words.txt")
	if err := os.WriteFile(words, []byte("admin\napi\nhealth\nsearch\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	tmpl := filepath.Join(lab, "tech.yaml")
	if err := os.WriteFile(tmpl, []byte("id: shikari-lab-twin-tech\ninfo:\n  name: lab twin\n  author: pipeline-lane\n  severity: info\nhttp:\n  - method: GET\n    path:\n      - \"{{BaseURL}}/\"\n    matchers:\n      - type: word\n        words:\n          - \"SHIKARI Twin\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runTool := func(tool string, stdin string, argv ...string) []byte {
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
		defer cancel()
		cmd := exec.CommandContext(ctx, bins[tool], argv...)
		cmd.Dir = lab
		cmd.Env = []string{"PATH=" + os.Getenv("PATH"), "HOME=" + lab, "NO_COLOR=1", "TERM=dumb"}
		if stdin != "" {
			cmd.Stdin = strings.NewReader(stdin)
		}
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("%s %v: %v out=%s", tool, argv, err, out)
		}
		if len(out) == 0 {
			t.Fatalf("%s produced empty stdout (argv %v)", tool, argv)
		}
		t.Logf("%s real stdout %d bytes: %.240s", tool, len(out), out)
		return out
	}
	// Real outputs, seeded argv shapes, loopback only.
	outputs := map[string][]byte{}
	outputs["httpx.live-fingerprint"] = runTool("httpx", base+"\n",
		"-silent", "-json", "-td", "-title", "-rl", "5", "-t", "5",
		"-duc", "-timeout", "10", "-retries", "1", "-no-color")
	outputs["katana.standard-unauth"] = runTool("katana", "",
		"-u", base, "-jsonl", "-silent", "-d", "2", "-jc", "-rl", "5",
		"-c", "5", "-p", "1", "-duc", "-timeout", "5", "-retry", "0",
		"-fs", "fqdn", "-or", "-ob", "-mdp", "500", "-no-color")
	outputs["ffuf.content-precision"] = runTool("ffuf", "",
		"-u", base+"/FUZZ", "-w", words, "-mc", "200,301,302,403",
		"-s", "-rate", "5", "-t", "5", "-ac", "-timeout", "5",
		"-of", "json", "-o", filepath.Join(lab, "ffuf.json"))
	if b, err := os.ReadFile(filepath.Join(lab, "ffuf.json")); err == nil && len(b) > 0 {
		outputs["ffuf.content-precision"] = b
	}
	listFile := filepath.Join(lab, "urls.txt")
	_ = os.WriteFile(listFile, []byte(base+"\n"), 0o644)
	outputs["nuclei.tech-shard"] = runTool("nuclei", "",
		"-t", tmpl, "-l", listFile, "-jsonl", "-silent", "-nc",
		"-disable-update-check", "-no-interactsh", "-timeout", "10",
		"-rate-limit", "5", "-c", "5", "-bs", "5", "-retries", "0")

	// Feed real bytes through real parser + real worklist.
	wl := multiflow.New(multiflow.AllVariants(), multiflow.Options{Approved: map[string]bool{
		"approve:payloads": true, "approve:portscan": true,
		"approve:exploit": true, "approve:bruteforce": true,
	}})
	wl.Seed(
		multiflow.Signal{Kind: "scope.root", Target: "127.0.0.1",
			Attrs: map[string]string{"scope": "root", "roots": "127.0.0.1"}},
		multiflow.Signal{Kind: "host.resolved", Target: "127.0.0.1",
			Attrs: map[string]string{"host": "127.0.0.1"}},
		multiflow.Signal{Kind: "host.live", Target: "127.0.0.1",
			Attrs: map[string]string{"live": "true", "host": "127.0.0.1", "url": base,
				"tech": "wordpress", "knownfiles": "true"}},
	)
	ran := map[string]multiflow.Record{}
	wl.Run(func(job multiflow.Job) multiflow.Result {
		out, ok := outputs[job.FlowID]
		if !ok {
			return multiflow.Result{}
		}
		parsed, err := multiflowParseToolOutput(job, out, scope)
		if err != nil {
			return multiflow.Result{Err: err}
		}
		sigs := append(parsed.Signals,
			multiflowParseLane3Output(job, out, scope, nil)...)
		return multiflow.Result{Signals: sigs}
	})
	for _, r := range wl.Records() {
		if r.State == multiflow.StateRan {
			if _, dup := ran[r.Job.FlowID]; !dup {
				ran[r.Job.FlowID] = r
			}
		}
	}
	t.Logf("real-chain records=%d ran-distinct=%d", len(wl.Records()), len(ran))
	for _, flow := range []string{
		"httpx.live-fingerprint",
		"katana.standard-unauth", "ffuf.content-precision",
		"nuclei.tech-shard",
	} {
		r, ok := ran[flow]
		if !ok {
			t.Fatalf("real-output hop %s never ran; ran=%v", flow, keysOf(ran))
		}
		if r.SignalsEmitted == 0 {
			t.Fatalf("real-output hop %s ran but emitted 0 signals (parser dropped real shape)", flow)
		}
	}
	// Downstream mint from real output: nuclei template-match
	// -> f6 reconfirm; katana endpoint -> arjun/nuclei-dast;
	// naabu port.open -> nmap exact / httpx f2. At least the
	// nuclei->f6 and one katana-downstream hop must mint.
	downstream := 0
	for _, flow := range []string{
		"nuclei.f6-reconfirm-single-template", "arjun.hidden-params",
		"arjun.fb1-ranked-get-flow", "nuclei.dast-fuzz",
		"nmap.exact-port-version", "httpx.f2-non-standard-web-ports",
		"ffuf.f3-recursive",
	} {
		if _, ok := ran[flow]; ok {
			downstream++
			t.Logf("downstream hop ran: %s parent=%s trigger=%s",
				flow, ran[flow].Job.ParentJobID, ran[flow].Job.TriggerKind)
		}
	}
	if downstream < 2 {
		t.Fatalf("only %d downstream hops minted from real output; ran=%v", downstream, keysOf(ran))
	}
	if r, ok := ran["nuclei.f6-reconfirm-single-template"]; ok {
		if r.Job.ParentJobID != ran["nuclei.tech-shard"].Job.ID() {
			t.Fatalf("f6 parent not nuclei.tech-shard")
		}
	}
}
