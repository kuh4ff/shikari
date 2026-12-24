package external

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"shikari/core"
)

// writeTemplates plants n runnable http templates (severity low,
// tag exposure) under http/test.
func writeTemplates(t *testing.T, dir string, n int) {
	t.Helper()
	for i := 0; i < n; i++ {
		writeTemplateFile(t, dir, fmt.Sprintf("http/test/tmpl-%03d.yaml", i),
			"id: tmpl\ninfo:\n  name: T\n  severity: low\n  tags: exposure,test\nhttp:\n  - method: GET\n    path:\n      - \"{{BaseURL}}/\"\n")
	}
}

func writeTemplateFile(t *testing.T, dir, rel, body string) {
	t.Helper()
	full := filepath.Join(dir, filepath.FromSlash(rel))
	if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(full, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

var lowExposureFilter = nucleiTemplateFilter{Severity: "low", Tag: "exposure"}

// Resume: run 1 completes a shard, run 2 (fresh load from disk)
// dispatches the NEXT templates, never the same first slice.
func TestNucleiLedgerResumeAdvances(t *testing.T) {
	t.Setenv(NucleiStateDirEnv, t.TempDir())
	tdir := t.TempDir()
	writeTemplates(t, tdir, 90)
	roots := []string{"https://example.test"}
	// rate 1, 60s: budget = 1*60*0.5/1 = 30 (laneB safety)
	l1, err := planNucleiShard(tdir, roots, "sig", 1, time.Minute, lowExposureFilter)
	if err != nil {
		t.Fatal(err)
	}
	if len(l1.shard) != 30 || l1.Total != 90 || l1.RawTotal != 90 || l1.FilteredOut != 0 {
		t.Fatalf("shard=%d total=%d raw=%d filtered=%d, want 30/90/90/0",
			len(l1.shard), l1.Total, l1.RawTotal, l1.FilteredOut)
	}
	if err := l1.commit("clean"); err != nil {
		t.Fatal(err)
	}
	l2, err := planNucleiShard(tdir, roots, "sig", 1, time.Minute, lowExposureFilter)
	if err != nil {
		t.Fatal(err)
	}
	if len(l2.Done) != 30 || len(l2.shard) != 30 {
		t.Fatalf("resume done=%d shard=%d, want 30/30", len(l2.Done), len(l2.shard))
	}
	for _, rel := range l2.shard {
		for _, first := range l1.shard {
			if rel == first {
				t.Fatalf("resume re-dispatched %s from first shard", rel)
			}
		}
	}
	if err := l2.commit("clean"); err != nil {
		t.Fatal(err)
	}
	l2b, err := planNucleiShard(tdir, roots, "sig", 1, time.Minute, lowExposureFilter)
	if err != nil {
		t.Fatal(err)
	}
	if len(l2b.Done) != 60 || len(l2b.shard) != 30 {
		t.Fatalf("third shard done=%d shard=%d, want 60/30", len(l2b.Done), len(l2b.shard))
	}
	if err := l2b.commit("clean"); err != nil {
		t.Fatal(err)
	}
	// Cycle complete: next plan is a fresh labelled cycle.
	l3, err := planNucleiShard(tdir, roots, "sig", 1, time.Minute, lowExposureFilter)
	if err != nil {
		t.Fatal(err)
	}
	if l3.Cycles != 1 || len(l3.Done) != 0 {
		t.Fatalf("cycle=%d done=%d, want 1/0 after full coverage", l3.Cycles, len(l3.Done))
	}
}

// Timeout marks nothing done and halves the next shard (persisted).
func TestNucleiLedgerTimeoutHalves(t *testing.T) {
	t.Setenv(NucleiStateDirEnv, t.TempDir())
	tdir := t.TempDir()
	writeTemplates(t, tdir, 90)
	roots := []string{"https://example.test"}
	l1, err := planNucleiShard(tdir, roots, "sig", 1, time.Minute, lowExposureFilter)
	if err != nil {
		t.Fatal(err)
	}
	if err := l1.commit("timeout"); err != nil {
		t.Fatal(err)
	}
	l2, err := planNucleiShard(tdir, roots, "sig", 1, time.Minute, lowExposureFilter)
	if err != nil {
		t.Fatal(err)
	}
	if len(l2.Done) != 0 {
		t.Fatalf("timeout marked %d done, want 0", len(l2.Done))
	}
	if len(l2.shard) >= len(l1.shard) {
		t.Fatalf("shard after timeout = %d, want < %d", len(l2.shard), len(l1.shard))
	}
	// Clean exit recovers scale toward 1 (AIMD): 0.5 -> 1, so
	// one timeout does not halve the shard forever.
	if err := l2.commit("clean"); err != nil {
		t.Fatal(err)
	}
	l3, err := planNucleiShard(tdir, roots, "sig", 1, time.Minute, lowExposureFilter)
	if err != nil {
		t.Fatal(err)
	}
	if l3.ShardScale != 1 {
		t.Fatalf("scale after clean = %v, want recovered 1", l3.ShardScale)
	}
}

// Different filter signature / roots = different ledger, no shared
// coverage.
func TestNucleiLedgerKeySeparation(t *testing.T) {
	t.Setenv(NucleiStateDirEnv, t.TempDir())
	tdir := t.TempDir()
	writeTemplates(t, tdir, 30)
	l1, err := planNucleiShard(tdir, []string{"https://a.test"}, "sev=low tag=exposure", 1, time.Minute, lowExposureFilter)
	if err != nil {
		t.Fatal(err)
	}
	if err := l1.commit("clean"); err != nil {
		t.Fatal(err)
	}
	l2, err := planNucleiShard(tdir, []string{"https://a.test"}, "sev=low", 1, time.Minute, nucleiTemplateFilter{Severity: "low"})
	if err != nil {
		t.Fatal(err)
	}
	if len(l2.Done) != 0 {
		t.Fatalf("sev=low ledger inherited %d done from sev=low+tag ledger", len(l2.Done))
	}
	l3, err := planNucleiShard(tdir, []string{"https://b.test"}, "sev=low tag=exposure", 1, time.Minute, lowExposureFilter)
	if err != nil {
		t.Fatal(err)
	}
	if len(l3.Done) != 0 {
		t.Fatalf("other-root ledger inherited %d done", len(l3.Done))
	}
}

// Shard cost-budget math: more targets / lower rate = smaller
// per-target cost budget. No template-count floor: at 200
// targets the old floor of 20 templates dispatched ~8,000
// requests into a 1,125-request budget (guaranteed timeout).
func TestNucleiShardBudgetMath(t *testing.T) {
	cases := []struct {
		rate    int
		timeout time.Duration
		targets int
		scale   float64
		want    int
	}{
		{5, 5 * time.Minute, 1, 1, 750}, // laneB safety 0.5
		{5, 5 * time.Minute, 5, 1, 150},
		{1, 5 * time.Minute, 1, 1, 150},
		{5, 5 * time.Minute, 34, 1, 22}, // lab: 5x300x0.5/34
		{5, 5 * time.Minute, 200, 1, 3}, // no floor above budget
		{5, 5 * time.Minute, 34, 0.5, 11},
		{5, 5 * time.Minute, 200, 0.05, 1}, // halving shrinks, min 1
		{100, 15 * time.Minute, 1, 1, 45000},
		{5, 5 * time.Minute, 6, 1, 125}, // laneB target cap: 0.149 was 30 targets -> 37
		{5, 5 * time.Minute, 30, 1, 25}, // old 30-target pricing, for the record
	}
	for _, c := range cases {
		if got := nucleiShardCostBudget(c.rate, c.timeout, c.targets, c.scale); got != c.want {
			t.Fatalf("costBudget(rate=%d timeout=%s targets=%d scale=%v) = %d, want %d",
				c.rate, c.timeout, c.targets, c.scale, got, c.want)
		}
	}
}

// Timeout-fix regression (lab acceptance 2026-12-18): the lab
// shard's 33 templates cost 59 requests/target by max-request
// (not 33), so count-based packing queued ~2,006 requests at
// 5/s into a 300s timeout. Cost packing must stop at the
// 22-cost budget (laneB safety 0.5): 16 templates, est
// 22x34=748 requests (~150s dispatch), never the full 33.
func TestNucleiShardPacksByCostLabMath(t *testing.T) {
	t.Setenv(NucleiStateDirEnv, t.TempDir())
	tdir := t.TempDir()
	labCosts := []int{1, 1, 1, 1, 2, 1, 1, 1, 1, 2, 1, 2, 2, 1, 3, 1, 1, 8, 1, 1,
		1, 2, 4, 1, 1, 1, 5, 1, 1, 5, 1, 1, 2} // sums to 59
	for i, c := range labCosts {
		writeTemplateFile(t, tdir, fmt.Sprintf("http/misconfiguration/t%02d.yaml", i),
			fmt.Sprintf("id: t%d\ninfo:\n  severity: low\n  tags: exposure\n  metadata:\n    max-request: %d\nhttp:\n  - method: GET\n    path:\n      - \"{{BaseURL}}/\"\n", i, c))
	}
	roots := make([]string, 34)
	for i := range roots {
		roots[i] = fmt.Sprintf("http://127.0.0.1:12777/ep%d", i)
	}
	led, err := planNucleiShard(tdir, roots, "sig", 5, 5*time.Minute, lowExposureFilter)
	if err != nil {
		t.Fatal(err)
	}
	if len(led.shard) != 16 || led.LastShardCost != 22 {
		t.Fatalf("shard=%d templates cost=%d, want 16 templates cost 22 (budget 22/target)",
			len(led.shard), led.LastShardCost)
	}
	if sum := led.summary(); !strings.Contains(sum, "est_req=22x34=748 at 5/s") {
		t.Fatalf("summary must name the request estimate: %s", sum)
	}
	// Cache-warm replan agrees (costs survive the cache).
	led2, err := planNucleiShard(tdir, roots, "sig", 5, 5*time.Minute, lowExposureFilter)
	if err != nil {
		t.Fatal(err)
	}
	if len(led2.shard) != 16 || led2.LastShardCost != 22 {
		t.Fatalf("cached shard=%d cost=%d, want 16/22", len(led2.shard), led2.LastShardCost)
	}
}

// No floor above budget, and a single oversize template still
// goes alone (progress) with the oversize labelled.
func TestNucleiShardNoFloorAndOversize(t *testing.T) {
	t.Setenv(NucleiStateDirEnv, t.TempDir())
	tdir := t.TempDir()
	writeTemplates(t, tdir, 90) // cost 1 each
	roots := make([]string, 200)
	for i := range roots {
		roots[i] = fmt.Sprintf("https://h%d.test", i)
	}
	led, err := planNucleiShard(tdir, roots, "sig", 5, 5*time.Minute, lowExposureFilter)
	if err != nil {
		t.Fatal(err)
	}
	if len(led.shard) != 3 || led.LastShardCost != 3 {
		t.Fatalf("200-target shard=%d cost=%d, want 3/3 (budget 3, no floor 20)",
			len(led.shard), led.LastShardCost)
	}

	tdir2 := t.TempDir()
	writeTemplateFile(t, tdir2, "http/big.yaml",
		"id: big\ninfo:\n  severity: low\n  tags: exposure\n  metadata:\n    max-request: 204\nhttp:\n  - method: GET\n")
	writeTemplates(t, tdir2, 3)
	led2, err := planNucleiShard(tdir2, roots[:34], "sig", 5, 5*time.Minute, lowExposureFilter)
	if err != nil {
		t.Fatal(err)
	}
	if len(led2.shard) != 1 || led2.LastShardCost != 204 {
		t.Fatalf("oversize shard=%v cost=%d, want the single 204-cost template alone",
			led2.shard, led2.LastShardCost)
	}
	if sum := led2.summary(); !strings.Contains(sum, "OVERSIZE") {
		t.Fatalf("summary must label oversize: %s", sum)
	}
}

// Cost parse: declared max-request wins; undeclared falls back
// to path/block count; undeclared payloads are floored.
func TestNucleiTemplateCostParse(t *testing.T) {
	tdir := t.TempDir()
	cases := []struct {
		name, body string
		want       int
	}{
		{"declared.yaml", "id: a\ninfo:\n  severity: low\n  tags: exposure\n  metadata:\n    max-request: 8\nhttp:\n  - method: GET\n    path:\n      - \"{{BaseURL}}/a\"\n", 8},
		{"paths.yaml", "id: b\ninfo:\n  severity: low\n  tags: exposure\nhttp:\n  - method: GET\n    path:\n      - \"{{BaseURL}}/a\"\n      - \"{{BaseURL}}/b\"\n      - \"{{BaseURL}}/c\"\n", 3},
		{"blocks.yaml", "id: c\ninfo:\n  severity: low\n  tags: exposure\nhttp:\n  - method: GET\n    path:\n      - \"{{BaseURL}}/a\"\n  - method: GET\n    path:\n      - \"{{BaseURL}}/b\"\n", 2},
		{"payloads.yaml", "id: d\ninfo:\n  severity: low\n  tags: exposure\nhttp:\n  - method: GET\n    payloads:\n      p:\n        - a\n        - b\n    path:\n      - \"{{BaseURL}}/{{p}}\"\n", 10},
		{"bare.yaml", "id: e\ninfo:\n  severity: low\n  tags: exposure\nhttp:\n  - method: GET\n", 1},
	}
	for _, c := range cases {
		writeTemplateFile(t, tdir, c.name, c.body)
		meta := parseNucleiTemplateHead(filepath.Join(tdir, c.name))
		if got := meta.cost(); got != c.want {
			t.Fatalf("%s cost=%d (meta %+v), want %d", c.name, got, meta, c.want)
		}
	}
}

// Blind lane matrix: opt-in env + interactsh server only.
func TestNucleiBlindServerMatrix(t *testing.T) {
	scope := &core.Scope{OASTURL: "https://oast.pro"}
	if srv, why := nucleiBlindServer(scope); srv != "" || !strings.Contains(why, NucleiBlindEnv) {
		t.Fatalf("no opt-in: srv=%q why=%q", srv, why)
	}
	t.Setenv(NucleiBlindEnv, "1")
	if srv, _ := nucleiBlindServer(scope); srv != "oast.pro" {
		t.Fatalf("interactsh OAST: srv=%q, want oast.pro", srv)
	}
	if srv, why := nucleiBlindServer(&core.Scope{OASTURL: "https://abc.webhook.site/x"}); srv != "" || !strings.Contains(why, "webhook") {
		t.Fatalf("webhook OAST: srv=%q why=%q", srv, why)
	}
	if srv, why := nucleiBlindServer(&core.Scope{}); srv != "" || !strings.Contains(why, "no OAST") {
		t.Fatalf("no OAST: srv=%q why=%q", srv, why)
	}
	if srv, _ := nucleiBlindServer(nil); srv != "" {
		t.Fatalf("nil scope: srv=%q, want off", srv)
	}
}

// argvEx: granted rate, shard list and -iserver land in argv;
// baseline wrapper stays byte-identical (-no-interactsh, rate 5).
func TestNucleiArgvExBlindRateShard(t *testing.T) {
	base := strings.Join(nucleiArgv("/bin/nuclei", []string{"/tdir"}, "/tmp/t.txt", "/tmp/o.jsonl", "", core.RunOptions{}, nil, []string{"https://example.test"}), " ")
	if !strings.Contains(base, "-no-interactsh") || !strings.Contains(base, "-rate-limit 5") || !strings.Contains(base, "-t /tdir") {
		t.Fatalf("baseline argv changed: %s", base)
	}
	ex := strings.Join(nucleiArgvEx("/bin/nuclei", []string{"/tdir"}, "/tmp/t.txt", "/tmp/o.jsonl", "", core.RunOptions{}, nil, []string{"https://example.test"},
		nucleiRunParams{Rate: 2, TemplateList: "/tmp/shard.txt", InteractshServer: "oast.pro"}), " ")
	if strings.Contains(ex, "-no-interactsh") || !strings.Contains(ex, "-iserver oast.pro") {
		t.Fatalf("blind argv wrong: %s", ex)
	}
	if !strings.Contains(ex, "-rate-limit 2") || !strings.Contains(ex, "-t /tmp/shard.txt") {
		t.Fatalf("rate/shard argv wrong: %s", ex)
	}
	// Safety pins survive every lane.
	for _, pin := range []string{"-etags intrusive,dos,fuzz,bruteforce,default-login", "-ept headless,code,javascript,file", "-retries 0", "-or", "-ot"} {
		if !strings.Contains(ex, pin) {
			t.Fatalf("argvEx lost safety pin %s: %s", pin, ex)
		}
	}
}

// Fixwave lane A P0: the shard is drawn only from templates
// runnable under the argv filters. Fixture mirrors the dist
// bundle layout that FTL'd: cloud/code templates sort first
// alphabetically and are code-protocol, so the old shard was
// 100% excluded by -ept. Every shard template must now match
// protocol allowlist + severity + tag, with exact distinct
// raw/runnable/filtered counts.
func TestNucleiPrefilterShardMatchesFilter(t *testing.T) {
	t.Setenv(NucleiStateDirEnv, t.TempDir())
	tdir := t.TempDir()
	// Excluded by top dir / protocol (the old shard-1 population).
	writeTemplateFile(t, tdir, "cloud/alibaba/a.yaml",
		"id: a\ninfo:\n  severity: low\n  tags: exposure,cloud\ncode:\n  - engine: [sh]\n")
	writeTemplateFile(t, tdir, "code/b.yaml",
		"id: b\ninfo:\n  severity: low\n  tags: exposure\ncode:\n  - engine: [sh]\n")
	writeTemplateFile(t, tdir, "file/c.yaml",
		"id: c\ninfo:\n  severity: low\n  tags: exposure\nfile:\n  - extensions: [txt]\n")
	writeTemplateFile(t, tdir, "headless/d.yaml",
		"id: d\ninfo:\n  severity: low\n  tags: exposure\nheadless:\n  - steps: []\n")
	writeTemplateFile(t, tdir, "javascript/e.yaml",
		"id: e\ninfo:\n  severity: low\n  tags: exposure\njavascript:\n  - code: x\n")
	writeTemplateFile(t, tdir, "workflows/f.yaml",
		"id: f\ninfo:\n  severity: low\n  tags: exposure\nworkflows:\n  - template: x\n")
	writeTemplateFile(t, tdir, "profiles/g.yaml", "templates:\n  - http/\n")
	writeTemplateFile(t, tdir, "helpers/h.yaml", "payloads: []\n")
	writeTemplateFile(t, tdir, "dast/i.yaml",
		"id: i\ninfo:\n  severity: low\n  tags: exposure,dast\nhttp:\n  - method: GET\n")
	// Excluded by metadata mismatch / safety tags / self-contained.
	writeTemplateFile(t, tdir, "http/exposures/wrong-sev.yaml",
		"id: ws\ninfo:\n  severity: high\n  tags: exposure\nhttp:\n  - method: GET\n")
	writeTemplateFile(t, tdir, "http/exposures/wrong-tag.yaml",
		"id: wt\ninfo:\n  severity: low\n  tags: cve\nhttp:\n  - method: GET\n")
	writeTemplateFile(t, tdir, "http/exposures/intrusive.yaml",
		"id: in\ninfo:\n  severity: low\n  tags: exposure,intrusive\nhttp:\n  - method: GET\n")
	writeTemplateFile(t, tdir, "http/credential-stuffing/login.yaml",
		"id: sc\ninfo:\n  severity: low\n  tags: exposure\nself-contained: true\nhttp:\n  - method: GET\n")
	writeTemplateFile(t, tdir, "http/multi/http-code.yaml",
		"id: mc\ninfo:\n  severity: low\n  tags: exposure\nhttp:\n  - method: GET\ncode:\n  - engine: [sh]\n")
	// Runnable under sev=low tag=exposure.
	writeTemplateFile(t, tdir, "http/exposures/ok1.yaml",
		"id: ok1\ninfo:\n  severity: low\n  tags: exposure,api\nhttp:\n  - method: GET\n")
	writeTemplateFile(t, tdir, "http/exposures/ok2.yaml",
		"id: ok2\ninfo:\n  severity: \"low\"\n  tags: [exposure, misconfig]\nhttp:\n  - method: GET\n")
	writeTemplateFile(t, tdir, "dns/ok3.yaml",
		"id: ok3\ninfo:\n  severity: low\n  tags:\n    - exposure\n    - dns\ndns:\n  - name: \"{{FQDN}}\"\n")
	writeTemplateFile(t, tdir, "network/ok4.yaml",
		"id: ok4\ninfo:\n  severity: low\n  tags: exposure\nnetwork:\n  - host: [\"{{Host}}\"]\n")
	writeTemplateFile(t, tdir, "ssl/ok5.yaml",
		"id: ok5\ninfo:\n  severity: low\n  tags: exposure\nssl:\n  - address: \"{{Host}}\"\n")
	writeTemplateFile(t, tdir, "websocket/ok6.yaml",
		"id: ok6\ninfo:\n  severity: low\n  tags: exposure\nwebsocket:\n  - address: \"{{Host}}\"\n")

	led, err := planNucleiShard(tdir, []string{"https://example.test"}, "sig", 5, 5*time.Minute, lowExposureFilter)
	if err != nil {
		t.Fatal(err)
	}
	// 20 raw distinct, 6 runnable distinct, 14 filtered out.
	if led.RawTotal != 20 || led.Total != 6 || led.FilteredOut != 14 {
		t.Fatalf("raw=%d runnable=%d filtered=%d, want 20/6/14", led.RawTotal, led.Total, led.FilteredOut)
	}
	want := map[string]bool{
		"http/exposures/ok1.yaml": true, "http/exposures/ok2.yaml": true,
		"dns/ok3.yaml": true, "network/ok4.yaml": true,
		"ssl/ok5.yaml": true, "websocket/ok6.yaml": true,
	}
	if len(led.shard) != 6 {
		t.Fatalf("shard=%v, want all 6 runnable", led.shard)
	}
	for _, rel := range led.shard {
		if !want[rel] {
			t.Fatalf("shard contains non-runnable %s (shard=%v)", rel, led.shard)
		}
		meta := parseNucleiTemplateHead(filepath.Join(tdir, filepath.FromSlash(rel)))
		if !meta.runnableUnder(lowExposureFilter) {
			t.Fatalf("shard template %s meta %+v does not match filter", rel, meta)
		}
	}
	if sum := led.summary(); !strings.Contains(sum, "shard 6 of 6 runnable") ||
		!strings.Contains(sum, "cycle 1") || !strings.Contains(sum, "20 raw in selected dir") {
		t.Fatalf("summary label dishonest/incomplete: %s", sum)
	}
	// Second plan hits the template cache and must agree exactly.
	led2, err := planNucleiShard(tdir, []string{"https://example.test"}, "sig", 5, 5*time.Minute, lowExposureFilter)
	if err != nil {
		t.Fatal(err)
	}
	if led2.Total != 6 || len(led2.shard) != 6 {
		t.Fatalf("cached plan total=%d shard=%d, want 6/6", led2.Total, len(led2.shard))
	}
}

// Fixwave lane A P0 preflight: a cloud-only dir under
// -ept code is detected empty BEFORE nuclei runs - a typed
// error with counts, never an FTL.
func TestNucleiPreflightEmptyCloudOnly(t *testing.T) {
	t.Setenv(NucleiStateDirEnv, t.TempDir())
	tdir := t.TempDir()
	for i := 0; i < 11; i++ {
		writeTemplateFile(t, tdir, fmt.Sprintf("cloud/alibaba/t%02d.yaml", i),
			"id: c\ninfo:\n  severity: low\n  tags: exposure,cloud\ncode:\n  - engine: [sh]\n")
	}
	led, err := planNucleiShard(tdir, []string{"https://example.test"}, "sig", 5, 5*time.Minute, lowExposureFilter)
	if !errors.Is(err, errNucleiNoRunnable) {
		t.Fatalf("err=%v, want errNucleiNoRunnable", err)
	}
	if led == nil || led.RawTotal != 11 || led.Total != 0 || len(led.shard) != 0 {
		t.Fatalf("preflight ledger=%+v, want raw=11 runnable=0 shard empty", led)
	}
	if !strings.Contains(err.Error(), tdir) || !strings.Contains(err.Error(), "11 template") {
		t.Fatalf("preflight error must name dir + raw count: %v", err)
	}
}

// Unknown metadata is kept (nuclei decides); known mismatch is
// excluded. Legacy requests: counts as http.
func TestNucleiHeadParseUnknownMetadataKept(t *testing.T) {
	tdir := t.TempDir()
	writeTemplateFile(t, tdir, "dummy.yaml", "id: dummy\n")
	writeTemplateFile(t, tdir, "legacy.yaml",
		"id: legacy\ninfo:\n  severity: low\n  tags: exposure\nrequests:\n  - method: GET\n")
	runnable, costs, raw, _, err := enumerateRunnableNucleiTemplates(tdir, lowExposureFilter) // Lane D: +filter reasons
	if err != nil {
		t.Fatal(err)
	}
	if raw != 2 || len(runnable) != 2 || len(costs) != 2 {
		t.Fatalf("raw=%d runnable=%v costs=%v, want 2/2 with parallel costs", raw, runnable, costs)
	}
}

// Fixwave lane A retry ladder: tags -> severity -> shard-drop,
// safety pins intact, deduped for baseline runs.
func TestNucleiAttemptArgvsShardDrop(t *testing.T) {
	argv := []string{"nuclei", "-t", "/tmp/shard.txt", "-l", "/tmp/t.txt",
		"-etags", nucleiExcludeTagsCSV, "-ept", nucleiExcludeProtocolsCSV,
		"-severity", "low", "-tags", "exposure"}
	got := nucleiAttemptArgvs(argv, "/tmp/shard.txt", "/tdir/http")
	if len(got) != 4 {
		t.Fatalf("attempts=%d, want 4: %v", len(got), got)
	}
	joined := make([]string, len(got))
	for i, a := range got {
		joined[i] = strings.Join(a, " ")
		if !strings.Contains(joined[i], "-ept "+nucleiExcludeProtocolsCSV) ||
			!strings.Contains(joined[i], "-etags "+nucleiExcludeTagsCSV) {
			t.Fatalf("attempt %d lost safety pins: %s", i+1, joined[i])
		}
	}
	if !strings.Contains(joined[0], "-tags exposure") || !strings.Contains(joined[0], "-t /tmp/shard.txt") {
		t.Fatalf("attempt1 wrong: %s", joined[0])
	}
	if strings.Contains(joined[1], "-tags") || !strings.Contains(joined[1], "-severity low") {
		t.Fatalf("attempt2 must drop only -tags: %s", joined[1])
	}
	if strings.Contains(joined[2], "-tags") || strings.Contains(joined[2], "-severity") ||
		!strings.Contains(joined[2], "-t /tmp/shard.txt") {
		t.Fatalf("attempt3 must drop tags+severity, keep shard: %s", joined[2])
	}
	if !strings.Contains(joined[3], "-t /tdir/http") || strings.Contains(joined[3], "shard.txt") ||
		strings.Contains(joined[3], "-severity") {
		t.Fatalf("attempt4 must shard-drop to whole dir: %s", joined[3])
	}
	// Baseline (no filters) with a shard: planned + shard-drop.
	base := []string{"nuclei", "-t", "/tmp/shard.txt", "-ept", nucleiExcludeProtocolsCSV}
	if got := nucleiAttemptArgvs(base, "/tmp/shard.txt", "/tdir"); len(got) != 2 {
		t.Fatalf("baseline attempts=%d, want 2: %v", len(got), got)
	}
	// No shard list: nothing to drop, one baseline attempt.
	whole := []string{"nuclei", "-t", "/tdir", "-ept", nucleiExcludeProtocolsCSV}
	if got := nucleiAttemptArgvs(whole, "", "/tdir"); len(got) != 1 {
		t.Fatalf("whole-dir attempts=%d, want 1: %v", len(got), got)
	}
}

// Fixwave lane A P2: shipped exe bundle beats the cwd walk-up
// 1-template repo set; walk-up still beats home; env wins alone.
func TestTemplatesDirCandidateOrder(t *testing.T) {
	mk := func(name string) string {
		dir := filepath.Join(t.TempDir(), name)
		writeTemplateFile(t, dir, "x.yaml", "id: x\n")
		return dir
	}
	envDir, exeDir, walkDir, homeDir := mk("env"), mk("exe"), mk("walk"), mk("home")
	if got := orderTemplatesDirCandidates(envDir, []string{exeDir}, []string{walkDir}, homeDir); len(got) != 1 || got[0] != envDir {
		t.Fatalf("env order=%v, want [%s]", got, envDir)
	}
	got := orderTemplatesDirCandidates("", []string{exeDir}, []string{walkDir}, homeDir)
	if len(got) != 3 || got[0] != exeDir || got[1] != walkDir || got[2] != homeDir {
		t.Fatalf("order=%v, want exe > walk-up > home", got)
	}
	got = orderTemplatesDirCandidates("", nil, []string{walkDir}, homeDir)
	if len(got) != 2 || got[0] != walkDir {
		t.Fatalf("no-exe order=%v, want walk-up first (go test in repo)", got)
	}
}

// Real-bundle enumeration measurement (opt-in): set
// SHIKARI_TEMPLATES_DIR to a full bundle and run with -bench.
// Logs distinct raw/runnable counts for baseline and the lab
// filter (sev=low tag=exposure), cold then cache-warm.
func BenchmarkEnumerateRunnableRealBundle(b *testing.B) {
	dir := os.Getenv("SHIKARI_TEMPLATES_DIR")
	if dir == "" {
		b.Skip("SHIKARI_TEMPLATES_DIR not set")
	}
	b.Setenv(NucleiStateDirEnv, b.TempDir())
	for _, f := range []nucleiTemplateFilter{{}, lowExposureFilter} {
		runnable, costs, raw, _, err := enumerateRunnableNucleiTemplates(dir, f)
		if err != nil {
			b.Fatal(err)
		}
		costSum := 0
		for _, c := range costs {
			costSum += c
		}
		b.Logf("filter %s: raw=%d runnable=%d filtered=%d cost_sum=%d", f.describe(), raw, len(runnable), raw-len(runnable), costSum)
	}
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, _, _, _, err := enumerateRunnableNucleiTemplates(dir, lowExposureFilter); err != nil {
			b.Fatal(err)
		}
	}
}
