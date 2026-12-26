package main

// Hunt-next7 targeted tests: external ran root fixes.
// Corpus inventory merge, gf stdin/bundled patterns,
// provision corpus wordlist fallback, nmap unprivileged.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"shikari/core/multiflow"
)

func huntNext7RunDir(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	inv := `{"target":"127.0.0.1","endpoints":[` +
		`{"subdomain":"127.0.0.1","method":"GET","path":"/api/search","url":"http://127.0.0.1:12797/api/search","params":["q"]},` +
		`{"subdomain":"127.0.0.1","method":"GET","path":"/static/app.js","url":"http://127.0.0.1:12797/static/app.js","params":null},` +
		`{"subdomain":"127.0.0.1","method":"GET","path":"/admin","url":"http://127.0.0.1:12797/admin","params":null}` +
		`]}`
	if err := os.WriteFile(filepath.Join(dir, "inventory.json"), []byte(inv), 0o644); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestHuntNext7CorpusInventory(t *testing.T) {
	dir := huntNext7RunDir(t)
	c := laneMLoadCorpus(dir, nil)
	if len(c.endpoints) != 3 {
		t.Fatalf("endpoints = %d, want 3 from inventory.json", len(c.endpoints))
	}
	if len(c.hosts) != 1 || c.hosts[0] != "127.0.0.1" {
		t.Fatalf("hosts = %v, want [127.0.0.1]", c.hosts)
	}
	terms := laneMCorpusTerms("web-content", c, "")
	joined := strings.Join(terms, ",")
	for _, want := range []string{"api", "search", "admin", "static"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("corpus terms %q missing %q", joined, want)
		}
	}
}

func TestHuntNext7GFStdinAndBundled(t *testing.T) {
	dir := huntNext7RunDir(t)
	c := laneMLoadCorpus(dir, nil)
	payload := laneMGFStdinURLs(multiflow.Job{FlowID: "gf.f1-pattern-class-routing-over", Target: "127.0.0.1"}, c)
	if !strings.Contains(payload, "http://127.0.0.1:12797/api/search?q=") {
		t.Fatalf("gf stdin missing param-stamped URL:\n%s", payload)
	}
	for _, class := range laneMGFClasses {
		if !laneMGFPatternInstalled(class) {
			t.Fatalf("bundled gf class %s not provable supply", class)
		}
		if laneMGFBundledPatterns[class] == "" {
			t.Fatalf("bundled gf pattern %s empty", class)
		}
	}
}

func TestHuntNext7ProvisionCorpusFallback(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	for _, env := range []string{"SHIKARI_WEB_WORDLIST", "SHIKARI_DNS_WORDLIST", "SHIKARI_PARAM_WORDLIST", "SHIKARI_PROVISION_DIR"} {
		t.Setenv(env, "")
	}
	dir := huntNext7RunDir(t)
	job := multiflow.Job{FlowID: "ffuf.content-precision", Target: "127.0.0.1", Attrs: map[string]string{}}
	if block := multiflowProvisionStampIn(dir, nil, &job); block != "" {
		t.Fatalf("ffuf corpus fallback blocked: %s", block)
	}
	if job.Attrs["wordlist"] == "" || job.Attrs["wordlist_source"] != "corpus-derived" {
		t.Fatalf("wordlist attrs = %v, want corpus-derived staged list", job.Attrs)
	}
	data, err := os.ReadFile(job.Attrs["wordlist"])
	if err != nil || !strings.Contains(string(data), "admin") {
		t.Fatalf("staged wordlist err=%v data=%q", err, data)
	}
	// No corpus at all: provision-missing named gap stands.
	empty := multiflow.Job{FlowID: "ffuf.content-precision", Target: "127.0.0.1", Attrs: map[string]string{}}
	if block := multiflowProvisionStampIn(t.TempDir(), nil, &empty); !strings.Contains(block, "provision-missing") {
		t.Fatalf("empty corpus block = %q, want provision-missing", block)
	}
}

func TestHuntNext7NmapUnprivileged(t *testing.T) {
	argv, err := multiflow.BuildNmapArgv("nmap.exact-port-version", "127.0.0.1", "12797", "", 5)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(strings.Join(argv, " "), "--unprivileged") {
		t.Fatalf("nmap argv %v missing --unprivileged (raw socket not permitted unprivileged)", argv)
	}
}
