package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// next4 sequencing: deep-js/deep-pages run right after the
// subjs/getJS corpus, before the low-yield JS tail
// (urlfinder/archive/page-fetch/sourcemapper/uro/cewl).
// 0.155 deferred deep-js (+257 endpoints) to the post-hunt
// budget-tail; this hunt never saw that surface.
func TestNext4DeepJSSequencing(t *testing.T) {
	mainSrc, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	s := string(mainSrc)
	getJS := strings.Index(s, `"getJS", 5`)
	deepJS := strings.Index(s, `Allow("deep-js")`)
	deepPages := strings.Index(s, `Allow("deep-pages")`)
	urlfinder := strings.Index(s, `"urlfinder", 8`)
	if getJS < 0 || deepJS < 0 || deepPages < 0 || urlfinder < 0 {
		t.Fatalf("markers getJS=%d deepJS=%d deepPages=%d urlfinder=%d", getJS, deepJS, deepPages, urlfinder)
	}
	if !(getJS < deepJS && deepJS < deepPages && deepPages < urlfinder) {
		t.Errorf("order getJS=%d deepJS=%d deepPages=%d urlfinder=%d want getJS<deepJS<deepPages<urlfinder",
			getJS, deepJS, deepPages, urlfinder)
	}
	if n := strings.Count(s, `Allow("deep-js")`); n != 1 {
		t.Errorf("deep-js Allow count=%d want 1", n)
	}
}

// next4 final budget truth: deferred-discover.json final
// list+elapsed wins over the first-deferral event snapshot
// (0.155 report: deferred 5 / 17m35; final: 17 / 20m20).
func TestNext4FinalDeferredBudgetLine(t *testing.T) {
	dir := t.TempDir()
	if got := finalDeferredBudgetLine(dir); got != "" {
		t.Fatalf("no deferred file: got %q want empty", got)
	}
	rec := `{"phase":"discover","cap_s":720,"elapsed_s":1220.5,"deferred":[` +
		`"cloudlist","mapcidr","censys","cloud-enum","sourcemapper","uro","cewl",` +
		`"deep-js","deep-pages","sslscan","testssl","sslyze","openssl","lbd",` +
		`"exploitdb","urlcrazy","unfurl","unfurl"]}`
	if err := os.WriteFile(filepath.Join(dir, "deferred-discover.json"), []byte(rec), 0o644); err != nil {
		t.Fatal(err)
	}
	got := finalDeferredBudgetLine(dir)
	for _, want := range []string{"17 distinct", "20m20s", "12m0s", "cloudlist", "unfurl", "final elapsed"} {
		if !strings.Contains(got, want) {
			t.Errorf("final line %q missing %q", got, want)
		}
	}
	if strings.Count(got, "unfurl") != 1 {
		t.Errorf("final line %q must dedup deferred items", got)
	}
}
