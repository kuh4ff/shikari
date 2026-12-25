package tools

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// NEXT5: consent plan lanes + distinct counts + estimate.
func TestPlanInstallConsentNext5(t *testing.T) {
	bundled := t.TempDir()
	t.Setenv(BundledDirEnv, bundled)
	t.Setenv("PATH", t.TempDir()) // nothing resolves via PATH
	present := filepath.Join(bundled, "presenttool")
	if err := os.WriteFile(present, []byte("#!/bin/sh\necho ok\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	plats := []string{"linux/amd64", "windows/amd64"}
	cat := &Catalog{Version: 1, Tools: []Tool{
		{Name: "presenttool", Category: "recon", Binary: "presenttool", Method: "go", Package: "example.com/p", Platforms: plats},
		{Name: "missinggo", Category: "recon", Binary: "missinggo", Method: "go", Package: "example.com/m", Platforms: plats},
		{Name: "missingapt", Category: "recon", Binary: "missingapt", Method: "apt", Package: "missingapt", Platforms: plats},
		{Name: "manualtool", Category: "recon", Binary: "manualtool", Method: "go", Package: "example.com/x", Platforms: plats},
		{Name: "msfconsole", Category: "exploitation", Binary: "msfconsole", Method: "apt", Package: "metasploit-framework", Platforms: plats},
	}}
	contracts := []ToolContract{
		{Name: "presenttool", FeedsHunt: true, Trigger: "on-demand", Checksum: "pinned sha256"},
		{Name: "missinggo", FeedsHunt: true, Trigger: "on-demand", Checksum: "pinned sha256"},
		{Name: "missingapt", FeedsHunt: true, Trigger: "on-demand", Checksum: "apt sha256"},
		{Name: "manualtool", FeedsHunt: false, Trigger: "manual", ManualJust: "evidence-only"},
		{Name: "msfconsole", FeedsHunt: true, Trigger: "on-demand"},
	}
	plan, unknown, err := PlanInstallConsent(cat, contracts, "")
	if err != nil || len(unknown) != 0 {
		t.Fatalf("plan err=%v unknown=%v", err, unknown)
	}
	if plan.CatalogTotal != 5 || plan.Present != 1 || len(plan.Native) != 2 ||
		len(plan.Manual) != 2 || len(plan.Blocked) != 0 || plan.Installable() != 2 {
		t.Fatalf("plan counts wrong: %+v", plan)
	}
	if plan.EstBytes != EstimateInstallBytes("missinggo", "go")+EstimateInstallBytes("missingapt", "apt") {
		t.Fatalf("est bytes %d", plan.EstBytes)
	}
	for _, r := range plan.Manual {
		if r.SkipReason == "" {
			t.Fatalf("manual %s has no named skip reason", r.Name)
		}
	}
	// Subset: only the named tool is planned; typo is loud.
	plan2, unknown2, err := PlanInstallConsent(cat, contracts, "missinggo,no-such-xyz")
	if err != nil || len(unknown2) != 1 || plan2.CatalogTotal != 1 || len(plan2.Native) != 1 {
		t.Fatalf("subset plan=%+v unknown=%v err=%v", plan2, unknown2, err)
	}
	if HumanBytes(0) != "0 MB" || !strings.Contains(HumanBytes(2<<30), "GB") {
		t.Fatal("HumanBytes wrong")
	}
}

// NEXT5: resumable download — .part + Range + progress + the
// bytes the checksum gate then verifies.
func TestDownloadResumeNext5(t *testing.T) {
	bundled := t.TempDir()
	t.Setenv(BundledDirEnv, bundled)
	var progress bytes.Buffer
	oldOut := DownloadProgressOut
	DownloadProgressOut = &progress
	defer func() { DownloadProgressOut = oldOut }()

	payload := bytes.Repeat([]byte("shikari-consent-"), 8192) // 128 KiB
	var sawRange string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		sawRange = r.Header.Get("Range")
		http.ServeContent(w, r, "tool.tar.gz", time.Unix(0, 0), bytes.NewReader(payload))
	}))
	defer srv.Close()
	url := srv.URL + "/tool.tar.gz"

	// Pre-seed a partial from a "killed" earlier attempt.
	part := partPathFor(url, "tool.tar.gz")
	if err := os.MkdirAll(filepath.Dir(part), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(part, payload[:40000], 0o644); err != nil {
		t.Fatal(err)
	}
	got, err := downloadResumable(context.Background(), url, "tool.tar.gz")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(got)
	if sawRange != "bytes=40000-" {
		t.Fatalf("resume Range header = %q, want bytes=40000-", sawRange)
	}
	data, err := os.ReadFile(got)
	if err != nil || !bytes.Equal(data, payload) {
		t.Fatalf("resumed bytes wrong: len=%d err=%v", len(data), err)
	}
	sum, err := sha256File(got)
	want := sha256.Sum256(payload)
	if err != nil || sum != hex.EncodeToString(want[:]) {
		t.Fatalf("checksum gate input wrong: %s err=%v", sum, err)
	}
	if _, err := os.Stat(part); !os.IsNotExist(err) {
		t.Fatal(".part must be renamed away after complete download")
	}
	if !strings.Contains(progress.String(), "resuming at") ||
		!strings.Contains(progress.String(), "complete") {
		t.Fatalf("progress lines missing:\n%s", progress.String())
	}

	// Server ignoring Range (200) restarts cleanly, never appends
	// a second copy onto the partial.
	srv2 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Length", "5")
		_, _ = w.Write([]byte("hello"))
	}))
	defer srv2.Close()
	url2 := srv2.URL + "/x.zip"
	part2 := partPathFor(url2, "x.zip")
	_ = os.MkdirAll(filepath.Dir(part2), 0o755)
	_ = os.WriteFile(part2, []byte("STALE-PARTIAL"), 0o644)
	got2, err := downloadResumable(context.Background(), url2, "x.zip")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(got2)
	data2, _ := os.ReadFile(got2)
	if string(data2) != "hello" {
		t.Fatalf("200-restart bytes = %q, want hello", data2)
	}
}
