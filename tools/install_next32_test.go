package tools

import (
	"bytes"
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// Fake pip: slow, then fails with real stderr. Progress must
// be emitted while it runs and the stderr tail + named reason
// must surface (Lane A uro: 70s blank, bare exit status 120).
func TestInstallChildProgressAndStderrTail(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell-script fake pip is unix-only")
	}
	clearProxyEnv(t)
	t.Setenv("ALL_PROXY", "http://alice:s3cret-pass@proxy:8080")
	dir := t.TempDir()
	t.Setenv(BundledDirEnv, dir)
	fake := filepath.Join(dir, "fakepip.sh")
	script := "#!/bin/sh\necho 'Collecting uro' >&2\nsleep 0.35\necho 'ERROR: Proxy Authentication Required via http://alice:s3cret-pass@proxy:8080' >&2\nexit 120\n"
	if err := os.WriteFile(fake, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	var buf bytes.Buffer
	oldOut, oldInterval := DownloadProgressOut, installHeartbeatInterval
	DownloadProgressOut, installHeartbeatInterval = &buf, 50*time.Millisecond
	defer func() { DownloadProgressOut, installHeartbeatInterval = oldOut, oldInterval }()

	downloadProgressf("install uro (pip): downloading uro==1.0.2 into %s ...", dir)
	_, err := runCmdLabel(context.Background(), "", nil, "install uro (pip)", fake, "-m", "pip", "install", "uro")
	if err == nil {
		t.Fatal("want failure")
	}
	if !strings.Contains(buf.String(), "still running") {
		t.Fatalf("no heartbeat progress emitted:\n%s", buf.String())
	}
	msg := err.Error()
	for _, want := range []string{"exit status 120", "proxy-auth:", "child output tail:", "ERROR: Proxy Authentication Required", "next:"} {
		if !strings.Contains(msg, want) {
			t.Fatalf("failure missing %q:\n%s", want, msg)
		}
	}
	if strings.Contains(msg, "s3cret-pass") {
		t.Fatalf("proxy password leaked in failure:\n%s", msg)
	}
}

// Simulated core-six: 3 installed+registered, 2 failed,
// 1 partial (.part kept). Summary names each distinct tool
// once; installed.json registers each success; state persists.
func TestInstallMissingSummaryRegistrationPartial(t *testing.T) {
	dir := t.TempDir()
	t.Setenv(BundledDirEnv, dir)
	t.Setenv(ManifestEnv, filepath.Join(dir, "installed.json"))
	t.Setenv("SHIKARI_INSTALL_STATE", filepath.Join(dir, "install-state.json"))
	cat, err := DefaultCatalog()
	if err != nil {
		t.Fatal(err)
	}
	okTools := map[string]bool{"ffuf": true, "httpx": true, "interactsh-client": true}
	installOne := func(name string) error {
		if okTools[name] {
			entry := cat.Lookup(name)
			dest := filepath.Join(dir, entry.Binary)
			if err := os.WriteFile(dest, []byte("#!/bin/sh\necho v1\n"), 0o755); err != nil {
				return err
			}
			return RecordInstall(&InstallResult{Name: name, Method: "prebuilt", Path: dest, Status: "installed"}, entry)
		}
		if name == "katana" {
			part := filepath.Join(dir, ".downloads", "katana_1.9.0_linux_amd64.zip.part")
			_ = os.MkdirAll(filepath.Dir(part), 0o755)
			_ = os.WriteFile(part, make([]byte, 12345), 0o644)
			return errors.New("download katana: disk quota exceeded")
		}
		return errors.New("download " + name + ": Proxy Authentication Required")
	}
	plan := MissingPlan{Windows: []string{"ffuf", "httpx", "interactsh-client", "katana", "subfinder", "nuclei"},
		Manual: map[string]string{}, Unknown: map[string]string{}}
	var events []string
	res := InstallMissingProgress(context.Background(), plan, installOne, nil,
		func(name, status, detail string) { events = append(events, status+" "+name+" "+detail) })

	if len(res.Installed) != 3 || len(res.Failed) != 3 || len(res.Partial) != 1 {
		t.Fatalf("installed=%v failed=%v partial=%v", res.Installed, res.Failed, res.Partial)
	}
	if len(res.Summary) != 6 {
		t.Fatalf("summary must name 6 distinct tools:\n%s", strings.Join(res.Summary, "\n"))
	}
	joined := strings.Join(res.Summary, "\n")
	for _, want := range []string{"installed ffuf", "installed httpx", "installed interactsh-client",
		"partial katana:", "katana_1.9.0_linux_amd64.zip.part", "to resume",
		"failed nuclei:", "failed subfinder:"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("summary missing %q:\n%s", want, joined)
		}
	}
	m, ok, err := LoadManifest()
	if err != nil || !ok {
		t.Fatalf("manifest load ok=%v err=%v", ok, err)
	}
	for name := range okTools {
		if m.ByName(name) == nil {
			t.Fatalf("%s not registered in installed.json", name)
		}
	}
	states := map[string]string{}
	for _, e := range LoadInstallState() {
		states[e.Name] = e.State
	}
	wantStates := map[string]string{"ffuf": "installed", "httpx": "installed", "interactsh-client": "installed",
		"katana": "partial", "subfinder": "failed", "nuclei": "failed"}
	for n, want := range wantStates {
		if states[n] != want {
			t.Fatalf("state %s=%q want %q (all %v)", n, states[n], want, states)
		}
	}
	preflight := false
	for _, e := range events {
		if strings.HasPrefix(e, "preflight") && strings.Contains(e, "install preflight:") {
			preflight = true
		}
	}
	if !preflight {
		t.Fatalf("no preflight event: %v", events)
	}
}

// Present-but-unregistered verified binary reconciles into
// installed.json on the already-installed path.
func TestAlreadyInstalledReconcilesRegistration(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("shell-script fake binary is unix-only")
	}
	dir := t.TempDir()
	t.Setenv(BundledDirEnv, dir)
	t.Setenv(ManifestEnv, filepath.Join(dir, "installed.json"))
	t.Setenv("SHIKARI_INSTALL_STATE", filepath.Join(dir, "install-state.json"))
	var buf bytes.Buffer
	oldOut := DownloadProgressOut
	DownloadProgressOut = &buf
	defer func() { DownloadProgressOut = oldOut }()
	if err := os.WriteFile(filepath.Join(dir, "ffuf"), []byte("#!/bin/sh\necho 'ffuf version 2.3.0'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	res, err := Install("ffuf")
	if err != nil {
		t.Fatal(err)
	}
	if res.Status != "already installed" || !strings.Contains(res.Note, "registered in installed.json") {
		t.Fatalf("res=%+v", res)
	}
	m, ok, err := LoadManifest()
	if err != nil || !ok || m.ByName("ffuf") == nil {
		t.Fatalf("ffuf not reconciled: ok=%v err=%v", ok, err)
	}
}
