package tools

// Per-user Go bootstrap fallback (lane GOHOST13, 25 Dec 2026).
//
// Why: 4 go-method tools can never be SHIKARI-hosted prebuilts —
// hakip2host and getJS (v1) ship no LICENSE in their module
// (default copyright, no redistribution right), jsluice is CGO
// (tree-sitter; CGO_ENABLED=0 build fails), and govulncheck is
// half a tool without a Go toolchain for source analysis. The
// same hole opens for ANY go tool whose pinned prebuilt asset
// is missing for the user's platform or whose download fails.
// The old answer was a dead end: "install Go first".
//
// Route: when no Go toolchain is found, SHIKARI can download
// the pinned OFFICIAL Go tarball from go.dev into the bundled
// dir (per-user, no sudo, download-on-install only — Go is
// never bundled in a SHIKARI installer and SHIKARI redistributes
// nothing: the user's machine fetches the tool source itself
// via `go install`, so no-license/GPL/dead-cache tools all
// build the same way), verify its SHA-256 against the pin
// below, extract it next to the tools, and run `go install`
// with it (GOTOOLCHAIN=local, so no surprise toolchain
// downloads or version drift).
//
// Consent: a compiler toolchain is a ~65-76 MB download plus
// ~350 MB extracted, and antivirus may flag a compiler — that
// is never fetched silently. Bootstrap runs only with explicit
// consent for this process: `shikari tools install <name>
// --yes` (or install-all confirmation), or SHIKARI_GO_BOOTSTRAP=1
// in the environment (TUI/automation callers). Without consent
// the error names the exact re-run. Opt out entirely with
// SHIKARI_DISABLE_GO_BOOTSTRAP=1 or SHIKARI_GO_BOOTSTRAP=0.
//
// Honest limits: jsluice still needs a system C compiler
// (gcc/clang; portable mingw on Windows is wired by
// goInstallEnv) — bootstrap Go alone cannot build it, and the
// install error says so. Old modules (getJS v1, SubOver-era
// deps) can still fail against a current toolchain; that
// failure is reported verbatim, never masked.

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

// goBootstrapVersion is the pinned official Go release. Bump
// version and every SHA-256 together from
// https://go.dev/dl/?mode=json; never float on "latest".
// Pins fetched 25 Dec 2026 (go1.27.5, stable).
const goBootstrapVersion = "go1.27.5"

type goTarballPin struct {
	file   string
	sha256 string
	sizeMB int
}

var goTarballPins = map[string]goTarballPin{
	"linux/amd64":   {"go1.27.5.linux-amd64.tar.gz", "174b28eaedab04ef98bf14ee72d24122d14f66fcde618c76028b61d9f88fff91", 68},
	"linux/arm64":   {"go1.27.5.linux-arm64.tar.gz", "6646f0fca41f88090aef3ebbfc2b93a80b33c329f16f8a140302809eea0ebbdb", 65},
	"darwin/amd64":  {"go1.27.5.darwin-amd64.tar.gz", "830cfc7aa9cac957f03908131bee2a0e0e5d5b22f1596e2b5dcdd8740e1ee597", 69},
	"darwin/arm64":  {"go1.27.5.darwin-arm64.tar.gz", "fc3e42ad253316ca380b8c79650e5949a2070035240bcba14020400eef19d2b0", 66},
	"windows/amd64": {"go1.27.5.windows-amd64.zip", "d32fac0b088b92c35df5c230fd5e8a71f3b68c5196c5c53dd349cbcb989e1847", 76},
	"windows/arm64": {"go1.27.5.windows-arm64.zip", "b7e41817ec8dac63a69df507c489b0ea4d958e7fd14fd16e2cf3656b14abf2ef", 72},
}

// goBootstrapMinFreeBytes: tarball + extracted tree + build
// cache for one tool. CheckDisk's 500 MB floor is not enough
// for a toolchain, so bootstrap refuses below 1 GiB free.
// Var, not const: tests on small tmpfs override it (the
// production floor never changes at runtime).
var goBootstrapMinFreeBytes uint64 = 1 << 30

const goBootstrapTimeout = 10 * time.Minute

// goBootstrapConsent is process-level consent set by the CLI
// (`tools install --yes` / install-all confirmation). It is
// deliberately not persisted: every process asks again unless
// the user exports SHIKARI_GO_BOOTSTRAP=1 themselves.
var goBootstrapConsent bool

// SetGoBootstrapConsent records explicit user consent for the
// per-user Go bootstrap in this process.
func SetGoBootstrapConsent(v bool) { goBootstrapConsent = v }

// goBootstrapState reports ("disabled"|"consented"|"unasked").
func goBootstrapState() string {
	if os.Getenv("SHIKARI_DISABLE_GO_BOOTSTRAP") == "1" {
		return "disabled"
	}
	switch strings.ToLower(strings.TrimSpace(os.Getenv("SHIKARI_GO_BOOTSTRAP"))) {
	case "0", "no", "false":
		return "disabled"
	case "1", "yes", "true":
		return "consented"
	}
	if goBootstrapConsent {
		return "consented"
	}
	return "unasked"
}

// bundledGoDir is where the pinned toolchain lives:
// <bundled>/go1.27.5 (the tarball's own "go" top dir, renamed
// so a version bump never mixes trees).
func bundledGoDir() string {
	return filepath.Join(BundledDir(), goBootstrapVersion)
}

func bundledGoBin() string {
	name := "go"
	if runtime.GOOS == "windows" {
		name = "go.exe"
	}
	return filepath.Join(bundledGoDir(), "bin", name)
}

// bundledGoReady reports whether a previously extracted
// bootstrap toolchain actually runs and is the pinned version.
func bundledGoReady() bool {
	bin := bundledGoBin()
	if !isExecutableBinary(bin) {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), verifyTimeout)
	defer cancel()
	out, err := runCmd(ctx, "", nil, bin, "version")
	return err == nil && strings.Contains(string(out), goBootstrapVersion)
}

// goTarballDownloadFn downloads the pinned tarball (test seam).
var goTarballDownloadFn = func(ctx context.Context, url, assetName string) (string, error) {
	return downloadAsset(ctx, url, assetName)
}

// ensureBundledGo downloads (once), SHA-256-verifies and
// extracts the pinned Go tarball into the bundled dir.
// Caller must have established consent.
func ensureBundledGo(ctx context.Context) error {
	if bundledGoReady() {
		return nil
	}
	pin, ok := goTarballPins[runtime.GOOS+"/"+runtime.GOARCH]
	if !ok {
		return fmt.Errorf("no pinned Go tarball for %s/%s", runtime.GOOS, runtime.GOARCH)
	}
	if err := os.MkdirAll(BundledDir(), 0o755); err != nil {
		return err
	}
	if free, err := diskFreeBytes(BundledDir()); err == nil && free < goBootstrapMinFreeBytes {
		return fmt.Errorf("refusing Go bootstrap: only %d MB free in %s (need >= %d MB for the pinned %s toolchain + build cache)",
			free/(1024*1024), BundledDir(), goBootstrapMinFreeBytes/(1024*1024), goBootstrapVersion)
	}
	ctx, cancel := context.WithTimeout(ctx, goBootstrapTimeout)
	defer cancel()
	url := "https://go.dev/dl/" + pin.file
	tmp, err := goTarballDownloadFn(ctx, url, pin.file)
	if err != nil {
		return fmt.Errorf("download pinned Go %s: %w", goBootstrapVersion, err)
	}
	defer os.Remove(tmp)
	sum, err := sha256File(tmp)
	if err != nil {
		return err
	}
	if !strings.EqualFold(sum, pin.sha256) {
		return fmt.Errorf("pinned Go tarball %s SHA-256 %s does not match the pin %s — refusing to extract", pin.file, sum, pin.sha256)
	}
	// Extract to staging, then rename: a half-extracted
	// toolchain must never look ready.
	stage, err := os.MkdirTemp(BundledDir(), ".go-stage-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(stage)
	if strings.HasSuffix(pin.file, ".zip") {
		err = extractArchiveTreeZip(tmp, stage)
	} else {
		err = extractArchiveTreeTarGz(tmp, stage)
	}
	if err != nil {
		return fmt.Errorf("extract pinned Go %s: %w", goBootstrapVersion, err)
	}
	src := filepath.Join(stage, "go")
	if _, err := os.Stat(src); err != nil {
		return fmt.Errorf("pinned Go tarball %s has no go/ top dir", pin.file)
	}
	dest := bundledGoDir()
	_ = os.RemoveAll(dest)
	if err := os.Rename(src, dest); err != nil {
		return err
	}
	if !bundledGoReady() {
		return fmt.Errorf("extracted Go %s at %s but `go version` does not run there", goBootstrapVersion, dest)
	}
	return nil
}

// ensureGo returns a usable go binary: system toolchain when
// present, else the consented per-user bootstrap. bootstrapped
// is true when the pinned bundled toolchain is the one in use
// (installGo then pins GOTOOLCHAIN=local). note explains the
// route for the install result; err is named and actionable.
func ensureGo(ctx context.Context, toolName string) (goBin string, bootstrapped bool, note string, err error) {
	if p, ferr := findGo(); ferr == nil {
		if p == bundledGoBin() {
			return p, true, "built with the pinned per-user Go " + goBootstrapVersion +
				" toolchain already in the bundled dir (no sudo)", nil
		}
		return p, false, "", nil
	}
	pin, pinned := goTarballPins[runtime.GOOS+"/"+runtime.GOARCH]
	switch goBootstrapState() {
	case "disabled":
		return "", false, "", fmt.Errorf("go toolchain not found and the per-user Go bootstrap is disabled (SHIKARI_DISABLE_GO_BOOTSTRAP/SHIKARI_GO_BOOTSTRAP=0) — install Go from https://go.dev/dl/ and reopen the terminal, then retry: shikari tools install %s", toolName)
	case "unasked":
		if !pinned {
			return "", false, "", fmt.Errorf("go toolchain not found and no pinned per-user Go tarball exists for %s/%s — install Go from https://go.dev/dl/ and reopen the terminal, then retry: shikari tools install %s", runtime.GOOS, runtime.GOARCH, toolName)
		}
		return "", false, "", fmt.Errorf("install %s needs a Go toolchain and none was found. SHIKARI can fetch the pinned official %s tarball (~%d MB, SHA-256 verified) into %s and build %s with it — per-user, no sudo, nothing bundled in the installer. Consent and retry: `shikari tools install %s --yes` (or set SHIKARI_GO_BOOTSTRAP=1); or install Go yourself from https://go.dev/dl/",
			toolName, goBootstrapVersion, pin.sizeMB, bundledGoDir(), toolName, toolName)
	}
	if !pinned {
		return "", false, "", fmt.Errorf("go toolchain not found and no pinned per-user Go tarball exists for %s/%s — install Go from https://go.dev/dl/ and reopen the terminal, then retry: shikari tools install %s", runtime.GOOS, runtime.GOARCH, toolName)
	}
	if err := ensureBundledGo(ctx); err != nil {
		return "", false, "", fmt.Errorf("install %s: per-user Go bootstrap failed: %w", toolName, err)
	}
	note = "built with the pinned per-user Go " + goBootstrapVersion +
		" toolchain in the bundled dir (SHA-256 verified, download-on-install, no sudo)"
	return bundledGoBin(), true, note, nil
}
