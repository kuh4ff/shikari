package tools

import (
	"context"
	"fmt"
	"os"
	"runtime"
	"strings"
	"time"
)

// Core prebuilt installs (fix1628, 24 Dec 2026).
//
// Fresh-user failure this fixes: the six core tools (subfinder,
// httpx, katana, nuclei, ffuf, interactsh-client) were catalog
// method "go", so `shikari tools install <core>` on a machine
// without a Go toolchain failed 6/6 with "go toolchain not
// found" (VM full test of v0.162.7). A fresh Linux/macOS/Windows
// user normally has no Go, so the core set must not need one.
//
// Route, in order:
//  1. Prebuilt first: the pinned upstream GitHub release asset
//     for this OS/arch (core_prebuilt_pins.go), downloaded
//     directly from the release (no GitHub API call, so no
//     unauthenticated rate limit), SHA-256 verified against the
//     digest pinned in this binary before extraction. A
//     mismatch refuses the install; nothing unverified runs.
//  2. `go install` fallback ONLY when a Go toolchain is actually
//     present (findGo succeeds) — e.g. the prebuilt download is
//     unreachable but the user has Go. Without Go the prebuilt
//     error is returned as-is; it never degrades into the old
//     "install Go first" dead end for a core tool.
//
// The catalog entries stay method "go" (the package path is the
// fallback source and other lanes key off it); InstallContext
// routes core names through installCoreTool instead.

type corePrebuiltAsset struct {
	Name   string // release asset filename
	SHA256 string // pinned hex digest of that asset
}

type corePrebuiltSpec struct {
	Repo    string // owner/name on github.com
	Version string // pinned release version, no leading v
	Assets  map[string]corePrebuiltAsset
}

// corePrebuiltTimeout bounds one prebuilt download+extract. The
// largest core asset (nuclei) is ~46 MB; 10 minutes is generous
// on a slow link and still bounded inside the repair budget
// (installTimeoutForMethod("go") grants 15 minutes).
const corePrebuiltTimeout = 10 * time.Minute

// corePrebuiltBaseURL overrides the download base in tests
// (httptest server). Empty = github.com release downloads.
var corePrebuiltBaseURL = ""

// corePrebuiltFor returns the pinned spec for a catalog tool
// name, or nil when the tool is not in the core prebuilt set.
func corePrebuiltFor(name string) *corePrebuiltSpec {
	if spec, ok := corePrebuiltPins[name]; ok {
		return &spec
	}
	return nil
}

// IsCorePrebuiltTool reports whether name is one of the six core
// tools that install prebuilt-first (no Go toolchain needed).
func IsCorePrebuiltTool(name string) bool {
	return corePrebuiltFor(name) != nil
}

// CorePrebuiltNames lists the core prebuilt tool names (stable
// order for help/status text).
func CorePrebuiltNames() []string {
	return []string{"subfinder", "httpx", "katana", "nuclei", "ffuf", "interactsh-client"}
}

// assetForPlatform picks the pinned asset for goos/goarch.
func (s *corePrebuiltSpec) assetForPlatform(goos, goarch string) (corePrebuiltAsset, bool) {
	a, ok := s.Assets[goos+"/"+goarch]
	return a, ok
}

// downloadURL is the direct release-asset URL (no API call).
func (s *corePrebuiltSpec) downloadURL(asset corePrebuiltAsset) string {
	if corePrebuiltBaseURL != "" {
		return strings.TrimSuffix(corePrebuiltBaseURL, "/") + "/" + asset.Name
	}
	return "https://github.com/" + s.Repo + "/releases/download/v" + s.Version + "/" + asset.Name
}

// installCoreTool installs one core tool prebuilt-first, with
// the go-install fallback only when a Go toolchain exists.
func installCoreTool(ctx context.Context, entry *Tool) (*InstallResult, error) {
	res, err := installCorePrebuilt(ctx, entry)
	if err == nil {
		return res, nil
	}
	if _, goErr := findGo(); goErr != nil {
		// No Go: the prebuilt error is the honest, actionable
		// one. Never mask it behind "install Go".
		return nil, fmt.Errorf("%w (no Go toolchain present, so the `go install %s` fallback is unavailable; fix the prebuilt download above and retry — a core tool never requires installing Go)", err, entry.Package)
	}
	res, goErr := installGo(ctx, entry)
	if goErr != nil {
		return nil, fmt.Errorf("install %s: prebuilt route failed (%v) and the go-install fallback also failed: %w", entry.Name, err, goErr)
	}
	if res.Note != "" {
		res.Note += "; "
	}
	res.Note += "prebuilt route failed, installed via go-install fallback"
	return res, nil
}

// installCorePrebuilt downloads the pinned upstream asset,
// verifies its SHA-256 against the pinned digest, extracts the
// binary into the bundled dir and verifies it runs.
func installCorePrebuilt(ctx context.Context, entry *Tool) (*InstallResult, error) {
	spec := corePrebuiltFor(entry.Name)
	if spec == nil {
		return nil, fmt.Errorf("install %s: not a core prebuilt tool", entry.Name)
	}
	asset, ok := spec.assetForPlatform(runtime.GOOS, runtime.GOARCH)
	if !ok {
		return nil, fmt.Errorf("install %s: no pinned prebuilt asset for %s/%s (pinned: linux/amd64, linux/arm64, darwin/arm64, windows/amd64)", entry.Name, runtime.GOOS, runtime.GOARCH)
	}
	if _, err := CheckDisk(); err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, corePrebuiltTimeout)
	defer cancel()
	url := spec.downloadURL(asset)
	tmp, err := downloadAsset(ctx, url, asset.Name)
	if err != nil {
		return nil, fmt.Errorf("install %s: prebuilt download failed: %w", entry.Name, err)
	}
	defer os.Remove(tmp)
	got, err := sha256File(tmp)
	if err != nil {
		return nil, fmt.Errorf("install %s: cannot hash prebuilt download: %w", entry.Name, err)
	}
	if !strings.EqualFold(got, asset.SHA256) {
		return nil, fmt.Errorf("install %s: SHA-256 mismatch for pinned asset %s (want %s, got %s) — refusing install, nothing extracted", entry.Name, asset.Name, asset.SHA256, got)
	}
	dest, err := extractBinaryAs(tmp, asset.Name, entry.Binary, BundledDir())
	if err != nil {
		return nil, fmt.Errorf("install %s: prebuilt extract failed: %w", entry.Name, err)
	}
	if good, _ := Verify(entry.Binary); !good {
		return nil, fmt.Errorf("install %s: prebuilt %s v%s installed to %s but verification failed (no --version/--help output)", entry.Name, spec.Repo, spec.Version, dest)
	}
	return &InstallResult{
		Name:   entry.Name,
		Method: "prebuilt",
		Path:   dest,
		Status: "installed",
		Note:   fmt.Sprintf("pinned upstream %s v%s (%s), SHA-256 verified, no Go toolchain needed", spec.Repo, spec.Version, asset.Name),
	}, nil
}
