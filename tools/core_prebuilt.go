package tools

import (
	"context"
	"fmt"
	"os"
	"runtime"
	"sort"
	"strings"
	"time"
)

// Prebuilt installs for go-method tools (fix1628 core six,
// generalized 24 Dec 2026 to every go tool with a pinned upstream
// linux/amd64 release asset: 53 distinct tools = core 6 + 47;
// gohost lane 25 Dec 2026 added 10 SHIKARI-hosted pins
// (kuh4ff/shikari-tools tools-v1) = 63 distinct; gohost13 lane
// added 7 more (4 permissive + 3 GPL source-offer) = 70 distinct).
//
// Fresh-user failure this fixes: catalog method "go" tools needed
// a Go toolchain, which a fresh Linux/macOS/Windows user normally
// does not have (`shikari tools install <core>` failed 6/6 with
// "go toolchain not found" in the VM full test of v0.162.7).
//
// Route, in order, for ANY tool with a pin in
// core_prebuilt_pins.go:
//  1. Prebuilt first: the pinned upstream GitHub release asset
//     for this OS/arch, downloaded directly from the release (no
//     GitHub API call, so no unauthenticated rate limit), SHA-256
//     verified against the digest pinned in this binary before
//     extraction. A mismatch refuses the install; nothing
//     unverified runs. The 47 generalized pins carry a
//     linux/amd64 asset only; the core six and 9 of the 10
//     gohost pins additionally pin linux/arm64, darwin/arm64
//     and windows/amd64 (page-fetch: linux only).
//  2. `go install` fallback ONLY when a Go toolchain is actually
//     present (findGo succeeds) — e.g. the prebuilt download is
//     unreachable, or no asset is pinned for this OS/arch, but
//     the user has Go. Without Go the prebuilt error is returned
//     as-is; it never degrades into the old "install Go first"
//     dead end when a pinned asset exists for the platform.
//
// The catalog entries stay method "go" (the package path is the
// fallback source and other lanes key off it); InstallContext
// routes pinned names through installPrebuiltTool instead.
// Go-method tools WITHOUT a pin (no upstream release / no
// linux/amd64 asset) keep the plain go-install route.

type corePrebuiltAsset struct {
	Name   string // release asset filename
	SHA256 string // pinned hex digest of that asset
}

type corePrebuiltSpec struct {
	Repo    string // owner/name on github.com (effective repo, post-rename)
	Version string // pinned release version, no leading v
	// Tag is the EXACT release tag when it is not "v"+Version
	// (e.g. "3.2.2", "att", "jsleak_v2.2"). Empty = "v"+Version.
	// The download URL always uses the exact tag.
	Tag string
	// ArchiveBinary is the binary's name INSIDE the release
	// archive when it differs from the catalog binary (e.g.
	// wafmeow inside the wafme0w pin). Empty = catalog binary.
	// The installed file always lands under the catalog binary
	// name.
	ArchiveBinary string
	Assets        map[string]corePrebuiltAsset
}

// tag returns the exact release tag for the download URL.
func (s *corePrebuiltSpec) tag() string {
	if s.Tag != "" {
		return s.Tag
	}
	return "v" + s.Version
}

// corePrebuiltTimeout bounds one prebuilt download+extract. The
// largest pinned assets are tens of MB; 10 minutes is generous
// on a slow link and still bounded inside the repair budget
// (installTimeoutForMethod("go") grants 15 minutes).
const corePrebuiltTimeout = 10 * time.Minute

// corePrebuiltBaseURL overrides the download base in tests
// (httptest server). Empty = github.com release downloads.
var corePrebuiltBaseURL = ""

// corePrebuiltFor returns the pinned spec for a catalog tool
// name, or nil when the tool has no prebuilt pin.
func corePrebuiltFor(name string) *corePrebuiltSpec {
	if spec, ok := corePrebuiltPins[name]; ok {
		return &spec
	}
	return nil
}

// IsPrebuiltTool reports whether name has a pinned prebuilt
// asset and so installs prebuilt-first (no Go toolchain needed
// on a pinned platform).
func IsPrebuiltTool(name string) bool {
	return corePrebuiltFor(name) != nil
}

// IsCorePrebuiltTool is the fix1628 name for IsPrebuiltTool,
// kept for callers written against the core-six route; the set
// is now every pinned tool, not only the core six.
func IsCorePrebuiltTool(name string) bool {
	return IsPrebuiltTool(name)
}

// CorePrebuiltNames lists the original core six (stable order
// for help/status text). The full pinned set is PrebuiltNames.
func CorePrebuiltNames() []string {
	return []string{"subfinder", "httpx", "katana", "nuclei", "ffuf", "interactsh-client"}
}

// PrebuiltNames lists every pinned prebuilt tool name, sorted.
func PrebuiltNames() []string {
	names := make([]string, 0, len(corePrebuiltPins))
	for name := range corePrebuiltPins {
		names = append(names, name)
	}
	sort.Strings(names)
	return names
}

// assetForPlatform picks the pinned asset for goos/goarch.
func (s *corePrebuiltSpec) assetForPlatform(goos, goarch string) (corePrebuiltAsset, bool) {
	a, ok := s.Assets[goos+"/"+goarch]
	return a, ok
}

// pinnedPlatforms lists the spec's pinned OS/arch keys, sorted,
// for honest no-asset errors (the 47 generalized pins are
// linux/amd64 only, so the old hardcoded core list lied).
func (s *corePrebuiltSpec) pinnedPlatforms() string {
	plats := make([]string, 0, len(s.Assets))
	for plat := range s.Assets {
		plats = append(plats, plat)
	}
	sort.Strings(plats)
	return strings.Join(plats, ", ")
}

// downloadURL is the direct release-asset URL (no API call),
// built from the EXACT release tag.
func (s *corePrebuiltSpec) downloadURL(asset corePrebuiltAsset) string {
	if corePrebuiltBaseURL != "" {
		return strings.TrimSuffix(corePrebuiltBaseURL, "/") + "/" + asset.Name
	}
	return "https://github.com/" + s.Repo + "/releases/download/" + s.tag() + "/" + asset.Name
}

// installPrebuiltTool installs one pinned tool prebuilt-first,
// with the go-install fallback only when a Go toolchain exists.
func installPrebuiltTool(ctx context.Context, entry *Tool) (*InstallResult, error) {
	res, err := installCorePrebuilt(ctx, entry)
	if err == nil {
		return res, nil
	}
	if IsDiskFullError(err) {
		// NEXT20 live evidence: nuclei's 44 MB asset died on
		// disk quota at 41 MB, then the go-install fallback
		// tried to build from source — needing far MORE disk
		// than the download that just failed for lack of it,
		// and burying the real cause. Disk-full never
		// escalates: the .part is kept, freeing space and
		// re-running resumes the pinned asset.
		return nil, fmt.Errorf("%w (disk full: go-install fallback skipped — a source build needs more disk than the asset download; free space and re-run, the partial download resumes)", err)
	}
	if _, goErr := findGo(); goErr != nil && goBootstrapState() != "consented" {
		// No Go and no bootstrap consent: the prebuilt error
		// plus the exact consent re-run is the honest,
		// actionable one. Never mask it behind "install Go",
		// and never fetch a toolchain unasked.
		return nil, fmt.Errorf("%w (no Go toolchain present, so the `go install %s` fallback needs consent for the per-user Go bootstrap: re-run `shikari tools install %s --yes` or set SHIKARI_GO_BOOTSTRAP=1; or fix the prebuilt download above and retry — a pinned prebuilt tool never requires Go on a pinned platform)", err, entry.Package, entry.Name)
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

// installCoreTool is the fix1628 name for installPrebuiltTool.
func installCoreTool(ctx context.Context, entry *Tool) (*InstallResult, error) {
	return installPrebuiltTool(ctx, entry)
}

// installCorePrebuilt downloads the pinned upstream asset,
// verifies its SHA-256 against the pinned digest, extracts the
// binary into the bundled dir and verifies it runs.
func installCorePrebuilt(ctx context.Context, entry *Tool) (*InstallResult, error) {
	spec := corePrebuiltFor(entry.Name)
	if spec == nil {
		return nil, fmt.Errorf("install %s: no pinned prebuilt asset for this tool", entry.Name)
	}
	asset, ok := spec.assetForPlatform(runtime.GOOS, runtime.GOARCH)
	if !ok {
		return nil, fmt.Errorf("install %s: no pinned prebuilt asset for %s/%s (pinned: %s)", entry.Name, runtime.GOOS, runtime.GOARCH, spec.pinnedPlatforms())
	}
	if _, err := CheckDiskFor(EstimateInstallBytes(entry.Name, entry.Method)); err != nil {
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
	inner := spec.ArchiveBinary
	if inner == "" {
		inner = entry.Binary
	}
	dest, err := extractBinaryAsNamed(tmp, asset.Name, inner, entry.Binary, BundledDir())
	if err != nil {
		return nil, fmt.Errorf("install %s: prebuilt extract failed: %w", entry.Name, err)
	}
	if err := provisionToolData(ctx, entry, dest); err != nil {
		return nil, err
	}
	if good, _ := Verify(entry.Binary); !good {
		return nil, fmt.Errorf("install %s: prebuilt %s %s installed to %s but verification failed (no --version/--help output)", entry.Name, spec.Repo, spec.tag(), dest)
	}
	return &InstallResult{
		Name:   entry.Name,
		Method: "prebuilt",
		Path:   dest,
		Status: "installed",
		Note:   fmt.Sprintf("pinned upstream %s %s (%s), SHA-256 verified, no Go toolchain needed", spec.Repo, spec.tag(), asset.Name),
	}, nil
}
