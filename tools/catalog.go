// Package tools is SHIKARI's bundled recon-tools system: a catalog
// of external binaries (tools/catalog.json, embedded in the binary),
// resolution that checks the tool's own bundled bin dir FIRST
// (the fresh-dir fix: ~/workspace/bin is not on PATH and nothing
// used to resolve the bundled dir), installation by method
// (go / github-release / apt / pip), verification and status.
//
// The catalog is embedded via go:embed so the binary carries it;
// SHIKARI_TOOLS_CATALOG overrides the path (tests / a newer
// catalog) and SHIKARI_TOOLS_BUNDLED_DIR overrides the bundled
// dir. Nothing in this package imports any other shikari package —
// discovery and core/env both resolve through here, so this must
// stay dependency-free (stdlib only).
package tools

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"os"
	"runtime"
	"strings"
)

//go:embed catalog.json
var embeddedCatalog []byte

// CatalogVersion is the only catalog schema version this loader
// accepts.
const CatalogVersion = 1

// ValidMethods are the install methods a catalog entry may use.
var ValidMethods = map[string]bool{
	"go": true, "github-release": true, "apt": true, "pip": true, "git": true, "npm": true,
}

// ValidCategories are the categories a catalog entry may use.
// The catalog author must use one of these — an unknown category
// is a validation error, not a silent pass. The list covers every
// category in the real catalog (253 tools, 2026-11-22) plus
// generic ones for future entries.
var ValidCategories = map[string]bool{
	"subdomains": true, "dns": true, "ports": true, "http": true,
	"crawl": true, "crawler": true, "crawling": true,
	"fuzzing": true, "recon": true, "enumeration": true,
	"wordlists": true, "vulnscan": true, "scanner": true,
	"proxy": true, "osint": true, "discovery": true,
	"exploitation": true, "exploitation-assist": true, "misc": true,
	"web": true, "cloud": true, "crypto": true, "xss": true,
	"mobile": true, "reporting": true, "secrets": true,
	"sqli": true, "ssrf": true, "nuclei": true,
}

// Tool is one catalog entry.
//
// NOTE (plan/82): the old `integration` field was removed here
// and from catalog.json. It was dead metadata — no Go code ever
// read it — and it disagreed with tools/flow.json `class` on
// 100+ entries. flow.json `class` is the only integration
// mapping now; do not re-add a second one.
type Tool struct {
	Name      string   `json:"name"`
	Category  string   `json:"category"`
	Binary    string   `json:"binary"`
	Method    string   `json:"method"`
	Package   string   `json:"package"`
	Source    string   `json:"source"`
	Platforms []string `json:"platforms"`
	SafeNote  string   `json:"safe_note"`
	// github-release entries only. Asset is the default asset
	// pattern; AssetWindows/AssetLinux override it per OS when
	// upstream naming differs by platform (trivy .zip vs .tar.gz,
	// hadolint .exe suffix, x8 windown typo).
	Repo         string `json:"repo"`
	Asset        string `json:"asset"`
	AssetWindows string `json:"asset_windows,omitempty"`
	AssetLinux   string `json:"asset_linux,omitempty"`
	// Probe selects the verification probe: "" = --version/--help
	// must print something; "stdin" = stdin filter whose healthy
	// behaviour is a silent exit 0 on EOF (kxss). Without this,
	// kxss counted broken forever and its manifest entry was
	// pruned on every status run.
	Probe string `json:"probe,omitempty"`
	// pip entries only: the runnable module for `python3 -m`.
	// Nil means "derive from Package" (- becomes _). A non-nil
	// empty string means "this package has no runnable module"
	// and Install refuses with an error naming the entry.
	Module *string `json:"module,omitempty"`
	// git entries only (lane N4): pinned commit SHA verified
	// after clone (mismatch = install FAIL) and the entry
	// script inside the clone the wrapper runs. GPL tools use
	// this route download-on-install only, never bundled.
	Commit string `json:"commit,omitempty"`
	Entry  string `json:"entry,omitempty"`
}

// AssetFor returns the github-release asset pattern for an OS:
// the per-OS override when present, else the default Asset.
func (t *Tool) AssetFor(goos string) string {
	switch goos {
	case "windows":
		if t.AssetWindows != "" {
			return t.AssetWindows
		}
	case "linux":
		if t.AssetLinux != "" {
			return t.AssetLinux
		}
	}
	return t.Asset
}

// SupportsOS reports whether this tool can run on the given
// GOOS/GOARCH: its Platforms list must contain "goos/goarch".
// An entry with no Platforms list is treated as portable (all
// platforms) — the real catalog always lists platforms, so this
// is only a safety net for hand-written entries. Plan/81: the
// honest Windows limit. Linux ELF binaries (.deb/apt, Linux-only
// release assets) cannot run on Windows, so the 138 linux/amd64-
// only entries (135 apt + 3 github-release) are linux-only and
// Install refuses them on Windows instead of pretending.
func (t *Tool) SupportsOS(goos, goarch string) bool {
	if len(t.Platforms) == 0 {
		return true
	}
	want := goos + "/" + goarch
	for _, p := range t.Platforms {
		if strings.TrimSpace(p) == want {
			return true
		}
	}
	return false
}

// SupportsCurrentOS is SupportsOS for the runtime platform.
func (t *Tool) SupportsCurrentOS() bool {
	return t.SupportsOS(runtime.GOOS, runtime.GOARCH)
}

// PlatformReason is the one-line reason a tool cannot run on a
// platform, e.g. "linux-only (platforms: linux/amd64; method apt
// — Linux ELF/.deb binaries cannot run on Windows)".
func (t *Tool) PlatformReason(goos string) string {
	plats := strings.Join(t.Platforms, ", ")
	if plats == "" {
		plats = "unspecified"
	}
	return fmt.Sprintf("linux-only (platforms: %s; method %s — Linux binaries cannot run on %s)", plats, t.Method, goos)
}

type Catalog struct {
	Version   int      `json:"version"`
	Generated string   `json:"generated"`
	Sources   []string `json:"sources"`
	Tools     []Tool   `json:"tools"`
}

// ByName returns the entry with this tool name, or nil.
func (c *Catalog) ByName(name string) *Tool {
	for i := range c.Tools {
		if c.Tools[i].Name == name {
			return &c.Tools[i]
		}
	}
	return nil
}

// ByBinary returns the entry whose installed binary is this name,
// or nil.
func (c *Catalog) ByBinary(binary string) *Tool {
	for i := range c.Tools {
		if c.Tools[i].Binary == binary {
			return &c.Tools[i]
		}
	}
	return nil
}

// Lookup finds an entry by tool name first, then by binary name.
// It returns nil when neither matches.
func (c *Catalog) Lookup(name string) *Tool {
	if t := c.ByName(name); t != nil {
		return t
	}
	return c.ByBinary(name)
}

// LoadCatalog parses and validates a catalog file. Unknown
// methods/categories and duplicate names are errors that name
// the offending entry — a bad catalog must fail loudly at load,
// never silently drop a tool.
func LoadCatalog(path string) (*Catalog, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("tools catalog: cannot read %s: %w", path, err)
	}
	return parseCatalog(data)
}

func parseCatalog(data []byte) (*Catalog, error) {
	var c Catalog
	if err := json.Unmarshal(data, &c); err != nil {
		return nil, fmt.Errorf("tools catalog: invalid JSON: %w", err)
	}
	if c.Version != CatalogVersion {
		return nil, fmt.Errorf("tools catalog: unsupported version %d (want %d)", c.Version, CatalogVersion)
	}
	seen := map[string]bool{}
	for i := range c.Tools {
		t := &c.Tools[i]
		label := fmt.Sprintf("tool %q (entry %d)", t.Name, i)
		if strings.TrimSpace(t.Name) == "" {
			return nil, fmt.Errorf("tools catalog: entry %d has an empty name", i)
		}
		if seen[t.Name] {
			return nil, fmt.Errorf("tools catalog: duplicate tool name %q", t.Name)
		}
		seen[t.Name] = true
		if !ValidCategories[t.Category] {
			return nil, fmt.Errorf("tools catalog: %s has unknown category %q (see ValidCategories in tools/catalog.go)", label, t.Category)
		}
		if strings.TrimSpace(t.Binary) == "" {
			return nil, fmt.Errorf("tools catalog: %s has an empty binary", label)
		}
		if t.Probe != "" && t.Probe != "stdin" {
			return nil, fmt.Errorf("tools catalog: %s has unknown probe %q (valid: stdin)", label, t.Probe)
		}
		if !ValidMethods[t.Method] {
			return nil, fmt.Errorf("tools catalog: %s has unknown method %q (valid: go, github-release, apt, pip, git, npm)", label, t.Method)
		}
		switch t.Method {
		case "go":
			if strings.TrimSpace(t.Package) == "" {
				return nil, fmt.Errorf("tools catalog: %s method go needs a package", label)
			}
		case "github-release":
			if strings.TrimSpace(t.Repo) == "" || strings.TrimSpace(t.Asset) == "" {
				return nil, fmt.Errorf("tools catalog: %s method github-release needs repo and asset", label)
			}
		case "apt":
			if strings.TrimSpace(t.Package) == "" {
				return nil, fmt.Errorf("tools catalog: %s method apt needs a package", label)
			}
		case "pip":
			if strings.TrimSpace(t.Package) == "" {
				return nil, fmt.Errorf("tools catalog: %s method pip needs a package", label)
			}
		case "git":
			// GPL tools are download-on-install only, never bundled:
			// pinned commit + entry script are mandatory truth.
			if strings.TrimSpace(t.Package) == "" || strings.TrimSpace(t.Commit) == "" || strings.TrimSpace(t.Entry) == "" {
				return nil, fmt.Errorf("tools catalog: %s method git needs package (git URL), commit and entry", label)
			}
		case "npm":
			if strings.TrimSpace(t.Package) == "" {
				return nil, fmt.Errorf("tools catalog: %s method npm needs a package", label)
			}
		}
	}
	return &c, nil
}

// CatalogPath returns the catalog path in effect: the
// SHIKARI_TOOLS_CATALOG override when set, else the embedded copy
// (reported as "<embedded>").
func CatalogPath() string {
	if p := os.Getenv("SHIKARI_TOOLS_CATALOG"); p != "" {
		return p
	}
	return "<embedded>"
}

// DefaultCatalog loads the catalog in effect: the
// SHIKARI_TOOLS_CATALOG file when set, else the embedded
// catalog.json.
func DefaultCatalog() (*Catalog, error) {
	if p := os.Getenv("SHIKARI_TOOLS_CATALOG"); p != "" {
		return LoadCatalog(p)
	}
	return parseCatalog(embeddedCatalog)
}

// catalogBinary is a best-effort catalog lookup for Resolve: when
// the catalog cannot be loaded, resolution still works with the
// name as the binary name. A bad catalog must never break a scan
// that only needs to find a binary.
func catalogBinary(name string) string {
	c, err := DefaultCatalog()
	if err != nil {
		return name
	}
	if t := c.Lookup(name); t != nil {
		return t.Binary
	}
	return name
}

// CatalogStalenessWarning names a SHIKARI_TOOLS_CATALOG override
// whose content differs from the embedded catalog. The embedded
// catalog is authoritative for the shipped binary; a loose
// catalog.json copy left in an install tree (the pre-plan/82
// copy said 138 linux-only vs the embedded 137, sqlmap apt vs
// pip) must never silently drive counts or installs. Returns ""
// when no override is set or it matches the embedded bytes.
func CatalogStalenessWarning() string {
	p := os.Getenv("SHIKARI_TOOLS_CATALOG")
	if p == "" {
		return ""
	}
	data, err := os.ReadFile(p)
	if err != nil {
		return fmt.Sprintf("warning: SHIKARI_TOOLS_CATALOG=%s cannot be read (%v); the embedded catalog is authoritative — unset the override or point it at a current catalog", p, err)
	}
	if bytes.Equal(bytes.TrimSpace(data), bytes.TrimSpace(embeddedCatalog)) {
		return ""
	}
	return fmt.Sprintf("warning: SHIKARI_TOOLS_CATALOG=%s differs from the embedded catalog (stale or custom override) — counts and installs follow the override; unset it to use the embedded catalog, or re-copy the current tools/catalog.json over it", p)
}
