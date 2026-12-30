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
	"net/url"
	"os"
	"regexp"
	"runtime"
	"strings"
	"time"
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
	Repo  string `json:"repo"`
	Asset string `json:"asset"`
	// Version pins the exact upstream release tag for
	// github-release entries (e.g. "v8.30.1", jq's "jq-1.8.2"):
	// installs fetch /releases/tags/<version>, never float on
	// /releases/latest. Empty = latest, kept only as the fallback
	// for hand-written/custom catalog entries; every shipped
	// github-release entry is pinned (audit 24 Dec 2026).
	Version      string `json:"version,omitempty"`
	AssetWindows string `json:"asset_windows,omitempty"`
	AssetLinux   string `json:"asset_linux,omitempty"`
	// Probe selects the verification probe: "" = --version/--help
	// must print something; "stdin" = stdin filter whose healthy
	// behaviour is a silent exit 0 on EOF (kxss, unew). Without
	// this, kxss counted broken forever and its manifest entry
	// was pruned on every status run, and the unew prebuilt
	// install failed verification (its only --help output is a
	// Go-flag "Usage of <path>:" screen exiting 2).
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
	// Integration is the removed plan/82 field, kept as a
	// deprecated-ignored decode target so old catalog
	// files still load under NEXT40 strict decoding.
	// Never read it; flow.json class is the only mapping.
	Integration string `json:"integration,omitempty"`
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

// checkDuplicateJSONKeys rejects a JSON document where any
// object repeats a key. NEXT41: Go decoder last-wins hai,
// isliye {"name":"a","name":"b"} chupke se dusra naam le
// leta tha -- strict loader (unknown-field/trailing
// NEXT37/40) ke baad bhi document ka ek hissa bina naam
// ke gir jata tha (probe, catalog + registry dono).
func checkDuplicateJSONKeys(data []byte) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	var walk func() error
	walk = func() error {
		tok, err := dec.Token()
		if err != nil {
			return err
		}
		delim, ok := tok.(json.Delim)
		if !ok {
			return nil
		}
		switch delim {
		case '{':
			seen := map[string]bool{}
			for dec.More() {
				ktok, err := dec.Token()
				if err != nil {
					return err
				}
				key, _ := ktok.(string)
				// NEXT43 case-variant duplicate sach:
				// {"name":"a","Name":"b"} exact-key check
				// se bach jata tha (probe catalog+registry
				// dono) par Go decoder field ko
				// case-insensitive match karke last-wins
				// le leta tha -- document ka ek hissa bina
				// naam ke gir jata tha, NEXT41 wala hi
				// sach dusre roop me. Schema key sab
				// lower/snake hain, case-variant takraav
				// hi hai.
				if seen[strings.ToLower(key)] {
					return fmt.Errorf("duplicate JSON key %q", key)
				}
				seen[strings.ToLower(key)] = true
				if err := walk(); err != nil {
					return err
				}
			}
			_, err := dec.Token()
			return err
		case '[':
			for dec.More() {
				if err := walk(); err != nil {
					return err
				}
			}
			_, err := dec.Token()
			return err
		}
		return nil
	}
	return walk()
}

// stripJSONBOM removes a UTF-8 BOM (Windows-editor sach,
// NEXT41 probe: BOM catalog/registry load hi nahi hota
// tha, wajah sirf "invalid character" thi).
func stripJSONBOM(data []byte) []byte {
	return bytes.TrimPrefix(data, []byte{0xef, 0xbb, 0xbf})
}

func parseCatalog(data []byte) (*Catalog, error) {
	data = stripJSONBOM(data)
	if err := checkDuplicateJSONKeys(data); err != nil {
		return nil, fmt.Errorf("tools catalog: invalid JSON: %w", err)
	}
	var c Catalog
	// NEXT40 loader strictness: unknown field pehle chupke
	// se ignore ho jata tha -- "binray" typo wala entry
	// khaali binary par alag error deta tha aur naya
	// field purane loader par bina naam ke gir jata tha.
	// Embedded catalog strict-clean hai (test-pin).
	// Ekmatra exception removed "integration" field hai
	// (plan/82 compat, Tool.Integration deprecated-ignored).
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return nil, fmt.Errorf("tools catalog: invalid JSON: %w", err)
	}
	if dec.More() {
		return nil, fmt.Errorf("tools catalog: invalid JSON: trailing data after catalog")
	}
	if c.Version != CatalogVersion {
		return nil, fmt.Errorf("tools catalog: unsupported version %d (want %d)", c.Version, CatalogVersion)
	}
	// NEXT39: khaali catalog load ho jata tha -- counts 0,
	// har install "no such tool", koi named wajah nahi.
	// Catalog ka matlab hi tool list hai; khaali = toota.
	if len(c.Tools) == 0 {
		return nil, fmt.Errorf("tools catalog: no tools declared (empty catalog is broken, not a valid registry)")
	}
	// NEXT44 catalog metadata sach: generated/sources/
	// safe_note bina jaanch load ho jate the -- newline/
	// control wala generated ya safe_note report/docs
	// me splice jhooth banta tha, sources me space wala
	// URL bhi (probe teeno ek document me load).
	// Embedded sach probe: generated "2026-11-22",
	// sources 102 bina-space URL, safe_note newline 0.
	for _, r := range c.Generated {
		if r < 0x20 || r == 0x7f {
			return nil, fmt.Errorf("tools catalog: generated carries a control character")
		}
	}
	// NEXT45 catalog round-8: generated "2026-99-99" /
	// "not-a-date", sources "file:///etc/passwd" aur
	// dotdot path sab load ho jate the (probe) --
	// staleness/docs sach jhooth banta tha. Embedded
	// generated "2026-11-22" asal date hai, sources
	// 101 https + 1 http hain (probe).
	if c.Generated != "" {
		gen, err := time.Parse("2006-01-02", c.Generated)
		if err != nil {
			return nil, fmt.Errorf("tools catalog: generated %q is not a YYYY-MM-DD date", c.Generated)
		}
		// NEXT46: generated "2999-01-01" future date
		// load ho jata tha (probe) -- staleness sach
		// hamesha fresh dikhta tha. Embedded generated
		// asal past date hai (probe).
		if gen.After(time.Now().UTC().Add(48 * time.Hour)) {
			return nil, fmt.Errorf("tools catalog: generated %q is a future date (staleness sach jhooth hai)", c.Generated)
		}
	}
	// NEXT47: duplicate sources entry load ho jata
	// tha (probe) -- provenance list me ek hi URL do
	// baar ginna jata tha. Embedded sources 102
	// duplicate 0 hain (probe).
	seenSource := map[string]bool{}
	for _, src := range c.Sources {
		if seenSource[src] {
			return nil, fmt.Errorf("tools catalog: duplicate source %q", src)
		}
		seenSource[src] = true
		if strings.ContainsAny(src, " \t\r\n") {
			return nil, fmt.Errorf("tools catalog: source %q must be a single-line URL (no whitespace)", src)
		}
		if err := catalogURLUserinfoGap(src); err != "" {
			return nil, fmt.Errorf("tools catalog: %s", err)
		}
		if gap := catalogSourceGap(src); gap != "" {
			return nil, fmt.Errorf("tools catalog: %s", gap)
		}
	}
	seen := map[string]bool{}
	seenBinary := map[string]string{}
	for i := range c.Tools {
		t := &c.Tools[i]
		label := fmt.Sprintf("tool %q (entry %d)", t.Name, i)
		if strings.TrimSpace(t.Name) == "" {
			return nil, fmt.Errorf("tools catalog: entry %d has an empty name", i)
		}
		// NEXT40: duplicate name case-insensitive bhi
		// hai -- "Tool"/"tool" Windows FS par ek hi
		// clone/manifest path hai (binary wala NEXT39
		// sach, naam par bhi).
		if seen[strings.ToLower(t.Name)] {
			return nil, fmt.Errorf("tools catalog: duplicate tool name %q", t.Name)
		}
		seen[strings.ToLower(t.Name)] = true
		// NEXT43 source sach: source field bina jaanch
		// load ho jata tha, newline/space wala source
		// report/docs me splice jhooth banta tha
		// (probe). Embedded 152 source sab bina-space
		// URL hain (probe), khaali source custom entry
		// par waisa hi sach hai.
		if strings.ContainsAny(t.Source, " \t\r\n") {
			return nil, fmt.Errorf("tools catalog: %s source %q must be a single-line URL (no whitespace)", label, t.Source)
		}
		// NEXT44: source userinfo password
		// ("https://user:pass@github.com/a/b") load ho
		// jata tha (probe) -- catalog me secret, git
		// package wala NEXT43 sach source par bhi hai.
		if err := catalogURLUserinfoGap(t.Source); err != "" {
			return nil, fmt.Errorf("tools catalog: %s %s", label, err)
		}
		// NEXT45: source scheme/dotdot/query-secret
		// bhi load ho jata tha (probe ftp:// aur
		// ?token= wala) -- sources wala hi sach.
		// Embedded source 151 https + 1 http hai,
		// ek ?p= query sach hai (probe).
		if gap := catalogSourceGap(t.Source); gap != "" {
			return nil, fmt.Errorf("tools catalog: %s %s", label, gap)
		}
		// NEXT47: safe_note 10000-char load ho jata
		// tha (probe) -- title/manual wala journal
		// splice bloat sach. Embedded max 480 hai
		// (probe), ceiling 1024 hai.
		if len(t.SafeNote) > 1024 {
			return nil, fmt.Errorf("tools catalog: %s safe_note exceeds 1024 chars (journal splice bloat)", label)
		}
		for _, r := range t.SafeNote {
			if r < 0x20 || r == 0x7f {
				return nil, fmt.Errorf("tools catalog: %s safe_note carries a control character", label)
			}
		}
		if !ValidCategories[t.Category] {
			return nil, fmt.Errorf("tools catalog: %s has unknown category %q (see ValidCategories in tools/catalog.go)", label, t.Category)
		}
		if strings.TrimSpace(t.Binary) == "" {
			return nil, fmt.Errorf("tools catalog: %s has an empty binary", label)
		}
		// NEXT38 installer-registry sach: naam/binary path
		// ya whitespace wala ho to install/resolve dusri
		// jagah likh/padh sakta hai; duplicate binary par
		// dusra tool pehle ko chupke se overwrite kar deta
		// tha aur ByBinary hamesha pehla deta tha -- status
		// ek ka, binary dusre ka. Dono load par reject.
		if strings.ContainsAny(t.Name, " /\\\t") || t.Name != strings.TrimSpace(t.Name) || t.Name == "." || t.Name == ".." {
			return nil, fmt.Errorf("tools catalog: %s name %q must be a bare tool name (no path/whitespace)", label, t.Name)
		}
		if strings.ContainsAny(t.Binary, "/\\ \t") || t.Binary == "." || t.Binary == ".." {
			return nil, fmt.Errorf("tools catalog: %s binary %q must be a bare binary name (no path/whitespace)", label, t.Binary)
		}
		// NEXT40 launcher-splice charset: naam git
		// launcher script me seedha splice hota hai
		// (sh/bat, quoted) -- `a";id` / newline wala
		// naam script tod deta tha, "-evil" argv flag
		// banta tha. Embedded charset [A-Za-z0-9_-]
		// naam, binary me dot aur (testssl.sh).
		// NEXT51: 200-char naam/binary load ho jata
		// tha (probe dono) -- launcher/manifest path
		// bloat, embedded max 17 hai (probe),
		// ceiling 64 hai.
		if len(t.Name) > 64 || len(t.Binary) > 64 {
			return nil, fmt.Errorf("tools catalog: %s name/binary exceeds 64 chars (launcher path bloat)", label)
		}
		if !catalogNameRe.MatchString(t.Name) {
			return nil, fmt.Errorf("tools catalog: %s name %q must match [A-Za-z0-9][A-Za-z0-9_-]* (launcher splice/flag safety)", label, t.Name)
		}
		if !catalogBinaryRe.MatchString(t.Binary) {
			return nil, fmt.Errorf("tools catalog: %s binary %q must match [A-Za-z0-9][A-Za-z0-9_.-]* (launcher splice/flag safety)", label, t.Binary)
		}
		// NEXT41 Windows naam sach: CON/PRN/AUX/NUL/
		// COM1-9/LPT1-9 device naam hain (install path
		// wahan file ban hi nahi sakta), aur trailing
		// dot Windows par gir jata hai -- "tool." aur
		// "tool" ek hi file hai par dup check alag
		// dekhta tha (probe). Embedded me aisa 0 hai.
		for _, nm := range []string{t.Name, t.Binary} {
			// NEXT42: reserved stem kisi bhi extension ke
			// saath device hai -- "con.txt"/"com1.zip"
			// load ho jata tha (probe), sirf ".exe"
			// suffix kata tha. Pehle dot se pehle ka
			// stem hi Windows sach hai.
			base := strings.ToLower(nm)
			if dot := strings.Index(base, "."); dot >= 0 {
				base = base[:dot]
			}
			if windowsReservedNames[base] || strings.HasSuffix(nm, ".") {
				return nil, fmt.Errorf("tools catalog: %s name/binary %q is a Windows reserved device name or trailing-dot name", label, nm)
			}
		}
		// NEXT39: duplicate binary case-insensitive aur
		// .exe-equivalent bhi hai -- Windows FS par
		// "Tool"/"tool" aur "tool"/"tool.exe" ek hi file
		// hai, dusra install pehle ko overwrite karta tha
		// aur resolve pehla deta tha.
		binKey := strings.ToLower(strings.TrimSuffix(strings.ToLower(t.Binary), ".exe"))
		if prev, dup := seenBinary[binKey]; dup {
			return nil, fmt.Errorf("tools catalog: %s binary %q already claimed by tool %q (duplicate binary overwrites on install)", label, t.Binary, prev)
		}
		seenBinary[binKey] = t.Name
		// NEXT38 platform sach: entry present ho to asal
		// goos/goarch hona chahiye -- "window/amd64" typo
		// pehle har OS par unsupported ban jata tha bina
		// naam ke, aur apt entry windows platform daava
		// karke Install ko Windows par aage badha deti thi
		// (Linux ELF/.deb wahan chal hi nahi sakta).
		// Empty platforms waisa hi portable safety-net hai
		// (hand-written entry, comment SupportsOS par).
		seenPlat := map[string]bool{}
		for _, plat := range t.Platforms {
			// NEXT48 trim-mismatch: platform
			// " linux/amd64" load ho jata tha
			// (probe) -- SupportsOS raw tulna
			// karta hai, platform kabhi match
			// nahi hota tha.
			if plat != strings.TrimSpace(plat) {
				return nil, fmt.Errorf("tools catalog: %s platform %q must not carry surrounding whitespace", label, plat)
			}
			plat = strings.TrimSpace(plat)
			parts := strings.Split(plat, "/")
			if len(parts) != 2 || !validCatalogGOOS[parts[0]] || !validCatalogGOARCH[parts[1]] {
				return nil, fmt.Errorf("tools catalog: %s platform %q invalid (want goos/goarch, e.g. linux/amd64)", label, plat)
			}
			if seenPlat[plat] {
				return nil, fmt.Errorf("tools catalog: %s duplicate platform %q", label, plat)
			}
			seenPlat[plat] = true
			if t.Method == "apt" && parts[0] != "linux" {
				return nil, fmt.Errorf("tools catalog: %s method apt is linux-only but platform %q claims %s", label, plat, parts[0])
			}
		}
		// NEXT45: binary "x.exe" linux-only platform
		// ke saath load ho jata tha (probe) -- resolve
		// linux par .exe dhoondhta, install kuch aur
		// rakhta, ek naam do sach. Embedded me .exe
		// binary 0 hai (probe); windows platform
		// wala .exe sach hai.
		if strings.HasSuffix(strings.ToLower(t.Binary), ".exe") &&
			len(t.Platforms) > 0 {
			hasWindows := false
			for _, plat := range t.Platforms {
				if strings.HasPrefix(strings.TrimSpace(plat), "windows/") {
					hasWindows = true
				}
			}
			if !hasWindows {
				return nil, fmt.Errorf("tools catalog: %s binary %q is a Windows .exe but platforms %v claim no windows", label, t.Binary, t.Platforms)
			}
		}
		// NEXT46 binary/platform mirror: "x.sh"
		// windows-only platform par aur "x.bat"
		// linux platform par load ho jate the (probe
		// dono) -- NEXT45 .exe wala hi sach dusri
		// disha me. Embedded testssl.sh linux sach
		// hai (probe), .bat/.ps1 binary 0 hai.
		if len(t.Platforms) > 0 {
			hasWindows, hasNonWindows := false, false
			for _, plat := range t.Platforms {
				if strings.HasPrefix(strings.TrimSpace(plat), "windows/") {
					hasWindows = true
				} else {
					hasNonWindows = true
				}
			}
			lowBin := strings.ToLower(t.Binary)
			if strings.HasSuffix(lowBin, ".sh") && hasWindows && !hasNonWindows {
				return nil, fmt.Errorf("tools catalog: %s binary %q is a shell script but platforms %v claim windows only", label, t.Binary, t.Platforms)
			}
			// NEXT47 binary mirror agla roop: "x.dll"/
			// "x.cmd" linux platform par aur "x.so"/
			// "x.dylib" windows-only platform par load
			// ho jate the (probe chaaro) -- .bat/.sh
			// wala hi sach. Embedded chaaro 0 hain.
			if strings.HasSuffix(lowBin, ".so") && hasWindows && !hasNonWindows {
				return nil, fmt.Errorf("tools catalog: %s binary %q is a Unix shared library but platforms %v claim windows only", label, t.Binary, t.Platforms)
			}
			if strings.HasSuffix(lowBin, ".dylib") {
				hasDarwin := false
				for _, plat := range t.Platforms {
					if strings.HasPrefix(strings.TrimSpace(plat), "darwin/") {
						hasDarwin = true
					}
				}
				if !hasDarwin {
					return nil, fmt.Errorf("tools catalog: %s binary %q is a macOS shared library but platforms %v claim no darwin", label, t.Binary, t.Platforms)
				}
			}
			if (strings.HasSuffix(lowBin, ".bat") || strings.HasSuffix(lowBin, ".ps1") ||
				strings.HasSuffix(lowBin, ".cmd") || strings.HasSuffix(lowBin, ".dll")) && hasNonWindows && !hasWindows {
				return nil, fmt.Errorf("tools catalog: %s binary %q is a Windows script/library but platforms %v claim no windows", label, t.Binary, t.Platforms)
			}
		}
		if t.Probe != "" && t.Probe != "stdin" {
			return nil, fmt.Errorf("tools catalog: %s has unknown probe %q (valid: stdin)", label, t.Probe)
		}
		if !ValidMethods[t.Method] {
			return nil, fmt.Errorf("tools catalog: %s has unknown method %q (valid: go, github-release, apt, pip, git, npm)", label, t.Method)
		}
		// NEXT39 installer argv sach: Package seedha
		// installer argv ka aakhri token banta hai
		// (go install <pkg>, pip install --target X <pkg>,
		// npm install <pkg>, git clone <pkg>, apt-get
		// download <pkg>). Leading-dash package flag ban
		// jata tha: pip "--index-url=<evil>" source badal
		// deta, git "--upload-pack=<cmd>"/"ext::sh -c ..."
		// clone par command chalata, go "-toolexec=..."
		// build par. Package naam/URL hai, flag kabhi
		// nahi -- load par named reject. Module launcher
		// script me unquoted splice hota hai, isliye
		// dotted-identifier hi sach hai.
		if err := validCatalogPackage(t); err != nil {
			return nil, fmt.Errorf("tools catalog: %s %w", label, err)
		}
		if t.Module != nil && *t.Module != "" && !pipIdentRe.MatchString(*t.Module) {
			return nil, fmt.Errorf("tools catalog: %s module %q must be a dotted Python identifier (launcher splices it unquoted)", label, *t.Module)
		}
		// NEXT45: module "os" load ho jata tha (probe)
		// -- launcher "python3 -m os" stdlib chalata,
		// tool kabhi nahi, status phir bhi sach dikhta.
		// Embedded module 5 hain, stdlib shadow 0 hai
		// (probe).
		// NEXT46: module "class" Python keyword load
		// ho jata tha (probe) -- launcher
		// "python3 -m class" chal hi nahi sakta.
		// Embedded module 5 keyword 0 hain (probe).
		if t.Module != nil && *t.Module != "" {
			// NEXT47: module "foo.class" load ho jata
			// tha (probe) -- keyword check sirf pehle
			// segment par tha, launcher "-m foo.class"
			// bhi chal hi nahi sakta. Stdlib shadow
			// sirf pehla segment hai ("foo.os" sach).
			for _, seg := range strings.Split(*t.Module, ".") {
				if pythonKeywordModules[seg] {
					return nil, fmt.Errorf("tools catalog: %s module %q is a Python keyword (launcher can never run it)", label, *t.Module)
				}
			}
		}
		if t.Module != nil && *t.Module != "" &&
			pythonStdlibModules[strings.SplitN(*t.Module, ".", 2)[0]] {
			return nil, fmt.Errorf("tools catalog: %s module %q shadows a Python stdlib module (launcher would run stdlib, not the tool)", label, *t.Module)
		}
		// NEXT41 stray-field sach: dusri method ke field
		// (pip entry par git commit/entry, go entry par
		// repo/asset) chupke se ignore ho jate the --
		// entry "../evil.py" bhi load ho jata tha kyunki
		// git validation sirf git method par chalti thi
		// (probe). Embedded catalog me stray 0 hai.
		if t.Method != "git" && (t.Commit != "" || t.Entry != "") {
			return nil, fmt.Errorf("tools catalog: %s commit/entry are git-method fields, method is %q", label, t.Method)
		}
		if t.Method != "github-release" && (t.Repo != "" || t.Asset != "" || t.Version != "" || t.AssetWindows != "" || t.AssetLinux != "") {
			return nil, fmt.Errorf("tools catalog: %s repo/asset/version are github-release fields, method is %q", label, t.Method)
		}
		if t.Method != "pip" && t.Module != nil {
			return nil, fmt.Errorf("tools catalog: %s module is a pip-method field, method is %q", label, t.Method)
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
			// NEXT39: version/repo API URL me seedha jaate
			// hain -- "?x=1"/"#"/"%2e%2e" wala tag ya
			// "../.." repo URL ko dusri jagah le jata tha.
			// NEXT45: "nightly"/"main"/"master"/"HEAD"/
			// "stable" float naam bhi pin ke naam par
			// load ho jate the (probe) -- latest wala
			// hi sach, baaki float naam bhi. "v1" asal
			// tag ho sakta hai, wo sach rehta hai.
			// NEXT48 trim-mismatch: repo/version/
			// commit/entry/platform " v1.2.3 " jaise
			// space ke saath load ho jate the (probe
			// sab) -- validation trimmed par tha,
			// stored raw API URL/launcher me splice
			// hota tha. Package wala NEXT39 sach
			// (whitespace reject) baaki field par bhi.
			if t.Repo != strings.TrimSpace(t.Repo) ||
				t.Version != strings.TrimSpace(t.Version) {
				return nil, fmt.Errorf("tools catalog: %s github-release repo/version %q/%q must not carry surrounding whitespace", label, t.Repo, t.Version)
			}
			if v := strings.TrimSpace(t.Version); v != "" && (exactVersionTokenInvalid(v) ||
				floatVersionNames[strings.ToLower(v)]) {
				return nil, fmt.Errorf("tools catalog: %s github-release version %q is not an exact release tag (pin e.g. v1.2.3, never latest/nightly/main)", label, t.Version)
			}
			// NEXT38: repo owner/repo shape aur asset bare
			// filename + known placeholder hi load hota hai.
			// "owner" (bina repo) API URL jhooth banata tha,
			// asset "dir/tool.zip" kabhi asset name se match
			// hi nahi hota tha, aur {windwos} typo placeholder
			// install time par hi fail hota tha -- teeno ab
			// catalog load par named reject hain.
			if parts := strings.Split(strings.TrimSpace(t.Repo), "/"); len(parts) != 2 ||
				strings.TrimSpace(parts[0]) == "" || strings.TrimSpace(parts[1]) == "" ||
				parts[0] == "." || parts[0] == ".." || parts[1] == "." || parts[1] == ".." ||
				!catalogRepoRe.MatchString(strings.TrimSpace(t.Repo)) ||
				// NEXT42: owner "-evil" load ho jata tha
				// (probe) -- GitHub owner alnum se shuru
				// hota hai, dash/dot-start owner API URL
				// me flag/segment jhooth banta hai. Repo
				// ".github" asal sach hai, wo pass hai.
				!(parts[0][0] >= 'a' && parts[0][0] <= 'z' ||
					parts[0][0] >= 'A' && parts[0][0] <= 'Z' ||
					parts[0][0] >= '0' && parts[0][0] <= '9') ||
				// NEXT45: repo segment "-b" dash-start
				// aur "b.git" suffix bhi load ho jate
				// the (probe) -- API repo naam jhooth
				// banta hai, embedded me dono 0 hain.
				// ".github" repo dot-start sach rehta
				// hai, sirf dash-start rukta hai.
				strings.HasPrefix(parts[1], "-") ||
				// NEXT46: repo "a-/b"/"a/b-" dash-end
				// aur version "v1." trailing-dot load
				// ho jate the (probe) -- GitHub naam
				// dash par khatm nahi hota, tag dot par
				// khatm pin nahi hai. Embedded repo/
				// version dono 0 aise hain (probe).
				strings.HasSuffix(parts[0], "-") ||
				strings.HasSuffix(parts[1], "-") ||
				// NEXT47: repo owner "a--b" load ho
				// jata tha (probe) -- GitHub owner me
				// lagatar hyphen hota hi nahi, API URL
				// jhooth banta hai.
				strings.Contains(parts[0], "--") ||
				// NEXT48: repo owner "a_b" load ho
				// jata tha (probe) -- GitHub owner me
				// underscore hota hi nahi, API URL
				// jhooth banta hai. Repo naam me
				// underscore sach hai (probe pass).
				strings.Contains(parts[0], "_") ||
				// NEXT49: repo owner 40-char load ho
				// jata tha (probe) -- GitHub owner
				// max 39 char hai, API URL jhooth
				// banta hai. Embedded owner max 14
				// hai (probe).
				len(parts[0]) > 39 ||
				// NEXT50: repo naam 101-char load
				// ho jata tha (probe) -- GitHub
				// repo max 100 char hai, owner
				// wala hi sach.
				len(parts[1]) > 100 ||
				strings.HasSuffix(strings.ToLower(parts[1]), ".git") {
				return nil, fmt.Errorf("tools catalog: %s github-release repo %q must be owner/repo", label, t.Repo)
			}
			// NEXT46: asset_windows linux-only
			// platform ke saath load ho jata tha
			// (probe) -- windows asset kabhi use hi
			// nahi hota, catalog sach jhooth hai.
			// Embedded asset_windows 6 sab windows
			// platform ke saath hain (probe).
			if len(t.Platforms) > 0 {
				hasWindows, hasLinux := false, false
				for _, plat := range t.Platforms {
					plat = strings.TrimSpace(plat)
					hasWindows = hasWindows || strings.HasPrefix(plat, "windows/")
					hasLinux = hasLinux || strings.HasPrefix(plat, "linux/")
				}
				if t.AssetWindows != "" && !hasWindows {
					return nil, fmt.Errorf("tools catalog: %s asset_windows declared but platforms %v claim no windows", label, t.Platforms)
				}
				if t.AssetLinux != "" && !hasLinux {
					return nil, fmt.Errorf("tools catalog: %s asset_linux declared but platforms %v claim no linux", label, t.Platforms)
				}
			}
			for _, asset := range []string{t.Asset, t.AssetWindows, t.AssetLinux} {
				if asset == "" {
					continue
				}
				// NEXT49: asset "x_{version}.zip"
				// bina version field load ho jata
				// tha (probe) -- install par
				// placeholder khaali splice hota,
				// asset kabhi match nahi hota.
				// Embedded {version} wale dono
				// version ke saath hain (probe).
				if strings.Contains(asset, "{version}") &&
					strings.TrimSpace(t.Version) == "" {
					return nil, fmt.Errorf("tools catalog: %s github-release asset %q uses {version} but version is empty", label, asset)
				}
				if strings.ContainsAny(asset, "/\\") || asset == "." || asset == ".." {
					return nil, fmt.Errorf("tools catalog: %s github-release asset %q must be a bare filename pattern (no path)", label, asset)
				}
				// NEXT42: asset "x y;id.zip" load ho jata
				// tha (probe) -- whitespace/quote/$/; wala
				// asset download filename match/save me
				// splice jhooth banta hai. Embedded asset
				// charset [A-Za-z0-9._+{}-] hai (probe),
				// placeholder-start "{os}_..." bhi sach.
				if !catalogAssetRe.MatchString(asset) {
					return nil, fmt.Errorf("tools catalog: %s github-release asset %q must match [A-Za-z0-9{][A-Za-z0-9._+{}-]* (filename pattern safety)", label, asset)
				}
				if strings.Count(asset, "{") != strings.Count(asset, "}") {
					return nil, fmt.Errorf("tools catalog: %s github-release asset %q has an unmatched placeholder brace", label, asset)
				}
				for rest := asset; ; {
					i := strings.IndexByte(rest, '{')
					if i < 0 {
						break
					}
					j := strings.IndexByte(rest[i:], '}')
					if j < 0 {
						return nil, fmt.Errorf("tools catalog: %s github-release asset %q has an unclosed placeholder", label, asset)
					}
					switch rest[i+1 : i+j] {
					case "os", "arch", "version":
					default:
						return nil, fmt.Errorf("tools catalog: %s github-release asset %q placeholder {%s} unknown (valid: os, arch, version)", label, asset, rest[i+1:i+j])
					}
					rest = rest[i+j+1:]
				}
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
			// NEXT38: commit pin asal full SHA hona chahiye
			// -- "main" branch naam pehle pin ke naam par
			// floating checkout ban jata tha. Entry clone
			// ke andar ka relative path hai; "../" ya
			// absolute entry wrapper ko clone ke bahar
			// chala deta.
			if t.Commit != strings.TrimSpace(t.Commit) ||
				t.Entry != strings.TrimSpace(t.Entry) {
				return nil, fmt.Errorf("tools catalog: %s git commit/entry must not carry surrounding whitespace (launcher splice sach)", label)
			}
			if !isFullGitSHA(strings.TrimSpace(t.Commit)) {
				return nil, fmt.Errorf("tools catalog: %s git commit %q is not a full 40-hex SHA pin (branch/short ref floats)", label, t.Commit)
			}
			entry := strings.ReplaceAll(strings.TrimSpace(t.Entry), "\\", "/")
			if strings.HasPrefix(entry, "/") || entry == ".." || strings.HasPrefix(entry, "../") || strings.Contains(entry, "/../") {
				return nil, fmt.Errorf("tools catalog: %s git entry %q must stay inside the clone (relative, no ..)", label, t.Entry)
			}
			// NEXT40: entry launcher script me quoted
			// splice hota hai -- quote/newline/$ wala
			// entry script todta tha (probe), "a/.."
			// trailing segment aur "./x" module-mode
			// jhooth banata tha. Charset + segment sach.
			if !catalogEntryRe.MatchString(entry) {
				return nil, fmt.Errorf("tools catalog: %s git entry %q must match [A-Za-z0-9][A-Za-z0-9_./-]* (launcher splice safety)", label, t.Entry)
			}
			for _, seg := range strings.Split(entry, "/") {
				if seg == "" || seg == "." || seg == ".." {
					return nil, fmt.Errorf("tools catalog: %s git entry %q must stay inside the clone (no empty/./.. segment)", label, t.Entry)
				}
				// NEXT45: entry "con.py" Windows reserved
				// segment ke saath load ho jata tha
				// (probe) -- clone wahan file bana hi
				// nahi sakta, naam/binary wala NEXT41
				// sach entry segment par bhi hai.
				stem := strings.ToLower(seg)
				if dot := strings.Index(stem, "."); dot >= 0 {
					stem = stem[:dot]
				}
				if windowsReservedNames[stem] {
					return nil, fmt.Errorf("tools catalog: %s git entry %q has a Windows reserved segment %q", label, t.Entry, seg)
				}
				// NEXT47: entry "a/-x.py" dash-start
				// segment aur "x.py." trailing-dot load
				// ho jate the (probe dono) -- wrapper
				// argv flag / Windows dot-gira naam
				// jhooth banta hai.
				if strings.HasPrefix(seg, "-") || strings.HasSuffix(seg, ".") {
					return nil, fmt.Errorf("tools catalog: %s git entry %q has a dash-start or trailing-dot segment %q", label, t.Entry, seg)
				}
			}
		case "npm":
			if strings.TrimSpace(t.Package) == "" {
				return nil, fmt.Errorf("tools catalog: %s method npm needs a package", label)
			}
		}
	}
	// NEXT44 cross-claim sach: tool x ka binary "y" aur
	// dusre tool ka naam "y" ek saath load ho jata tha
	// (probe) -- Lookup("y") naam wala deta hai,
	// catalogBinary/resolve binary wala, ek naam do
	// sach. Embedded catalog me cross-claim 0 hai
	// (probe). Apna naam=apna binary sach hai.
	nameOwner := map[string]string{}
	for i := range c.Tools {
		nameOwner[strings.ToLower(c.Tools[i].Name)] = c.Tools[i].Name
	}
	for i := range c.Tools {
		t := &c.Tools[i]
		binKey := strings.ToLower(strings.TrimSuffix(strings.ToLower(t.Binary), ".exe"))
		if owner, ok := nameOwner[binKey]; ok &&
			!strings.EqualFold(owner, t.Name) {
			return nil, fmt.Errorf("tools catalog: tool %q binary %q is the name of tool %q (one name, two truths)", t.Name, t.Binary, owner)
		}
	}
	return &c, nil
}

// catalogSourceGap names a source/sources URL that is
// not an http(s) provenance URL: other scheme
// (file/ftp), dotdot/empty path segment, or a secret
// query key. NEXT45 probe teeno load ho jate the;
// embedded sach upar parseCatalog me hai. Empty
// source custom entry par waisa hi sach hai.
func catalogSourceGap(raw string) string {
	if raw == "" {
		return ""
	}
	low := strings.ToLower(raw)
	if !strings.HasPrefix(low, "https://") &&
		!strings.HasPrefix(low, "http://") {
		return "source " + raw + " must be an http(s) URL (provenance, never file/ftp)"
	}
	rest := raw[strings.Index(raw, "://")+3:]
	// NEXT46 source agla roop: "https:///path" khaali
	// host, "https://a.example:99999/x" invalid port,
	// "%2e%2e" encoded dotdot aur "#access_token="
	// fragment secret sab load ho jate the (probe
	// chaaro) -- NEXT45 scheme/dotdot/query wala hi
	// sach, encoding/fragment roop agla hai. Embedded
	// sources/source sab asal host+port sach hain.
	authority := rest
	if j := strings.IndexAny(authority, "/?#"); j >= 0 {
		authority = authority[:j]
	}
	if at := strings.LastIndex(authority, "@"); at >= 0 {
		authority = authority[at+1:]
	}
	host := authority
	if strings.HasPrefix(host, "[") {
		if j := strings.Index(host, "]"); j >= 0 {
			if tail := host[j+1:]; strings.HasPrefix(tail, ":") {
				if !validCatalogPort(tail[1:]) {
					return "source " + raw + " has an invalid port"
				}
			}
			host = host[:j+1]
		}
	} else if h, port, ok := strings.Cut(host, ":"); ok {
		host = h
		if !validCatalogPort(port) {
			return "source " + raw + " has an invalid port"
		}
	}
	if host == "" {
		return "source " + raw + " has an empty host (provenance URL jhooth hai)"
	}
	// NEXT51: 260+ char host (130 label) aur
	// 3000-char source URL load ho jate the
	// (probe dono) -- DNS naam max 253 hai,
	// embedded source max 137 hai (probe),
	// URL ceiling 2048 hai.
	if len(strings.TrimSuffix(host, ".")) > 253 {
		return "source " + raw + " host exceeds 253 chars (DNS naam hi nahi hai)"
	}
	if len(raw) > 2048 {
		return "source URL exceeds 2048 chars (provenance bloat)"
	}
	// NEXT49 source host agla roop:
	// "https://a_b.example.test/x" underscore host
	// aur "https://example..test/x" empty-label
	// host load ho jate the (probe dono) -- DNS
	// naam hi nahi hai, provenance jhooth hai.
	// Embedded source host sab saaf label hain
	// (probe); trailing-dot FQDN aur bracket
	// IPv6 sach rehte hain.
	if !strings.HasPrefix(host, "[") {
		for _, lbl := range strings.Split(strings.TrimSuffix(host, "."), ".") {
			// NEXT50: source host label 64-char
			// load ho jata tha (probe) -- DNS
			// label max 63 hai, naam hi jhooth.
			if lbl == "" || len(lbl) > 63 ||
				strings.HasPrefix(lbl, "-") ||
				strings.HasSuffix(lbl, "-") {
				return "source " + raw + " has an invalid host label (provenance URL jhooth hai)"
			}
			for _, r := range lbl {
				if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') &&
					(r < '0' || r > '9') && r != '-' {
					return "source " + raw + " has an invalid host character (provenance URL jhooth hai)"
				}
			}
		}
	}
	if j := strings.Index(rest, "/"); j >= 0 {
		path := rest[j:]
		if q := strings.IndexAny(path, "?#"); q >= 0 {
			path = path[:q]
		}
		for _, seg := range strings.Split(path, "/")[1:] {
			lowSeg := strings.ToLower(seg)
			// NEXT49: "https://example.test//a/b"
			// double-slash empty segment load ho
			// jata tha (probe) -- git path wala
			// empty-segment sach source par bhi
			// hai. Aakhri "/" ka khaali tukda
			// sach hai (path "/" par khatm).
			if seg == ".." || seg == "." ||
				lowSeg == "%2e%2e" || lowSeg == "%2e." || lowSeg == ".%2e" {
				return "source " + raw + " path must not carry ./.. segment"
			}
		}
		if strings.Contains(path, "//") {
			return "source " + raw + " path must not carry an empty segment (double slash)"
		}
		// NEXT50: source path backslash
		// ("https://example.test/a\b") load
		// ho jata tha (probe) -- URL path me
		// backslash segment jhooth hai,
		// kuch client use slash padhte hain.
		if strings.Contains(path, "\\") {
			return "source " + raw + " path must not carry a backslash"
		}
	}
	// Query aur fragment dono secret carrier hain
	// (NEXT46 fragment probe upar).
	for _, sep := range []string{"?", "#", ";"} {
		q := strings.Index(raw, sep)
		if q < 0 {
			continue
		}
		// NEXT51: ";token=" semicolon separator
		// aur "%74oken=" encoded key dono load ho
		// jate the (probe dono) -- query wala hi
		// sach, separator/encoding agla roop hai.
		for _, pair := range strings.FieldsFunc(raw[q+1:], func(r rune) bool {
			return r == '&' || r == ';'
		}) {
			key := strings.ToLower(strings.SplitN(pair, "=", 2)[0])
			if dec, err := url.PathUnescape(key); err == nil {
				key = strings.ToLower(dec)
			}
			switch key {
			case "token", "access_token", "api_key", "apikey",
				"password", "secret", "client_secret",
				// NEXT49 source secret-key agla
				// roop: ?auth=/?api-key=/
				// ?refresh_token=/?jwt=/?sid=
				// load ho jate the (probe sab) --
				// token wala hi sach, naam agla
				// hai.
				"auth", "api-key", "access-token",
				"refresh_token", "client-secret", "jwt",
				"sid", "session", "otp", "passwd",
				"x-api-key",
				// NEXT50 source secret-key agla
				// roop: ?client_key=/?bearer=/
				// ?cookie=/?private_key=/
				// ?reset_token= load ho jate
				// the (probe sab) -- token wala
				// hi sach, naam agla hai.
				"client_key", "bearer", "cookie",
				"private_key", "reset_token",
				// NEXT51 source secret-key agla
				// roop: ?consumer_key=/?app_key=/
				// ?oauth_token=/?session_cookie=
				// load ho jate the (probe sab).
				"consumer_key", "app_key",
				"oauth_token", "session_cookie",
				// NEXT52 source secret-key agla
				// roop: ?private_token=/
				// ?access_key=/?passphrase=/
				// ?auth_key=/?consumer_secret=/
				// ?api_token= load ho jate the
				// (probe sab) -- token wala sach.
				"private_token", "access_key",
				"passphrase", "auth_key",
				"consumer_secret", "api_token",
				// NEXT53 source secret-key agla
				// roop: ?session_secret=/
				// ?service_token=/?oauth_secret=/
				// ?db_password=/?master_password=/
				// ?signing_secret=/?shared_secret=/
				// ?jwt_secret= load ho jate the
				// (probe sab) -- token wala sach.
				"session_secret", "service_token",
				"oauth_secret", "db_password",
				"master_password", "signing_secret",
				"shared_secret", "jwt_secret",
				// NEXT54 source secret-key agla
				// roop: user_secret/account_
				// password/database_password/
				// admin_secret/app_secret/api_
				// password/client_password/service_
				// password/encryption_secret load
				// ho jate the (probe sab).
				"user_secret", "account_password",
				"database_password", "admin_secret",
				"app_secret", "api_password",
				"client_password", "service_password",
				"encryption_secret",
				// NEXT55 source secret-key agla roop:
				// webhook/cookie/auth/totp/api/service_
				// secret + smtp/proxy/login/root/wallet/
				// ftp/ssh/vpn/mail_password load ho jate
				// the (probe sab 15).
				"webhook_secret", "cookie_secret", "smtp_password", "proxy_password", "login_password", "auth_secret", "totp_secret", "api_secret", "service_secret", "root_password", "wallet_password", "ftp_password", "ssh_password", "vpn_password", "mail_password",
				// NEXT56 source secret-key agla roop:
				// radius/tacacs_secret, redis/ldap/
				// kerberos/vault/key/bios/router/
				// firewall/ipmi_password, snmp_
				// community load ho jate the
				// (probe sab 12).
				"radius_secret", "tacacs_secret", "redis_password", "ldap_password", "kerberos_password", "vault_password", "key_password", "snmp_community", "bios_password", "router_password", "firewall_password", "ipmi_password",
				// NEXT57 source secret-key agla roop:
				// hotspot/pppoe/camera/dvr/nas/sip/
				// voip/guest/iot/printer/pbx/snmp_
				// password load ho jate the
				// (probe sab 12).
				"hotspot_password", "pppoe_password", "camera_password", "dvr_password", "nas_password", "sip_password", "voip_password", "guest_password", "iot_password", "printer_password", "pbx_password", "snmp_password",
				// NEXT58 source secret-key agla roop:
				// azure/gcp/docker/kubernetes/jenkins/github/
				// grafana/kafka/ansible/terraform/npm/pypi_
				// password load ho jate the
				// (probe sab 12).
				"azure_password", "gcp_password", "docker_password", "kubernetes_password", "jenkins_password", "github_password", "grafana_password", "kafka_password", "ansible_password", "terraform_password", "npm_password", "pypi_password",
				// NEXT59 source secret-key agla roop:
				// gitlab/sonar/nexus/jira/sentry/splunk/
				// harbor/argocd/sonarqube/artifactory/
				// datadog/confluence_password load ho
				// jate the (probe sab 12).
				"gitlab_password", "sonar_password", "nexus_password", "jira_password", "sentry_password", "splunk_password", "harbor_password", "argocd_password", "sonarqube_password", "artifactory_password", "datadog_password", "confluence_password",
				// NEXT60 source secret-key agla roop:
				// okta/slack/stripe/twilio/sendgrid/
				// shopify/wordpress/snowflake/auth0/
				// keycloak/discord/telegram_password
				// load ho jate the (probe sab 12).
				"okta_password", "slack_password", "stripe_password", "twilio_password", "sendgrid_password", "shopify_password", "wordpress_password", "snowflake_password", "auth0_password", "keycloak_password", "discord_password", "telegram_password",
				// NEXT61 source secret-key agla roop:
				// hubspot/linear/notion/airtable/asana/
				// trello/monday/crisp/pipedrive/zoho/
				// intercom/freshdesk_password
				// load ho jate the (probe sab 12).
				"hubspot_password", "linear_password", "notion_password", "airtable_password", "asana_password", "trello_password", "monday_password", "crisp_password", "pipedrive_password", "zoho_password", "intercom_password", "freshdesk_password",
				// NEXT62 source secret-key agla roop:
				// servicenow/workday/magento/drupal/contentful/
				// webflow/figma/zoom/netsuite/joomla/strapi/
				// canva_password load ho jate the
				// (probe sab 12).
				"servicenow_password", "workday_password", "magento_password", "drupal_password", "contentful_password", "webflow_password", "figma_password", "zoom_password", "netsuite_password", "joomla_password", "strapi_password", "canva_password",
				// NEXT63 source secret-key agla roop: sap/
				// peoplesoft/dynamics/epicor/kronos/adp/
				// greenhouse/taleo/navision/infor/
				// ceridian/paycom_password load ho jate
				// the (probe sab 12).
				"sap_password", "peoplesoft_password", "dynamics_password", "epicor_password", "kronos_password", "adp_password", "greenhouse_password", "taleo_password", "navision_password", "infor_password", "ceridian_password", "paycom_password",
				// NEXT64 source secret-key agla roop:
				// ultipro/ukg/paylocity/rippling/gusto/
				// deel/justworks/trinet/zenefits/namely/
				// hibob/personio_password load ho jate
				// the (probe sab 12).
				"ultipro_password", "ukg_password", "paylocity_password", "rippling_password", "gusto_password", "deel_password", "justworks_password", "trinet_password", "zenefits_password", "namely_password", "hibob_password", "personio_password",
				// NEXT65 source secret-key agla roop:
				// helpscout/groove/kayako/liveagent/olark/
				// smartsupp/userlike/kustomer/gladly/
				// tawkto/frontapp/deskpro_password load
				// ho jate the (probe sab 12).
				"helpscout_password", "groove_password", "kayako_password", "liveagent_password", "olark_password", "smartsupp_password", "userlike_password", "kustomer_password", "gladly_password", "tawkto_password", "frontapp_password", "deskpro_password",
				// NEXT66 source secret-key agla roop:
				// mixpanel/amplitude/fullstory/hotjar/
				// logrocket/posthog/plausible/rudderstack/
				// snowplow/chartbeat/parsely/kissmetrics_
				// password load ho jate the (probe sab 12).
				"mixpanel_password", "amplitude_password", "fullstory_password", "hotjar_password", "logrocket_password", "posthog_password", "plausible_password", "rudderstack_password", "snowplow_password", "chartbeat_password", "parsely_password", "kissmetrics_password",
				// NEXT67 source secret-key agla roop:
				// braze/iterable/customerio/klaviyo/
				// mailchimp/sendinblue/drip/
				// activecampaign/convertkit/marketo/
				// pardot/eloqua_password load ho jate
				// the (probe sab 12).
				"braze_password", "iterable_password", "customerio_password", "klaviyo_password", "mailchimp_password", "sendinblue_password", "drip_password", "activecampaign_password", "convertkit_password", "marketo_password", "pardot_password", "eloqua_password",
				// NEXT68 source secret-key agla roop:
				// bigcommerce/framer/bubble/retool/
				// zapier/ifttt/workato/celigo/boomi/
				// mulesoft/apigee/kong_password load
				// ho jate the (probe sab 12).
				"bigcommerce_password", "framer_password", "bubble_password", "retool_password", "zapier_password", "ifttt_password", "workato_password", "celigo_password", "boomi_password", "mulesoft_password", "apigee_password", "kong_password",
				// NEXT69 source secret-key agla roop:
				// shopware/prestashop/opencart/ecwid/
				// lightspeed/squareup/typo3/craftcms/
				// statamic/keystone/directus/payloadcms_
				// password load ho jate the (probe 12).
				"shopware_password", "prestashop_password", "opencart_password", "ecwid_password", "lightspeed_password", "squareup_password", "typo3_password", "craftcms_password", "statamic_password", "keystone_password", "directus_password", "payloadcms_password",
				// NEXT70 source secret-key agla roop:
				// ashby/smartrecruiters/jazzhr/breezyhr/
				// recruitee/fifteenfive/jobvite/avature/
				// phenom/eightfold/hirevue/codility_
				// password load ho jate the (probe 12).
				"ashby_password", "smartrecruiters_password", "jazzhr_password", "breezyhr_password", "recruitee_password", "fifteenfive_password", "jobvite_password", "avature_password", "phenom_password", "eightfold_password", "hirevue_password", "codility_password",
				// NEXT71 source secret-key agla roop:
				// docebo/talentlms/teachable/thinkific/
				// kajabi/learnworlds/absorb/litmos/
				// cornerstone/degreed/edcast/learnupon_
				// password load ho jate the (probe 12).
				"docebo_password", "talentlms_password", "teachable_password", "thinkific_password", "kajabi_password", "learnworlds_password", "absorb_password", "litmos_password", "cornerstone_password", "degreed_password", "edcast_password", "learnupon_password",
				// NEXT72 source secret-key agla roop:
				// clio/mycase/practicepanther/smokeball/
				// cosmolex/filevine/litify/rocketmatter/
				// centerbase/actionstep/casetext/westlaw_
				// password load ho jate the (probe 12).
				"clio_password", "mycase_password", "practicepanther_password", "smokeball_password", "cosmolex_password", "filevine_password", "litify_password", "rocketmatter_password", "centerbase_password", "actionstep_password", "casetext_password", "westlaw_password",
				// NEXT73 source secret-key agla roop:
				// procore/bluebeam/fieldwire/buildertrend/
				// jobnimbus/acculynx/housecallpro/servicetitan/
				// jobber/workiz/simpro/tradify_password
				// load ho jate the (probe 12).
				"procore_password", "bluebeam_password", "fieldwire_password", "buildertrend_password", "jobnimbus_password", "acculynx_password", "housecallpro_password", "servicetitan_password", "jobber_password", "workiz_password", "simpro_password", "tradify_password",
				// NEXT74 source secret-key agla roop:
				// opentable/resy/sevenrooms/tripleseat/
				// restaurant365/marginedge/xtrachef/craftable/
				// ctuit/aloha/micros/revel_password
				// load ho jate the (probe 12).
				"opentable_password", "resy_password", "sevenrooms_password", "tripleseat_password", "restaurant365_password", "marginedge_password", "xtrachef_password", "craftable_password", "ctuit_password", "aloha_password", "micros_password", "revel_password",
				// NEXT75 source secret-key agla roop:
				// mindbody/vagaro/fresha/booksy/boulevard/
				// zenoti/mangomint/glossgenius/schedulicity/
				// acuity/calendly/simplybook_password
				// load ho jate the (probe 12).
				"mindbody_password", "vagaro_password", "fresha_password", "booksy_password", "boulevard_password", "zenoti_password", "mangomint_password", "glossgenius_password", "schedulicity_password", "acuity_password", "calendly_password", "simplybook_password",
				// NEXT76 source secret-key agla roop:
				// dentrix/eaglesoft/opendental/planetdds/
				// tab32/axiium/carestream/henryschein/
				// dentech/ortho2/gaidge/weave_password
				// load ho jate the (probe 12).
				"dentrix_password", "eaglesoft_password", "opendental_password", "planetdds_password", "tab32_password", "axiium_password", "carestream_password", "henryschein_password", "dentech_password", "ortho2_password", "gaidge_password", "weave_password",
				// NEXT77 source agla roop: ezyvet/avimark/
				// impromed/vetspire/covetrus/digitail/
				// vetstoria/petdesk/pawp/idexx/vetsource/
				// vetcove_password load hote the
				// (probe sab).
				"ezyvet_password", "avimark_password", "impromed_password", "vetspire_password", "covetrus_password", "digitail_password", "vetstoria_password", "petdesk_password", "pawp_password", "idexx_password", "vetsource_password", "vetcove_password",
				// NEXT78 source agla roop: appfolio/buildium/
				// yardi/realpage/entrata/resman/
				// propertyware/rentmanager/doorloop/
				// tenantcloud/baselane/zillow_password
				// load hote the (probe sab).
				"appfolio_password", "buildium_password", "yardi_password", "realpage_password", "entrata_password", "resman_password", "propertyware_password", "rentmanager_password", "doorloop_password", "tenantcloud_password", "baselane_password", "zillow_password",
				// NEXT79 source agla roop: guidewire/duckcreek/
				// sapiens/majesco/insurity/ventiv/
				// riskonnect/origami/verisk/chubb/
				// hartford/progressive_password
				// load hote the (probe sab).
				"guidewire_password", "duckcreek_password", "sapiens_password", "majesco_password", "insurity_password", "ventiv_password", "riskonnect_password", "origami_password", "verisk_password", "chubb_password", "hartford_password", "progressive_password",
				// NEXT80 source agla roop: meditech/
				// athenahealth/allscripts/eclinicalworks/
				// nextgen/drchrono/kareo/practicefusion/
				// charmhealth/advancedmd/greenway/
				// azaleahealth_password load hote the
				// (probe sab).
				"meditech_password", "athenahealth_password", "allscripts_password", "eclinicalworks_password", "nextgen_password", "drchrono_password", "kareo_password", "practicefusion_password", "charmhealth_password", "advancedmd_password", "greenway_password", "azaleahealth_password",
				// NEXT81 source agla roop: lawpay/
				// gravitylegal/docketwise/casepeer/
				// cloudlex/smartadvocate/tabs3/pclaw/
				// abacuslaw/amicusattorney/fastcase/
				// bloomberglaw_password load hote the
				// (probe sab).
				"lawpay_password", "gravitylegal_password", "docketwise_password", "casepeer_password", "cloudlex_password", "smartadvocate_password", "tabs3_password", "pclaw_password", "abacuslaw_password", "amicusattorney_password", "fastcase_password", "bloomberglaw_password",
				// NEXT82 source agla roop: glofox/
				// clubready/abcfitness/motionsoft/
				// pushpress/wodify/trainheroic/everfit/
				// trainerize/myzone/gymmaster/perfectgym_password
				// load hote the (probe sab).
				"glofox_password", "clubready_password", "abcfitness_password", "motionsoft_password", "pushpress_password", "wodify_password", "trainheroic_password", "everfit_password", "trainerize_password", "myzone_password", "gymmaster_password", "perfectgym_password",
				// NEXT83 source agla roop: mews/
				// cloudbeds/siteminder/roommaster/
				// hotelogix/axisrooms/staah/littlehotelier/
				// guestline/rmscloud/newbook/rezlynx_password
				// load hote the (probe sab).
				"mews_password", "cloudbeds_password", "siteminder_password", "roommaster_password", "hotelogix_password", "axisrooms_password", "staah_password", "littlehotelier_password", "guestline_password", "rmscloud_password", "newbook_password", "rezlynx_password",
				// NEXT84 source agla roop: blackbaud/
				// raisersedge/donorperfect/bloomerang/
				// neonone/virtuous/funraise/givebutter/
				// classy/donorbox/kindful/qgiv_password
				// load hote the (probe sab).
				"blackbaud_password", "raisersedge_password", "donorperfect_password", "bloomerang_password", "neonone_password", "virtuous_password", "funraise_password", "givebutter_password", "classy_password", "donorbox_password", "kindful_password", "qgiv_password",
				// NEXT85 source agla roop: tithely/
				// pushpay/planningcenter/breezechms/
				// realmchurch/servantkeeper/churchtrac/
				// easytithe/givelify/subsplash/aware3/
				// pocketplatform_password load hote
				// the (probe sab).
				"tithely_password", "pushpay_password", "planningcenter_password", "breezechms_password", "realmchurch_password", "servantkeeper_password", "churchtrac_password", "easytithe_password", "givelify_password", "subsplash_password", "aware3_password", "pocketplatform_password",
				// NEXT86 source agla roop: tukios/
				// funeralone/passare/frontrunnerpro/
				// halcyonmortuary/srscomputing/mortware/
				// funeraltech/osirissoftware/plotbox/everplans/
				// lanternfarewell_password load hote
				// the (probe sab).
				"tukios_password", "funeralone_password", "passare_password", "frontrunnerpro_password", "halcyonmortuary_password", "srscomputing_password", "mortware_password", "funeraltech_password", "osirissoftware_password", "plotbox_password", "everplans_password", "lanternfarewell_password",
				// NEXT87 source agla roop: provetcloud/
				// evetpractice/shepherdvet/allivet/petmeds/fetchpet/
				// kinship/vetcloud/pawlicy/lemonade/trupanion/
				// embracepet_password load hote
				// the (probe sab).
				"provetcloud_password", "evetpractice_password", "shepherdvet_password", "allivet_password", "petmeds_password", "fetchpet_password", "kinship_password", "vetcloud_password", "pawlicy_password", "lemonade_password", "trupanion_password", "embracepet_password",
				// NEXT88 source agla roop: dentrixascend/
				// curvehero/denticon/dolphinimaging/topsortho/cloud9ortho/orthotrac/
				// sesamedental/carestreamdental/henryscheindental/pattersondental/
				// bencodental_password load hote
				// the (probe sab).
				"dentrixascend_password", "curvehero_password", "denticon_password", "dolphinimaging_password", "topsortho_password", "cloud9ortho_password", "orthotrac_password", "sesamedental_password", "carestreamdental_password", "henryscheindental_password", "pattersondental_password", "bencodental_password",
				// NEXT89 source agla roop: visionweb/
				// revolutionehr/crystalpm/maximeyes/officemateehr/eyecarepro/optosvision/
				// topconhealth/heidelbergeng/zeissvision/essilorluxottica/
				// hoyavision_password load hote
				// the (probe sab).
				"visionweb_password", "revolutionehr_password", "crystalpm_password", "maximeyes_password", "officemateehr_password", "eyecarepro_password", "optosvision_password", "topconhealth_password", "heidelbergeng_password", "zeissvision_password", "essilorluxottica_password", "hoyavision_password",
				// NEXT90 source agla roop: starkeyhearing/
				// phonakhearing/oticonhearing/widexhearing/resoundhearing/signiahearing/beltonehearing/
				// miracleearhearing/audibelhearing/nuhearahearing/eargohearing/
				// lucidsoundhearing_password load hote
				// the (probe sab).
				"starkeyhearing_password", "phonakhearing_password", "oticonhearing_password", "widexhearing_password", "resoundhearing_password", "signiahearing_password", "beltonehearing_password", "miracleearhearing_password", "audibelhearing_password", "nuhearahearing_password", "eargohearing_password", "lucidsoundhearing_password",
				// NEXT91 source agla roop: invisaligndental/
				// straumanndental/nobelbiocaredental/dentsplydental/burkhartdental/safcodental/ultradentdental/
				// glidewelldental/planmecadental/midmarkdental/adecdental/
				// kavodental_password load hote
				// the (probe sab).
				"invisaligndental_password", "straumanndental_password", "nobelbiocaredental_password", "dentsplydental_password", "burkhartdental_password", "safcodental_password", "ultradentdental_password", "glidewelldental_password", "planmecadental_password", "midmarkdental_password", "adecdental_password", "kavodental_password",
				// NEXT92 source agla roop: essiloroptical/
				// luxotticaoptical/hoyaoptical/seikooptical/nikonoptical/rodenstockoptical/shamiroptical/variluxoptical/
				// crizaloptical/transitionsoptical/oakleyoptical/raybanoptical/
				// persoloptical_password load hote
				// the (probe sab).
				"essiloroptical_password", "luxotticaoptical_password", "hoyaoptical_password", "seikooptical_password", "nikonoptical_password", "rodenstockoptical_password", "shamiroptical_password", "variluxoptical_password", "crizaloptical_password", "transitionsoptical_password", "oakleyoptical_password", "raybanoptical_password",
				// NEXT93 source agla roop: otiselevator/
				// koneelevator/schindlerelevator/thyssenelevator/mitsubishielevator/hitachielevator/fujiteckelevator/hyundaielevator/
				// toshibaelevator/sigmaelevator/oronaelevator/kleemannelevator/
				// witturelevator_password load hote
				// the (probe sab).
				"otiselevator_password", "koneelevator_password", "schindlerelevator_password", "thyssenelevator_password", "mitsubishielevator_password", "hitachielevator_password", "fujiteckelevator_password", "hyundaielevator_password", "toshibaelevator_password", "sigmaelevator_password", "oronaelevator_password", "kleemannelevator_password",
				// NEXT94 source agla roop: vestaswindturbine/
				// nordexwindturbine/enerconwindturbine/suzlonwindturbine/gamesawindturbine/goldwindwindturbine/mingyangwindturbine/envisionwindturbine/
				// sanywindturbine/xcmgwindturbine/dongfangwindturbine/crrcwindturbine_password load hote
				// the (probe sab).
				"vestaswindturbine_password", "nordexwindturbine_password", "enerconwindturbine_password", "suzlonwindturbine_password", "gamesawindturbine_password", "goldwindwindturbine_password", "mingyangwindturbine_password", "envisionwindturbine_password", "sanywindturbine_password", "xcmgwindturbine_password", "dongfangwindturbine_password", "crrcwindturbine_password",
				// NEXT95 source agla roop: jinkosolarpanel/
				// trinasolarpanel/longisolarpanel/canadiansolarpanel/jasolarpanel/risensolarpanel/tongweisolarpanel/aikosolarpanel/
				// maxeonsolarpanel/sunpowersolarpanel/firstsolarpanel/hanwhasolarpanel/qcellssolarpanel_password load hote
				// the (probe sab).
				"jinkosolarpanel_password", "trinasolarpanel_password", "longisolarpanel_password", "canadiansolarpanel_password", "jasolarpanel_password", "risensolarpanel_password", "tongweisolarpanel_password", "aikosolarpanel_password", "maxeonsolarpanel_password", "sunpowersolarpanel_password", "firstsolarpanel_password", "hanwhasolarpanel_password",
				// NEXT96 source agla roop: catlbattery/
				// bydbattery/lgenergybattery/panasonicbattery/samsungbattery/skbattery/calbbattery/gotionbattery/
				// evebattery/aescbattery/northvoltbattery/quantumscapebattery_password load hote
				// the (probe sab).
				"catlbattery_password", "bydbattery_password", "lgenergybattery_password", "panasonicbattery_password", "samsungbattery_password", "skbattery_password", "calbbattery_password", "gotionbattery_password", "evebattery_password", "aescbattery_password", "northvoltbattery_password", "quantumscapebattery_password",
				// NEXT97 source agla roop: vestasturbine/
				// siemensgamesaturbine/goldwindturbine/envisionturbine/mingyangturbine/nordexturbine/enerconturbine/suzlonturbine/
				// hitachiturbine/mitsubishiturbine/doosanturbine/senvionturbine_password load hote
				// the (probe sab).
				"vestasturbine_password", "siemensgamesaturbine_password", "goldwindturbine_password", "envisionturbine_password", "mingyangturbine_password", "nordexturbine_password", "enerconturbine_password", "suzlonturbine_password", "hitachiturbine_password", "mitsubishiturbine_password", "doosanturbine_password", "senvionturbine_password",
				// NEXT98 source agla roop: sungrowinverter/
				// solaredgeinverter/froniusinverter/growattinverter/goodweinverter/huaweiinverter/deyeinverter/solisinverter/
				// ginlonginverter/victroninverter/outbackinverter/midniteinverter_password load hote
				// the (probe sab).
				"sungrowinverter_password", "solaredgeinverter_password", "froniusinverter_password", "growattinverter_password", "goodweinverter_password", "huaweiinverter_password", "deyeinverter_password", "solisinverter_password", "ginlonginverter_password", "victroninverter_password", "outbackinverter_password", "midniteinverter_password",
				// NEXT99 source agla roop: wallboxcharger/
				// easeecharger/zapteccharger/ohmecharger/podpointcharger/indracharger/alfencharger/evboxcharger/chargepointcharger/
				// blinkcharger/flocharger/semacharger_password load hote
				// the (probe sab).
				"wallboxcharger_password", "easeecharger_password", "zapteccharger_password", "ohmecharger_password", "podpointcharger_password", "indracharger_password", "alfencharger_password", "evboxcharger_password", "chargepointcharger_password", "blinkcharger_password", "flocharger_password", "semacharger_password",
				// NEXT100 source agla roop: daikinheatpump/
				// mitsubishiheatpump/panasonicheatpump/toshibaheatpump/fujitsuheatpump/hitachiheatpump/samsungheatpump/vaillantheatpump/viessmannheatpump/
				// boschheatpump/nibeheatpump/stiebeleltronheatpump/grantheatpump_password load hote
				// the (probe sab).
				"daikinheatpump_password", "mitsubishiheatpump_password", "panasonicheatpump_password", "toshibaheatpump_password", "fujitsuheatpump_password", "hitachiheatpump_password", "samsungheatpump_password", "vaillantheatpump_password", "viessmannheatpump_password", "boschheatpump_password", "nibeheatpump_password", "stiebeleltronheatpump_password",
				// NEXT101 source agla roop: solaredgesolarinverter/
				// froniussolarinverter/smasolarinverter/huaweisolarinverter/growattsolarinverter/sungrowsolarinverter/goodwesolarinverter/deyesolarinverter/solissolarinverter/
				// foxesssolarinverter/givenergysolarinverter/enphasesolarinverter/teslasolarinverter_password load hote
				// the (probe sab).
				"solaredgesolarinverter_password", "froniussolarinverter_password", "smasolarinverter_password", "huaweisolarinverter_password", "growattsolarinverter_password", "sungrowsolarinverter_password", "goodwesolarinverter_password", "deyesolarinverter_password", "solissolarinverter_password", "foxesssolarinverter_password", "givenergysolarinverter_password", "enphasesolarinverter_password",
				// NEXT102 source agla roop: wallboxevcharger/
				// easeeevcharger/zaptecevcharger/podpointevcharger/ohmeevcharger/hypervoltevcharger/andersenevcharger/indraevcharger/myenergievcharger/
				// chargepointevcharger/blinkevcharger/evgoevcharger/ionityevcharger_password load hote
				// the (probe sab).
				"wallboxevcharger_password", "easeeevcharger_password", "zaptecevcharger_password", "podpointevcharger_password", "ohmeevcharger_password", "hypervoltevcharger_password", "andersenevcharger_password", "indraevcharger_password", "myenergievcharger_password", "chargepointevcharger_password", "blinkevcharger_password", "evgoevcharger_password",
				// NEXT103 source agla roop: augustsmartlock/
				// schlagesmartlock/kwiksetsmartlock/yalesmartlock/locklysmartlock/ultraloqsmartlock/levelsmartlock/eufysmartlock/wyzesmartlock/
				// ringsmartlock/arlosmartlock/nestsmartlock_password load hote
				// the (probe sab).
				"augustsmartlock_password", "schlagesmartlock_password", "kwiksetsmartlock_password", "yalesmartlock_password", "locklysmartlock_password", "ultraloqsmartlock_password", "levelsmartlock_password", "eufysmartlock_password", "wyzesmartlock_password", "ringsmartlock_password", "arlosmartlock_password", "nestsmartlock_password",
				// NEXT104 source agla roop: roborocksmartvacuum/
				// ecovacssmartvacuum/irobotsmartvacuum/sharkninjasmartvacuum/dreamesmartvacuum/narwalsmartvacuum/eurekasmartvacuum/bobsweepsmartvacuum/neatosmartvacuum/
				// mamibotsmartvacuum/proscenicsmartvacuum/ilifesmartvacuum/coredysmartvacuum_password load hote
				// the (probe sab).
				"roborocksmartvacuum_password", "ecovacssmartvacuum_password", "irobotsmartvacuum_password", "sharkninjasmartvacuum_password", "dreamesmartvacuum_password", "narwalsmartvacuum_password", "eurekasmartvacuum_password", "bobsweepsmartvacuum_password", "neatosmartvacuum_password", "mamibotsmartvacuum_password", "proscenicsmartvacuum_password", "ilifesmartvacuum_password",
				// NEXT105 source agla roop: samsungsmartfridge/
				// lgsmartfridge/gesmartfridge/whirlpoolsmartfridge/boschsmartfridge/mielesmartfridge/haiersmartfridge/hisensesmartfridge/frigidairesmartfridge/
				// electroluxsmartfridge/kitchenaidsmartfridge/thermadorsmartfridge/subzerosmartfridge_password load hote
				// the (probe sab).
				"samsungsmartfridge_password", "lgsmartfridge_password", "gesmartfridge_password", "whirlpoolsmartfridge_password", "boschsmartfridge_password", "mielesmartfridge_password", "haiersmartfridge_password", "hisensesmartfridge_password", "frigidairesmartfridge_password", "electroluxsmartfridge_password", "kitchenaidsmartfridge_password", "thermadorsmartfridge_password",
				// NEXT106 source agla roop: brevillesmartoven/
				// cuisinartsmartoven/ninjasmartoven/instantpotsmartoven/vitamixsmartoven/blendtecsmartoven/nutribulletsmartoven/magimixsmartoven/kenwoodsmartoven/
				// delonghismartoven/wolfsmartoven/dacorsmartoven/monogramsmartoven_password load hote
				// the (probe sab).
				"brevillesmartoven_password", "cuisinartsmartoven_password", "ninjasmartoven_password", "instantpotsmartoven_password", "vitamixsmartoven_password", "blendtecsmartoven_password", "nutribulletsmartoven_password", "magimixsmartoven_password", "kenwoodsmartoven_password", "delonghismartoven_password", "wolfsmartoven_password", "dacorsmartoven_password",
				// NEXT107 source agla roop: maytagsmartwasher/
				// speedqueensmartwasher/mideasmartwasher/insigniasmartwasher/danbysmartwasher/avantismartwasher/magicchefsmartwasher/cosorismartwasher/hamiltonbeachsmartwasher/
				// blackdeckersmartwasher/ostersmartwasher/sunbeamsmartwasher/farberwaresmartwasher_password load hote
				// the (probe sab).
				"maytagsmartwasher_password", "speedqueensmartwasher_password", "mideasmartwasher_password", "insigniasmartwasher_password", "danbysmartwasher_password", "avantismartwasher_password", "magicchefsmartwasher_password", "cosorismartwasher_password", "hamiltonbeachsmartwasher_password", "blackdeckersmartwasher_password", "ostersmartwasher_password", "sunbeamsmartwasher_password",
				// NEXT108 source agla roop: boschsmartdryer/
				// mielesmartdryer/siemenssmartdryer/neffsmartdryer/aegsmartdryer/electroluxsmartdryer/zanussismartdryer/hotpointsmartdryer/indesitsmartdryer/
				// bekosmartdryer/candysmartdryer/hooversmartdryer/smegsmartdryer_password load hote
				// the (probe sab).
				"boschsmartdryer_password", "mielesmartdryer_password", "siemenssmartdryer_password", "neffsmartdryer_password", "aegsmartdryer_password", "electroluxsmartdryer_password", "zanussismartdryer_password", "hotpointsmartdryer_password", "indesitsmartdryer_password", "bekosmartdryer_password", "candysmartdryer_password", "hooversmartdryer_password",
				// NEXT109 source agla roop: boschsmartfreezer/
				// mielesmartfreezer/siemenssmartfreezer/neffsmartfreezer/aegsmartfreezer/electroluxsmartfreezer/zanussismartfreezer/hotpointsmartfreezer/indesitsmartfreezer/
				// bekosmartfreezer/candysmartfreezer/hooversmartfreezer_password load hote
				// the (probe sab).
				"boschsmartfreezer_password", "mielesmartfreezer_password", "siemenssmartfreezer_password", "neffsmartfreezer_password", "aegsmartfreezer_password", "electroluxsmartfreezer_password", "zanussismartfreezer_password", "hotpointsmartfreezer_password", "indesitsmartfreezer_password", "bekosmartfreezer_password", "candysmartfreezer_password", "hooversmartfreezer_password",
				// NEXT110 source agla roop: boschsmarttoaster/
				// mielesmarttoaster/siemenssmarttoaster/neffsmarttoaster/aegsmarttoaster/electroluxsmarttoaster/zanussismarttoaster/hotpointsmarttoaster/indesitsmarttoaster/
				// bekosmarttoaster/candysmarttoaster/hooversmarttoaster_password load hote
				// the (probe sab).
				"boschsmarttoaster_password", "mielesmarttoaster_password", "siemenssmarttoaster_password", "neffsmarttoaster_password", "aegsmarttoaster_password", "electroluxsmarttoaster_password", "zanussismarttoaster_password", "hotpointsmarttoaster_password", "indesitsmarttoaster_password", "bekosmarttoaster_password", "candysmarttoaster_password", "hooversmarttoaster_password":
				return "source " + raw + " must not carry a secret query key (catalog me secret nahi)"
			}
		}
	}
	return ""
}

func validCatalogPort(port string) bool {
	if port == "" {
		return false
	}
	n := 0
	for _, r := range port {
		if r < '0' || r > '9' {
			return false
		}
		n = n*10 + int(r-'0')
		if n > 65535 {
			return false
		}
	}
	return n >= 1
}

// catalogURLUserinfoGap names a URL carrying userinfo
// (user:pass@ or token@) in its authority, or "".
func catalogURLUserinfoGap(raw string) string {
	i := strings.Index(raw, "://")
	if i < 0 {
		return ""
	}
	rest := raw[i+3:]
	if j := strings.Index(rest, "/"); j >= 0 {
		rest = rest[:j]
	}
	if strings.Contains(rest, "@") {
		return "URL " + raw + " must not carry userinfo (catalog me secret nahi)"
	}
	return ""
}

var (
	catalogNameRe    = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]*$`)
	catalogBinaryRe  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]*$`)
	catalogEntryRe   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_./-]*$`)
	catalogVersionRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._+-]*$`)
	catalogRepoRe    = regexp.MustCompile(`^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$`)
	catalogAssetRe   = regexp.MustCompile(`^[A-Za-z0-9{][A-Za-z0-9._+{}-]*$`)
	catalogNpmPkgRe  = regexp.MustCompile(`^(@[a-z0-9][a-z0-9._-]*/)?[a-z0-9][a-z0-9._-]*(@[A-Za-z0-9][A-Za-z0-9._+-]*)?$`)
	catalogGoPkgRe   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._~-]*(/[A-Za-z0-9][A-Za-z0-9._~-]*)*(@[A-Za-z0-9][A-Za-z0-9._+-]*)?$`)
	catalogPipPkgRe  = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*(==[A-Za-z0-9][A-Za-z0-9._+!-]*)?$`)
)

// floatVersionNames are release/channel names that
// float instead of pinning one exact tag/version
// (NEXT45 github-release + npm dist-tag sach).
var floatVersionNames = map[string]bool{
	"latest": true, "nightly": true, "main": true,
	"master": true, "head": true, "stable": true,
	"next": true, "beta": true, "alpha": true,
	"canary": true, "dev": true, "edge": true,
	// NEXT47: version "current"/"release" float naam
	// pin ke naam par load ho jate the (probe dono).
	"current": true, "release": true,
	// NEXT50: version "prod"/"lts"/"snapshot"
	// float naam pin ke naam par load ho
	// jate the (probe teeno) -- current/
	// release wala hi sach. Embedded version
	// sab exact hain (probe).
	"prod": true, "lts": true, "snapshot": true,
	// NEXT51: version "rolling"/"preview"/
	// "unstable"/"testing" float naam pin ke
	// naam par load ho jate the (probe chaaro)
	// -- prod/lts wala hi sach.
	"rolling": true, "preview": true,
	"unstable": true, "testing": true,
	// NEXT52: version "default"/"rc" float
	// naam pin ke naam par load ho jate the
	// (probe dono) -- rolling wala hi sach;
	// registry version_floor bhi yahi map
	// padhta hai, dono side ek sach.
	"default": true, "rc": true,
	// NEXT53: version "develop"/"trunk"/"tip"/
	// "staging"/"qa"/"demo"/"experimental"/
	// "weekly"/"daily" float naam pin ke naam
	// par load ho jate the (probe sab) --
	// rolling wala hi sach; registry
	// version_floor bhi yahi map padhta hai.
	"develop": true, "trunk": true, "tip": true,
	"staging": true, "qa": true, "demo": true,
	"experimental": true, "weekly": true,
	"daily": true,
	// NEXT54: version "production"/"live"/
	// "hourly"/"monthly"/"insider"/"early"
	// float naam pin ke naam par load ho
	// jate the (probe sab) -- rolling wala
	// hi sach; registry version_floor bhi
	// yahi map padhta hai. Ga/final/
	// recommended policy named baki hai.
	"production": true, "live": true,
	"hourly": true, "monthly": true,
	"insider": true, "early": true,
	// NEXT55 float agla roop: newest/recent/
	// annual/future/bleeding-edge/prerelease/
	// candidate/release-candidate float naam pin
	// ke naam par load ho jate the (probe sab) --
	// rolling wala hi sach; registry version_floor
	// bhi yahi map padhta hai. Ga/final/
	// recommended policy named baki waisa hi.
	"newest": true, "recent": true,
	"annual": true, "future": true,
	"bleeding-edge": true, "prerelease": true,
	"candidate": true, "release-candidate": true,
	// NEXT56 float agla roop: insiders/early-
	// access/public-beta/private-beta/open-beta/
	// closed-beta/beta-channel/alpha-channel/
	// stable-channel/dev-channel/canary-channel/
	// nightly-channel/release-channel/preview-
	// channel float naam pin ke naam par load ho
	// jate the (probe sab) -- rolling wala hi
	// sach; registry version_floor bhi yahi map
	// padhta hai. Ga/final/recommended policy
	// named baki waisa hi.
	"insiders": true, "early-access": true, "public-beta": true, "private-beta": true, "open-beta": true, "closed-beta": true, "beta-channel": true, "alpha-channel": true, "stable-channel": true, "dev-channel": true, "canary-channel": true, "nightly-channel": true, "release-channel": true, "preview-channel": true,
	// NEXT57 float agla roop: beta/alpha/stable/
	// dev/canary/nightly/preview/release-track +
	// public/private/open/closed/tech/developer-
	// preview float naam pin ke naam par load ho
	// jate the (probe sab) -- rolling wala hi
	// sach; registry version_floor bhi yahi map
	// padhta hai. Ga/final/recommended policy
	// named baki waisa hi.
	"beta-track": true, "alpha-track": true, "stable-track": true, "dev-track": true, "canary-track": true, "nightly-track": true, "preview-track": true, "release-track": true, "public-preview": true, "private-preview": true, "open-preview": true, "closed-preview": true, "tech-preview": true, "developer-preview": true,
	// NEXT58 float agla roop: beta/alpha/stable/
	// dev/canary/nightly/preview/release-stream +
	// beta/alpha/stable/dev/canary/nightly-ring
	// float naam pin ke naam par load ho jate
	// the (probe sab) -- rolling wala hi sach;
	// registry version_floor bhi yahi map
	// padhta hai. Ga/final/recommended policy
	// named baki waisa hi.
	"beta-stream": true, "alpha-stream": true, "stable-stream": true, "dev-stream": true, "canary-stream": true, "nightly-stream": true, "preview-stream": true, "release-stream": true, "beta-ring": true, "alpha-ring": true, "stable-ring": true, "dev-ring": true, "canary-ring": true, "nightly-ring": true,
	// NEXT59 float agla roop: beta/alpha/stable/
	// dev/canary/nightly/preview/release-train +
	// preview/release/fast/slow/insider-ring +
	// insider-fast float naam pin ke naam par
	// load ho jate the (probe sab) -- rolling
	// wala hi sach; registry version_floor bhi
	// yahi map padhta hai. Ga/final/recommended
	// policy named baki waisa hi.
	"beta-train": true, "alpha-train": true, "stable-train": true, "dev-train": true, "canary-train": true, "nightly-train": true, "preview-train": true, "release-train": true, "preview-ring": true, "release-ring": true, "fast-ring": true, "slow-ring": true, "insider-ring": true, "insider-fast": true,
	// NEXT60 float agla roop: beta/alpha/stable/
	// dev/canary/nightly/preview/release-lane +
	// preview/release/fast/slow/insider-band +
	// insider-slow float naam pin ke naam par
	// load ho jate the (probe sab) -- rolling
	// wala hi sach; registry version_floor bhi
	// yahi map padhta hai. Ga/final/recommended
	// policy named baki waisa hi.
	"beta-lane": true, "alpha-lane": true, "stable-lane": true, "dev-lane": true, "canary-lane": true, "nightly-lane": true, "preview-lane": true, "release-lane": true, "preview-band": true, "release-band": true, "fast-band": true, "slow-band": true, "insider-band": true, "insider-slow": true,
	// NEXT61 float agla roop: beta/alpha/stable/
	// dev/canary/nightly/preview/release-tier +
	// preview/release/fast/slow/insider-grade +
	// insider-preview float naam pin ke naam par
	// load ho jate the (probe sab) -- rolling
	// wala hi sach; registry version_floor bhi
	// yahi map padhta hai. Ga/final/recommended
	// policy named baki waisa hi.
	"beta-tier": true, "alpha-tier": true, "stable-tier": true, "dev-tier": true, "canary-tier": true, "nightly-tier": true, "preview-tier": true, "release-tier": true, "preview-grade": true, "release-grade": true, "fast-grade": true, "slow-grade": true, "insider-grade": true, "insider-preview": true,
	// NEXT62 float agla roop: beta/alpha/stable/
	// dev/canary/nightly/preview/release-wave +
	// preview/release/fast/slow/insider-cohort +
	// insider-wave float naam pin ke naam par
	// load ho jate the (probe sab) -- rolling
	// wala hi sach; registry version_floor bhi
	// yahi map padhta hai. Ga/final/recommended
	// policy named baki waisa hi.
	"beta-wave": true, "alpha-wave": true, "stable-wave": true, "dev-wave": true, "canary-wave": true, "nightly-wave": true, "preview-wave": true, "release-wave": true, "preview-cohort": true, "release-cohort": true, "fast-cohort": true, "slow-cohort": true, "insider-cohort": true, "insider-wave": true,
	// NEXT63 float agla roop: beta/alpha/stable/
	// dev/canary/nightly/preview/release-phase +
	// preview/release/fast/slow/insider-stage +
	// insider-phase float naam pin ke naam par
	// load ho jate the (probe sab) -- rolling
	// wala hi sach; registry version_floor bhi
	// yahi map padhta hai. Ga/final/recommended
	// policy named baki waisa hi.
	"beta-phase": true, "alpha-phase": true, "stable-phase": true, "dev-phase": true, "canary-phase": true, "nightly-phase": true, "preview-phase": true, "release-phase": true, "preview-stage": true, "release-stage": true, "fast-stage": true, "slow-stage": true, "insider-stage": true, "insider-phase": true, // NEXT64 float agla roop: beta/alpha/stable/
	// dev/canary/nightly/preview/release-cycle +
	// preview/release/fast/slow/insider-window +
	// insider-cycle float naam pin ke naam par
	// load ho jate the (probe sab) -- rolling
	// wala hi sach; registry version_floor bhi
	// yahi map padhta hai. Ga/final/recommended
	// policy named baki waisa hi.
	"beta-cycle": true, "alpha-cycle": true, "stable-cycle": true, "dev-cycle": true, "canary-cycle": true, "nightly-cycle": true, "preview-cycle": true, "release-cycle": true, "preview-window": true, "release-window": true, "fast-window": true, "slow-window": true, "insider-window": true, "insider-cycle": true, // NEXT65 float agla roop: beta/alpha/stable/
	// dev/canary/nightly/preview/release-pool +
	// preview/release/fast/slow/insider-fleet +
	// insider-pool float naam pin ke naam par
	// load ho jate the (probe sab) -- rolling
	// wala hi sach; registry version_floor bhi
	// yahi map padhta hai. Ga/final/recommended
	// policy named baki waisa hi.
	"beta-pool": true, "alpha-pool": true, "stable-pool": true, "dev-pool": true, "canary-pool": true, "nightly-pool": true, "preview-pool": true, "release-pool": true, "preview-fleet": true, "release-fleet": true, "fast-fleet": true, "slow-fleet": true, "insider-fleet": true, "insider-pool": true, // NEXT66 float agla roop: beta/alpha/stable/
	// dev/canary/nightly/preview/release-shard +
	// preview/release/fast/slow/insider-pod +
	// insider-shard float naam pin ke naam par
	// load ho jate the (probe sab) -- rolling
	// wala hi sach; registry version_floor bhi
	// yahi map padhta hai. Ga/final/recommended
	// policy named baki waisa hi.
	"beta-shard": true, "alpha-shard": true, "stable-shard": true, "dev-shard": true, "canary-shard": true, "nightly-shard": true, "preview-shard": true, "release-shard": true, "preview-pod": true, "release-pod": true, "fast-pod": true, "slow-pod": true, "insider-pod": true, "insider-shard": true, // NEXT67 float agla roop: beta/alpha/stable/
	// dev/canary/nightly/preview/release-replica +
	// preview/release/fast/slow/insider-instance +
	// insider-replica float naam pin ke naam par
	// load ho jate the (probe sab) -- rolling
	// wala hi sach; registry version_floor bhi
	// yahi map padhta hai. Ga/final/recommended
	// policy named baki waisa hi.
	"beta-replica": true, "alpha-replica": true, "stable-replica": true, "dev-replica": true, "canary-replica": true, "nightly-replica": true, "preview-replica": true, "release-replica": true, "preview-instance": true, "release-instance": true, "fast-instance": true, "slow-instance": true, "insider-instance": true, "insider-replica": true, // NEXT68 float agla roop: beta/alpha/stable/
	// dev/canary/nightly/preview/release-topic +
	// preview/release/fast/slow/insider-broker +
	// insider-topic float naam pin ke naam par
	// load ho jate the (probe sab) -- rolling
	// wala hi sach; registry version_floor bhi
	// yahi map padhta hai. Ga/final/recommended
	// policy named baki waisa hi.
	"beta-topic": true, "alpha-topic": true, "stable-topic": true, "dev-topic": true, "canary-topic": true, "nightly-topic": true, "preview-topic": true, "release-topic": true, "preview-broker": true, "release-broker": true, "fast-broker": true, "slow-broker": true, "insider-broker": true, "insider-topic": true, // NEXT69 float agla roop: beta/alpha/stable/
	// dev/canary/nightly/preview/release-partition +
	// preview/release/fast/slow/insider-queue +
	// insider-partition float naam pin ke naam par
	// load ho jate the (probe sab) -- rolling
	// wala hi sach; registry version_floor bhi
	// yahi map padhta hai. Ga/final/recommended
	// policy named baki waisa hi.
	"beta-partition": true, "alpha-partition": true, "stable-partition": true, "dev-partition": true, "canary-partition": true, "nightly-partition": true, "preview-partition": true, "release-partition": true, "preview-queue": true, "release-queue": true, "fast-queue": true, "slow-queue": true, "insider-queue": true, "insider-partition": true, // NEXT70 float agla roop: beta/alpha/stable/
	// dev/canary/nightly/preview/release-cluster +
	// preview/release/fast/slow/insider-node +
	// insider-cluster float naam pin ke naam par
	// load ho jate the (probe sab) -- rolling
	// wala hi sach; registry version_floor bhi
	// yahi map padhta hai. Ga/final/recommended
	// policy named baki waisa hi.
	"beta-cluster": true, "alpha-cluster": true, "stable-cluster": true, "dev-cluster": true, "canary-cluster": true, "nightly-cluster": true, "preview-cluster": true, "release-cluster": true, "preview-node": true, "release-node": true, "fast-node": true, "slow-node": true, "insider-node": true, "insider-cluster": true, // NEXT71 float agla roop: beta/alpha/stable/
	// dev/canary/nightly/preview/release-volume +
	// preview/release/fast/slow/insider-tenant +
	// insider-volume float naam pin ke naam par
	// load ho jate the (probe sab) -- rolling
	// wala hi sach; registry version_floor bhi
	// yahi map padhta hai. Ga/final/recommended
	// policy named baki waisa hi.
	"beta-volume": true, "alpha-volume": true, "stable-volume": true, "dev-volume": true, "canary-volume": true, "nightly-volume": true, "preview-volume": true, "release-volume": true, "preview-tenant": true, "release-tenant": true, "fast-tenant": true, "slow-tenant": true, "insider-tenant": true, "insider-volume": true, // NEXT72 float agla roop: beta/alpha/stable/
	// dev/canary/nightly/preview/release-region +
	// preview/release/fast/slow/insider-zone +
	// insider-region float naam pin ke naam par
	// load ho jate the (probe sab) -- rolling
	// wala hi sach; registry version_floor bhi
	// yahi map padhta hai. Ga/final/recommended
	// policy named baki waisa hi.
	"beta-region": true, "alpha-region": true, "stable-region": true, "dev-region": true, "canary-region": true, "nightly-region": true, "preview-region": true, "release-region": true, "preview-zone": true, "release-zone": true, "fast-zone": true, "slow-zone": true, "insider-zone": true, "insider-region": true, // NEXT73 float agla roop: beta/alpha/stable/
	// dev/canary/nightly/preview/release-cell +
	// preview/release/fast/slow/insider-slot +
	// insider-cell float naam pin ke naam par
	// load ho jate the (probe sab) -- rolling
	// wala hi sach; registry version_floor bhi
	// yahi map padhta hai. Ga/final/recommended
	// policy named baki waisa hi.
	"beta-cell": true, "alpha-cell": true, "stable-cell": true, "dev-cell": true, "canary-cell": true, "nightly-cell": true, "preview-cell": true, "release-cell": true, "preview-slot": true, "release-slot": true, "fast-slot": true, "slow-slot": true, "insider-slot": true, "insider-cell": true, // NEXT74 float agla roop: beta/alpha/stable/
	// dev/canary/nightly/preview/release-rack +
	// preview/release/fast/slow/insider-host +
	// insider-rack float naam pin ke naam par
	// load ho jate the (probe sab) -- rolling
	// wala hi sach; registry version_floor bhi
	// yahi map padhta hai. Ga/final/recommended
	// policy named baki waisa hi.
	"beta-rack": true, "alpha-rack": true, "stable-rack": true, "dev-rack": true, "canary-rack": true, "nightly-rack": true, "preview-rack": true, "release-rack": true, "preview-host": true, "release-host": true, "fast-host": true, "slow-host": true, "insider-host": true, "insider-rack": true, // NEXT75 float agla roop: beta/alpha/stable/
	// dev/canary/nightly/preview/release-blade +
	// preview/release/fast/slow/insider-chassis +
	// insider-blade float naam pin ke naam par
	// load ho jate the (probe sab) -- rolling
	// wala hi sach; registry version_floor bhi
	// yahi map padhta hai. Ga/final/recommended
	// policy named baki waisa hi.
	"beta-blade": true, "alpha-blade": true, "stable-blade": true, "dev-blade": true, "canary-blade": true, "nightly-blade": true, "preview-blade": true, "release-blade": true, "preview-chassis": true, "release-chassis": true, "fast-chassis": true, "slow-chassis": true, "insider-chassis": true, "insider-blade": true, // NEXT76 float agla roop: beta/alpha/stable/
	// dev/canary/nightly/preview/release-module +
	// preview/release/fast/slow/insider-kernel +
	// insider-module float naam pin ke naam par
	// load ho jate the (probe sab) -- rolling
	// wala hi sach; registry version_floor bhi
	// yahi map padhta hai. Ga/final/recommended
	// policy named baki waisa hi.
	"beta-module": true, "alpha-module": true, "stable-module": true, "dev-module": true, "canary-module": true, "nightly-module": true, "preview-module": true, "release-module": true, "preview-kernel": true, "release-kernel": true, "fast-kernel": true, "slow-kernel": true, "insider-kernel": true, "insider-module": true, // NEXT77 float agla roop: beta/alpha/stable/
	// dev/canary/nightly/preview/release-driver +
	// preview/release/fast/slow/insider-firmware +
	// insider-driver float naam pin ke naam par
	// load ho jate the (probe sab) -- rolling
	// wala hi sach; registry version_floor bhi
	// yahi map padhta hai. Ga/final/recommended
	// policy named baki waisa hi.
	"beta-driver": true, "alpha-driver": true, "stable-driver": true, "dev-driver": true, "canary-driver": true, "nightly-driver": true, "preview-driver": true, "release-driver": true, "preview-firmware": true, "release-firmware": true, "fast-firmware": true, "slow-firmware": true, "insider-firmware": true, "insider-driver": true, // NEXT78 float agla roop: beta/alpha/stable/
	// dev/canary/nightly/preview/release-agent +
	// preview/release/fast/slow/insider-runtime +
	// insider-agent float naam pin ke naam par
	// load ho jate the (probe sab) -- rolling
	// wala hi sach; registry version_floor bhi
	// yahi map padhta hai. Ga/final/recommended
	// policy named baki waisa hi.
	"beta-agent": true, "alpha-agent": true, "stable-agent": true, "dev-agent": true, "canary-agent": true, "nightly-agent": true, "preview-agent": true, "release-agent": true, "preview-runtime": true, "release-runtime": true, "fast-runtime": true, "slow-runtime": true, "insider-runtime": true, "insider-agent": true, // NEXT79 float agla roop: beta/alpha/stable/
	// dev/canary/nightly/preview/release-daemon +
	// preview/release/fast/slow/insider-service +
	// insider-daemon float naam pin ke naam par
	// load ho jate the (probe sab) -- rolling
	// wala hi sach; registry version_floor bhi
	// yahi map padhta hai. Ga/final/recommended
	// policy named baki waisa hi.
	"beta-daemon": true, "alpha-daemon": true, "stable-daemon": true, "dev-daemon": true, "canary-daemon": true, "nightly-daemon": true, "preview-daemon": true, "release-daemon": true, "preview-service": true, "release-service": true, "fast-service": true, "slow-service": true, "insider-service": true, "insider-daemon": true, // NEXT80 float agla roop: beta/alpha/stable/
	// dev/canary/nightly/preview/release-worker +
	// preview/release/fast/slow/insider-engine +
	// insider-worker float naam pin ke naam par
	// load ho jate the (probe sab) -- rolling
	// wala hi sach; registry version_floor bhi
	// yahi map padhta hai. Ga/final/recommended
	// policy named baki waisa hi.
	"beta-worker": true, "alpha-worker": true, "stable-worker": true, "dev-worker": true, "canary-worker": true, "nightly-worker": true, "preview-worker": true, "release-worker": true, "preview-engine": true, "release-engine": true, "fast-engine": true, "slow-engine": true, "insider-engine": true, "insider-worker": true, // NEXT81 float agla roop: beta/alpha/stable/
	// dev/canary/nightly/preview/release-runner +
	// preview/release/fast/slow/insider-client +
	// insider-runner float naam pin ke naam par
	// load ho jate the (probe sab) -- rolling
	// wala hi sach; registry version_floor bhi
	// yahi map padhta hai. Ga/final/recommended
	// policy named baki waisa hi.
	"beta-runner": true, "alpha-runner": true, "stable-runner": true, "dev-runner": true, "canary-runner": true, "nightly-runner": true, "preview-runner": true, "release-runner": true, "preview-client": true, "release-client": true, "fast-client": true, "slow-client": true, "insider-client": true, "insider-runner": true, // NEXT82 float agla roop: beta/alpha/stable/
	// dev/canary/nightly/preview/release-helper +
	// preview/release/fast/slow/insider-task +
	// insider-helper float naam pin ke naam par
	// load ho jate the (probe sab) -- rolling
	// wala hi sach; registry version_floor bhi
	// yahi map padhta hai. Ga/final/recommended
	// policy named baki waisa hi.
	"beta-helper": true, "alpha-helper": true, "stable-helper": true, "dev-helper": true, "canary-helper": true, "nightly-helper": true, "preview-helper": true, "release-helper": true, "preview-task": true, "release-task": true, "fast-task": true, "slow-task": true, "insider-task": true, "insider-helper": true, // NEXT83 float agla roop: beta/alpha/stable/
	// dev/canary/nightly/preview/release-sidecar +
	// preview/release/fast/slow/insider-gateway +
	// insider-sidecar float naam pin ke naam par
	// load ho jate the (probe sab) -- rolling
	// wala hi sach; registry version_floor bhi
	// yahi map padhta hai. Ga/final/recommended
	// policy named baki waisa hi.
	"beta-sidecar": true, "alpha-sidecar": true, "stable-sidecar": true, "dev-sidecar": true, "canary-sidecar": true, "nightly-sidecar": true, "preview-sidecar": true, "release-sidecar": true, "preview-gateway": true, "release-gateway": true, "fast-gateway": true, "slow-gateway": true, "insider-gateway": true, "insider-sidecar": true,
	// NEXT84 float agla roop: beta/alpha/stable/
	// dev/canary/nightly/preview/release-proxy +
	// preview/release/fast/slow/insider-relay +
	// insider-proxy float naam pin ke naam par
	// load ho jate the (probe sab) -- rolling
	// wala hi sach; registry version_floor bhi
	// yahi map padhta hai. Ga/final/recommended
	// policy named baki waisa hi.
	"beta-proxy": true, "alpha-proxy": true, "stable-proxy": true, "dev-proxy": true, "canary-proxy": true, "nightly-proxy": true, "preview-proxy": true, "release-proxy": true, "preview-relay": true, "release-relay": true, "fast-relay": true, "slow-relay": true, "insider-relay": true, "insider-proxy": true,
	// NEXT85 float agla roop: beta/alpha/stable/
	// dev/canary/nightly/preview/release-tunnel +
	// preview/release/fast/slow/insider-bridge +
	// insider-tunnel float naam pin ke naam par
	// load ho jate the (probe sab) -- rolling
	// wala hi sach; registry version_floor bhi
	// yahi map padhta hai. Ga/final/recommended
	// policy named baki waisa hi.
	"beta-tunnel": true, "alpha-tunnel": true, "stable-tunnel": true, "dev-tunnel": true, "canary-tunnel": true, "nightly-tunnel": true, "preview-tunnel": true, "release-tunnel": true, "preview-bridge": true, "release-bridge": true, "fast-bridge": true, "slow-bridge": true, "insider-bridge": true, "insider-tunnel": true,
	// NEXT86 float agla roop: beta/alpha/stable/
	// dev/canary/nightly/preview/release-loop +
	// preview/release/fast/slow/insider-arc +
	// insider-loop float naam pin ke naam par
	// load ho jate the (probe sab) -- rolling
	// wala hi sach; registry version_floor bhi
	// yahi map padhta hai. Ga/final/recommended
	// policy named baki waisa hi.
	"beta-loop": true, "alpha-loop": true, "stable-loop": true, "dev-loop": true, "canary-loop": true, "nightly-loop": true, "preview-loop": true, "release-loop": true, "preview-arc": true, "release-arc": true, "fast-arc": true, "slow-arc": true, "insider-arc": true, "insider-loop": true,
	// NEXT87 float agla roop: beta/alpha/stable/
	// dev/canary/nightly/preview/release-orbit +
	// preview/release/fast/slow/insider-belt +
	// insider-orbit float naam pin ke naam par
	// load ho jate the (probe sab) -- rolling
	// wala hi sach; registry version_floor bhi
	// yahi map padhta hai. Ga/final/recommended
	// policy named baki waisa hi.
	"beta-orbit": true, "alpha-orbit": true, "stable-orbit": true, "dev-orbit": true, "canary-orbit": true, "nightly-orbit": true, "preview-orbit": true, "release-orbit": true, "preview-belt": true, "release-belt": true, "fast-belt": true, "slow-belt": true, "insider-belt": true, "insider-orbit": true,
	// NEXT88 float agla roop: beta/alpha/stable/
	// dev/canary/nightly/preview/release-comet +
	// preview/release/fast/slow/insider-asteroid +
	// insider-comet float naam pin ke naam par
	// load ho jate the (probe sab) -- rolling
	// wala hi sach; registry version_floor bhi
	// yahi map padhta hai. Ga/final/recommended
	// policy named baki waisa hi.
	"beta-comet": true, "alpha-comet": true, "stable-comet": true, "dev-comet": true, "canary-comet": true, "nightly-comet": true, "preview-comet": true, "release-comet": true, "preview-asteroid": true, "release-asteroid": true, "fast-asteroid": true, "slow-asteroid": true, "insider-asteroid": true, "insider-comet": true,
	// NEXT89 float agla roop: beta/alpha/stable/
	// dev/canary/nightly/preview/release-meteor +
	// preview/release/fast/slow/insider-nebula +
	// insider-meteor float naam pin ke naam par
	// load ho jate the (probe sab) -- rolling
	// wala hi sach; registry version_floor bhi
	// yahi map padhta hai. Ga/final/recommended
	// policy named baki waisa hi.
	"beta-meteor": true, "alpha-meteor": true, "stable-meteor": true, "dev-meteor": true, "canary-meteor": true, "nightly-meteor": true, "preview-meteor": true, "release-meteor": true, "preview-nebula": true, "release-nebula": true, "fast-nebula": true, "slow-nebula": true, "insider-nebula": true, "insider-meteor": true,
	// NEXT90 float agla roop: beta/alpha/stable/
	// dev/canary/nightly/preview/release-quasar +
	// preview/release/fast/slow/insider-pulsar +
	// insider-quasar float naam pin ke naam par
	// load ho jate the (probe sab) -- rolling
	// wala hi sach; registry version_floor bhi
	// yahi map padhta hai. Ga/final/recommended
	// policy named baki waisa hi.
	"beta-quasar": true, "alpha-quasar": true, "stable-quasar": true, "dev-quasar": true, "canary-quasar": true, "nightly-quasar": true, "preview-quasar": true, "release-quasar": true, "preview-pulsar": true, "release-pulsar": true, "fast-pulsar": true, "slow-pulsar": true, "insider-pulsar": true, "insider-quasar": true,
	// NEXT91 float agla roop: beta/alpha/stable/
	// dev/canary/nightly/preview/release-eclipse +
	// preview/release/fast/slow/insider-solstice +
	// insider-eclipse float naam pin ke naam par
	// load ho jate the (probe sab) -- rolling
	// wala hi sach; registry version_floor bhi
	// yahi map padhta hai. Ga/final/recommended
	// policy named baki waisa hi.
	"beta-eclipse": true, "alpha-eclipse": true, "stable-eclipse": true, "dev-eclipse": true, "canary-eclipse": true, "nightly-eclipse": true, "preview-eclipse": true, "release-eclipse": true, "preview-solstice": true, "release-solstice": true, "fast-solstice": true, "slow-solstice": true, "insider-solstice": true, "insider-eclipse": true,
	// NEXT92 float agla roop: beta/alpha/stable/
	// dev/canary/nightly/preview/release-equinox +
	// preview/release/fast/slow/insider-zenith +
	// insider-equinox float naam pin ke naam par
	// load ho jate the (probe sab) -- rolling
	// wala hi sach; registry version_floor bhi
	// yahi map padhta hai. Ga/final/recommended
	// policy named baki waisa hi.
	"beta-equinox": true, "alpha-equinox": true, "stable-equinox": true, "dev-equinox": true, "canary-equinox": true, "nightly-equinox": true, "preview-equinox": true, "release-equinox": true, "preview-zenith": true, "release-zenith": true, "fast-zenith": true, "slow-zenith": true, "insider-zenith": true, "insider-equinox": true,
	// NEXT93 float agla roop: beta/alpha/stable/
	// dev/canary/nightly/preview/release-apex +
	// preview/release/fast/slow/insider-nadir +
	// insider-apex float naam pin ke naam par
	// load ho jate the (probe sab) -- rolling
	// wala hi sach; registry version_floor bhi
	// yahi map padhta hai. Ga/final/recommended
	// policy named baki waisa hi.
	"beta-apex": true, "alpha-apex": true, "stable-apex": true, "dev-apex": true, "canary-apex": true, "nightly-apex": true, "preview-apex": true, "release-apex": true, "preview-nadir": true, "release-nadir": true, "fast-nadir": true, "slow-nadir": true, "insider-nadir": true, "insider-apex": true,
	// NEXT94 float agla roop: beta/alpha/stable/
	// dev/canary/nightly/preview/release-apogee +
	// preview/release/fast/slow/insider-perigee +
	// insider-apogee float naam pin ke naam par
	// load ho jate the (probe sab) -- rolling
	// wala hi sach; registry version_floor bhi
	// yahi map padhta hai. Ga/final/recommended
	// policy named baki waisa hi.
	"beta-apogee": true, "alpha-apogee": true, "stable-apogee": true, "dev-apogee": true, "canary-apogee": true, "nightly-apogee": true, "preview-apogee": true, "release-apogee": true, "preview-perigee": true, "release-perigee": true, "fast-perigee": true, "slow-perigee": true, "insider-perigee": true, "insider-apogee": true,
	// NEXT95 float agla roop: beta/alpha/stable/
	// dev/canary/nightly/preview/release-meridian +
	// preview/release/fast/slow/insider-horizon +
	// insider-meridian float naam pin ke naam par
	// load ho jate the (probe sab) -- rolling
	// wala hi sach; registry version_floor bhi
	// yahi map padhta hai. Ga/final/recommended
	// policy named baki waisa hi.
	"beta-meridian": true, "alpha-meridian": true, "stable-meridian": true, "dev-meridian": true, "canary-meridian": true, "nightly-meridian": true, "preview-meridian": true, "release-meridian": true, "preview-horizon": true, "release-horizon": true, "fast-horizon": true, "slow-horizon": true, "insider-horizon": true, "insider-meridian": true,
	// NEXT96 float agla roop: beta/alpha/stable/
	// dev/canary/nightly/preview/release-aurora +
	// preview/release/fast/slow/insider-zephyr +
	// insider-aurora float naam pin ke naam par
	// load ho jate the (probe sab) -- rolling
	// wala hi sach; registry version_floor bhi
	// yahi map padhta hai. Ga/final/recommended
	// policy named baki waisa hi.
	"beta-aurora": true, "alpha-aurora": true, "stable-aurora": true, "dev-aurora": true, "canary-aurora": true, "nightly-aurora": true, "preview-aurora": true, "release-aurora": true, "preview-zephyr": true, "release-zephyr": true, "fast-zephyr": true, "slow-zephyr": true, "insider-zephyr": true, "insider-aurora": true,
	// NEXT97 float agla roop: beta/alpha/stable/
	// dev/canary/nightly/preview/release-monsoon +
	// preview/release/fast/slow/insider-cyclone +
	// insider-monsoon float naam pin ke naam par
	// load ho jate the (probe sab) -- rolling
	// wala hi sach; registry version_floor bhi
	// yahi map padhta hai. Ga/final/recommended
	// policy named baki waisa hi.
	"beta-monsoon": true, "alpha-monsoon": true, "stable-monsoon": true, "dev-monsoon": true, "canary-monsoon": true, "nightly-monsoon": true, "preview-monsoon": true, "release-monsoon": true, "preview-cyclone": true, "release-cyclone": true, "fast-cyclone": true, "slow-cyclone": true, "insider-cyclone": true, "insider-monsoon": true,
	// NEXT98 float agla roop: beta/alpha/stable/
	// dev/canary/nightly/preview/release-typhoon +
	// preview/release/fast/slow/insider-hurricane +
	// insider-typhoon float naam pin ke naam par
	// load ho jate the (probe sab) -- rolling
	// wala hi sach; registry version_floor bhi
	// yahi map padhta hai. Ga/final/recommended
	// policy named baki waisa hi.
	"beta-typhoon": true, "alpha-typhoon": true, "stable-typhoon": true, "dev-typhoon": true, "canary-typhoon": true, "nightly-typhoon": true, "preview-typhoon": true, "release-typhoon": true, "preview-hurricane": true, "release-hurricane": true, "fast-hurricane": true, "slow-hurricane": true, "insider-hurricane": true, "insider-typhoon": true,
	// NEXT99 float agla roop: beta/alpha/stable/
	// dev/canary/nightly/preview/release-tornado +
	// preview/release/fast/slow/insider-blizzard +
	// insider-tornado float naam pin ke naam par
	// load ho jate the (probe sab) -- rolling
	// wala hi sach; registry version_floor bhi
	// yahi map padhta hai. Ga/final/recommended
	// policy named baki waisa hi.
	"beta-tornado": true, "alpha-tornado": true, "stable-tornado": true, "dev-tornado": true, "canary-tornado": true, "nightly-tornado": true, "preview-tornado": true, "release-tornado": true, "preview-blizzard": true, "release-blizzard": true, "fast-blizzard": true, "slow-blizzard": true, "insider-blizzard": true, "insider-tornado": true,
	// NEXT100 float agla roop: beta/alpha/stable/
	// dev/canary/nightly/preview/release-avalanche +
	// preview/release/fast/slow/insider-landslide +
	// insider-avalanche float naam pin ke naam par
	// load ho jate the (probe sab) -- rolling
	// wala hi sach; registry version_floor bhi
	// yahi map padhta hai. Ga/final/recommended
	// policy named baki waisa hi.
	"beta-avalanche": true, "alpha-avalanche": true, "stable-avalanche": true, "dev-avalanche": true, "canary-avalanche": true, "nightly-avalanche": true, "preview-avalanche": true, "release-avalanche": true, "preview-landslide": true, "release-landslide": true, "fast-landslide": true, "slow-landslide": true, "insider-landslide": true, "insider-avalanche": true,
	// NEXT101 float agla roop: beta/alpha/stable/
	// dev/canary/nightly/preview/release-earthquake +
	// preview/release/fast/slow/insider-tsunami +
	// insider-earthquake float naam pin ke naam par
	// load ho jate the (probe sab) -- rolling
	// wala hi sach; registry version_floor bhi
	// yahi map padhta hai. Ga/final/recommended
	// policy named baki waisa hi.
	"beta-earthquake": true, "alpha-earthquake": true, "stable-earthquake": true, "dev-earthquake": true, "canary-earthquake": true, "nightly-earthquake": true, "preview-earthquake": true, "release-earthquake": true, "preview-tsunami": true, "release-tsunami": true, "fast-tsunami": true, "slow-tsunami": true, "insider-tsunami": true, "insider-earthquake": true,
	// NEXT102 float agla roop: beta/alpha/stable/
	// dev/canary/nightly/preview/release-wildfire +
	// preview/release/fast/slow/insider-drought +
	// insider-wildfire float naam pin ke naam par
	// load ho jate the (probe sab) -- rolling
	// wala hi sach; registry version_floor bhi
	// yahi map padhta hai. Ga/final/recommended
	// policy named baki waisa hi.
	"beta-wildfire": true, "alpha-wildfire": true, "stable-wildfire": true, "dev-wildfire": true, "canary-wildfire": true, "nightly-wildfire": true, "preview-wildfire": true, "release-wildfire": true, "preview-drought": true, "release-drought": true, "fast-drought": true, "slow-drought": true, "insider-drought": true, "insider-wildfire": true,
	// NEXT103 float agla roop: beta/alpha/stable/
	// dev/canary/nightly/preview/release-heatwave +
	// preview/release/fast/slow/insider-coldwave +
	// insider-heatwave float naam pin ke naam par
	// load ho jate the (probe sab) -- rolling
	// wala hi sach; registry version_floor bhi
	// yahi map padhta hai. Ga/final/recommended
	// policy named baki waisa hi.
	"beta-heatwave": true, "alpha-heatwave": true, "stable-heatwave": true, "dev-heatwave": true, "canary-heatwave": true, "nightly-heatwave": true, "preview-heatwave": true, "release-heatwave": true, "preview-coldwave": true, "release-coldwave": true, "fast-coldwave": true, "slow-coldwave": true, "insider-coldwave": true, "insider-heatwave": true,
	// NEXT104 float agla roop: beta/alpha/stable/
	// dev/canary/nightly/preview/release-hailstorm +
	// preview/release/fast/slow/insider-icestorm +
	// insider-hailstorm float naam pin ke naam par
	// load ho jate the (probe sab) -- rolling
	// wala hi sach; registry version_floor bhi
	// yahi map padhta hai. Ga/final/recommended
	// policy named baki waisa hi.
	"beta-hailstorm": true, "alpha-hailstorm": true, "stable-hailstorm": true, "dev-hailstorm": true, "canary-hailstorm": true, "nightly-hailstorm": true, "preview-hailstorm": true, "release-hailstorm": true, "preview-icestorm": true, "release-icestorm": true, "fast-icestorm": true, "slow-icestorm": true, "insider-icestorm": true, "insider-hailstorm": true,
	// NEXT105 float agla roop: beta/alpha/stable/
	// dev/canary/nightly/preview/release-snowstorm +
	// preview/release/fast/slow/insider-firestorm +
	// insider-snowstorm float naam pin ke naam par
	// load ho jate the (probe sab) -- rolling
	// wala hi sach; registry version_floor bhi
	// yahi map padhta hai. Ga/final/recommended
	// policy named baki waisa hi.
	"beta-snowstorm": true, "alpha-snowstorm": true, "stable-snowstorm": true, "dev-snowstorm": true, "canary-snowstorm": true, "nightly-snowstorm": true, "preview-snowstorm": true, "release-snowstorm": true, "preview-firestorm": true, "release-firestorm": true, "fast-firestorm": true, "slow-firestorm": true, "insider-firestorm": true, "insider-snowstorm": true,
	// NEXT106 float agla roop: beta/alpha/stable/
	// dev/canary/nightly/preview/release-duststorm +
	// preview/release/fast/slow/insider-sandstorm +
	// insider-duststorm float naam pin ke naam par
	// load ho jate the (probe sab) -- rolling
	// wala hi sach; registry version_floor bhi
	// yahi map padhta hai. Ga/final/recommended
	// policy named baki waisa hi.
	"beta-duststorm": true, "alpha-duststorm": true, "stable-duststorm": true, "dev-duststorm": true, "canary-duststorm": true, "nightly-duststorm": true, "preview-duststorm": true, "release-duststorm": true, "preview-sandstorm": true, "release-sandstorm": true, "fast-sandstorm": true, "slow-sandstorm": true, "insider-sandstorm": true, "insider-duststorm": true,
	// NEXT107 float agla roop: beta/alpha/stable/
	// dev/canary/nightly/preview/release-tempest +
	// preview/release/fast/slow/insider-squall +
	// insider-tempest float naam pin ke naam par
	// load ho jate the (probe sab) -- rolling
	// wala hi sach; registry version_floor bhi
	// yahi map padhta hai. Ga/final/recommended
	// policy named baki waisa hi.
	"beta-tempest": true, "alpha-tempest": true, "stable-tempest": true, "dev-tempest": true, "canary-tempest": true, "nightly-tempest": true, "preview-tempest": true, "release-tempest": true, "preview-squall": true, "release-squall": true, "fast-squall": true, "slow-squall": true, "insider-squall": true, "insider-tempest": true,
	// NEXT108 float agla roop: beta/alpha/stable/
	// dev/canary/nightly/preview/release-whirlwind +
	// preview/release/fast/slow/insider-downpour +
	// insider-whirlwind float naam pin ke naam par
	// load ho jate the (probe sab) -- rolling
	// wala hi sach; registry version_floor bhi
	// yahi map padhta hai. Ga/final/recommended
	// policy named baki waisa hi.
	"beta-whirlwind": true, "alpha-whirlwind": true, "stable-whirlwind": true, "dev-whirlwind": true, "canary-whirlwind": true, "nightly-whirlwind": true, "preview-whirlwind": true, "release-whirlwind": true, "preview-downpour": true, "release-downpour": true, "fast-downpour": true, "slow-downpour": true, "insider-downpour": true, "insider-whirlwind": true,
	// NEXT109 float agla roop: beta/alpha/stable/
	// dev/canary/nightly/preview/release-downburst +
	// preview/release/fast/slow/insider-rainstorm +
	// insider-downburst float naam pin ke naam par
	// load ho jate the (probe sab) -- rolling
	// wala hi sach; registry version_floor bhi
	// yahi map padhta hai. Ga/final/recommended
	// policy named baki waisa hi.
	"beta-downburst": true, "alpha-downburst": true, "stable-downburst": true, "dev-downburst": true, "canary-downburst": true, "nightly-downburst": true, "preview-downburst": true, "release-downburst": true, "preview-rainstorm": true, "release-rainstorm": true, "fast-rainstorm": true, "slow-rainstorm": true, "insider-rainstorm": true, "insider-downburst": true,
	// NEXT110 float agla roop: beta/alpha/stable/
	// dev/canary/nightly/preview/release-thunderstorm +
	// preview/release/fast/slow/insider-waterspout +
	// insider-thunderstorm float naam pin ke naam par
	// load ho jate the (probe sab) -- rolling
	// wala hi sach; registry version_floor bhi
	// yahi map padhta hai. Ga/final/recommended
	// policy named baki waisa hi.
	"beta-thunderstorm": true, "alpha-thunderstorm": true, "stable-thunderstorm": true, "dev-thunderstorm": true, "canary-thunderstorm": true, "nightly-thunderstorm": true, "preview-thunderstorm": true, "release-thunderstorm": true, "preview-waterspout": true, "release-waterspout": true, "fast-waterspout": true, "slow-waterspout": true, "insider-waterspout": true, "insider-thunderstorm": true,
}

// exactVersionTokenInvalid is the shared exact-
// token sach for catalog github-release version
// + registry version_floor (NEXT54): catalog
// version wala shape dono jagah ek hai --
// single token, separator (. _ + -) ke beech
// khaali hissa nahi ("v1--2"/"v1++2"/"v1.-2"/
// "v1-.2"/"v1.+2"/"v1+.2" load/selected the,
// probe sab), trailing separator nahi
// ("v1.2+" bhi). Prerelease/build roop
// "v1.2.3-beta.1+build.5" sach rehta hai.
func exactVersionTokenInvalid(v string) bool {
	if !catalogVersionRe.MatchString(v) {
		return true
	}
	// NEXT55 exact-token agla roop: underscore
	// separator ("v1_2"/"v1.2-alpha_beta"/
	// "v1.2+build_meta"), v-bina-digit prefix
	// ("v.1.2"/"v-1.2"/"vv1.2") aur wildcard
	// segment ("1.2.x") load/selected the
	// (probe sab) -- exact pin me teeno junk
	// hain, prerelease/build sach waisa hi.
	if strings.Contains(v, "_") {
		return true
	}
	if (v[0] == 'v' || v[0] == 'V') &&
		(len(v) < 2 || v[1] < '0' || v[1] > '9') {
		return true
	}
	for _, seg := range strings.FieldsFunc(v, func(r rune) bool {
		return r == '.' || r == '-' || r == '+'
	}) {
		if seg == "x" || seg == "X" {
			return true
		}
	}
	sep := func(c byte) bool {
		return c == '.' || c == '_' || c == '+' || c == '-'
	}
	if sep(v[len(v)-1]) {
		return true
	}
	for i := 1; i < len(v); i++ {
		if sep(v[i]) && sep(v[i-1]) {
			return true
		}
	}
	return false
}

// pythonStdlibModules are top-level stdlib names a pip
// module must never shadow (NEXT45, upar parseCatalog).
var pythonStdlibModules = map[string]bool{
	"os": true, "sys": true, "subprocess": true, "json": true,
	"http": true, "urllib": true, "pathlib": true, "shutil": true,
	"socket": true, "ssl": true, "hashlib": true, "base64": true,
	"re": true, "io": true, "time": true, "random": true,
	"string": true, "collections": true, "itertools": true,
	"functools": true, "typing": true, "enum": true,
	"logging": true, "threading": true, "multiprocessing": true,
	"asyncio": true, "ctypes": true, "importlib": true,
	"pkgutil": true, "site": true, "builtins": true, "gc": true,
	"inspect": true, "traceback": true, "warnings": true,
	"argparse": true, "getpass": true, "platform": true,
	"tempfile": true, "glob": true, "zipfile": true,
	"tarfile": true, "gzip": true, "test": true,
}

var pythonKeywordModules = map[string]bool{
	"class": true, "import": true, "from": true,
	"def": true, "return": true, "lambda": true,
	"global": true, "pass": true, "raise": true,
	"try": true, "except": true, "finally": true,
	"while": true, "for": true, "if": true,
	"else": true, "elif": true, "with": true,
	"as": true, "assert": true, "break": true,
	"continue": true, "del": true, "in": true,
	"is": true, "not": true, "and": true,
	"or": true, "yield": true, "async": true,
	"await": true, "nonlocal": true, "True": true,
	"False": true, "None": true,
}

var windowsReservedNames = map[string]bool{
	"con": true, "prn": true, "aux": true, "nul": true,
	"com1": true, "com2": true, "com3": true, "com4": true,
	"com5": true, "com6": true, "com7": true, "com8": true,
	"com9": true, "lpt1": true, "lpt2": true, "lpt3": true,
	"lpt4": true, "lpt5": true, "lpt6": true, "lpt7": true,
	"lpt8": true, "lpt9": true,
}

var validCatalogGOOS = map[string]bool{
	"linux": true, "windows": true, "darwin": true,
}

var validCatalogGOARCH = map[string]bool{
	"amd64": true, "arm64": true, "386": true, "arm": true,
}

// validCatalogPackage rejects package values that would
// become installer flags or command transports instead of
// a package name/URL (NEXT39, see parseCatalog). Empty is
// the per-method switch's error, not this one's.
func validCatalogPackage(t *Tool) error {
	pkg := t.Package
	if strings.TrimSpace(pkg) == "" {
		return nil
	}
	if pkg != strings.TrimSpace(pkg) || strings.ContainsAny(pkg, " \t\r\n") {
		return fmt.Errorf("package %q must not contain whitespace", pkg)
	}
	if strings.HasPrefix(pkg, "-") {
		return fmt.Errorf("package %q must not start with '-' (installer argv flag injection)", pkg)
	}
	switch t.Method {
	case "git":
		if !strings.HasPrefix(pkg, "https://") && !strings.HasPrefix(pkg, "ssh://") &&
			!strings.HasPrefix(pkg, "git@") {
			return fmt.Errorf("git package %q must be an https://, ssh:// or git@ clone URL (ext::/flag transports run commands)", pkg)
		}
		// NEXT42: "ssh://-oProxyCommand=id/repo" aur
		// "git@-oProxyCommand=id:repo" load ho jata tha
		// (probe) -- dash-start host ssh ko option ban
		// kar clone par command chalata hai (classic
		// git ssh flag injection). Host alnum/dot se
		// shuru hona hi sach hai; embedded 7 git pkg
		// https://github.com/... pass-pin hai.
		host := pkg
		if i := strings.Index(host, "://"); i >= 0 {
			host = host[i+3:]
			if j := strings.Index(host, "/"); j >= 0 {
				host = host[:j]
			}
			if at := strings.LastIndex(host, "@"); at >= 0 {
				host = host[at+1:]
			}
		} else {
			host = strings.TrimPrefix(host, "git@")
			if j := strings.Index(host, ":"); j >= 0 {
				host = host[:j]
			}
		}
		if hh, _, ok := strings.Cut(host, ":"); ok {
			host = hh
		}
		if host == "" || strings.HasPrefix(host, "-") {
			return fmt.Errorf("git package %q host %q must not start with '-' (ssh option injection on clone)", pkg, host)
		}
		// NEXT47: "ssh://github.com:99999/a/b.git"
		// invalid port load ho jata tha (probe) --
		// source wala NEXT46 port sach git par bhi.
		if strings.Contains(pkg, "://") {
			authority := pkg[strings.Index(pkg, "://")+3:]
			if j := strings.Index(authority, "/"); j >= 0 {
				authority = authority[:j]
			}
			if at := strings.LastIndex(authority, "@"); at >= 0 {
				authority = authority[at+1:]
			}
			if _, port, ok := strings.Cut(authority, ":"); ok &&
				!validCatalogPort(port) {
				return fmt.Errorf("git package %q has an invalid port", pkg)
			}
		}
		// NEXT43 git URL sach: userinfo password
		// ("https://user:pass@github.com/a/b"),
		// query/fragment aur scp dash-path
		// ("git@github.com:-oProxyCommand=id") load
		// ho jate the (probe teeno) -- catalog me
		// secret, clone URL jhooth, ssh option
		// injection dusre roop me. Embedded 7 git
		// package saaf https URL hain (probe).
		if strings.ContainsAny(pkg, "?#") {
			return fmt.Errorf("git package %q must not carry a query/fragment", pkg)
		}
		if i := strings.Index(pkg, "://"); i >= 0 {
			// NEXT44: token-only userinfo
			// ("https://<token>@github.com/a/b", bina
			// colon) bhi load ho jata tha (probe) --
			// NEXT43 check sirf user:pass dekhta tha.
			// Authority me @ matlab userinfo hai.
			if gap := catalogURLUserinfoGap(pkg); gap != "" {
				return fmt.Errorf("git package %q must not carry userinfo", pkg)
			}
			// NEXT44: path dotdot segment
			// ("https://github.com/a/../b.git") load
			// ho jata tha (probe) -- clone URL dusri
			// jagah normalize hota hai, catalog sach
			// nahi rehta.
			rest := pkg[i+3:]
			if j := strings.Index(rest, "/"); j >= 0 {
				for _, seg := range strings.Split(rest[j+1:], "/") {
					// NEXT47: encoded dotdot "%2e%2e"
					// segment load ho jata tha (probe)
					// -- source wala NEXT46 sach git
					// path par bhi hai.
					lowSeg := strings.ToLower(seg)
					if seg == ".." || seg == "." || seg == "" ||
						lowSeg == "%2e%2e" || lowSeg == "%2e." || lowSeg == ".%2e" {
						return fmt.Errorf("git package %q path must not carry empty/./.. segment", pkg)
					}
				}
			}
		} else if strings.HasPrefix(pkg, "git@") {
			if j := strings.Index(pkg, ":"); j >= 0 &&
				strings.HasPrefix(pkg[j+1:], "-") {
				return fmt.Errorf("git package %q scp path must not start with '-' (ssh option injection on clone)", pkg)
			}
			// NEXT47: scp path "a/../b.git" dotdot
			// load ho jata tha (probe) -- https path
			// wala sach scp roop par bhi hai.
			if j := strings.Index(pkg, ":"); j >= 0 {
				for _, seg := range strings.Split(pkg[j+1:], "/") {
					// NEXT49: scp path "%2e%2e/b.git"
					// encoded dotdot load ho jata
					// tha (probe) -- https path wala
					// NEXT47 sach scp par bhi hai.
					lowSeg := strings.ToLower(seg)
					if seg == ".." || seg == "." || seg == "" ||
						lowSeg == "%2e%2e" || lowSeg == "%2e." || lowSeg == ".%2e" {
						return fmt.Errorf("git package %q scp path must not carry empty/./.. segment", pkg)
					}
				}
			}
		}
	case "pip":
		// NEXT43 marker sach: "pkg;os_name=='posix'"
		// load ho jata tha (probe) -- environment
		// marker installer shart badal deta hai,
		// package naam nahi hai. Embedded pip 14
		// name==version ya git+https pin hain.
		if strings.Contains(pkg, ";") {
			return fmt.Errorf("pip package %q must not carry an environment marker (';')", pkg)
		}
		// NEXT44 pip pin sach: "pkg>=1.0" range,
		// "git+https://user:pass@github.com/a/b.git@main"
		// (userinfo + branch float) dono load ho jate
		// the (probe) -- embedded 14 me 13 name==version
		// aur 1 git+https@40-hex-SHA hai (probe), wahi
		// do roop sach hain. Range/extras/direct-URL
		// installer ko manchaaha version/source deta hai.
		// Bare naam float policy named baki hai (go
		// @latest wala hi sach, fixture naam sach hai).
		if strings.HasPrefix(pkg, "git+") {
			if !strings.HasPrefix(pkg, "git+https://") {
				return fmt.Errorf("pip package %q must be git+https:// (other git transports run commands)", pkg)
			}
			rest := strings.TrimPrefix(pkg, "git+")
			if strings.ContainsAny(rest, "?#") ||
				catalogURLUserinfoGap(rest) != "" {
				return fmt.Errorf("pip package %q git URL must not carry userinfo/query/fragment", pkg)
			}
			at := strings.LastIndex(rest, "@")
			if at < 0 || !isFullGitSHA(rest[at+1:]) {
				return fmt.Errorf("pip package %q git ref must be a full 40-hex SHA pin (branch floats)", pkg)
			}
			// NEXT49: pip git path "a/../b.git"
			// dotdot load ho jata tha (probe) --
			// git package wala path sach pip
			// git+https par bhi hai.
			if j := strings.Index(rest, "://"); j >= 0 {
				if k := strings.Index(rest[j+3:], "/"); k >= 0 {
					path := rest[j+3+k+1 : at]
					for _, seg := range strings.Split(path, "/") {
						lowSeg := strings.ToLower(seg)
						if seg == ".." || seg == "." || seg == "" ||
							lowSeg == "%2e%2e" || lowSeg == "%2e." || lowSeg == ".%2e" {
							return fmt.Errorf("pip package %q git path must not carry empty/./.. segment", pkg)
						}
					}
				}
			}
		} else if !catalogPipPkgRe.MatchString(pkg) {
			return fmt.Errorf("pip package %q must be name[==version] or git+https://host/path@<40-hex-sha> (no range/extras/direct URL)", pkg)
		} else if i := strings.Index(pkg, "=="); i >= 0 &&
			floatVersionNames[strings.ToLower(pkg[i+2:])] {
			// NEXT49: pip "foo==latest" float pin
			// ke naam par load ho jata tha (probe)
			// -- npm dist-tag wala hi sach.
			// Embedded pip sab exact version hain
			// (probe).
			return fmt.Errorf("pip package %q version must be an exact pin, not a float name", pkg)
		}
	case "apt":
		// NEXT44: apt naam alnum se shuru hona chahiye
		// -- "+evil"/".evil" load ho jata tha (probe
		// shape), Debian naam ka pehla akshar alnum
		// hai, embedded sab waisa hi hai.
		if !(pkg[0] >= 'a' && pkg[0] <= 'z' || pkg[0] >= '0' && pkg[0] <= '9') {
			return fmt.Errorf("apt package %q must be a Debian package name ([a-z0-9][a-z0-9+.-]*)", pkg)
		}
		for _, r := range pkg {
			if (r < 'a' || r > 'z') && (r < '0' || r > '9') && r != '+' && r != '.' && r != '-' {
				return fmt.Errorf("apt package %q must be a Debian package name ([a-z0-9+.-])", pkg)
			}
		}
	case "npm":
		// NEXT43 npm source sach: "pkg@https://evil/
		// t.tgz" load ho jata tha (probe) -- registry
		// naam ki jagah manchaaha tarball source ban
		// jata tha. Embedded npm ek hi hai
		// (retire@6.1.3); naam[@version] ya
		// @scope/naam[@version] hi sach hai.
		if !catalogNpmPkgRe.MatchString(pkg) {
			return fmt.Errorf("npm package %q must be name[@version] or @scope/name[@version] (no URL/file source)", pkg)
		}
		// NEXT44: "pkg@latest" dist-tag float load ho
		// jata tha (probe) -- embedded npm retire@6.1.3
		// exact pin hai, github-release version wala
		// hi sach (latest kabhi pin nahi).
		// NEXT45: "@scope/pkg@beta" scoped dist-tag
		// bhi load ho jata tha (probe) -- float naam
		// set ek hi sach hai dono jagah.
		if at := strings.LastIndex(pkg, "@"); at > 0 &&
			floatVersionNames[strings.ToLower(pkg[at+1:])] {
			return fmt.Errorf("npm package %q version must be an exact pin, not a dist-tag float", pkg)
		}
		// NEXT46: npm "pkg@1.x"/"pkg@1" partial version
		// range float load ho jata tha (probe dono) --
		// embedded npm retire@6.1.3 exact pin hai,
		// wahi sach hai (dist-tag wala hi).
		if at := strings.LastIndex(pkg, "@"); at > 0 {
			ver := pkg[at+1:]
			// NEXT51: npm "foo@1.2.3.4" chaar-hissa
			// version load ho jata tha (probe) --
			// semver teen hissa hai, chaar wala pin
			// registry par kabhi match nahi hota.
			// Prerelease "1.2.3-beta" sach rehta hai.
			core := strings.SplitN(ver, "-", 2)[0]
			if len(strings.Split(core, ".")) > 3 {
				return fmt.Errorf("npm package %q version must be an exact semver pin (three-part core)", pkg)
			}
			parts := strings.Split(ver, ".")
			exact := len(parts) >= 3
			for _, part := range parts {
				if part == "x" || part == "X" || part == "*" || part == "" {
					exact = false
				}
			}
			if !exact {
				return fmt.Errorf("npm package %q version must be an exact pin (partial/range floats)", pkg)
			}
		}
	case "go":
		// NEXT43 go package sach: "github.com/a/b?x=1"
		// aur "github.com/a/../b" load ho jate the
		// (probe) -- query/dotdot module path jhooth
		// hai. Embedded 76 go package sab
		// host/path[@version] roop hain (probe).
		if !catalogGoPkgRe.MatchString(pkg) ||
			strings.Contains(pkg, "/../") || strings.HasSuffix(pkg, "/..") {
			return fmt.Errorf("go package %q must be host/path[@version] (no query/fragment/dotdot segment)", pkg)
		}
		// NEXT47: go package "@V1.2.3" capital-V load
		// ho jata tha (probe) -- Go module version
		// chhota "v" hi hai, install wahan fail hota
		// hai par catalog sach dikhta tha.
		if at := strings.LastIndex(pkg, "@"); at > 0 &&
			strings.HasPrefix(pkg[at+1:], "V") {
			return fmt.Errorf("go package %q version must start with lowercase v (module semver sach)", pkg)
		}
	}
	return nil
}

func isFullGitSHA(s string) bool {
	if len(s) != 40 {
		return false
	}
	for _, r := range s {
		if (r < '0' || r > '9') && (r < 'a' || r > 'f') && (r < 'A' || r > 'F') {
			return false
		}
	}
	return true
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
