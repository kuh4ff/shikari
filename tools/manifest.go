// Installed-tools manifest (plan/71): tools/installed.json is
// the persistent record of what SHIKARI installed, where, from
// which source, and with which .debs. It lives inside the repo
// (home dir) so it survives VM replacement, and it is what the
// auto-repair reads: a manifest entry whose binary is gone gets
// reinstalled from its recorded source, bounded and logged.
// The manifest is the source of truth for repair — never the
// other way round: a tool present on disk but missing from the
// manifest is recorded by repair (ScanDisk), never silently
// trusted as "installed" without a source.
package tools

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// ManifestEnv overrides the manifest path (tests).
const ManifestEnv = "SHIKARI_TOOLS_MANIFEST"

// ManifestVersion is the only manifest schema version accepted.
const ManifestVersion = 1

// DebInfo is one cached .deb backing a persistent apt install.
type DebInfo struct {
	Name    string `json:"name"`    // debian package name
	Version string `json:"version"` // debian version string
	SHA256  string `json:"sha256"`  // hex SHA-256 of the cached file
	Size    int64  `json:"size"`    // bytes
	File    string `json:"file"`    // cache filename (<name>_<version>_<arch>.deb)
}

// ManifestEntry is one installed tool.
type ManifestEntry struct {
	Name        string    `json:"name"`       // catalog tool name
	Method      string    `json:"method"`     // go | github-release | apt | pip
	Binary      string    `json:"binary"`     // installed binary name
	Package     string    `json:"package"`    // install source: go import path / apt package / pip package / repo
	Version     string    `json:"version"`    // best-effort version line from Verify ("")
	Path        string    `json:"path"`       // installed path (launcher or binary)
	Persistent  bool      `json:"persistent"` // path is inside the home dir (bundled dir / .apt-root / pylibs)
	InstalledAt time.Time `json:"installed_at"`
	Note        string    `json:"note,omitempty"` // e.g. "base-image tool — no migration needed"
	Debs        []DebInfo `json:"debs,omitempty"` // apt-persistent only: cached .debs backing this install
}

// Manifest is the tools/installed.json document.
type Manifest struct {
	Version   int             `json:"version"`
	Generated string          `json:"generated"` // RFC3339
	Tools     []ManifestEntry `json:"tools"`
}

// ManifestPath returns the manifest path in effect: inside the
// bundled dir itself. For the default user data dir that is
// ~/.local/share/shikari/tools/installed.json -- the same path
// the old Dir(BundledDir())+"/tools" formula produced there, so
// existing manifests keep loading. NEXT24: with an explicit
// SHIKARI_TOOLS_BUNDLED_DIR override the old formula wrote the
// manifest OUTSIDE the override (sibling tools/ dir, polluting
// a source tree in the src/bin layout); inside is the only
// place that is right for every bundled dir.
func ManifestPath() string {
	if p := os.Getenv(ManifestEnv); p != "" {
		return p
	}
	return filepath.Join(BundledDir(), "installed.json")
}

// LoadManifest reads the manifest. It returns (nil, false, nil)
// when no manifest exists yet — the caller bootstraps one from
// ScanDisk. A corrupt manifest is a loud error, never an
// empty one: silently rebuilding would lose the install record
// repair depends on.
func LoadManifest() (*Manifest, bool, error) {
	p := ManifestPath()
	data, err := os.ReadFile(p)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, false, nil
		}
		return nil, false, fmt.Errorf("tools manifest: cannot read %s: %w", p, err)
	}
	var m Manifest
	if err := json.Unmarshal(data, &m); err != nil {
		return nil, false, fmt.Errorf("tools manifest: invalid JSON in %s: %w", p, err)
	}
	if m.Version != ManifestVersion {
		return nil, false, fmt.Errorf("tools manifest: unsupported version %d in %s (want %d)", m.Version, p, ManifestVersion)
	}
	return &m, true, nil
}

// SaveManifest writes the manifest atomically (temp file in the
// same dir + rename) so a crash mid-write never leaves a torn
// manifest behind.
func SaveManifest(m *Manifest) error {
	p := ManifestPath()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return fmt.Errorf("tools manifest: cannot create dir for %s: %w", p, err)
	}
	m.Version = ManifestVersion
	m.Generated = time.Now().UTC().Format(time.RFC3339)
	data, err := json.MarshalIndent(m, "", "  ")
	if err != nil {
		return fmt.Errorf("tools manifest: cannot encode: %w", err)
	}
	tmp, err := os.CreateTemp(filepath.Dir(p), ".installed-*.json")
	if err != nil {
		return fmt.Errorf("tools manifest: cannot create temp file: %w", err)
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(append(data, '\n')); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return fmt.Errorf("tools manifest: cannot write temp file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		return fmt.Errorf("tools manifest: cannot close temp file: %w", err)
	}
	if err := os.Chmod(tmpName, 0o644); err != nil {
		os.Remove(tmpName)
		return fmt.Errorf("tools manifest: cannot chmod temp file: %w", err)
	}
	if err := os.Rename(tmpName, p); err != nil {
		os.Remove(tmpName)
		return fmt.Errorf("tools manifest: cannot rename into place %s: %w", p, err)
	}
	return nil
}

// ByName returns the manifest entry for a tool name, or nil.
func (m *Manifest) ByName(name string) *ManifestEntry {
	for i := range m.Tools {
		if m.Tools[i].Name == name {
			return &m.Tools[i]
		}
	}
	return nil
}

// upsert adds an entry or replaces the existing one with the
// same name, preserving the original InstalledAt when the new
// entry has none.
func (m *Manifest) upsert(e ManifestEntry) {
	if old := m.ByName(e.Name); old != nil {
		if e.InstalledAt.IsZero() {
			e.InstalledAt = old.InstalledAt
		}
		*old = e
		return
	}
	if e.InstalledAt.IsZero() {
		e.InstalledAt = time.Now().UTC()
	}
	m.Tools = append(m.Tools, e)
}

// isPersistentPath reports whether a resolved path lives inside
// the home dir (bundled dir or .apt-root) rather than the system
// (/usr/bin etc.), which is what a VM replacement wipes.
//
// The path is resolved through symlinks FIRST (plan/82 §10b):
// bin/maskprocessor -> /usr/bin/mp64 and bin/statsprocessor ->
// /usr/bin/sp64 were recorded persistent:true because the LINK
// lives in the bundled dir, while the TARGET lives in /usr/bin
// and vanishes on VM replacement. Judging the link instead of
// its target faked persistence. A link whose target cannot be
// resolved (dangling, or a plain file) falls back to the given
// path, so this never fails a check that used to pass.
func isPersistentPath(path string) bool {
	if resolved, err := filepath.EvalSymlinks(path); err == nil {
		path = resolved
	}
	bundled := BundledDir()
	if path == bundled || strings.HasPrefix(path, bundled+string(os.PathSeparator)) {
		return true
	}
	root := AptRootDir()
	if path == root || strings.HasPrefix(path, root+string(os.PathSeparator)) {
		return true
	}
	// Deliberately NOT "anywhere under the user home": on Windows
	// that marked C:\\Users\\<user>\\AppData\\Python\\Scripts
	// installs persistent, and on Linux ~/workspace/bin vanishes
	// with the VM exactly like /usr/bin. Persistent means inside
	// SHIKARI's own bundled/apt-root layout only.
	return false
}

// ScanDisk builds a manifest from the current disk state: every
// catalog tool that resolves is recorded with its method, path
// and persistence flag. System-path tools (base-image tools
// like curl/git, or apt installs from before this phase) are
// recorded with Persistent=false and a note — a working system
// binary counts as installed (audit 24 Dec 2026); repair
// reinstalls into the persistent layout only if it disappears.
func ScanDisk() (*Manifest, error) {
	cat, err := DefaultCatalog()
	if err != nil {
		return nil, err
	}
	m := &Manifest{Version: ManifestVersion}
	now := time.Now().UTC()
	for i := range cat.Tools {
		t := &cat.Tools[i]
		p, src, ok := Resolve(t.Binary)
		if !ok {
			continue
		}
		// No Verify here on purpose: running every resolving
		// binary would take minutes (some --version probes
		// hang) and ScanDisk must stay a fast inventory pass.
		// Version is best-effort and recorded at install time
		// (RecordInstall) instead; empty here is honest.
		e := ManifestEntry{
			Name:        t.Name,
			Method:      t.Method,
			Binary:      t.Binary,
			Package:     t.Package,
			Path:        p,
			Persistent:  isPersistentPath(p),
			InstalledAt: now,
		}
		if !t.SupportsCurrentOS() {
			// Native copy of a linux-only catalog entry (nmap.exe
			// and friends): repair cannot apt-install it here, so
			// the note must not promise migration.
			e.Note = "native " + "binary for a linux-only catalog entry (" + src + ") — not installable by SHIKARI on this OS; reinstall the native build or use WSL if it vanishes"
		} else if !e.Persistent {
			e.Note = "system-path install (" + src + ") — counted installed while it works; repair reinstalls into the persistent layout if it disappears"
		}
		m.Tools = append(m.Tools, e)
	}
	return m, nil
}

// MergeManifest keeps the recorded entries (with their
// InstalledAt and .deb records) and folds in a fresh disk
// scan: paths are updated when a tool moved, tools present on
// disk but missing from the record are added, and recorded
// tools that no longer resolve are KEPT (repair needs them to
// know what to reinstall — dropping them would make the wipe
// invisible).
func MergeManifest(recorded, scanned *Manifest) *Manifest {
	out := &Manifest{Version: ManifestVersion}
	seen := map[string]bool{}
	for _, e := range recorded.Tools {
		seen[e.Name] = true
		ne := e
		if s := scanned.ByName(e.Name); s != nil {
			ne.Path = s.Path
			ne.Persistent = s.Persistent
			// ScanDisk never probes versions, so s.Version is
			// always ""; keep the recorded one.
			if s.Version != "" {
				ne.Version = s.Version
			}
			if s.Persistent {
				ne.Note = ""
			} else if s.Note != "" {
				ne.Note = s.Note
			}
		}
		out.Tools = append(out.Tools, ne)
	}
	for _, s := range scanned.Tools {
		if !seen[s.Name] {
			out.Tools = append(out.Tools, s)
		}
	}
	return out
}

// RemoveManifestEntries drops the named entries from the
// manifest (loading it first) and saves only when something
// was actually removed. It returns the names that were present
// and removed. A missing manifest is a no-op (nil, nil), not an
// error — there is nothing stale to remove. This is the removal
// primitive behind PruneManifest and Status: the manifest must
// stop claiming a broken binary is installed.
func RemoveManifestEntries(names []string) ([]string, error) {
	if len(names) == 0 {
		return nil, nil
	}
	m, ok, err := LoadManifest()
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, nil
	}
	want := map[string]bool{}
	for _, n := range names {
		want[n] = true
	}
	kept := m.Tools[:0]
	var removed []string
	for _, e := range m.Tools {
		if want[e.Name] {
			removed = append(removed, e.Name)
			continue
		}
		kept = append(kept, e)
	}
	if len(removed) == 0 {
		return nil, nil
	}
	m.Tools = kept
	if err := SaveManifest(m); err != nil {
		return nil, err
	}
	return removed, nil
}

// PruneManifest removes the stale manifest entries: recorded
// tools whose binary still resolves on disk but FAILS
// verification (plan/82 §10c) — present-but-broken, e.g. kxss
// (hangs / silent) and enum4linux-ng (hardcoded /usr/share path).
// It returns the removed names.
//
// Only present-but-broken entries are pruned. A recorded tool
// whose binary does NOT resolve is KEPT: repair needs it to
// know what to reinstall (see MergeManifest) — dropping it
// would make the wipe invisible. Repair likewise cannot fix a
// present-but-broken binary (it only reinstalls binaries that
// are gone), so pruning one loses no repair knowledge. A
// missing manifest is a no-op (nil, nil).
func PruneManifest() ([]string, error) {
	m, ok, err := LoadManifest()
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, nil
	}
	var stale []string
	for i := range m.Tools {
		e := &m.Tools[i]
		if _, _, ok := Resolve(e.Binary); !ok {
			continue
		}
		if good, _ := Verify(e.Binary); !good {
			stale = append(stale, e.Name)
		}
	}
	return RemoveManifestEntries(stale)
}

// RecordInstall upserts one install result into the manifest
// (loading it first, bootstrapping from disk when absent) and
// saves. It is best-effort by design — callers record the
// returned error in the result note, never fail an install
// over a manifest write.
func RecordInstall(res *InstallResult, entry *Tool) error {
	m, ok, err := LoadManifest()
	if err != nil {
		return err
	}
	if !ok {
		m = &Manifest{Version: ManifestVersion}
	}
	_, ver := Verify(entry.Binary)
	// fix1628, generalized: record the route that actually
	// installed the tool (a pinned prebuilt asset is not a
	// `go install`), with its note; repair reinstalls by name,
	// so it re-enters the same prebuilt-first route.
	method := entry.Method
	if res.Method != "" {
		method = res.Method
	}
	e := ManifestEntry{
		Name:        entry.Name,
		Method:      method,
		Binary:      entry.Binary,
		Package:     entry.Package,
		Note:        res.Note,
		Version:     ver,
		Path:        res.Path,
		Persistent:  isPersistentPath(res.Path),
		InstalledAt: time.Now().UTC(),
		Debs:        res.Debs,
	}
	if entry.Method == "apt" {
		// An apt install that lands in the persistent layout
		// (launcher in bin/ -> .apt-root) is persistent; a
		// result whose path is still a system path is not.
		e.Persistent = isPersistentPath(res.Path)
	}
	m.upsert(e)
	return SaveManifest(m)
}
