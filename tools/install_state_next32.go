package tools

// Per-tool install state + registration reconcile (NEXT32).
//
// Lane B core-six Yes: 3/6 binaries landed, installed.json
// registered only ffuf, httpx/interactsh-client were present
// but unregistered, katana sat as an unnamed .part, and
// subfinder/nuclei never arrived with no named blocker.
// Root causes: the already-installed path returned without
// registering, status never reconciled present-but-
// unregistered verified binaries, and no persisted per-tool
// outcome existed for the TUI/report to read after the fact.
// Fixes here: atomic per-tool state persisted on every
// outcome (install-state.json beside installed.json), partial
// .part detection named with its resume path, a distinct
// summary naming every tool state, and reconcile of verified
// present binaries into the manifest.

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// InstallStateEntry is one tool's last install outcome.
type InstallStateEntry struct {
	Name      string `json:"name"`
	State     string `json:"state"` // installed|failed|partial|manual|unknown
	Detail    string `json:"detail,omitempty"`
	PartPath  string `json:"part_path,omitempty"`
	UpdatedAt string `json:"updated_at"`
}

type installStateFile struct {
	Version int                 `json:"version"`
	Updated string              `json:"updated"`
	Tools   []InstallStateEntry `json:"tools"`
}

// InstallStatePath is the persisted per-tool outcome file.
func InstallStatePath() string {
	if p := os.Getenv("SHIKARI_INSTALL_STATE"); p != "" {
		return p
	}
	return filepath.Join(BundledDir(), "install-state.json")
}

// RecordInstallState upserts one tool outcome atomically
// (temp + rename), so a crash/quota death mid-plan still
// leaves every completed tool's state readable.
func RecordInstallState(name, state, detail, partPath string) error {
	path := InstallStatePath()
	var f installStateFile
	if data, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(data, &f)
	}
	f.Version = 1
	f.Updated = time.Now().UTC().Format(time.RFC3339)
	entry := InstallStateEntry{Name: name, State: state, Detail: RedactProxySecrets(detail), PartPath: partPath, UpdatedAt: f.Updated}
	found := false
	for i := range f.Tools {
		if f.Tools[i].Name == name {
			f.Tools[i] = entry
			found = true
			break
		}
	}
	if !found {
		f.Tools = append(f.Tools, entry)
	}
	sort.Slice(f.Tools, func(i, j int) bool { return f.Tools[i].Name < f.Tools[j].Name })
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(f, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(filepath.Dir(path), ".install-state-*.json")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	if _, err := tmp.Write(append(data, '\n')); err != nil {
		tmp.Close()
		os.Remove(tmpName)
		return err
	}
	if err := tmp.Close(); err != nil {
		os.Remove(tmpName)
		return err
	}
	return os.Rename(tmpName, path)
}

// RecordInstallStarted persists a partial entry BEFORE the
// first download byte (NEXT33 Lane4 human interrupt): a human
// Ctrl-C / SIGTERM mid-download used to leave an unnamed .part
// and no install-state entry at all, so `tools status` printed
// no partial/resume line. The started entry survives the kill;
// a finished install overwrites it (installed/failed/partial
// with the real reason).
func RecordInstallStarted(name string) error {
	part, _ := PartialPartFor(name)
	return RecordInstallState(name, "partial",
		"install started but did not finish (interrupted or still running); re-run to resume", part)
}

// RecordInstallFailed persists the failure outcome for a direct
// install: partial when a resumable .part is on disk, failed
// otherwise. Detail is proxy-secret-redacted by RecordInstallState.
func RecordInstallFailed(name string, err error) error {
	if part, _ := PartialPartFor(name); part != "" {
		return RecordInstallState(name, "partial", err.Error(), part)
	}
	return RecordInstallState(name, "failed", err.Error(), "")
}

// LoadInstallState reads the persisted outcomes (nil when
// none). NEXT35 reconcile-on-read: a partial entry written
// BEFORE the download (NEXT33 started entry, human Ctrl-C)
// carries an empty/stale part_path — the .part only appears
// during the download the interrupt killed. Re-derive it
// from disk here so `tools status` names the real resume
// file + size instead of an unnamed partial. The file on
// disk is not rewritten; a finished install overwrites the
// entry with its real outcome.
func LoadInstallState() []InstallStateEntry {
	data, err := os.ReadFile(InstallStatePath())
	if err != nil {
		return nil
	}
	var f installStateFile
	if json.Unmarshal(data, &f) != nil {
		return nil
	}
	for i := range f.Tools {
		e := &f.Tools[i]
		if e.State != "partial" {
			continue
		}
		if part, size := PartialPartFor(e.Name); part != "" {
			e.PartPath = part
			if !strings.Contains(e.Detail, part) {
				e.Detail += fmt.Sprintf(" (%s downloaded, kept at %s; re-run to resume)", HumanBytes(size), part)
			}
		}
	}
	return f.Tools
}

// PartialPartFor finds a resumable .part download for a tool:
// <bundled>/.downloads/<asset>.part whose asset name starts
// with the tool name (katana_1.9.0_linux_amd64.zip.part).
// Returns path + size, or "" when none.
func PartialPartFor(name string) (string, int64) {
	dir := filepath.Join(BundledDir(), ".downloads")
	entries, err := os.ReadDir(dir)
	if err != nil {
		return "", 0
	}
	lower := strings.ToLower(name)
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".part") {
			continue
		}
		base := strings.ToLower(strings.TrimSuffix(e.Name(), ".part"))
		if base == lower || strings.HasPrefix(base, lower+"_") || strings.HasPrefix(base, lower+"-") || strings.HasPrefix(base, lower+".") {
			if st, err := e.Info(); err == nil {
				return filepath.Join(dir, e.Name()), st.Size()
			}
			return filepath.Join(dir, e.Name()), 0
		}
	}
	return "", 0
}

// InstallSummaryLines renders the distinct per-tool outcome
// summary: every consented tool named exactly once with its
// state, partials with their resume path. Counts are distinct
// tools, never attempts.
func InstallSummaryLines(res MissingInstallResult) []string {
	var lines []string
	installed := append([]string(nil), res.Installed...)
	sort.Strings(installed)
	for _, n := range installed {
		lines = append(lines, fmt.Sprintf("installed %s", n))
	}
	failed := make([]string, 0, len(res.Failed))
	for n := range res.Failed {
		failed = append(failed, n)
	}
	sort.Strings(failed)
	for _, n := range failed {
		if part, size := res.Partial[n], res.PartialSize[n]; part != "" {
			lines = append(lines, fmt.Sprintf("partial %s: %s (%s downloaded, kept at %s; re-run `shikari tools install %s --yes` to resume)", n, RedactProxySecrets(res.Failed[n]), HumanBytes(size), part, n))
		} else {
			lines = append(lines, fmt.Sprintf("failed %s: %s", n, RedactProxySecrets(res.Failed[n])))
		}
	}
	for _, bucket := range []struct {
		label string
		m     map[string]string
	}{{"manual", res.Manual}, {"unknown", res.Unknown}} {
		names := make([]string, 0, len(bucket.m))
		for n := range bucket.m {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			lines = append(lines, fmt.Sprintf("%s %s: %s", bucket.label, n, bucket.m[n]))
		}
	}
	return lines
}

// PlanPreflightLine is the pre-download disk verdict for a set
// of tool names: estimate vs free, named before anything
// downloads. Quota can still bite below statfs free (the
// consent flow's writable probe covers that); this line never
// claims more than statfs proves.
func PlanPreflightLine(names []string) string {
	cat, err := DefaultCatalog()
	if err != nil {
		return "install preflight: catalog unavailable (" + err.Error() + ")"
	}
	var est int64
	seen := map[string]bool{}
	for _, n := range names {
		if seen[n] {
			continue
		}
		seen[n] = true
		if e := cat.Lookup(n); e != nil {
			est += EstimateInstallBytes(e.Name, e.Method)
		}
	}
	free, ferr := diskFreeBytes(existingAncestorDir(BundledDir()))
	if ferr != nil {
		return fmt.Sprintf("install preflight: %d distinct tool(s), ~%s estimated; free space could not be measured (%v) - per-tool disk guard still applies", len(seen), HumanBytes(est), ferr)
	}
	need := RequiredFreeBytes(est)
	if free < need {
		return fmt.Sprintf("install preflight: WARNING space short - %d distinct tool(s) need ~%s estimate + safety margin (%s) but only %s free in %s; installs will refuse/fail per tool by name until space is freed or SHIKARI_TOOLS_BUNDLED_DIR points at a roomier disk", len(seen), HumanBytes(est), HumanBytes(int64(need)), HumanBytes(int64(free)), BundledDir())
	}
	return fmt.Sprintf("install preflight: %d distinct tool(s), ~%s estimated, %s free in %s (estimate + margin fits; a disk quota below free space can still refuse per tool, named)", len(seen), HumanBytes(est), HumanBytes(int64(free)), BundledDir())
}

// reconcileVerified registers present+verified tools that are
// missing from the manifest (present-but-unregistered
// self-heal). verified maps catalog name -> probe result.
// Returns the distinct names newly registered.
func reconcileVerified(cat *Catalog, verified map[string]VerifyResult) ([]string, error) {
	m, ok, err := LoadManifest()
	if err != nil {
		return nil, err
	}
	if !ok {
		m = &Manifest{Version: ManifestVersion}
	}
	var added []string
	for i := range cat.Tools {
		t := &cat.Tools[i]
		if !t.SupportsCurrentOS() || m.ByName(t.Name) != nil {
			continue
		}
		res, probed := verified[t.Name]
		if !probed || !res.OK {
			continue
		}
		p, src, resolved := Resolve(t.Binary)
		if !resolved {
			continue
		}
		m.upsert(ManifestEntry{
			Name: t.Name, Method: t.Method, Binary: t.Binary, Package: t.Package,
			Path: p, Persistent: isPersistentPath(p), InstalledAt: time.Now().UTC(),
			Note: "reconciled: binary present and verified but was unregistered in installed.json (via " + src + ")",
		})
		added = append(added, t.Name)
	}
	if len(added) == 0 {
		return nil, nil
	}
	sort.Strings(added)
	if err := SaveManifest(m); err != nil {
		return nil, err
	}
	return added, nil
}
