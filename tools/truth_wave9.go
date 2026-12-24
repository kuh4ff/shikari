package tools

// Wave9 Phase 4: resolve/manifest truth audit (design G2.5).
// The audit found installed.json polluted with foreign-machine
// paths (248 entries incl. VM Linux paths on the Windows laptop)
// and an installed census that changed with cwd. Resolution order
// contains no cwd (resolve.go); this audit flags manifest entries
// whose recorded path cannot belong to this machine, so repair/
// status never trusts them as installed. Read-only: flagging
// never deletes or rewrites the manifest.

import (
	"runtime"
	"sort"
	"strings"
)

// ManifestTruth is the audit result.
type ManifestTruth struct {
	Total          int
	ForeignPaths   []string // tool names with foreign-machine paths
	UnknownTools   []string // manifest names not in catalog
	CwdIndependent bool
}

// AuditManifestTruth checks manifest entries against this
// machine: on Windows a Unix absolute path (/home/...) is
// foreign; on Linux a Windows drive path (D:\...) is foreign.
// Unknown catalog names are flagged separately.
func AuditManifestTruth(m *Manifest) ManifestTruth {
	truth := ManifestTruth{CwdIndependent: true}
	// Resolution order must contain no relative/cwd entry.
	for _, d := range ResolutionOrder() {
		if d == "$PATH" {
			continue // sentinel for PATH lookup, not a cwd entry
		}
		if d == "." || d == "" || (!strings.HasPrefix(d, "/") && !strings.Contains(d, ":\\") && !strings.Contains(d, ":/")) {
			// relative dir would make census cwd-dependent
			if !strings.HasPrefix(d, "~") {
				truth.CwdIndependent = false
			}
		}
	}
	if m == nil {
		return truth
	}
	cat, _ := parseCatalog(embeddedCatalog)
	known := map[string]bool{}
	if cat != nil {
		for _, t := range cat.Tools {
			known[strings.ToLower(t.Name)] = true
		}
	}
	truth.Total = len(m.Tools)
	for _, e := range m.Tools {
		if len(known) > 0 && !known[strings.ToLower(e.Name)] {
			truth.UnknownTools = append(truth.UnknownTools, e.Name)
		}
		p := strings.TrimSpace(e.Path)
		if p == "" {
			continue
		}
		foreign := false
		if runtime.GOOS == "windows" && strings.HasPrefix(p, "/") {
			foreign = true
		}
		if runtime.GOOS != "windows" && len(p) >= 3 && p[1] == ':' && (p[2] == '\\' || p[2] == '/') {
			foreign = true
		}
		// Relative recorded paths resolve against cwd: census
		// would change with cwd, so flag them foreign/untrusted.
		if !strings.HasPrefix(p, "/") && !strings.HasPrefix(p, "\\\\") &&
			!(len(p) >= 3 && p[1] == ':' && (p[2] == '\\' || p[2] == '/')) {
			foreign = true
		}
		if foreign {
			truth.ForeignPaths = append(truth.ForeignPaths, e.Name)
		}
	}
	sort.Strings(truth.ForeignPaths)
	sort.Strings(truth.UnknownTools)
	return truth
}
