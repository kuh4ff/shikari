// proxy-stats.json writer (Resilience Phase C C1, DESIGN.md §1.6):
// the hunt-end audit file (and the every-50-rotations write) in
// the run dir. Content is the Pool Snapshot plus the rotation log
// (last 200 rotations, bounded). Best-effort: the caller ignores
// the error — a stats write failure never fails a hunt that
// already ran. Runtime state is NEVER written into
// config/proxies.yaml (that file is user-edited config).
package proxy

import (
	"encoding/json"
	"os"
	"path/filepath"
)

// ProxyStatsFileName is the audit file name in the run dir.
const ProxyStatsFileName = "proxy-stats.json"

// StatsFile is the proxy-stats.json document: the snapshot plus
// the bounded rotation log.
type StatsFile struct {
	Snapshot    ProxySnapshot    `json:"snapshot"`
	RotationLog []RotationRecord `json:"rotation_log"`
}

// WriteStatsFile writes the current Snapshot + rotation log to
// <dir>/proxy-stats.json (0600-style 0644, like the other run
// artifacts). Safe on a nil pool (writes a zero snapshot).
func (p *Pool) WriteStatsFile(dir string) error {
	doc := StatsFile{
		Snapshot:    p.Snapshot(),
		RotationLog: p.RotationLog(),
	}
	if doc.RotationLog == nil {
		doc.RotationLog = []RotationRecord{}
	}
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, ProxyStatsFileName), data, 0o644)
}
