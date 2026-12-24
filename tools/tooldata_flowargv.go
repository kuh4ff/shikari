package tools

// Lane FLOW-ARGV (24-25 Dec 2026): the five argv bugs the lab
// flow run exposed were not all template typos. Two were
// capability/dependency gaps a plain --help probe cannot see:
//
//   - gitleaks: argv uses the pinned v8.30.1 verbs git/dir/stdin,
//     but a working OLD system binary (Ubuntu 8.16.0, verbs
//     detect/protect only) verified OK and was counted installed,
//     so the pinned release was never installed and every flow
//     died "unknown command dir". Verify now capability-probes
//     the verbs; a verb-less binary is not ready and Install
//     falls through to the pinned github-release install.
//   - webanalyze: the binary runs but FTLs without its
//     technologies.json definitions, which no install route
//     provisioned and no runner passed via -apps. Install now
//     provisions the file beside the binary (the binary's own
//     -update), Verify names the missing dep, and runners pass
//     -apps <WebanalyzeAppsFile()>.

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"shikari/core/procguard"
)

// WebanalyzeAppsFile resolves the webanalyze technologies.json
// definitions file: beside the resolved webanalyze binary first
// (where install provisions it), then the bundled dir, cwd, and
// home (manual `webanalyze -update` spots). "" = dep missing;
// callers must BLOCKED-name it, never run and claim 0 tech.
func WebanalyzeAppsFile() string {
	var candidates []string
	if p, _, ok := Resolve("webanalyze"); ok {
		candidates = append(candidates, filepath.Join(filepath.Dir(p), "technologies.json"))
	}
	candidates = append(candidates, filepath.Join(BundledDir(), "technologies.json"), "technologies.json")
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		candidates = append(candidates, filepath.Join(home, "technologies.json"))
	}
	seen := map[string]bool{}
	for _, c := range candidates {
		if seen[c] {
			continue
		}
		seen[c] = true
		if st, err := os.Stat(c); err == nil && !st.IsDir() && st.Size() > 0 {
			return c
		}
	}
	return ""
}

// gitleaksVerbsOK reports whether gitleaks --help lists the
// pinned >=8.19 verbs git/dir/stdin as commands. The old
// detect/protect-only help (<=8.18, e.g. Ubuntu 8.16.0) fails:
// every seeded gitleaks argv would die "unknown command".
func gitleaksVerbsOK(help string) bool {
	found := map[string]bool{}
	for _, line := range strings.Split(help, "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) == 0 {
			continue
		}
		switch fields[0] {
		case "git", "dir", "stdin":
			found[fields[0]] = true
		}
	}
	return found["git"] && found["dir"] && found["stdin"]
}

// runHelpText runs binary --help and returns its full output
// (bounded by the verify timeout). Capability probes need the
// whole screen, not firstLine.
func runHelpText(path string) string {
	ctx, cancel := context.WithTimeout(context.Background(), verifyTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, "--help")
	cmd.WaitDelay = probeWaitDelay
	out, _ := procguard.CombinedOutput(cmd)
	return string(out)
}

// capabilityError returns a named not-ready reason when a binary
// that passed the generic --version/--help probe still cannot
// run its seeded argv (wrong verb set, missing data dep).
// "" = capable.
func capabilityError(name, path string) string {
	switch strings.ToLower(name) {
	case "gitleaks":
		if !gitleaksVerbsOK(runHelpText(path)) {
			return fmt.Sprintf("binary at %s is an old gitleaks without the git/dir/stdin verbs (pinned v8.30.1 argv cannot run on it) — reinstall the pinned release with: shikari tools install gitleaks", path)
		}
	case "webanalyze":
		if WebanalyzeAppsFile() == "" {
			return fmt.Sprintf("binary at %s runs but its technologies.json definitions are missing (BLOCKED:dep-missing, never 0 tech) — reinstall to provision them beside the binary: shikari tools install webanalyze", path)
		}
	}
	return ""
}

// provisionToolData provisions the data file a tool needs beside
// its binary after a successful install, whichever route
// installed it (prebuilt, go-install, github-release). A tool
// without a data dep is a no-op. Failure is an install failure:
// a binary that cannot run its argv is not installed.
func provisionToolData(ctx context.Context, entry *Tool, destBinary string) error {
	if err := provisionTakeoverData(ctx, entry); err != nil {
		return err
	}
	if entry.Name != "webanalyze" {
		return nil
	}
	dir := BundledDir()
	if destBinary != "" {
		dir = filepath.Dir(destBinary)
	}
	dest := filepath.Join(dir, "technologies.json")
	if validTechnologiesFile(dest) {
		return nil
	}
	bin := destBinary
	if bin == "" {
		bin = filepath.Join(dir, entry.Binary)
	}
	// The binary's own -update fetches the current definitions
	// into its cwd; run it in the bundled dir so the file lands
	// beside the binary, where WebanalyzeAppsFile looks first.
	uctx, cancel := context.WithTimeout(ctx, 3*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(uctx, bin, "-update")
	cmd.Dir = dir
	cmd.WaitDelay = probeWaitDelay
	out, err := procguard.CombinedOutput(cmd)
	if err != nil {
		return fmt.Errorf("install %s: binary installed but technologies.json provisioning (webanalyze -update) failed: %w (%s) — rerun `shikari tools install webanalyze` to repair", entry.Name, err, tailString(string(out), 512))
	}
	if !validTechnologiesFile(dest) {
		return fmt.Errorf("install %s: webanalyze -update ran but %s is missing or not a valid technologies definitions file — rerun `shikari tools install webanalyze` to repair", entry.Name, dest)
	}
	return nil
}

// validTechnologiesFile: a non-empty JSON object with a
// non-empty "technologies" map (the shape webanalyze -update
// writes and -apps reads).
func validTechnologiesFile(path string) bool {
	data, err := os.ReadFile(path)
	if err != nil || len(data) == 0 {
		return false
	}
	var doc struct {
		Technologies map[string]json.RawMessage `json:"technologies"`
	}
	return json.Unmarshal(data, &doc) == nil && len(doc.Technologies) > 0
}
