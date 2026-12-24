package tools

// Per-user Node.js tarball route for npm-method tools (retire),
// lane RETIRE 24 Dec 2026: a fresh Linux normally has no node
// and no npm, and SHIKARI never runs sudo to get them. When
// node+npm are not already on PATH, SHIKARI downloads the
// pinned official Node.js LTS tarball from nodejs.org into
// the bundled dir (per-user, no sudo, download-on-install
// only — node is never bundled in a SHIKARI installer),
// verifies its SHA-256 against the pin below (from the
// release's SHASUMS256.txt, fetched 24 Dec 2026), extracts it
// next to the npm prefix, and runs npm through that node.
// The retire launcher then prefers the bundled node when
// present and falls back to PATH node, so the tool keeps
// working if the system node later disappears (and vice
// versa). Opt out with SHIKARI_DISABLE_NODE_TARBALL=1 (the
// old named-prerequisite error then applies).

import (
	"archive/tar"
	"archive/zip"
	"compress/gzip"
	"context"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"
)

// nodeTarballVersion is the pinned Node.js LTS. Bump version
// and every SHA-256 together from the new release's
// SHASUMS256.txt; never float on "latest".
const nodeTarballVersion = "v26.15.1"

type nodeTarballPin struct {
	file   string
	sha256 string
}

// nodeTarballPins: official nodejs.org dist assets for
// nodeTarballVersion, SHA-256 from SHASUMS256.txt.
var nodeTarballPins = map[string]nodeTarballPin{
	"linux/amd64":   {"node-v26.15.1-linux-x64.tar.gz", "1866b4e5a0116e006cdffd40c32980429760613406df18fa5e8900efd0a662cd"},
	"linux/arm64":   {"node-v26.15.1-linux-arm64.tar.gz", "445cbe20f8dd106dabd470c81bcb0f7758684dac81dc2b68dffcb8af6de927b5"},
	"darwin/amd64":  {"node-v26.15.1-darwin-x64.tar.gz", "e03baed9ebdf74d98987bff133984d3546458ace517fe6669c6e995ff0c61a32"},
	"darwin/arm64":  {"node-v26.15.1-darwin-arm64.tar.gz", "61736b6519adcc3142aba5a7cffe0763cd750f96b58a27ea4c95f109d9fe6515"},
	"windows/amd64": {"node-v26.15.1-win-x64.zip", "d2547f11d5f9b9d227c73ae32ce7c47ea9acfdf1fe77421268909c5e0c37de1e"},
	"windows/arm64": {"node-v26.15.1-win-arm64.zip", "41319cc1ed09ff2ec785fcc23343867d03e9479c5ebed3546a7fa50fb220729a"},
}

func nodeTarballEnabled() bool {
	return os.Getenv("SHIKARI_DISABLE_NODE_TARBALL") != "1"
}

// bundledNodeDir is where the pinned tarball extracts:
// <bundled>/node-v26.15.1-<plat> (the tarball's own top dir).
func bundledNodeDir() string {
	pin, ok := nodeTarballPins[runtime.GOOS+"/"+runtime.GOARCH]
	if !ok {
		return ""
	}
	top := strings.TrimSuffix(strings.TrimSuffix(pin.file, ".tar.gz"), ".zip")
	return filepath.Join(BundledDir(), top)
}

// bundledNodeBin is the bundled node executable path.
func bundledNodeBin() string {
	dir := bundledNodeDir()
	if dir == "" {
		return ""
	}
	if runtime.GOOS == "windows" {
		return filepath.Join(dir, "node.exe")
	}
	return filepath.Join(dir, "bin", "node")
}

// bundledNpmCli is npm's CLI entry inside the bundled node
// (invoked via node directly; the bin/npm symlink is never
// relied on).
func bundledNpmCli() string {
	dir := bundledNodeDir()
	if dir == "" {
		return ""
	}
	if runtime.GOOS == "windows" {
		return filepath.Join(dir, "node_modules", "npm", "bin", "npm-cli.js")
	}
	return filepath.Join(dir, "lib", "node_modules", "npm", "bin", "npm-cli.js")
}

// bundledNodeReady reports whether a previously extracted
// bundled node + npm actually run.
func bundledNodeReady() bool {
	node, cli := bundledNodeBin(), bundledNpmCli()
	if node == "" || !isExecutableBinary(node) {
		return false
	}
	if _, err := os.Stat(cli); err != nil {
		return false
	}
	ctx, cancel := context.WithTimeout(context.Background(), verifyTimeout)
	defer cancel()
	out, err := runCmd(ctx, "", nil, node, "--version")
	return err == nil && strings.HasPrefix(strings.TrimSpace(string(out)), "v")
}

// nodeTarballDownloadFn downloads the pinned tarball to a temp
// file (seam for tests).
var nodeTarballDownloadFn = func(ctx context.Context, url, assetName string) (string, error) {
	return downloadAsset(ctx, url, assetName)
}

// ensureBundledNode downloads (once), SHA-256-verifies and
// extracts the pinned Node tarball into the bundled dir.
func ensureBundledNode(ctx context.Context) error {
	if bundledNodeReady() {
		return nil
	}
	pin, ok := nodeTarballPins[runtime.GOOS+"/"+runtime.GOARCH]
	if !ok {
		return fmt.Errorf("no pinned Node.js tarball for %s/%s", runtime.GOOS, runtime.GOARCH)
	}
	if err := os.MkdirAll(BundledDir(), 0o755); err != nil {
		return err
	}
	url := "https://nodejs.org/dist/" + nodeTarballVersion + "/" + pin.file
	tmp, err := nodeTarballDownloadFn(ctx, url, pin.file)
	if err != nil {
		return fmt.Errorf("download pinned Node.js %s: %w", nodeTarballVersion, err)
	}
	defer os.Remove(tmp)
	sum, err := sha256File(tmp)
	if err != nil {
		return err
	}
	if sum != pin.sha256 {
		return fmt.Errorf("pinned Node.js tarball %s SHA-256 %s does not match the pin %s — refusing to extract", pin.file, sum, pin.sha256)
	}
	// Extract to a staging dir, then rename into place: a
	// half-extracted node must never look ready.
	stage, err := os.MkdirTemp(BundledDir(), ".node-stage-*")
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
		return fmt.Errorf("extract pinned Node.js %s: %w", nodeTarballVersion, err)
	}
	top := strings.TrimSuffix(strings.TrimSuffix(pin.file, ".tar.gz"), ".zip")
	src := filepath.Join(stage, top)
	if _, err := os.Stat(src); err != nil {
		return fmt.Errorf("pinned Node.js tarball %s has no %s top dir", pin.file, top)
	}
	dest := bundledNodeDir()
	_ = os.RemoveAll(dest)
	if err := os.Rename(src, dest); err != nil {
		return err
	}
	if !bundledNodeReady() {
		return fmt.Errorf("extracted Node.js %s at %s but `node --version` does not run there", nodeTarballVersion, dest)
	}
	return nil
}

// ensureNodeNpm returns (nodeBin, npmArgv, note, err): system
// node+npm when present, else the pinned per-user tarball.
// npmArgv is the full argv prefix that runs npm (system npm
// binary, or bundled node + npm-cli.js).
func ensureNodeNpm(ctx context.Context, tool, pkg string) (string, []string, string, error) {
	if node, npm, err := requireNodeNpm(tool, pkg); err == nil {
		return node, []string{npm}, "", nil
	}
	if !nodeTarballEnabled() {
		_, _, err := requireNodeNpm(tool, pkg)
		return "", nil, "", err
	}
	if _, ok := nodeTarballPins[runtime.GOOS+"/"+runtime.GOARCH]; !ok {
		_, _, err := requireNodeNpm(tool, pkg)
		return "", nil, "", fmt.Errorf("%v (and no pinned per-user Node tarball exists for %s/%s)", err, runtime.GOOS, runtime.GOARCH)
	}
	if err := ensureBundledNode(ctx); err != nil {
		_, _, rerr := requireNodeNpm(tool, pkg)
		return "", nil, "", fmt.Errorf("install %s: per-user Node.js tarball route failed: %w (system route: %v)", tool, err, rerr)
	}
	note := "node+npm from the pinned per-user Node.js " + nodeTarballVersion +
		" tarball in the bundled dir (SHA-256 verified, download-on-install, no sudo)"
	return bundledNodeBin(), []string{bundledNodeBin(), bundledNpmCli()}, note, nil
}

// extractArchiveTreeTarGz extracts a whole .tar.gz tree under
// destDir. Zip-slip entries and links pointing outside destDir
// are rejected/skipped; modes are preserved for regular files.
func extractArchiveTreeTarGz(archivePath, destDir string) error {
	f, err := os.Open(archivePath)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return err
	}
	defer gz.Close()
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		dest, ok := safeJoinUnder(destDir, hdr.Name)
		if !ok {
			continue
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
			if err := os.MkdirAll(dest, 0o755); err != nil {
				return err
			}
		case tar.TypeReg:
			if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
				return err
			}
			out, err := os.OpenFile(dest, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, os.FileMode(hdr.Mode)&0o777)
			if err != nil {
				return err
			}
			if _, err := io.Copy(out, tr); err != nil {
				out.Close()
				return err
			}
			if err := out.Close(); err != nil {
				return err
			}
		case tar.TypeSymlink:
			// Only relative links that stay inside the tree
			// (node's bin/npm -> ../lib/... shape).
			if filepath.IsAbs(hdr.Linkname) {
				continue
			}
			target := filepath.Clean(filepath.Join(filepath.Dir(dest), hdr.Linkname))
			if target != destDir && !strings.HasPrefix(target, destDir+string(filepath.Separator)) {
				continue
			}
			if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
				return err
			}
			_ = os.Remove(dest)
			_ = os.Symlink(hdr.Linkname, dest)
		}
	}
}

// extractArchiveTreeZip is extractArchiveTreeTarGz for .zip
// (Windows Node asset).
func extractArchiveTreeZip(archivePath, destDir string) error {
	r, err := zip.OpenReader(archivePath)
	if err != nil {
		return err
	}
	defer r.Close()
	for _, f := range r.File {
		dest, ok := safeJoinUnder(destDir, f.Name)
		if !ok {
			continue
		}
		if f.FileInfo().IsDir() {
			if err := os.MkdirAll(dest, 0o755); err != nil {
				return err
			}
			continue
		}
		if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
			return err
		}
		rc, err := f.Open()
		if err != nil {
			return err
		}
		out, err := os.OpenFile(dest, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o755)
		if err != nil {
			rc.Close()
			return err
		}
		_, copyErr := io.Copy(out, rc)
		rc.Close()
		if err := out.Close(); err != nil {
			return err
		}
		if copyErr != nil {
			return copyErr
		}
	}
	return nil
}

// safeJoinUnder joins name under dir, rejecting absolute and
// parent-escaping paths.
func safeJoinUnder(dir, name string) (string, bool) {
	clean := filepath.Clean(filepath.FromSlash(name))
	if clean == "." || filepath.IsAbs(clean) || clean == ".." ||
		strings.HasPrefix(clean, ".."+string(filepath.Separator)) {
		return "", false
	}
	return filepath.Join(dir, clean), true
}

// nodePathEnv returns env with the bundled node bin dir (when
// present) prepended to PATH, for npm subprocesses whose
// lifecycle scripts shell out to `node`.
func nodePathEnv() []string {
	env := os.Environ()
	dir := bundledNodeDir()
	if dir == "" {
		return env
	}
	binDir := dir
	if runtime.GOOS != "windows" {
		binDir = filepath.Join(dir, "bin")
	}
	if _, err := os.Stat(binDir); err != nil {
		return env
	}
	sep := string(os.PathListSeparator)
	for i, kv := range env {
		if strings.HasPrefix(kv, "PATH=") {
			env[i] = "PATH=" + binDir + sep + strings.TrimPrefix(kv, "PATH=")
			return env
		}
	}
	return append(env, "PATH="+binDir)
}
