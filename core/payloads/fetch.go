package payloads

// First-run fetch of the mapped payload subset from upstream
// PayloadsAllTheThings (MIT, Copyright (c) 2019 Swissky) at a
// pinned commit. The payload lists are NOT bundled in the npm
// packages: npm publish-time scanning flagged them as malware and
// suspended the maintainer account (24 Dec 2026), and npm's
// dual-use policy requires declaration + 2FA-enforced publishing
// for security tools. Fetching at first run, only with explicit
// user consent, keeps the registry artifact clean while the data
// stays byte-identical to the reviewed subset.
//
// Integrity, fail-closed at every layer:
//  1. HTTPS to codeload.github.com only, pinned commit in the URL.
//  2. Whole-archive SHA-256 must match PinnedArchiveSHA256.
//  3. Only manifest files are extracted (29 mapped + LICENSE);
//     every extracted file's SHA-256 must match fetchManifest.
//  4. Size caps on archive and each file; path traversal refused.
//  5. Atomic install: extract to a temp dir, rename into place.
// Any mismatch deletes the partial download and returns an error;
// payload mode then reports named-degraded, never silently empty.

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"time"
)

// PinnedCommit is the reviewed upstream commit. Bump only with a
// fresh subset review + manifest regeneration.
const PinnedCommit = "08ea40e77db3f42ef8f20c65196f3936a19b6c86"

// PinnedArchiveSHA256 is the codeload tar.gz hash at PinnedCommit,
// recorded in VENDOR.md when the subset was vendored.
const PinnedArchiveSHA256 = "1799d2a314508f92981168ba4b662e2aa8ac13c06690ada1304585a42575ff24"

// FetchURL is the only URL Fetch will request.
const FetchURL = "https://codeload.github.com/swisskyrepo/PayloadsAllTheThings/tar.gz/" + PinnedCommit

const (
	maxArchiveBytes = 64 << 20 // upstream tree ~22 MB; hard cap
	maxFileBytes    = 4 << 20
)

// CacheRoot is where the fetched subset lives:
// $SHIKARI_PAYLOADS_DIR, else ~/.local/share/shikari/payloads/<commit>
// (same per-user data root as provisioned tools). The returned dir
// IS the vendor root the loader reads.
func CacheRoot() string {
	if d := os.Getenv("SHIKARI_PAYLOADS_DIR"); d != "" {
		return d
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ""
	}
	return filepath.Join(home, ".local", "share", "shikari", "payloads", PinnedCommit, "payloads-all-the-things")
}

// CachedAvailable reports whether a complete verified subset is
// already in the cache (every manifest file present).
func CachedAvailable() bool {
	root := CacheRoot()
	if root == "" {
		return false
	}
	for rel := range fetchManifest {
		if _, err := os.Stat(filepath.Join(root, filepath.FromSlash(rel))); err != nil {
			return false
		}
	}
	return true
}

// FetchResult counts only; payload contents never leave memory.
type FetchResult struct {
	Root          string
	FilesFetched  int
	BytesFetched  int64
	AlreadyCached bool
}

// Fetch downloads, verifies and atomically installs the mapped
// subset. Caller must have explicit user consent first (the
// `shikari payloads fetch` command / first-run prompt); Fetch
// itself never runs from install scripts or implicitly.
func Fetch(ctx context.Context, client *http.Client) (FetchResult, error) {
	root := CacheRoot()
	if root == "" {
		return FetchResult{}, fmt.Errorf("payloads fetch: no home dir for cache; set SHIKARI_PAYLOADS_DIR")
	}
	if CachedAvailable() {
		return FetchResult{Root: root, AlreadyCached: true, FilesFetched: len(fetchManifest)}, nil
	}
	if client == nil {
		client = &http.Client{Timeout: 120 * time.Second}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, FetchURL, nil)
	if err != nil {
		return FetchResult{}, err
	}
	req.Header.Set("User-Agent", "shikari-payloads-fetch")
	resp, err := client.Do(req)
	if err != nil {
		return FetchResult{}, fmt.Errorf("payloads fetch: %w (offline? payload mode stays named-degraded, magic payloads still run)", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return FetchResult{}, fmt.Errorf("payloads fetch: upstream HTTP %d", resp.StatusCode)
	}
	archive, err := io.ReadAll(io.LimitReader(resp.Body, maxArchiveBytes+1))
	if err != nil {
		return FetchResult{}, fmt.Errorf("payloads fetch: read: %w", err)
	}
	if int64(len(archive)) > maxArchiveBytes {
		return FetchResult{}, fmt.Errorf("payloads fetch: archive exceeds %d byte cap, refused", maxArchiveBytes)
	}
	sum := sha256.Sum256(archive)
	if hex.EncodeToString(sum[:]) != PinnedArchiveSHA256 {
		return FetchResult{}, fmt.Errorf("payloads fetch: archive SHA-256 mismatch (got %s), refused — upstream changed or download corrupted", hex.EncodeToString(sum[:]))
	}
	return installArchive(archive, root)
}

// installArchive extracts only manifest files from a verified
// archive, verifying each file hash, then atomically renames.
func installArchive(archive []byte, root string) (FetchResult, error) {
	gz, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		return FetchResult{}, fmt.Errorf("payloads fetch: gzip: %w", err)
	}
	parent := filepath.Dir(root)
	if err := os.MkdirAll(parent, 0o755); err != nil {
		return FetchResult{}, err
	}
	tmp, err := os.MkdirTemp(parent, ".fetch-*")
	if err != nil {
		return FetchResult{}, err
	}
	defer os.RemoveAll(tmp)
	found := map[string]bool{}
	var total int64
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return FetchResult{}, fmt.Errorf("payloads fetch: tar: %w", err)
		}
		// codeload entries: PayloadsAllTheThings-<commit>/<rel>
		rel := hdr.Name
		if i := strings.Index(rel, "/"); i >= 0 {
			rel = rel[i+1:]
		}
		want, ok := fetchManifest[rel]
		if !ok || hdr.Typeflag != tar.TypeReg {
			continue // unmapped upstream content is never extracted
		}
		if hdr.Size > maxFileBytes {
			return FetchResult{}, fmt.Errorf("payloads fetch: %s exceeds file cap, refused", rel)
		}
		data, err := io.ReadAll(io.LimitReader(tr, maxFileBytes+1))
		if err != nil {
			return FetchResult{}, err
		}
		fsum := sha256.Sum256(data)
		if hex.EncodeToString(fsum[:]) != want {
			return FetchResult{}, fmt.Errorf("payloads fetch: %s SHA-256 mismatch, refused", rel)
		}
		dest := filepath.Join(tmp, filepath.FromSlash(rel))
		if !strings.HasPrefix(dest, tmp+string(os.PathSeparator)) {
			return FetchResult{}, fmt.Errorf("payloads fetch: path traversal in %s, refused", rel)
		}
		if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
			return FetchResult{}, err
		}
		if err := os.WriteFile(dest, data, 0o644); err != nil {
			return FetchResult{}, err
		}
		found[rel] = true
		total += int64(len(data))
	}
	if len(found) != len(fetchManifest) {
		return FetchResult{}, fmt.Errorf("payloads fetch: archive missing %d of %d mapped files, refused", len(fetchManifest)-len(found), len(fetchManifest))
	}
	notice := "# Payload data notice\n\nMapped payload lists fetched from PayloadsAllTheThings\n(https://github.com/swisskyrepo/PayloadsAllTheThings), commit " + PinnedCommit + ",\nMIT License (Copyright (c) 2019 Swissky) - see LICENSE in this\ndirectory. Only registry-mapped files are fetched, each SHA-256\nverified against the reviewed subset.\n"
	if err := os.WriteFile(filepath.Join(tmp, "NOTICE.md"), []byte(notice), 0o644); err != nil {
		return FetchResult{}, err
	}
	os.RemoveAll(root)
	if err := os.Rename(tmp, root); err != nil {
		return FetchResult{}, err
	}
	return FetchResult{Root: root, FilesFetched: len(found), BytesFetched: total}, nil
}
