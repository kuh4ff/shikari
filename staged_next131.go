package main

// NEXT131 staged-file supply: the signal half existed
// (multiflowStagedSignals mints file.staged:<kind> from a
// hash-validated staged-manifest.json) but the bridge
// supply half did not -- laneMInputFile had no staged
// case, so every staged flow (bandit/gosec/grype/...)
// gapped missing-input with the artefact sitting in
// runDir/staged/. This file closes that: a validated
// manifest entry becomes the flow's input_file (or
// hash_file for hashid), re-validated here (path inside
// staged/, sha256 of the bytes) so a manifest edited
// after signal minting cannot smuggle another file in.
//
// Repo/js/image artefacts are archives or single source
// files; the tools want a directory (bandit -r, gosec
// dir/..., govulncheck -C, syft dir:, retire --path).
// Extraction is bounded and traversal-proof: zip/tar/
// tar.gz members only, no absolute/.. names, no
// symlink/hardlink/device members, file-count and byte
// caps; a violating member rejects the whole artefact
// (missing-input stands, named) instead of extracting
// half of it. Deterministic dir staged-extracted/
// <kind>-<sha12> with a marker, reused across flows.

import (
	"archive/tar"
	"archive/zip"
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"os"
	"path"
	"path/filepath"
	"sort"
	"strings"

	"shikari/core/multiflow"
)

// stagedKindsForFlow maps a staged flow to the manifest
// kinds that may feed it. Flow-exact where a tool has
// both staged and live variants (xnlinkfinder f1 local
// vs f2 crawl, interactsh-server f3 log review vs
// manual infra, govulncheck f2 binary vs source).
func stagedKindsForFlow(flowID string) []string {
	tool := strings.SplitN(flowID, ".", 2)[0]
	switch tool {
	case "trufflehog", "titus", "bandit", "gosec":
		return []string{"repo"}
	case "govulncheck":
		if flowID == "govulncheck.f2-binary-flow" {
			return []string{"binary"}
		}
		return []string{"repo"}
	case "grype":
		return []string{"sbom"}
	case "syft", "trivy":
		return []string{"image"}
	case "ghidra":
		return []string{"binary"}
	case "hashid":
		return []string{"hashfile"}
	case "exiftool":
		return []string{"document"}
	case "jq":
		// NEXT167: jq session/JSON artifact staged
		// manifest se hi feed hoga, corpus guess nahi.
		return []string{"json-artifact"}
	case "apktool", "jadx":
		return []string{"apk"}
	case "retire":
		return []string{"js"}
	case "xnlinkfinder":
		if flowID == "xnlinkfinder.f1-auto-local-dir" {
			return []string{"js"}
		}
	case "interactsh-server":
		if flowID == "interactsh-server.f3-callback-store-review" {
			return []string{"oast-log"}
		}
	}
	return nil
}

// stagedDirKinds are kinds whose tools consume a
// directory; the artefact is extracted/copied there.
// The rest consume the staged file itself.
var stagedDirKinds = map[string]bool{
	"repo": true, "js": true, "image": true,
}

type stagedEntry struct {
	kind   string
	rel    string
	full   string
	digest string
	raw    []byte
}

// stagedValidatedEntry finds the manifest entry feeding
// this job: kind allowed for the flow, and when the job
// carries signal attrs (path/sha256) the entry must be
// that exact artefact. Bytes are re-hashed here.
func stagedValidatedEntry(runDir string, job multiflow.Job) *stagedEntry {
	kinds := stagedKindsForFlow(job.FlowID)
	if len(kinds) == 0 || runDir == "" {
		return nil
	}
	data, err := os.ReadFile(filepath.Join(runDir, "staged-manifest.json"))
	if err != nil {
		return nil
	}
	var entries []stagedManifestEntry
	if json.Unmarshal(data, &entries) != nil {
		return nil
	}
	allowed := map[string]bool{}
	for _, k := range kinds {
		allowed[k] = true
	}
	wantPath := strings.TrimSpace(job.Attrs["path"])
	wantSHA := strings.ToLower(strings.TrimSpace(job.Attrs["sha256"]))
	var cands []stagedEntry
	for _, e := range entries {
		kind := strings.ToLower(strings.TrimSpace(e.Kind))
		if !allowed[kind] {
			continue
		}
		rel := filepath.Clean(strings.TrimSpace(e.Path))
		if rel == "." || filepath.IsAbs(rel) || rel == ".." ||
			strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			continue
		}
		if wantPath != "" && rel != filepath.Clean(wantPath) {
			continue
		}
		full := filepath.Join(runDir, "staged", rel)
		raw, err := os.ReadFile(full)
		if err != nil {
			continue
		}
		sum := sha256.Sum256(raw)
		digest := hex.EncodeToString(sum[:])
		if !strings.EqualFold(strings.TrimSpace(e.SHA256), digest) {
			continue
		}
		if wantSHA != "" && wantSHA != digest {
			continue
		}
		cands = append(cands, stagedEntry{
			kind: kind, rel: rel, full: full,
			digest: digest, raw: raw,
		})
	}
	if len(cands) == 0 {
		return nil
	}
	sort.Slice(cands, func(i, j int) bool {
		if cands[i].kind != cands[j].kind {
			return cands[i].kind < cands[j].kind
		}
		return cands[i].rel < cands[j].rel
	})
	return &cands[0]
}

const (
	stagedExtractMaxFiles = 2000
	stagedExtractMaxBytes = 64 << 20
	stagedExtractMaxFile  = 16 << 20
)

// stagedExtractDir materialises a dir-kind artefact
// under runDir/staged-extracted/<kind>-<sha12>.
// write=false returns the deterministic path only.
func stagedExtractDir(runDir string, e *stagedEntry, write bool) string {
	dir := filepath.Join(runDir, "staged-extracted",
		e.kind+"-"+e.digest[:12])
	if !write {
		return dir
	}
	marker := filepath.Join(dir, ".shikari-extracted")
	if data, err := os.ReadFile(marker); err == nil &&
		strings.TrimSpace(string(data)) == e.digest {
		return dir
	}
	// Fresh extraction: clear any partial previous try.
	_ = os.RemoveAll(dir)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return ""
	}
	if !stagedExtractInto(dir, e) {
		_ = os.RemoveAll(dir)
		return ""
	}
	if err := os.WriteFile(marker, []byte(e.digest+"\n"), 0o644); err != nil {
		return ""
	}
	return dir
}

func stagedSafeMember(name string) (string, bool) {
	name = strings.ReplaceAll(name, "\\", "/")
	clean := path.Clean(name)
	if clean == "." || clean == ".." || path.IsAbs(clean) ||
		strings.HasPrefix(clean, "../") {
		return "", false
	}
	return clean, true
}

func stagedWriteMember(dir, clean string, r io.Reader, size int64) bool {
	if size > stagedExtractMaxFile {
		return false
	}
	dst := filepath.Join(dir, filepath.FromSlash(clean))
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return false
	}
	f, err := os.OpenFile(dst, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o644)
	if err != nil {
		return false
	}
	_, copyErr := io.Copy(f, io.LimitReader(r, stagedExtractMaxFile+1))
	closeErr := f.Close()
	return copyErr == nil && closeErr == nil
}

// stagedExtractInto extracts zip/tar/tar.gz, or copies a
// single non-archive file into the dir under its base
// name. False = artefact rejected whole.
func stagedExtractInto(dir string, e *stagedEntry) bool {
	if zr, err := zip.NewReader(bytes.NewReader(e.raw),
		int64(len(e.raw))); err == nil {
		if len(zr.File) > stagedExtractMaxFiles {
			return false
		}
		var total int64
		for _, f := range zr.File {
			clean, ok := stagedSafeMember(f.Name)
			if !ok {
				return false
			}
			if f.FileInfo().IsDir() {
				continue
			}
			if f.Mode()&os.ModeSymlink != 0 {
				return false
			}
			total += int64(f.UncompressedSize64)
			if total > stagedExtractMaxBytes {
				return false
			}
			rc, err := f.Open()
			if err != nil {
				return false
			}
			ok = stagedWriteMember(dir, clean, rc,
				int64(f.UncompressedSize64))
			_ = rc.Close()
			if !ok {
				return false
			}
		}
		return true
	}
	var tr *tar.Reader
	if gz, err := gzip.NewReader(bytes.NewReader(e.raw)); err == nil {
		defer gz.Close()
		tr = tar.NewReader(gz)
	} else {
		tr = tar.NewReader(bytes.NewReader(e.raw))
	}
	// Probe: a tar must yield a first header; otherwise
	// this is a single source file, copied as-is.
	hdr, err := tr.Next()
	if err != nil {
		return stagedWriteMember(dir, filepath.Base(e.rel),
			bytes.NewReader(e.raw), int64(len(e.raw)))
	}
	var total int64
	for i := 0; ; i++ {
		if i >= stagedExtractMaxFiles {
			return false
		}
		clean, ok := stagedSafeMember(hdr.Name)
		if !ok {
			return false
		}
		switch hdr.Typeflag {
		case tar.TypeDir:
		case tar.TypeReg, tar.TypeRegA:
			total += hdr.Size
			if total > stagedExtractMaxBytes {
				return false
			}
			if !stagedWriteMember(dir, clean, tr, hdr.Size) {
				return false
			}
		default:
			// symlink/hardlink/device/fifo: reject whole.
			return false
		}
		hdr, err = tr.Next()
		if err == io.EOF {
			return true
		}
		if err != nil {
			return false
		}
	}
}

// stagedInputForJob returns the input path for a staged
// flow, "" when no validated artefact feeds it (the
// builder's named missing-input then stands).
func stagedInputForJob(runDir string, job multiflow.Job, write bool) string {
	e := stagedValidatedEntry(runDir, job)
	if e == nil {
		return ""
	}
	if stagedDirKinds[e.kind] {
		return stagedExtractDir(runDir, e, write)
	}
	return e.full
}
