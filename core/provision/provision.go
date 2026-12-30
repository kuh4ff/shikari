package provision

// Wordlist/template provisioning (chain lane 2, 25 Dec 2026):
// the 13 tuned scan flows (ffuf 5, arjun wordlist 2, nuclei
// template 6) plus dnsx.f5-brute were argv-gap in on-mode
// because no producer could stamp a wordlist/template path.
// This package is that producer's data layer, mirroring the
// payloads consent model (core/payloads/fetch.go):
//
//   - nothing is bundled in the binary or the npm artifact;
//   - `shikari provision fetch --yes` is the only download
//     path, explicit consent, never implicit at hunt time;
//   - every byte is pinned: SecLists wordlists per-file
//     SHA-256 at a pinned commit, nuclei-templates whole-
//     archive SHA-256 at a pinned commit, only the http/,
//     dast/ and helpers/ subsets extracted (the code/headless/
//     javascript/file template classes the scan argv excludes
//     via -ept are never even written to disk);
//   - install is atomic (temp dir + rename), traversal and
//     size caps fail closed, a hash mismatch installs nothing.
//
// Pins verified 25 Dec 2026 by fetching the exact URLs below
// and hashing the bytes (SecLists HEAD 66bc23da, nuclei-
// templates HEAD aeeceee7; both MIT). Bump only with a fresh
// fetch + hash + license re-check, never by floating to a
// branch or "latest".
//
// Resolution at execution time is read-only: ResolveWordlist
// re-verifies the cached file's SHA-256 (small files) so a
// tampered cache is a named miss, not a silent scan input.
// User-supplied env paths (SHIKARI_*_WORDLIST,
// SHIKARI_NUCLEI_TEMPLATES) are handled by the caller and are
// never hash-checked -- they are the user's own files.

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// SecListsCommit is the reviewed SecLists commit (MIT,
// Copyright (c) 2018 Daniel Miessler).
const SecListsCommit = "66bc23da38eb2bac96c8e0d8b4c661069cfc2355"

// NucleiTemplatesCommit is the reviewed nuclei-templates
// commit (MIT, Copyright (c) 2025 ProjectDiscovery, Inc.).
const NucleiTemplatesCommit = "aeeceee7e5b0f58c1497ea34ca5b1cbe09a6f5c0"

// NucleiTemplatesArchiveSHA256 is the codeload tar.gz hash at
// NucleiTemplatesCommit, computed from the fetched archive.
const NucleiTemplatesArchiveSHA256 = "fc5d7e0ae1f465586da7f3ee20b6fa9c9a96ccb1c009d70f37a5da4a7d89ef31"

// NucleiTemplatesFetchURL is the only templates URL Fetch
// will request.
const NucleiTemplatesFetchURL = "https://codeload.github.com/projectdiscovery/nuclei-templates/tar.gz/" + NucleiTemplatesCommit

// Wordlist keys: the three distinct lists the tuned flows
// consume. One list per purpose, never one generic list
// stamped everywhere (ffuf vhost words are not content words).
const (
	WordlistWebContent = "web-content"    // ffuf content/extension/recursive/param-value
	WordlistDNS        = "dns-subdomains" // ffuf vhost + dnsx brute
	WordlistParams     = "param-names"    // arjun small/ranked
)

// WordlistFile is one pinned SecLists file.
type WordlistFile struct {
	Key      string // "" for the LICENSE file
	Upstream string // path inside the SecLists repo
	CacheRel string // path inside the cache wordlists dir
	SHA256   string
	Lines    int // wordlist lines at pin time (0 for LICENSE)
}

// WordlistFiles is the pinned fetch manifest. Lines is the
// count at pin time; the execution lane uses it to size the
// job timeout (lines/rate) so a 4751-word list at the 5 req/s
// scan cap is not killed by a 300s default timeout.
var WordlistFiles = []WordlistFile{
	{Key: WordlistWebContent, Upstream: "Discovery/Web-Content/common.txt",
		CacheRel: "common.txt", Lines: 4751,
		SHA256: "47fb86ca6fb3f97e5491161581900d6d99851fb16764eacddf16aa85617c956a"},
	{Key: WordlistDNS, Upstream: "Discovery/DNS/subdomains-top1million-5000.txt",
		CacheRel: "subdomains-top1million-5000.txt", Lines: 5000,
		SHA256: "e331367c140298cb179114fdeefa78f58f696219f0dec017a28bb79487cfcf19"},
	{Key: WordlistParams, Upstream: "Discovery/Web-Content/burp-parameter-names.txt",
		CacheRel: "burp-parameter-names.txt", Lines: 6453,
		SHA256: "91f7e457415ffd0e4278d13887804036b62240a135a022a6fd6e831a7151899f"},
	{Key: "", Upstream: "LICENSE", CacheRel: "LICENSE-SecLists", Lines: 0,
		SHA256: "3dbdc93d5f8829de0941744841730a09c106d0732e5ae0e98ca1d77be7ded66c"},
}

// WordlistFetchURL is the pinned raw URL for one manifest file.
func WordlistFetchURL(f WordlistFile) string {
	return "https://raw.githubusercontent.com/danielmiessler/SecLists/" +
		SecListsCommit + "/" + f.Upstream
}

// wordlistFlowKey maps each tuned flow that needs a wordlist
// to its list key: ffuf 5 + arjun 2 + dnsx.f5 = 8 distinct.
var wordlistFlowKey = map[string]string{
	"ffuf.content-precision":    WordlistWebContent,
	"ffuf.f2-extension-pass":    WordlistWebContent,
	"ffuf.f3-recursive":         WordlistWebContent,
	"ffuf.param-fuzz":           WordlistWebContent,
	"ffuf.vhost":                WordlistDNS,
	"arjun.f4-passive":          WordlistParams,
	"arjun.fb1-ranked-get-flow": WordlistParams,
	"dnsx.f5-brute":             WordlistDNS,
}

// templateFlowShard maps each tuned nuclei flow to the
// templates subdir its argv -t points at: dast templates live
// under dast/, every http shard runs over http/ with the
// flow's own -tags/-severity/-etags filter doing the
// narrowing (a technologies/-only dir would miss vuln
// templates tagged with the same tech). f6 is special: its
// template attr is a template-id resolved to one file.
var templateFlowShard = map[string]string{
	"nuclei.tech-shard":             "http",
	"nuclei.exposure-shard":         "http",
	"nuclei.f4-oast-shard":          "http",
	"nuclei.f5-authenticated-shard": "http",
	"nuclei.dast-fuzz":              "dast",
}

// F6Flow is the reconfirm flow whose template attr carries a
// template-id, not a path.
const F6Flow = "nuclei.f6-reconfirm-single-template"

// WordlistKeyForFlow reports the wordlist key a flow needs.
func WordlistKeyForFlow(flowID string) (string, bool) {
	k, ok := wordlistFlowKey[flowID]
	return k, ok
}

// TemplateShardForFlow reports the templates subdir a flow
// needs (f6 excluded: see ResolveTemplateID).
func TemplateShardForFlow(flowID string) (string, bool) {
	s, ok := templateFlowShard[flowID]
	return s, ok
}

// NeedsProvision reports whether a flow's argv needs a
// provisioned wordlist or template path.
func NeedsProvision(flowID string) bool {
	if _, ok := wordlistFlowKey[flowID]; ok {
		return true
	}
	if _, ok := templateFlowShard[flowID]; ok {
		return true
	}
	return flowID == F6Flow
}

// ProvisionedFlows lists every distinct flow this package
// unblocks, sorted (8 wordlist + 5 shard + f6 = 14).
func ProvisionedFlows() []string {
	seen := map[string]bool{}
	var out []string
	for f := range wordlistFlowKey {
		seen[f] = true
		out = append(out, f)
	}
	for f := range templateFlowShard {
		if !seen[f] {
			out = append(out, f)
		}
	}
	out = append(out, F6Flow)
	sort.Strings(out)
	return out
}

// CacheRoot is where provisioned data lives:
// $SHIKARI_PROVISION_DIR, else
// ~/.local/share/shikari/provision/<seclists12>-<nuclei12>
// (same per-user data root as payloads/tools; the pin pair in
// the path means a pin bump never reads a stale cache).
func CacheRoot() string {
	if d := os.Getenv("SHIKARI_PROVISION_DIR"); d != "" {
		return d
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return ""
	}
	return filepath.Join(home, ".local", "share", "shikari", "provision",
		SecListsCommit[:12]+"-"+NucleiTemplatesCommit[:12])
}

func wordlistsDir() string {
	root := CacheRoot()
	if root == "" {
		return ""
	}
	return filepath.Join(root, "wordlists")
}

// TemplatesRoot is the cached nuclei-templates subset root
// (contains http/, dast/, helpers/), or "" with no cache.
func TemplatesRoot() string {
	root := CacheRoot()
	if root == "" {
		return ""
	}
	return filepath.Join(root, "nuclei-templates")
}

func sha256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// ResolveWordlist returns the cached path for a wordlist key
// only when the file exists AND its SHA-256 still matches
// the pin. A tampered/truncated cache resolves as a miss.
func ResolveWordlist(key string) (string, bool) {
	dir := wordlistsDir()
	if dir == "" {
		return "", false
	}
	for _, f := range WordlistFiles {
		if f.Key != key {
			continue
		}
		p := filepath.Join(dir, f.CacheRel)
		data, err := os.ReadFile(p)
		if err != nil || sha256Hex(data) != f.SHA256 {
			return "", false
		}
		return p, true
	}
	return "", false
}

// WordlistLines is the pinned line count for a key (timeout
// sizing); 0 for an unknown key.
func WordlistLines(key string) int {
	for _, f := range WordlistFiles {
		if f.Key == key {
			return f.Lines
		}
	}
	return 0
}

// TemplatesReady reports whether the cached templates subset
// is present (http/ + dast/ + the id index Fetch wrote).
func TemplatesReady() bool {
	root := TemplatesRoot()
	if root == "" {
		return false
	}
	for _, rel := range []string{"http", "dast", "templates-index.json"} {
		if _, err := os.Stat(filepath.Join(root, rel)); err != nil {
			return false
		}
	}
	return true
}

// TemplateShardPath resolves a flow's -t dir from the cache.
func TemplateShardPath(flowID string) (string, bool) {
	shard, ok := TemplateShardForFlow(flowID)
	if !ok || !TemplatesReady() {
		return "", false
	}
	p := filepath.Join(TemplatesRoot(), shard)
	if st, err := os.Stat(p); err != nil || !st.IsDir() {
		return "", false
	}
	return p, true
}

// ResolveTemplateID turns a nuclei template-id (what the
// candidate:template-match signal carries, e.g.
// "wordpress-detect") into the one template file under root.
// An id that is already an existing .yaml file path passes
// through. Lookup is index-first (templates-index.json from
// Fetch), then a bounded basename walk for user-supplied
// roots that have no index. "" root = the cache root.
func ResolveTemplateID(root, id string) (string, bool) {
	id = strings.TrimSpace(id)
	if id == "" || strings.ContainsAny(id, "\r\n\x00") {
		return "", false
	}
	if st, err := os.Stat(id); err == nil && !st.IsDir() &&
		(strings.HasSuffix(id, ".yaml") || strings.HasSuffix(id, ".yml")) {
		return id, true
	}
	if strings.Contains(id, "/") || strings.Contains(id, "\\") ||
		strings.HasPrefix(id, "-") {
		return "", false // an id is a bare name, never a path
	}
	if root == "" {
		root = TemplatesRoot()
	}
	if root == "" {
		return "", false
	}
	if data, err := os.ReadFile(filepath.Join(root, "templates-index.json")); err == nil {
		var idx map[string]string
		if json.Unmarshal(data, &idx) == nil {
			if rel, ok := idx[id]; ok {
				p := filepath.Join(root, filepath.FromSlash(rel))
				if _, err := os.Stat(p); err == nil {
					return p, true
				}
			}
		}
	}
	// Bounded walk fallback (user templates dir, no index).
	found := ""
	seen := 0
	_ = filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
		if err != nil || found != "" {
			return nil
		}
		seen++
		if seen > 30000 {
			return filepath.SkipAll
		}
		if !d.IsDir() && (d.Name() == id+".yaml" || d.Name() == id+".yml") {
			found = p
			return filepath.SkipAll
		}
		return nil
	})
	return found, found != ""
}

// Status is the cache state for `shikari provision status`.
type Status struct {
	Root           string
	WordlistsReady []string // keys resolving with hash match
	WordlistsMiss  []string
	TemplatesReady bool
	TemplateCount  int // ids in the index, 0 when not fetched
}

// GetStatus reads cache state without downloading anything.
func GetStatus() Status {
	st := Status{Root: CacheRoot(), TemplatesReady: TemplatesReady()}
	for _, f := range WordlistFiles {
		if f.Key == "" {
			continue
		}
		if _, ok := ResolveWordlist(f.Key); ok {
			st.WordlistsReady = append(st.WordlistsReady, f.Key)
		} else {
			st.WordlistsMiss = append(st.WordlistsMiss, f.Key)
		}
	}
	if st.TemplatesReady {
		if data, err := os.ReadFile(filepath.Join(TemplatesRoot(), "templates-index.json")); err == nil {
			var idx map[string]string
			if json.Unmarshal(data, &idx) == nil {
				st.TemplateCount = len(idx)
			}
		}
	}
	return st
}

// Ready reports whether every wordlist + templates resolve.
func (s Status) Ready() bool {
	return len(s.WordlistsMiss) == 0 && s.TemplatesReady
}

const (
	maxWordlistBytes = 4 << 20
	maxArchiveBytes  = 64 << 20 // nuclei-templates archive ~11 MB
	// NEXT113: pinned archive ka sabse bada kept template
	// http/technologies/wordpress/plugins/wordpress-plugin-detect.yaml
	// 10,079,081 bytes hai (archive SHA pin se verify, 28 Dec
	// 2026 live fetch) -- 4 MiB cap par provision fetch hamesha
	// refuse hota tha, nuclei templates kabhi ready nahi hue.
	// 16 MiB per-file cap + 256 MiB total cap fail-closed waisa hi.
	maxTemplateBytes  = 16 << 20
	maxExtractedBytes = 256 << 20
	maxExtractedFiles = 30000
)

// FetchResult counts only.
type FetchResult struct {
	Root          string
	Wordlists     int
	TemplateFiles int
	TemplateIDs   int
	BytesKept     int64
	AlreadyCached bool
}

// Fetch downloads and installs the pinned wordlists +
// templates subset. Caller must have explicit user consent
// first (`shikari provision fetch --yes`); Fetch never runs
// implicitly at hunt/install time.
func Fetch(ctx context.Context, client *http.Client) (FetchResult, error) {
	root := CacheRoot()
	if root == "" {
		return FetchResult{}, fmt.Errorf("provision fetch: no home dir for cache; set SHIKARI_PROVISION_DIR")
	}
	if GetStatus().Ready() {
		st := GetStatus()
		return FetchResult{Root: root, AlreadyCached: true,
			Wordlists: len(st.WordlistsReady), TemplateIDs: st.TemplateCount}, nil
	}
	if client == nil {
		client = &http.Client{Timeout: 180 * time.Second}
	}
	get := func(url string, capBytes int64) ([]byte, error) {
		req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
		if err != nil {
			return nil, err
		}
		req.Header.Set("User-Agent", "shikari-provision-fetch")
		resp, err := client.Do(req)
		if err != nil {
			return nil, fmt.Errorf("provision fetch: %w (offline? wordlist/template flows stay named argv-gap, nothing guessed)", err)
		}
		defer resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return nil, fmt.Errorf("provision fetch: %s HTTP %d", url, resp.StatusCode)
		}
		data, err := io.ReadAll(io.LimitReader(resp.Body, capBytes+1))
		if err != nil {
			return nil, fmt.Errorf("provision fetch: read %s: %w", url, err)
		}
		if int64(len(data)) > capBytes {
			return nil, fmt.Errorf("provision fetch: %s exceeds %d byte cap, refused", url, capBytes)
		}
		return data, nil
	}
	files := map[string][]byte{}
	for _, f := range WordlistFiles {
		data, err := get(WordlistFetchURL(f), maxWordlistBytes)
		if err != nil {
			return FetchResult{}, err
		}
		files[f.CacheRel] = data
	}
	archive, err := get(NucleiTemplatesFetchURL, maxArchiveBytes)
	if err != nil {
		return FetchResult{}, err
	}
	return install(root, files, archive, NucleiTemplatesArchiveSHA256)
}

// install verifies every hash, extracts the templates
// subset, builds the id index and atomically renames into
// place. Split from Fetch so tests drive it with in-memory
// fixtures and their own archive hash.
func install(root string, wordlistData map[string][]byte, archive []byte, wantArchiveSHA string) (FetchResult, error) {
	return installWithManifest(root, wordlistData, archive, wantArchiveSHA, WordlistFiles)
}

func installWithManifest(root string, wordlistData map[string][]byte, archive []byte, wantArchiveSHA string, manifest []WordlistFile) (FetchResult, error) {
	if sha256Hex(archive) != wantArchiveSHA {
		return FetchResult{}, fmt.Errorf("provision fetch: nuclei-templates archive SHA-256 mismatch (got %s), refused — upstream changed or download corrupted", sha256Hex(archive))
	}
	for _, f := range manifest {
		data, ok := wordlistData[f.CacheRel]
		if !ok {
			return FetchResult{}, fmt.Errorf("provision fetch: missing wordlist file %s, refused", f.CacheRel)
		}
		if sha256Hex(data) != f.SHA256 {
			return FetchResult{}, fmt.Errorf("provision fetch: %s SHA-256 mismatch, refused", f.Upstream)
		}
	}
	parent := filepath.Dir(root)
	if err := os.MkdirAll(parent, 0o755); err != nil {
		return FetchResult{}, err
	}
	tmp, err := os.MkdirTemp(parent, ".provision-*")
	if err != nil {
		return FetchResult{}, err
	}
	defer os.RemoveAll(tmp)
	var kept int64
	wlDir := filepath.Join(tmp, "wordlists")
	if err := os.MkdirAll(wlDir, 0o755); err != nil {
		return FetchResult{}, err
	}
	for _, f := range manifest {
		data := wordlistData[f.CacheRel]
		if err := os.WriteFile(filepath.Join(wlDir, f.CacheRel), data, 0o644); err != nil {
			return FetchResult{}, err
		}
		kept += int64(len(data))
	}
	tmplRoot := filepath.Join(tmp, "nuclei-templates")
	files, ids, tmplBytes, err := extractTemplates(archive, tmplRoot)
	if err != nil {
		return FetchResult{}, err
	}
	kept += tmplBytes
	notice := "# Provisioned data notice\n\n" +
		"Wordlists fetched from SecLists (https://github.com/danielmiessler/SecLists), commit " + SecListsCommit + ",\n" +
		"MIT License (Copyright (c) 2018 Daniel Miessler) - see wordlists/LICENSE-SecLists.\n" +
		"Templates fetched from nuclei-templates (https://github.com/projectdiscovery/nuclei-templates), commit " + NucleiTemplatesCommit + ",\n" +
		"MIT License (Copyright (c) 2025 ProjectDiscovery, Inc.) - see nuclei-templates/LICENSE.md.\n" +
		"Only the http/, dast/ and helpers/ template subsets are kept; every file is\nSHA-256 verified against the pinned commits above.\n"
	if err := os.WriteFile(filepath.Join(tmp, "NOTICE.md"), []byte(notice), 0o644); err != nil {
		return FetchResult{}, err
	}
	os.RemoveAll(root)
	if err := os.Rename(tmp, root); err != nil {
		return FetchResult{}, err
	}
	return FetchResult{Root: root, Wordlists: len(manifest) - 1,
		TemplateFiles: files, TemplateIDs: ids, BytesKept: kept}, nil
}

// extractTemplates writes only http/, dast/, helpers/ and
// LICENSE.md from a verified archive, then the id index.
// Any traversal, oversize file or cap breach refuses the
// whole install.
func extractTemplates(archive []byte, destRoot string) (files, ids int, kept int64, err error) {
	gz, err := gzip.NewReader(bytes.NewReader(archive))
	if err != nil {
		return 0, 0, 0, fmt.Errorf("provision fetch: gzip: %w", err)
	}
	if err := os.MkdirAll(destRoot, 0o755); err != nil {
		return 0, 0, 0, err
	}
	index := map[string]string{}
	tr := tar.NewReader(gz)
	for {
		hdr, terr := tr.Next()
		if terr == io.EOF {
			break
		}
		if terr != nil {
			return 0, 0, 0, fmt.Errorf("provision fetch: tar: %w", terr)
		}
		// codeload entries: nuclei-templates-<commit>/<rel>
		rel := hdr.Name
		if i := strings.Index(rel, "/"); i >= 0 {
			rel = rel[i+1:]
		}
		if hdr.Typeflag != tar.TypeReg {
			continue
		}
		keep := rel == "LICENSE.md" ||
			strings.HasPrefix(rel, "http/") ||
			strings.HasPrefix(rel, "dast/") ||
			strings.HasPrefix(rel, "helpers/")
		if !keep {
			continue // code/headless/javascript/file/cloud/... never extracted
		}
		if hdr.Size > maxTemplateBytes {
			return 0, 0, 0, fmt.Errorf("provision fetch: %s exceeds file cap, refused", rel)
		}
		data, rerr := io.ReadAll(io.LimitReader(tr, maxTemplateBytes+1))
		if rerr != nil {
			return 0, 0, 0, rerr
		}
		kept += int64(len(data))
		files++
		if kept > maxExtractedBytes || files > maxExtractedFiles {
			return 0, 0, 0, fmt.Errorf("provision fetch: extracted subset exceeds caps, refused")
		}
		dest := filepath.Join(destRoot, filepath.FromSlash(rel))
		if !strings.HasPrefix(dest, destRoot+string(os.PathSeparator)) {
			return 0, 0, 0, fmt.Errorf("provision fetch: path traversal in %s, refused", rel)
		}
		if err := os.MkdirAll(filepath.Dir(dest), 0o755); err != nil {
			return 0, 0, 0, err
		}
		if err := os.WriteFile(dest, data, 0o644); err != nil {
			return 0, 0, 0, err
		}
		if strings.HasSuffix(rel, ".yaml") || strings.HasSuffix(rel, ".yml") {
			if id := templateID(data); id != "" {
				if _, dup := index[id]; !dup {
					index[id] = rel
				}
			}
		}
	}
	if files == 0 || len(index) == 0 {
		return 0, 0, 0, fmt.Errorf("provision fetch: archive held no http/dast templates, refused")
	}
	idxData, err := json.Marshal(index)
	if err != nil {
		return 0, 0, 0, err
	}
	if err := os.WriteFile(filepath.Join(destRoot, "templates-index.json"), idxData, 0o644); err != nil {
		return 0, 0, 0, err
	}
	return files, len(index), kept, nil
}

// templateID reads the top-level `id:` value from a template
// head. Only the first lines are scanned; a template whose
// id is not near the top simply misses the index and the
// basename walk still finds it.
func templateID(data []byte) string {
	head := data
	if len(head) > 2048 {
		head = head[:2048]
	}
	for _, line := range strings.Split(string(head), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "id:") {
			id := strings.Trim(strings.TrimSpace(line[3:]), `"'`)
			if id != "" && !strings.ContainsAny(id, " \t/\\") {
				return id
			}
			return ""
		}
	}
	return ""
}
