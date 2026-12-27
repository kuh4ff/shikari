package main

// GitHub release self-update (0.162.10): `shikari update` checks
// the latest release of kuh4ff/shikari, shows a notice when this
// build is older, and — only with explicit consent (interactive
// prompt or --yes) — downloads the platform archive, verifies it
// against the release checksums.txt (SHA-256) BEFORE extracting,
// runs the staged binary's `version` to prove it is the expected
// release, then atomically replaces the running binary (Windows:
// rename the running .exe aside first, the only way Windows
// allows replacing it; rollback copy kept either way).
//
// `shikari update --check` only reports (exit 0 up to date,
// exit 2 update available, exit 1 check failed/offline named).
// The legacy local-state updater (brains/catalog/tools/rebuild,
// plan/77) is unchanged under `shikari update --local`; its old
// flags (--dry-run/--check-only/--source/--rebuild/--payloads/
// --port) still route there so existing scripts keep working.
//
// Bare `shikari` and `shikari doctor` show a CACHED notice: the
// last check result lives in the user cache dir for 24h, so
// startup does not hit the network every run. Bare start prints
// the cached notice (stderr, before the TUI) and refreshes a
// stale/missing cache in the background — offline is silent
// there. Doctor never fetches on a cold cache; with a stale
// cache it refreshes once (bounded) and names offline as a WARN
// with the stale result, never a FAIL. SHIKARI_NO_UPDATE_CHECK=1
// disables the passive notices (explicit `update` still works).
// SHIKARI_UPDATE_API_URL overrides the releases endpoint
// (mirror/test); asset downloads must then be https, or http on
// localhost only — with the default endpoint the API call is
// pinned to api.github.com and asset downloads to github.com
// https URLs (redirect hops to GitHub's asset CDN hosts only).

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"compress/gzip"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"
)

const (
	ghUpdateRepo       = "kuh4ff/shikari"
	ghUpdateDefaultAPI = "https://api.github.com/repos/" + ghUpdateRepo + "/releases/latest"
	ghUpdateCacheTTL   = 24 * time.Hour
	ghUpdateMaxArchive = 200 << 20 // 200 MiB download cap
	ghUpdateMaxBinary  = 300 << 20 // 300 MiB extracted cap
)

// Injectable seams for tests (local release server, fake clock).
var (
	ghUpdateNow    = time.Now
	ghUpdateClient = &http.Client{Timeout: 5 * time.Minute}
)

type ghAsset struct {
	Name               string `json:"name"`
	BrowserDownloadURL string `json:"browser_download_url"`
	Size               int64  `json:"size"`
}

type ghRelease struct {
	TagName string    `json:"tag_name"`
	HTMLURL string    `json:"html_url"`
	Assets  []ghAsset `json:"assets"`
}

func (r *ghRelease) version() string {
	return strings.TrimPrefix(strings.TrimSpace(r.TagName), "v")
}

func (r *ghRelease) asset(name string) (ghAsset, bool) {
	for _, a := range r.Assets {
		if a.Name == name {
			return a, true
		}
	}
	return ghAsset{}, false
}

// parseSemver parses X.Y.Z with an optional -prerelease suffix
// (a leading v is tolerated). ok=false for anything else.
func parseSemver(s string) (parts [3]int, pre string, ok bool) {
	s = strings.TrimPrefix(strings.TrimSpace(s), "v")
	if i := strings.IndexByte(s, '+'); i >= 0 {
		s = s[:i]
	}
	if i := strings.IndexByte(s, '-'); i >= 0 {
		pre, s = s[i+1:], s[:i]
	}
	fields := strings.Split(s, ".")
	if len(fields) != 3 {
		return parts, "", false
	}
	for i, f := range fields {
		n, err := strconv.Atoi(f)
		if err != nil || n < 0 {
			return parts, "", false
		}
		parts[i] = n
	}
	return parts, pre, true
}

// compareSemver returns -1/0/+1 for a vs b. A release outranks
// its own prereleases (0.162.10 > 0.162.10-rc1); two prereleases
// of the same X.Y.Z compare lexically (enough for update
// notices). Unparseable versions sort below parseable ones, so a
// dev build (0.1.0-phase0 parses; "dev" would not) still gets a
// notice instead of silence.
func compareSemver(a, b string) int {
	pa, prea, oka := parseSemver(a)
	pb, preb, okb := parseSemver(b)
	if oka != okb {
		if oka {
			return 1
		}
		return -1
	}
	if !oka {
		return strings.Compare(a, b)
	}
	for i := 0; i < 3; i++ {
		if pa[i] != pb[i] {
			if pa[i] < pb[i] {
				return -1
			}
			return 1
		}
	}
	switch {
	case prea == preb:
		return 0
	case prea == "":
		return 1
	case preb == "":
		return -1
	default:
		return strings.Compare(prea, preb)
	}
}

func ghUpdateAPIURL() string {
	if v := strings.TrimSpace(os.Getenv("SHIKARI_UPDATE_API_URL")); v != "" {
		return v
	}
	return ghUpdateDefaultAPI
}

func ghUpdateOptedOut() bool {
	v := strings.TrimSpace(os.Getenv("SHIKARI_NO_UPDATE_CHECK"))
	return v != "" && v != "0"
}

// The updater talks to TWO different GitHub hosts and each is
// pinned separately: the releases API lives on api.github.com,
// the asset browser_download_url on github.com. One shared
// validator pinned to github.com refused the API call itself
// ("refusing asset host api.github.com"), so --check could
// never succeed with the default endpoint.
type ghUpdateKind int

const (
	ghUpdateAPI ghUpdateKind = iota
	ghUpdateAsset
)

// parseUpdateURL parses raw and enforces the scheme rule shared
// by both kinds: https always, except http on loopback (local
// mirror / test server).
func parseUpdateURL(raw string) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return nil, fmt.Errorf("update: bad download URL %q", raw)
	}
	loopback := u.Hostname() == "localhost"
	if ip := net.ParseIP(u.Hostname()); ip != nil && ip.IsLoopback() {
		loopback = true
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !loopback {
			return nil, fmt.Errorf("update: refusing non-https download URL %q (http allowed on localhost only)", raw)
		}
	default:
		return nil, fmt.Errorf("update: refusing download URL scheme %q", u.Scheme)
	}
	return u, nil
}

// validateAPIURL pins the releases-API call to the configured
// endpoint's host: api.github.com with the default endpoint, or
// exactly the SHIKARI_UPDATE_API_URL mirror host when overridden.
func validateAPIURL(raw string) error {
	u, err := parseUpdateURL(raw)
	if err != nil {
		return err
	}
	cfg, err := url.Parse(ghUpdateAPIURL())
	if err != nil || cfg.Host == "" {
		return fmt.Errorf("update: bad SHIKARI_UPDATE_API_URL %q", ghUpdateAPIURL())
	}
	if !strings.EqualFold(u.Host, cfg.Host) {
		return fmt.Errorf("update: refusing API host %q (expected %s)", u.Hostname(), cfg.Hostname())
	}
	return nil
}

// validateDownloadURL pins where an update archive may come
// from. With the default GitHub endpoint the asset host must be
// github.com, so a tampered API response cannot point the
// updater at an arbitrary https host. With a mirror/test
// endpoint override, any https (or loopback http) host the
// mirror names is accepted, as before.
func validateDownloadURL(raw string) error {
	u, err := parseUpdateURL(raw)
	if err != nil {
		return err
	}
	if ghUpdateAPIURL() == ghUpdateDefaultAPI && u.Hostname() != "github.com" {
		return fmt.Errorf("update: refusing asset host %q (expected github.com)", u.Hostname())
	}
	return nil
}

// ghAssetRedirectHosts are the CDN hosts github.com redirects
// release-asset downloads to. Redirect hops were previously
// followed unchecked, which would have let a github.com URL
// bounce the download anywhere; now every hop is validated.
var ghAssetRedirectHosts = map[string]bool{
	"github.com":                           true,
	"objects.githubusercontent.com":        true,
	"release-assets.githubusercontent.com": true,
}

// validateUpdateRedirect validates one redirect hop for kind.
// Default endpoint: API hops stay on api.github.com, asset hops
// stay on github.com / its asset CDN. Mirror override: scheme
// rule only (the mirror may redirect to its own CDN).
func validateUpdateRedirect(kind ghUpdateKind, raw string) error {
	u, err := parseUpdateURL(raw)
	if err != nil {
		return err
	}
	if ghUpdateAPIURL() != ghUpdateDefaultAPI {
		return nil
	}
	if kind == ghUpdateAPI {
		if u.Hostname() != "api.github.com" {
			return fmt.Errorf("update: refusing API redirect host %q (expected api.github.com)", u.Hostname())
		}
		return nil
	}
	if !ghAssetRedirectHosts[u.Hostname()] {
		return fmt.Errorf("update: refusing asset redirect host %q (expected github.com or its asset CDN)", u.Hostname())
	}
	return nil
}

func ghUpdateGet(ctx context.Context, kind ghUpdateKind, rawURL string, maxBytes int64) ([]byte, error) {
	validate := validateDownloadURL
	if kind == ghUpdateAPI {
		validate = validateAPIURL
	}
	if err := validate(rawURL); err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "SHIKARI/"+version+" (update)")
	req.Header.Set("Accept", "application/vnd.github+json")
	// Clone so the shared client is never mutated; validate
	// every redirect hop for this kind, cap the chain.
	client := *ghUpdateClient
	client.CheckRedirect = func(r *http.Request, via []*http.Request) error {
		if len(via) >= 10 {
			return fmt.Errorf("update: too many redirects")
		}
		return validateUpdateRedirect(kind, r.URL.String())
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		if isGitHubRateLimit(resp.StatusCode, resp.Header, body) {
			return nil, &ghRateLimitError{Status: resp.Status, Reset: rateLimitResetHint(resp.Header)}
		}
		return nil, fmt.Errorf("GET %s: %s", rawURL, resp.Status)
	}
	return io.ReadAll(io.LimitReader(resp.Body, maxBytes+1))
}

func fetchLatestRelease(ctx context.Context) (*ghRelease, error) {
	api := ghUpdateAPIURL()
	body, err := ghUpdateGet(ctx, ghUpdateAPI, api, 4<<20)
	if err != nil {
		return nil, fmt.Errorf("update check failed (%s): %w", updateCheckFailureKind(err), err)
	}
	var rel ghRelease
	if err := json.Unmarshal(body, &rel); err != nil {
		return nil, fmt.Errorf("update check: release response does not parse: %w", err)
	}
	if _, _, ok := parseSemver(rel.version()); !ok {
		return nil, fmt.Errorf("update check: latest release tag %q is not a version", rel.TagName)
	}
	return &rel, nil
}

// ghAssetName is the release archive for a platform, matching
// the published asset naming (shikari_<ver>_<os>_<arch>.tar.gz,
// windows .zip).
func ghAssetName(ver, goos, goarch string) string {
	ext := "tar.gz"
	if goos == "windows" {
		ext = "zip"
	}
	return fmt.Sprintf("shikari_%s_%s_%s.%s", ver, goos, goarch, ext)
}

// parseChecksums reads checksums.txt lines "<sha256>  <name>".
func parseChecksums(data []byte) map[string]string {
	out := map[string]string{}
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(strings.TrimSpace(line))
		if len(fields) == 2 && len(fields[0]) == 64 {
			out[strings.TrimPrefix(fields[1], "*")] = strings.ToLower(fields[0])
		}
	}
	return out
}

// --- 24h notice cache -------------------------------------------------

type ghUpdateCache struct {
	CheckedAt  time.Time `json:"checked_at"`
	Latest     string    `json:"latest"`
	ReleaseURL string    `json:"release_url,omitempty"`
	// NEXT25 popup choices, persisted beside the check result:
	// SkippedVersion = "Skip this version" (never pop up for it
	// again; a newer release still pops up). LaterVersion +
	// LaterUntil = "Later" snooze for that version only.
	SkippedVersion string    `json:"skipped_version,omitempty"`
	LaterVersion   string    `json:"later_version,omitempty"`
	LaterUntil     time.Time `json:"later_until,omitempty"`
}

func ghUpdateCachePath() string {
	if v := strings.TrimSpace(os.Getenv("SHIKARI_UPDATE_CACHE_FILE")); v != "" {
		return v
	}
	dir, err := os.UserCacheDir()
	if err != nil || dir == "" {
		home, herr := os.UserHomeDir()
		if herr != nil || home == "" {
			return ""
		}
		dir = filepath.Join(home, ".cache")
	}
	return filepath.Join(dir, "shikari", "update-check.json")
}

func loadUpdateCache() (ghUpdateCache, bool) {
	path := ghUpdateCachePath()
	if path == "" {
		return ghUpdateCache{}, false
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return ghUpdateCache{}, false
	}
	var c ghUpdateCache
	if err := json.Unmarshal(data, &c); err != nil || c.Latest == "" {
		return ghUpdateCache{}, false
	}
	return c, true
}

func saveUpdateCache(rel *ghRelease) {
	path := ghUpdateCachePath()
	if path == "" {
		return
	}
	next := ghUpdateCache{
		CheckedAt:  ghUpdateNow().UTC(),
		Latest:     rel.version(),
		ReleaseURL: rel.HTMLURL,
	}
	// Preserve the user's popup choices across a cache refresh:
	// a Skip/Later for the version still latest must survive,
	// or the popup would nag again on the next start. A choice
	// for an older version is dropped (newer release pops up).
	if old, ok := loadUpdateCache(); ok {
		if old.SkippedVersion == next.Latest {
			next.SkippedVersion = old.SkippedVersion
		}
		if old.LaterVersion == next.Latest {
			next.LaterVersion, next.LaterUntil = old.LaterVersion, old.LaterUntil
		}
	}
	data, err := json.Marshal(next)
	if err != nil {
		return
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return
	}
	_ = os.Rename(tmp, path)
}

func updateNoticeLine(current, latest, releaseURL string) string {
	line := fmt.Sprintf("update available: shikari %s -> %s — run `shikari update` (or `shikari update --check`)", current, latest)
	if releaseURL != "" {
		line += "  " + releaseURL
	}
	return line
}

// cachedUpdateNotice returns the notice to show passively (bare
// start) and whether the cache needs a background refresh. It
// never touches the network.
func cachedUpdateNotice() (notice string, stale bool) {
	if ghUpdateOptedOut() {
		return "", false
	}
	c, ok := loadUpdateCache()
	if !ok {
		return "", true
	}
	stale = ghUpdateNow().Sub(c.CheckedAt) > ghUpdateCacheTTL
	if compareSemver(version, c.Latest) < 0 && !updateChoiceSuppresses(c, c.Latest) {
		notice = updateNoticeLine(version, c.Latest, c.ReleaseURL)
	}
	return notice, stale
}

// refreshUpdateCache fetches the latest release and rewrites the
// cache. Errors are returned for doctor to name; bare start
// ignores them (offline silent there).
func refreshUpdateCache(ctx context.Context) (*ghRelease, error) {
	rel, err := fetchLatestRelease(ctx)
	if err != nil {
		return nil, err
	}
	saveUpdateCache(rel)
	return rel, nil
}

// bareUpdateNotice is the passive startup notice for bare
// `shikari` (TUI): cached line on stderr before the TUI opens,
// stale/missing cache refreshed in the background (the TUI is
// long-lived, so the refresh lands for the next start; a failed
// refresh — offline — is silent by design).
func bareUpdateNotice() {
	notice, stale := cachedUpdateNotice()
	if notice != "" {
		fmt.Fprintln(os.Stderr, notice)
	}
	if stale && !ghUpdateOptedOut() {
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
			defer cancel()
			_, _ = refreshUpdateCache(ctx)
		}()
	}
}

// doctorUpdateCheck is doctor's update line: cache-first, one
// bounded refresh only when a cache exists but is stale, offline
// named as WARN with the stale result (never FAIL).
func doctorUpdateCheck() doctorCheck {
	if ghUpdateOptedOut() {
		return doctorCheck{"update", "PASS", "passive update check disabled (SHIKARI_NO_UPDATE_CHECK); `shikari update --check` still works", ""}
	}
	c, ok := loadUpdateCache()
	if !ok {
		return doctorCheck{"update", "WARN",
			fmt.Sprintf("shikari %s; no cached update check yet (doctor does not fetch on a cold cache)", version),
			"run `shikari update --check` once; bare `shikari` then keeps the 24h cache fresh"}
	}
	note := "cached " + c.CheckedAt.Format("2006-01-02 15:04 UTC")
	if ghUpdateNow().Sub(c.CheckedAt) > ghUpdateCacheTTL {
		ctx, cancel := context.WithTimeout(context.Background(), 4*time.Second)
		rel, err := refreshUpdateCache(ctx)
		cancel()
		if err != nil {
			note += "; refresh failed (offline?) — showing stale cache"
		} else {
			c = ghUpdateCache{CheckedAt: ghUpdateNow().UTC(), Latest: rel.version(), ReleaseURL: rel.HTMLURL}
			note = "refreshed just now"
		}
	}
	if compareSemver(version, c.Latest) < 0 {
		return doctorCheck{"update", "WARN",
			fmt.Sprintf("%s (%s)", updateNoticeLine(version, c.Latest, c.ReleaseURL), note),
			"run `shikari update` (asks before downloading; checksum-verified)"}
	}
	return doctorCheck{"update", "PASS",
		fmt.Sprintf("shikari %s is the latest known release (%s)", version, note), ""}
}

// --- download, verify, replace ----------------------------------------

// extractStagedBinary pulls the single shikari(.exe) entry out
// of a verified archive into dest (same directory as the running
// binary, so the final rename is atomic). Any other entry is
// ignored; path traversal in entry names is irrelevant because
// only the exact base name is written, to our own dest path.
func extractStagedBinary(archivePath, assetName, dest string) error {
	want := "shikari"
	if strings.HasSuffix(assetName, ".zip") {
		want = "shikari.exe"
	}
	write := func(r io.Reader) error {
		out, err := os.OpenFile(dest, os.O_WRONLY|os.O_CREATE|os.O_TRUNC, 0o755)
		if err != nil {
			return err
		}
		n, err := io.Copy(out, io.LimitReader(r, ghUpdateMaxBinary+1))
		if err == nil && n > ghUpdateMaxBinary {
			err = fmt.Errorf("update: extracted binary exceeds %d bytes cap", ghUpdateMaxBinary)
		}
		if err == nil {
			err = out.Sync()
		}
		if cerr := out.Close(); err == nil {
			err = cerr
		}
		if err != nil {
			_ = os.Remove(dest)
			return err
		}
		return os.Chmod(dest, 0o755)
	}
	if strings.HasSuffix(assetName, ".zip") {
		zr, err := zip.OpenReader(archivePath)
		if err != nil {
			return fmt.Errorf("update: archive does not open: %w", err)
		}
		defer zr.Close()
		for _, f := range zr.File {
			if filepath.Base(f.Name) != want || f.FileInfo().IsDir() {
				continue
			}
			rc, err := f.Open()
			if err != nil {
				return err
			}
			defer rc.Close()
			return write(rc)
		}
		return fmt.Errorf("update: archive %s holds no %s", assetName, want)
	}
	f, err := os.Open(archivePath)
	if err != nil {
		return err
	}
	defer f.Close()
	gz, err := gzip.NewReader(f)
	if err != nil {
		return fmt.Errorf("update: archive is not gzip: %w", err)
	}
	tr := tar.NewReader(gz)
	for {
		hdr, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			return fmt.Errorf("update: archive does not read: %w", err)
		}
		if filepath.Base(hdr.Name) == want && hdr.Typeflag == tar.TypeReg {
			return write(tr)
		}
	}
	return fmt.Errorf("update: archive %s holds no %s", assetName, want)
}

// verifyStagedVersion runs the staged binary's `version` and
// requires it to report the expected release before anything is
// replaced. A checksum-valid but wrong/corrupt binary aborts
// here with the running binary untouched.
func verifyStagedVersion(staged, want string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, staged, "version").CombinedOutput()
	if err != nil {
		return fmt.Errorf("update: staged binary does not run (`version` failed: %v): %s", err, strings.TrimSpace(string(out)))
	}
	first := strings.SplitN(strings.TrimSpace(string(out)), "\n", 2)[0]
	if !strings.Contains(first, want) {
		return fmt.Errorf("update: staged binary reports %q, expected version %s — refusing to install", first, want)
	}
	return nil
}

// atomicReplace swaps staged over exe. A rollback copy
// (exe.bak-prev) is kept. Unix: rename is atomic. Windows: the
// running .exe cannot be overwritten but CAN be renamed aside,
// so exe -> exe.old-<ts>, staged -> exe, and on failure the old
// binary is renamed back. Returns the rollback path.
func atomicReplace(exe, staged, goos string) (string, error) {
	backup := exe + ".bak-prev"
	_ = os.Remove(backup)
	if err := os.Link(exe, backup); err != nil {
		// Cross-device or FS without hardlinks: copy instead.
		if cerr := copyFile(exe, backup); cerr != nil {
			return "", fmt.Errorf("update: rollback backup failed, not replacing: %w", cerr)
		}
		_ = os.Chmod(backup, 0o755)
	}
	if goos == "windows" {
		old := fmt.Sprintf("%s.old-%d", exe, ghUpdateNow().Unix())
		if err := os.Rename(exe, old); err != nil {
			return "", fmt.Errorf("update: could not rename running binary aside: %w", err)
		}
		if err := os.Rename(staged, exe); err != nil {
			if rerr := os.Rename(old, exe); rerr != nil {
				return "", fmt.Errorf("update: install rename failed (%v) AND rollback rename failed (%v) — old binary is at %s, rename it back by hand", err, rerr, old)
			}
			return "", fmt.Errorf("update: install rename failed, old binary restored: %w", err)
		}
		// The .old file is the still-mapped previous binary;
		// it can only be deleted after this process exits.
		// Best-effort now, named in the output either way.
		_ = os.Remove(old)
		return backup, nil
	}
	if err := os.Rename(staged, exe); err != nil {
		return "", fmt.Errorf("update: atomic replace failed (old binary untouched): %w", err)
	}
	return backup, nil
}

// applyReleaseUpdate downloads, checksum-verifies, stages,
// version-proves and atomically installs rel over exePath.
func applyReleaseUpdate(ctx context.Context, rel *ghRelease, exePath string, out io.Writer) error {
	latest := rel.version()
	assetName := ghAssetName(latest, runtime.GOOS, runtime.GOARCH)
	asset, ok := rel.asset(assetName)
	if !ok {
		var names []string
		for _, a := range rel.Assets {
			names = append(names, a.Name)
		}
		return fmt.Errorf("update: release v%s has no asset for %s/%s (want %s; release holds: %s) — install manually from %s",
			latest, runtime.GOOS, runtime.GOARCH, assetName, strings.Join(names, ", "), rel.HTMLURL)
	}
	sumsAsset, ok := rel.asset("checksums.txt")
	if !ok {
		return fmt.Errorf("update: release v%s has no checksums.txt — refusing unverified download", latest)
	}
	sumsData, err := ghUpdateGet(ctx, ghUpdateAsset, sumsAsset.BrowserDownloadURL, 1<<20)
	if err != nil {
		return fmt.Errorf("update: checksums.txt download failed: %w", err)
	}
	wantSHA, ok := parseChecksums(sumsData)[assetName]
	if !ok {
		return fmt.Errorf("update: checksums.txt has no entry for %s — refusing unverified download", assetName)
	}

	exeDir := filepath.Dir(exePath)
	tmpDir, err := os.MkdirTemp(exeDir, ".shikari-update-")
	if err != nil {
		return fmt.Errorf("update: cannot write next to %s (%v) — reinstall with the install script or re-run with permission for that directory", exePath, err)
	}
	defer os.RemoveAll(tmpDir)

	fmt.Fprintf(out, "update: downloading %s (v%s)...\n", assetName, latest)
	archive, err := ghUpdateGet(ctx, ghUpdateAsset, asset.BrowserDownloadURL, ghUpdateMaxArchive)
	if err != nil {
		return fmt.Errorf("update: download failed: %w", err)
	}
	if int64(len(archive)) > ghUpdateMaxArchive {
		return fmt.Errorf("update: archive exceeds %d bytes cap — refusing", ghUpdateMaxArchive)
	}
	archivePath := filepath.Join(tmpDir, assetName)
	if err := os.WriteFile(archivePath, archive, 0o644); err != nil {
		return err
	}
	gotSHA, err := sha256File(archivePath)
	if err != nil {
		return err
	}
	if gotSHA != wantSHA {
		return fmt.Errorf("update: CHECKSUM MISMATCH for %s (want %s, got %s) — refusing to install, current binary untouched", assetName, wantSHA, gotSHA)
	}
	fmt.Fprintf(out, "update: checksum verified (sha256 %s...)\n", wantSHA[:12])

	staged := filepath.Join(tmpDir, "shikari-staged")
	if runtime.GOOS == "windows" {
		staged += ".exe"
	}
	if err := extractStagedBinary(archivePath, assetName, staged); err != nil {
		return err
	}
	if err := verifyStagedVersion(staged, latest); err != nil {
		return err
	}
	// Move staged next to exe (same dir => rename is atomic;
	// tmpDir is already inside exeDir, so this is same-device).
	finalStaged := filepath.Join(exeDir, ".shikari-update-staged")
	if runtime.GOOS == "windows" {
		finalStaged += ".exe"
	}
	_ = os.Remove(finalStaged)
	if err := os.Rename(staged, finalStaged); err != nil {
		return fmt.Errorf("update: staging next to binary failed: %w", err)
	}
	backup, err := atomicReplace(exePath, finalStaged, runtime.GOOS)
	if err != nil {
		_ = os.Remove(finalStaged)
		return err
	}
	fmt.Fprintf(out, "update: shikari %s installed at %s (rollback copy: %s)\n", latest, exePath, backup)
	fmt.Fprintf(out, "update: this process is still %s; the next `shikari` run uses %s\n", version, latest)
	return nil
}

// cmdGitHubUpdate is `shikari update [--check] [--yes]`.
func cmdGitHubUpdate(args []string, stdin io.Reader, stdout io.Writer, interactive bool) error {
	checkOnly, yes := false, false
	for _, a := range args {
		switch a {
		case "--check":
			checkOnly = true
		case "--yes", "-y":
			yes = true
		default:
			return fmt.Errorf("update: unknown flag %q (usage: shikari update [--check] [--yes] | shikari update --local [--dry-run|--check-only] [--source <dir>] [--rebuild] [--payloads])", a)
		}
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	rel, err := fetchLatestRelease(ctx)
	if err != nil {
		return err
	}
	saveUpdateCache(rel)
	latest := rel.version()
	if compareSemver(version, latest) >= 0 {
		fmt.Fprintf(stdout, "update: shikari %s is up to date (latest release v%s, %s)\n", version, latest, rel.HTMLURL)
		return nil
	}
	fmt.Fprintln(stdout, updateNoticeLine(version, latest, rel.HTMLURL))
	if checkOnly {
		return errUpdateAvailable // exit 2: available, not an error
	}
	if !yes {
		if !interactive {
			return fmt.Errorf("update: not downloading without consent — re-run interactively or pass --yes")
		}
		fmt.Fprintf(stdout, "Download and install shikari %s now? The archive is checksum-verified before replacing %s. [y/N] ", latest, "the current binary")
		line, _ := bufio.NewReader(stdin).ReadString('\n')
		answer := strings.ToLower(strings.TrimSpace(line))
		if answer != "y" && answer != "yes" {
			fmt.Fprintln(stdout, "update: cancelled — nothing downloaded")
			return nil
		}
	}
	exe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("update: cannot locate current binary: %w", err)
	}
	if resolved, rerr := filepath.EvalSymlinks(exe); rerr == nil && resolved != exe {
		fmt.Fprintf(stdout, "update: %s is a symlink; updating its target %s\n", exe, resolved)
		exe = resolved
	}
	return applyReleaseUpdate(ctx, rel, exe, stdout)
}

func stdinIsTerminal() bool {
	fi, err := os.Stdin.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

// cmdUpdate routes: bare/--check/--yes = GitHub release update;
// --local or any historic local-updater flag = cmdUpdateLocal.
func cmdUpdate(args []string) error {
	local := false
	var rest []string
	for _, a := range args {
		switch {
		case a == "--local":
			local = true
		case a == "--dry-run" || a == "--check-only" || a == "--rebuild" ||
			a == "--payloads" || a == "--safe" ||
			a == "--source" || strings.HasPrefix(a, "--source=") ||
			a == "--port" || strings.HasPrefix(a, "--port="):
			local = true
			rest = append(rest, a)
		default:
			rest = append(rest, a)
		}
	}
	if local {
		// GitHub-only flags mixed into local mode are an error,
		// not silently ignored.
		for _, a := range rest {
			if a == "--check" || a == "--yes" || a == "-y" {
				return fmt.Errorf("update: %s is for the GitHub update; local mode uses --check-only (see `shikari help update`)", a)
			}
		}
		return cmdUpdateLocal(rest)
	}
	return cmdGitHubUpdate(rest, os.Stdin, os.Stdout, stdinIsTerminal())
}

// --- rate-limit vs offline (NEXT32) ---------------------------------
//
// Lane A: GitHub API 403 (unauthenticated rate limit, shared
// egress IP) was reported as "offline or GitHub unreachable" -
// wrong wajah, wrong next step. 403/429 with rate-limit
// headers/body is now named as a rate limit with retry
// guidance in both the --check and popup paths; only a real
// transport failure is offline/unreachable.

type ghRateLimitError struct {
	Status string
	Reset  string // human reset/retry hint, may be ""
}

func (e *ghRateLimitError) Error() string {
	msg := "GitHub API rate limit (" + e.Status + "): unauthenticated limit (60/hr per IP) exhausted"
	if e.Reset != "" {
		msg += "; " + e.Reset
	}
	return msg + "; retry later, or set GITHUB_TOKEN to raise the limit - you are NOT offline"
}

// isGitHubRateLimit reports whether a response is GitHub's
// rate-limit refusal: 429 always, 403 only with rate-limit
// evidence (remaining=0 header or "rate limit" body) so a
// plain forbidden is not misnamed.
func isGitHubRateLimit(status int, h http.Header, body []byte) bool {
	if status == http.StatusTooManyRequests {
		return true
	}
	if status != http.StatusForbidden {
		return false
	}
	if strings.TrimSpace(h.Get("X-RateLimit-Remaining")) == "0" {
		return true
	}
	return strings.Contains(strings.ToLower(string(body)), "rate limit")
}

func rateLimitResetHint(h http.Header) string {
	if ra := strings.TrimSpace(h.Get("Retry-After")); ra != "" {
		return "retry after " + ra + "s (Retry-After)"
	}
	if reset := strings.TrimSpace(h.Get("X-RateLimit-Reset")); reset != "" {
		if unix, err := strconv.ParseInt(reset, 10, 64); err == nil {
			return "limit resets at " + time.Unix(unix, 0).UTC().Format("15:04 UTC")
		}
	}
	return ""
}

// updateCheckFailureKind names the failure class for user
// text: rate limit vs offline/unreachable vs other.
func updateCheckFailureKind(err error) string {
	var rl *ghRateLimitError
	if errorAsRateLimit(err, &rl) {
		return "GitHub API rate limit, not offline - retry later or set GITHUB_TOKEN"
	}
	return "offline or GitHub unreachable"
}

func errorAsRateLimit(err error, target **ghRateLimitError) bool {
	for err != nil {
		if rl, ok := err.(*ghRateLimitError); ok {
			*target = rl
			return true
		}
		type unwrapper interface{ Unwrap() error }
		u, ok := err.(unwrapper)
		if !ok {
			return false
		}
		err = u.Unwrap()
	}
	return false
}
