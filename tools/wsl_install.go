package tools

// WSL pack installer (lane F, 19 Dec 2026): auto-download/install
// of linux-only catalog tools INSIDE the WSL distro, so a new
// Windows user never runs a manual apt command.
//
// Root cause this fixes: InstallContext's platform gate refused
// every linux-only tool on Windows even with a working WSL
// distro, and the setup wizard's WSL step only printed manual
// `wsl -d <distro> sudo apt install ...` hints. Execution inside
// WSL existed (WSLCommand, modules/external resolveLinuxTool);
// installation inside WSL did not. 132/132 linux-only catalog
// entries are method=apt, so apt is the pack path; go/pip are
// implemented generically for future catalog entries.
//
// Safety shape:
//   - Package names are validated against a strict regex and a
//     metapackage blocklist (never kali-linux-default ~13GB)
//     before they reach an argv. No shell string is built from
//     catalog data; every guest command is argv via wsl.exe.
//   - apt verifies GPG-signed repo metadata and .deb hashes
//     itself; the installed version is recorded via dpkg-query.
//     go installs keep the default checksum DB (GOSUMDB);
//     github-release is not auto-installed into WSL (no package
//     manager owns it) and reports WARN with the source URL.
//   - Disk guard: after `apt-get update`, a --simulate run
//     estimates additional disk; install refuses to start when
//     host free space < estimate + 512MB headroom. The guest
//     df is NOT trusted for this (sparse vhdx reports ~1TB).
//     apt 3.x --simulate prints Inst/Conf lines only (no size
//     lines, live-proven 19 Dec 2026), so the estimate sums
//     apt-cache Installed-Size over the simulate Inst set;
//     host free space is measured on the distro BasePath
//     volume from the Lxss registry, not the bundled dir.
//   - Resume: per-tool state in ~/.shikari/wsl-install-state.json
//     (SHIKARI_WSL_STATE overrides). A re-run skips verified
//     tools, retries failed ones, and skips apt-get update when
//     it succeeded within 24h.
//   - Progress: every step emits PASS/WARN/FAIL events through
//     the caller's callback; nothing is silent.

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"
)

// WSLInstallEvent is one progress line of a pack install.
type WSLInstallEvent struct {
	Status string // PASS | WARN | FAIL | INFO
	Tool   string // "" for pack-level events
	Detail string
}

// WSLPackOptions controls InstallWSLPack.
type WSLPackOptions struct {
	// Pack: "core" | "all" | "category:<cat>" | tool name.
	Pack string
	// Progress receives every event; nil = silent (tests).
	Progress func(WSLInstallEvent)
	// HostFreeBytes reports free bytes on the volume that will
	// grow (the WSL vhdx volume). nil = the distro BasePath
	// volume from the Lxss registry, falling back to CheckDisk
	// (bundled dir volume) when the registry read fails.
	HostFreeBytes func() (uint64, error)
}

// WSLPackResult is the distinct-count outcome of a pack install.
// Installed+Ran are verified inside the guest; Blocked names the
// reason per tool. Counts are distinct catalog tools.
type WSLPackResult struct {
	Distro    string
	DistroID  string // /etc/os-release ID, e.g. "kali"
	Planned   int
	Already   int // present before this run (verified)
	Installed int // installed + verified by this run
	Failed    int
	Blocked   map[string]string // tool -> reason
	Versions  map[string]string // tool -> dpkg version (apt)
}

func (r *WSLPackResult) emit(opts WSLPackOptions, status, tool, detail string) {
	if opts.Progress != nil {
		opts.Progress(WSLInstallEvent{Status: status, Tool: tool, Detail: detail})
	}
}

// wslCorePack is the small first-run pack: high-value web/recon
// tools, bounded disk. Intersected with the linux-only catalog
// at plan time, so a catalog rename degrades to a smaller pack,
// never an error.
var wslCorePack = []string{
	"nmap", "nikto", "whatweb", "openssl",
	"wfuzz", "hydra", "dnsrecon",
}

// WSLCorePack returns the core-pack tool names (copy). Doctor
// and the setup wizard probe exactly this set, so a completed
// core install reads PASS and a missing pack reads WARN - the
// old hand-written sample (john/hashcat/msfconsole, never in
// core) could never pass for a core-pack user.
func WSLCorePack() []string {
	return append([]string{}, wslCorePack...)
}

// Lane E4/F1 WSL tier packs (20 Dec 2026): the only linux-only
// tools that belong in an apt pack. Tier1 = web-chain value (16),
// Tier2 = network/offline on-demand (18). The other linux-only
// rows are WIN-FIX/WIN-SOURCE/WIN-PRESENT (Windows route),
// SUPERSEDED, CATALOG or MANUAL -- packing them is burden, not
// coverage, and manual/superseded names are refused below.
// Installing a tier is one user-approved setup action, never
// silent; presence is probed per binary after install, and a
// kali boot failure is wsl-boot-failed, not missing-wsl.
var wslTier1Pack = []string{
	"cewl", "cloud-enum", "commix", "dig", "exploitdb", "joomscan",
	"lbd", "massdns", "nikto", "sslscan", "testssl", "urlcrazy",
	"whatweb", "whois", "wpscan", "xsser",
}
var wslTier2Pack = []string{
	"bbqsql", "fping", "hydra", "john", "socat",
	"tcpdump", "traceroute",
}

// WSLTierPack returns a tier pack copy (1 or 2), nil otherwise.
func WSLTierPack(tier int) []string {
	switch tier {
	case 1:
		return append([]string{}, wslTier1Pack...)
	case 2:
		return append([]string{}, wslTier2Pack...)
	}
	return nil
}

// aptPackageRe is the only shape allowed to reach apt argv.
var aptPackageRe = regexp.MustCompile(`^[a-z0-9][a-z0-9+.-]*$`)

// aptMetapackageBlocklist: never auto-install these, whatever
// the catalog says. kali-linux-default alone is ~13GB.
var aptMetapackageBlocklist = map[string]bool{
	"kali-linux-default": true, "kali-linux-large": true,
	"kali-linux-everything": true, "kali-linux-headless": true,
	"kali-tools-top10": true,
}

func validAptPackage(pkg string) bool {
	return aptPackageRe.MatchString(pkg) && !aptMetapackageBlocklist[pkg]
}

// linuxOnlyTools returns the distinct linux-only catalog entries
// for this OS (on Windows: platforms without windows/*).
func linuxOnlyTools(cat *Catalog) []*Tool {
	var out []*Tool
	for i := range cat.Tools {
		t := &cat.Tools[i]
		if !t.SupportsCurrentOS() {
			out = append(out, t)
		}
	}
	return out
}

// PlanWSLPack selects the linux-only tools a pack name covers.
// Pure (no guest calls) so it is unit-testable anywhere.
func PlanWSLPack(cat *Catalog, pack string) ([]*Tool, error) {
	linux := linuxOnlyTools(cat)
	switch {
	case strings.HasPrefix(pack, "list:"):
		// Lane F: one apt run for the whole missing-tools list.
		want := map[string]bool{}
		for _, n := range strings.Split(strings.TrimPrefix(pack, "list:"), ",") {
			if n = strings.TrimSpace(n); n != "" {
				want[n] = true
			}
		}
		var out []*Tool
		for _, t := range linux {
			if want[t.Name] || want[t.Binary] {
				out = append(out, t)
				delete(want, t.Name)
				delete(want, t.Binary)
			}
		}
		if len(want) > 0 {
			var left []string
			for n := range want {
				left = append(left, n)
			}
			sort.Strings(left)
			return nil, fmt.Errorf("wsl pack list: no linux-only catalog tool(s) %s", strings.Join(left, ","))
		}
		return out, nil
	case pack == "tier1" || pack == "tier2":
		want := map[string]bool{}
		names := wslTier1Pack
		if pack == "tier2" {
			names = wslTier2Pack
		}
		for _, n := range names {
			want[n] = true
		}
		var out []*Tool
		for _, t := range linux {
			if want[t.Name] || want[t.Binary] {
				out = append(out, t)
				delete(want, t.Name)
				delete(want, t.Binary)
			}
		}
		// A tier name that is no longer linux-only (catalog
		// flip) drops out honestly; it is not an error and
		// never silently substituted.
		return out, nil
	case pack == "all":
		return linux, nil
	case pack == "core" || pack == "":
		want := map[string]bool{}
		for _, n := range wslCorePack {
			want[n] = true
		}
		var out []*Tool
		for _, t := range linux {
			if want[t.Name] {
				out = append(out, t)
			}
		}
		return out, nil
	case strings.HasPrefix(pack, "category:"):
		catName := strings.TrimPrefix(pack, "category:")
		known := false
		for i := range cat.Tools {
			if cat.Tools[i].Category == catName {
				known = true
				break
			}
		}
		if !known {
			return nil, fmt.Errorf("wsl pack %q: no linux-only tools in category %q", pack, catName)
		}
		// Lane suitefix-C: a known category whose tools all
		// support the current OS (any category on a Linux
		// host) is an empty WSL pack — nothing to install
		// via WSL — not an unknown-category error.
		var out []*Tool
		for _, t := range linux {
			if t.Category == catName {
				out = append(out, t)
			}
		}
		return out, nil
	default:
		for _, t := range linux {
			if t.Name == pack || t.Binary == pack {
				return []*Tool{t}, nil
			}
		}
		return nil, fmt.Errorf("wsl pack %q: no linux-only catalog tool with that name (use core, all, category:<cat>, or a linux-only tool name)", pack)
	}
}

// --- guest exec -------------------------------------------------

// runWSLGuest runs one argv inside the distro with a hard
// timeout and returns combined output. WaitDelay bounds the
// pipe wait so a wedged guest cannot hang the installer.
var runWSLGuest = func(ctx context.Context, distro string, timeout time.Duration, argv ...string) ([]byte, error) {
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	full := append([]string{"-d", distro, "--"}, argv...)
	cmd := exec.CommandContext(cctx, WSLExePath(), full...)
	cmd.WaitDelay = wslCmdWaitDelay
	cmd.Env = append(os.Environ(), "WSL_UTF8=1")
	out, err := cmd.CombinedOutput()
	if err != nil && cctx.Err() == context.DeadlineExceeded {
		// Name the timeout: a killed wsl.exe otherwise reads
		// as a bare "exit status 1" with empty output, which
		// hid a wedged/cold guest behind a mystery failure
		// (suite 19 Dec 2026, 213s).
		return out, fmt.Errorf("wsl guest command timed out after %s: %s", timeout, strings.Join(argv, " "))
	}
	return out, err
}

// wslGuestInfo is what first-run detection learns about a distro.
type wslGuestInfo struct {
	Distro  string
	ID      string // os-release ID
	Pretty  string
	IsRoot  bool
	SudoOK  bool // sudo -n true succeeded (or root)
	HasApt  bool
	HasGo   bool
	HasPip  bool
	AvailKB uint64 // guest df avail (sparse vhdx: advisory only)
}

func probeWSLGuest(ctx context.Context, distro string) (*wslGuestInfo, error) {
	// Argv-only probes, no sh -c script: a wedged guest under
	// load made even `sh -c 'echo hello'` hang (19 Dec 2026
	// lab), and pipes/semicolons add an outer-shell parsing
	// layer for zero benefit. Each probe is one wsl argv call
	// with its own timeout; os-release is the only hard one.
	info := &wslGuestInfo{Distro: distro}
	var out []byte
	var err error
	for attempt := 0; attempt < 2; attempt++ {
		// Cold boot alone took 54s live (19 Dec 2026); 120s
		// covers it. Retry only a FAST error - retrying a
		// timeout just pays the full window again (the old
		// 90s x2 shape burned 180s+ before failing).
		out, err = runWSLGuest(ctx, distro, 120*time.Second, "cat", "/etc/os-release")
		if err == nil || strings.Contains(err.Error(), "timed out") {
			break
		}
	}
	if err != nil {
		return nil, fmt.Errorf("wsl distro %q did not answer the guest probe: %w (output tail: %s)", distro, err, tailString(string(out), 300))
	}
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(strings.ReplaceAll(line, "\x00", ""))
		if strings.HasPrefix(line, "ID=") {
			info.ID = strings.Trim(strings.TrimPrefix(line, "ID="), `"`)
		}
		if strings.HasPrefix(line, "PRETTY_NAME=") {
			info.Pretty = strings.Trim(strings.TrimPrefix(line, "PRETTY_NAME="), `"`)
		}
	}
	if idOut, ierr := runWSLGuest(ctx, distro, 30*time.Second, "id", "-u"); ierr == nil {
		info.IsRoot = strings.TrimSpace(string(idOut)) == "0"
	}
	if dfOut, derr := runWSLGuest(ctx, distro, 30*time.Second, "df", "-kP", "/"); derr == nil {
		lines := strings.Split(strings.TrimSpace(string(dfOut)), "\n")
		if len(lines) >= 2 {
			f := strings.Fields(lines[len(lines)-1])
			if len(f) >= 4 {
				if kb, perr := strconv.ParseUint(f[3], 10, 64); perr == nil {
					info.AvailKB = kb
				}
			}
		}
	}
	for bin, dst := range map[string]*bool{"apt-get": &info.HasApt, "go": &info.HasGo, "pip3": &info.HasPip} {
		if bout, berr := runWSLGuest(ctx, distro, 30*time.Second, "command", "-v", bin); berr == nil {
			p := strings.TrimSpace(string(bout))
			*dst = p != "" && !strings.HasPrefix(p, "/mnt/")
		}
	}
	if info.IsRoot {
		info.SudoOK = true
	} else {
		if _, serr := runWSLGuest(ctx, distro, 30*time.Second, "sudo", "-n", "true"); serr == nil {
			info.SudoOK = true
		}
	}
	return info, nil
}

// sudoPrefix returns the argv prefix for privileged guest
// commands: empty as root, sudo -n otherwise.
func (g *wslGuestInfo) sudoPrefix() []string {
	if g.IsRoot {
		return nil
	}
	return []string{"sudo", "-n"}
}

// --- resume state -----------------------------------------------

type wslInstallState struct {
	Distro     string                  `json:"distro"`
	AptUpdated time.Time               `json:"apt_updated,omitempty"`
	Tools      map[string]wslToolState `json:"tools"`
}

type wslToolState struct {
	Status  string    `json:"status"` // installed | failed | blocked
	Package string    `json:"package,omitempty"`
	Version string    `json:"version,omitempty"`
	Error   string    `json:"error,omitempty"`
	At      time.Time `json:"at"`
}

func wslStatePath() string {
	if p := os.Getenv("SHIKARI_WSL_STATE"); p != "" {
		return p
	}
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		return filepath.Join(".shikari", "wsl-install-state.json")
	}
	return filepath.Join(home, ".shikari", "wsl-install-state.json")
}

func loadWSLState(distro string) *wslInstallState {
	st := &wslInstallState{Distro: distro, Tools: map[string]wslToolState{}}
	data, err := os.ReadFile(wslStatePath())
	if err != nil {
		return st
	}
	var prev wslInstallState
	if json.Unmarshal(data, &prev) == nil && prev.Distro == distro && prev.Tools != nil {
		return &prev
	}
	return st
}

func (st *wslInstallState) save() {
	p := wslStatePath()
	if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
		return
	}
	data, err := json.MarshalIndent(st, "", "  ")
	if err != nil {
		return
	}
	_ = os.WriteFile(p, data, 0o644)
}

// --- apt estimate / disk guard ----------------------------------

// parseAptSimulate extracts (downloadBytes, additionalBytes)
// from `apt-get install --simulate` output. Either may be 0
// when apt prints no such line (already installed).
func parseAptSimulate(out string) (download, additional uint64) {
	// "Need to get 12.3 MB of archives."
	// "After this operation, 45.6 MB of additional disk space will be used."
	unit := map[string]float64{"B": 1, "kB": 1e3, "MB": 1e6, "GB": 1e9, "KB": 1e3}
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(line)
		for i := 0; i+1 < len(f); i++ {
			v, err := strconv.ParseFloat(f[i], 64)
			if err != nil {
				continue
			}
			mult, ok := unit[f[i+1]]
			if !ok {
				continue
			}
			if strings.Contains(line, "Need to get") {
				download = uint64(v * mult)
			}
			if strings.Contains(line, "additional disk space") {
				additional = uint64(v * mult)
			}
		}
	}
	return download, additional
}

const wslDiskHeadroom = 512 * 1024 * 1024

// checkWSLDiskGuard refuses when host free space cannot hold
// the estimated additional bytes plus headroom.
func checkWSLDiskGuard(free, additional uint64) error {
	need := additional + wslDiskHeadroom
	if free < need {
		return fmt.Errorf("disk guard: pack needs ~%d MB additional + %d MB headroom but only %d MB free on the WSL volume - free space or pick a smaller pack (core / category:<cat>), then re-run (resume skips finished tools)",
			additional/(1024*1024), wslDiskHeadroom/(1024*1024), free/(1024*1024))
	}
	return nil
}

// parseAptSimulateInstPkgs extracts the package names from
// `apt-get install --simulate` Inst lines ("Inst nmap (7.991
// kali [amd64])"). apt 3.x simulate prints no size lines, so
// this set is what the disk estimate prices.
func parseAptSimulateInstPkgs(out string) []string {
	seen := map[string]bool{}
	var pkgs []string
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(strings.TrimSpace(line))
		if len(f) >= 2 && f[0] == "Inst" && validAptPackage(f[1]) && !seen[f[1]] {
			seen[f[1]] = true
			pkgs = append(pkgs, f[1])
		}
	}
	sort.Strings(pkgs)
	return pkgs
}

// parseAptCacheInstalledBytes sums Installed-Size (KB in the
// stanza) over the FIRST stanza of each wanted package in
// `apt-cache show` output. Later stanzas are older versions
// and must not double-count (locales-all prints two).
func parseAptCacheInstalledBytes(out string, want map[string]bool) uint64 {
	done := map[string]bool{}
	var totalKB uint64
	cur := ""
	for _, line := range strings.Split(out, "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "Package: ") {
			cur = strings.TrimSpace(strings.TrimPrefix(line, "Package: "))
			continue
		}
		if cur == "" || done[cur] || !want[cur] {
			continue
		}
		if strings.HasPrefix(line, "Installed-Size: ") {
			if kb, err := strconv.ParseUint(strings.TrimSpace(strings.TrimPrefix(line, "Installed-Size: ")), 10, 64); err == nil {
				totalKB += kb
				done[cur] = true
			}
		}
	}
	return totalKB * 1024
}

// wslDistroBasePath reads the distro's vhdx directory from the
// Lxss registry (HKCU\...\Lxss\<guid>: DistributionName +
// BasePath) via reg.exe argv - no shell string. The guided
// install puts kali on the most-free drive, which is often
// NOT the bundled-dir volume CheckDisk measures, so the disk
// guard must price the volume that will actually grow.
// wslRegisteredDistros parses the Lxss registry into
// distro -> BasePath. It answers even when wsl.exe itself
// is wedged, which is how "no distro" is told apart from
// "distro exists, WSL service not answering" (live 19 Dec
// 2026: `wsl --list` timed out 3x and the installer claimed
// no distro on a machine with kali-linux registered).
func wslRegisteredDistros() map[string]string {
	out := map[string]string{}
	if runtime.GOOS != "windows" {
		return out
	}
	raw, err := exec.Command("reg.exe", "query",
		`HKCU\Software\Microsoft\Windows\CurrentVersion\Lxss`, "/s").CombinedOutput()
	if err != nil {
		return out
	}
	name, base := "", ""
	flush := func() {
		if name != "" {
			out[name] = base
		}
		name, base = "", ""
	}
	for _, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(strings.ReplaceAll(line, "\x00", ""))
		if strings.HasPrefix(line, "HKEY_") {
			flush()
			continue
		}
		f := strings.Fields(line)
		if len(f) >= 3 && f[0] == "DistributionName" {
			name = strings.Join(f[2:], " ")
		}
		if len(f) >= 3 && f[0] == "BasePath" {
			base = strings.Join(f[2:], " ")
		}
	}
	flush()
	return out
}

// WSLRegisteredDistros returns registered distro names from
// the Lxss registry (sorted), empty when none/unreadable.
func WSLRegisteredDistros() []string {
	var names []string
	for n := range wslRegisteredDistros() {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}

func wslDistroBasePath(distro string) (string, error) {
	for name, base := range wslRegisteredDistros() {
		if strings.EqualFold(name, distro) && base != "" {
			return base, nil
		}
	}
	return "", fmt.Errorf("distro %q not found in Lxss registry", distro)
}

// wslHostFreeBytes is the disk-guard free-space source: the
// distro BasePath volume when readable, else CheckDisk.
func wslHostFreeBytes(opts WSLPackOptions, distro string) (uint64, string, error) {
	if opts.HostFreeBytes != nil {
		free, err := opts.HostFreeBytes()
		return free, "injected", err
	}
	if base, err := wslDistroBasePath(distro); err == nil {
		if free, ferr := diskFreeBytes(base); ferr == nil {
			return free, base, nil
		}
	}
	free, err := CheckDisk()
	return free, BundledDir(), err
}

// --- pack install ------------------------------------------------

// InstallWSLPack auto-installs a pack of linux-only tools inside
// the detected WSL distro. Windows-only; on Linux the tools
// install natively via Install. The caller owns approval: this
// function is only invoked after the user approved the pack
// (setup wizard prompt or an explicit tools install command).
func InstallWSLPack(ctx context.Context, opts WSLPackOptions) (*WSLPackResult, error) {
	if runtime.GOOS != "windows" {
		return nil, fmt.Errorf("wsl pack install is Windows-only (on %s linux-only tools install natively)", runtime.GOOS)
	}
	distro, ok := WSLAvailableRetry()
	if !ok {
		if reg := WSLRegisteredDistros(); len(reg) > 0 {
			return nil, fmt.Errorf("WSL distro %s is registered but wsl.exe did not answer (WSL service wedged?) - restart WSL (`wsl --shutdown`, your call), then re-run; resume skips finished tools", strings.Join(reg, ", "))
		}
		return nil, fmt.Errorf("no WSL distro found - %s; run `shikari setup --only wsl` for the guided install", WSLWarning())
	}
	cat, err := DefaultCatalog()
	if err != nil {
		return nil, err
	}
	planned, err := PlanWSLPack(cat, opts.Pack)
	if err != nil {
		return nil, err
	}
	res := &WSLPackResult{Distro: distro, Planned: len(planned),
		Blocked: map[string]string{}, Versions: map[string]string{}}
	res.emit(opts, "INFO", "", fmt.Sprintf("WSL pack %q: %d linux-only tool(s) planned for distro %q", opts.Pack, len(planned), distro))

	guest, err := probeWSLGuest(ctx, distro)
	if err != nil {
		res.emit(opts, "FAIL", "", err.Error())
		return res, err
	}
	res.DistroID = guest.ID
	res.emit(opts, "PASS", "", fmt.Sprintf("distro detected: %s (%s, root=%v, apt=%v)", distro, guest.Pretty, guest.IsRoot, guest.HasApt))
	if !guest.HasApt {
		err = fmt.Errorf("distro %q (%s) has no apt-get - SHIKARI linux packs need a Debian/Kali/Ubuntu-family distro", distro, guest.ID)
		res.emit(opts, "FAIL", "", err.Error())
		return res, err
	}
	if !guest.SudoOK {
		err = fmt.Errorf("distro %q: not root and passwordless sudo unavailable - open the distro once and set up your user, then re-run `shikari setup --only wsl` (resume keeps finished tools)", distro)
		res.emit(opts, "FAIL", "", err.Error())
		return res, err
	}

	state := loadWSLState(distro)

	// Presence first: already-installed tools are verified, not
	// reinstalled (resume + idempotence in one check).
	bins := make([]string, 0, len(planned))
	for _, t := range planned {
		bins = append(bins, t.Binary)
	}
	present, perr := WSLPresentBatchE(distro, bins)
	if perr != nil {
		res.emit(opts, "WARN", "", "presence probe failed ("+perr.Error()+") - treating all planned tools as missing")
		present = map[string]bool{}
	}
	var missing []*Tool
	for _, t := range planned {
		if present[t.Binary] {
			res.Already++
			state.Tools[t.Name] = wslToolState{Status: "installed", Package: t.Package, At: time.Now()}
			res.emit(opts, "PASS", t.Name, "already present in "+distro+" (verified)")
		} else {
			missing = append(missing, t)
		}
	}
	state.save()
	if len(missing) == 0 {
		res.emit(opts, "PASS", "", fmt.Sprintf("pack complete: %d/%d present, 0 to install", res.Already, res.Planned))
		return res, nil
	}

	// Group missing by method. apt is the catalog reality
	// (132/132); go/pip are generic; github-release is WARN.
	var aptTools, goTools, pipTools []*Tool
	for _, t := range missing {
		switch t.Method {
		case "apt":
			aptTools = append(aptTools, t)
		case "go":
			goTools = append(goTools, t)
		case "pip":
			pipTools = append(pipTools, t)
		default:
			reason := fmt.Sprintf("method %q has no package-manager install inside WSL; source: %s", t.Method, t.Source)
			res.Blocked[t.Name] = reason
			state.Tools[t.Name] = wslToolState{Status: "blocked", Error: reason, At: time.Now()}
			res.emit(opts, "WARN", t.Name, reason)
		}
	}

	if len(aptTools) > 0 {
		if err := installWSLApt(ctx, opts, guest, state, aptTools, res); err != nil {
			state.save()
			return res, err
		}
	}
	for _, t := range goTools {
		installWSLGo(ctx, opts, guest, state, t, res)
	}
	for _, t := range pipTools {
		installWSLPip(ctx, opts, guest, state, t, res)
	}

	// Final verification: presence in the guest is the only
	// "installed" truth; apt exit 0 alone never counts.
	verifyBins := make([]string, 0, len(missing))
	for _, t := range missing {
		verifyBins = append(verifyBins, t.Binary)
	}
	nowPresent, verr := WSLPresentBatchE(distro, verifyBins)
	if verr != nil {
		res.emit(opts, "WARN", "", "final verification probe failed: "+verr.Error())
		nowPresent = map[string]bool{}
	}
	for _, t := range missing {
		if _, blocked := res.Blocked[t.Name]; blocked {
			continue
		}
		if nowPresent[t.Binary] {
			res.Installed++
			st := state.Tools[t.Name]
			st.Status = "installed"
			st.At = time.Now()
			if v := res.Versions[t.Name]; v != "" {
				st.Version = v
			}
			state.Tools[t.Name] = st
			// Fresh presence must not be masked by the
			// per-binary cache from before the install.
			wslPresentCache.Store(distro+"\x00"+t.Binary, wslPresentEntry{path: t.Binary, present: true})
			res.emit(opts, "PASS", t.Name, "installed and verified in "+distro+versionSuffix(res.Versions[t.Name]))
		} else {
			res.Failed++
			reason := state.Tools[t.Name].Error
			if reason == "" {
				reason = "binary not present in guest after install"
			}
			res.Blocked[t.Name] = reason
			state.Tools[t.Name] = wslToolState{Status: "failed", Package: t.Package, Error: reason, At: time.Now()}
			res.emit(opts, "FAIL", t.Name, reason)
		}
	}
	state.save()
	res.emit(opts, "INFO", "", fmt.Sprintf("pack done: %d planned = %d already + %d installed + %d failed/blocked (distinct tools)",
		res.Planned, res.Already, res.Installed, res.Planned-res.Already-res.Installed))
	return res, nil
}

func versionSuffix(v string) string {
	if v == "" {
		return ""
	}
	return " (dpkg " + v + ")"
}

// installWSLApt runs apt-get update (once per 24h), the disk
// guard estimate, then one batched install with per-package
// isolation fallback.
func installWSLApt(ctx context.Context, opts WSLPackOptions, guest *wslGuestInfo, state *wslInstallState, aptTools []*Tool, res *WSLPackResult) error {
	pkgOf := map[string]*Tool{} // package -> tool (dedup)
	var pkgs []string
	for _, t := range aptTools {
		pkg := t.Package
		if pkg == "" {
			pkg = t.Binary
		}
		if !validAptPackage(pkg) {
			reason := fmt.Sprintf("catalog package %q rejected by the apt package validator/blocklist", pkg)
			res.Blocked[t.Name] = reason
			state.Tools[t.Name] = wslToolState{Status: "blocked", Package: pkg, Error: reason, At: time.Now()}
			res.emit(opts, "WARN", t.Name, reason)
			continue
		}
		if _, dup := pkgOf[pkg]; !dup {
			pkgOf[pkg] = t
			pkgs = append(pkgs, pkg)
		}
	}
	if len(pkgs) == 0 {
		return nil
	}
	sort.Strings(pkgs)
	env := []string{"env", "DEBIAN_FRONTEND=noninteractive"}

	// Pre-update disk guard (lane F lab: apt-get update alone
	// ate ~100MB of lists while D: was collapsing under
	// parallel lanes; the simulate guard runs too late).
	{
		if free, where, ferr := wslHostFreeBytes(opts, guest.Distro); ferr == nil && free < 768*1024*1024 {
			err := fmt.Errorf("disk guard: only %d MB free on the WSL volume (%s) - apt update + pack install needs >= 768 MB free before starting; free space, then re-run (resume skips finished tools)", free/(1024*1024), where)
			res.emit(opts, "FAIL", "", err.Error())
			return err
		}
	}
	if time.Since(state.AptUpdated) > 24*time.Hour {
		res.emit(opts, "INFO", "", "apt-get update inside "+guest.Distro+" (once per 24h, signed repo metadata)")
		argv := append(append([]string{}, guest.sudoPrefix()...), env...)
		argv = append(argv, "apt-get", "update", "-o", "Acquire::Retries=3")
		out, err := runWSLGuest(ctx, guest.Distro, 10*time.Minute, argv...)
		if err != nil {
			err = fmt.Errorf("apt-get update failed in %q: %w (tail: %s)", guest.Distro, err, tailString(string(out), 400))
			res.emit(opts, "FAIL", "", err.Error())
			return err
		}
		state.AptUpdated = time.Now()
		state.save()
		res.emit(opts, "PASS", "", "apt-get update done")
	} else {
		res.emit(opts, "INFO", "", "apt lists fresh (<24h, resume state) - skipping apt-get update")
	}

	// Disk guard from apt's own simulate estimate.
	simArgv := append(append([]string{}, guest.sudoPrefix()...), env...)
	simArgv = append(simArgv, "apt-get", "install", "-y", "--no-install-recommends", "--simulate")
	simArgv = append(simArgv, pkgs...)
	simOut, simErr := runWSLGuest(ctx, guest.Distro, 3*time.Minute, simArgv...)
	download, additional := parseAptSimulate(string(simOut))
	if simErr == nil && additional == 0 {
		// apt 3.x --simulate prints Inst/Conf only, no size
		// lines (live 19 Dec 2026): the old guard priced 0
		// and never fired. Price the Inst set from apt-cache
		// Installed-Size instead.
		if inst := parseAptSimulateInstPkgs(string(simOut)); len(inst) > 0 {
			want := map[string]bool{}
			for _, p := range inst {
				want[p] = true
			}
			cacheArgv := append([]string{"apt-cache", "show"}, inst...)
			if cacheOut, cerr := runWSLGuest(ctx, guest.Distro, 2*time.Minute, cacheArgv...); cerr == nil {
				additional = parseAptCacheInstalledBytes(string(cacheOut), want)
			}
		}
	}
	if simErr == nil {
		if free, where, ferr := wslHostFreeBytes(opts, guest.Distro); ferr == nil {
			res.emit(opts, "INFO", "", fmt.Sprintf("apt estimate: download ~%d MB, additional disk ~%d MB, host free %d MB on %s",
				download/(1024*1024), additional/(1024*1024), free/(1024*1024), where))
			if additional == 0 {
				res.emit(opts, "WARN", "", "apt disk estimate unavailable (no size data) - proceeding under the 768 MB pre-check only")
			} else if gerr := checkWSLDiskGuard(free, additional); gerr != nil {
				res.emit(opts, "FAIL", "", gerr.Error())
				return gerr
			} else {
				res.emit(opts, "PASS", "", "disk guard passed")
			}
		}
	} else if simErr != nil {
		// Simulate failing usually means a package name does
		// not exist in this distro's repos. The batched
		// install would fail the same way; go straight to
		// per-package isolation so good packages still land.
		res.emit(opts, "WARN", "", "apt simulate failed (a package may not exist in this distro) - installing per-package to isolate: "+tailString(string(simOut), 300))
		return installWSLAptPerPackage(ctx, opts, guest, state, pkgs, pkgOf, res)
	}

	res.emit(opts, "INFO", "", fmt.Sprintf("apt-get install %d package(s) in one transaction: %s", len(pkgs), strings.Join(pkgs, " ")))
	argv := append(append([]string{}, guest.sudoPrefix()...), env...)
	argv = append(argv, "apt-get", "install", "-y", "--no-install-recommends", "-o", "Acquire::Retries=3")
	argv = append(argv, pkgs...)
	out, err := runWSLGuest(ctx, guest.Distro, 30*time.Minute, argv...)
	if err != nil {
		res.emit(opts, "WARN", "", "batched apt install failed - retrying per-package to isolate the bad package: "+tailString(string(out), 300))
		return installWSLAptPerPackage(ctx, opts, guest, state, pkgs, pkgOf, res)
	}
	res.emit(opts, "PASS", "", "apt transaction done; verifying each binary in the guest")
	recordAptVersions(ctx, guest, pkgs, pkgOf, res)
	return nil
}

func installWSLAptPerPackage(ctx context.Context, opts WSLPackOptions, guest *wslGuestInfo, state *wslInstallState, pkgs []string, pkgOf map[string]*Tool, res *WSLPackResult) error {
	env := []string{"env", "DEBIAN_FRONTEND=noninteractive"}
	for i, pkg := range pkgs {
		t := pkgOf[pkg]
		res.emit(opts, "INFO", t.Name, fmt.Sprintf("apt install %d/%d: %s", i+1, len(pkgs), pkg))
		argv := append(append([]string{}, guest.sudoPrefix()...), env...)
		argv = append(argv, "apt-get", "install", "-y", "--no-install-recommends", "-o", "Acquire::Retries=3", pkg)
		out, err := runWSLGuest(ctx, guest.Distro, 10*time.Minute, argv...)
		if err != nil {
			reason := fmt.Sprintf("apt install %s failed: %s", pkg, tailString(string(out), 300))
			state.Tools[t.Name] = wslToolState{Status: "failed", Package: pkg, Error: reason, At: time.Now()}
			state.save() // resume point after every package
			res.emit(opts, "FAIL", t.Name, reason)
			continue
		}
		state.Tools[t.Name] = wslToolState{Status: "installed", Package: pkg, At: time.Now()}
		state.save()
	}
	recordAptVersions(ctx, guest, pkgs, pkgOf, res)
	return nil
}

// recordAptVersions fills res.Versions from dpkg-query (the
// checksum/source record: signed repo + exact version).
func recordAptVersions(ctx context.Context, guest *wslGuestInfo, pkgs []string, pkgOf map[string]*Tool, res *WSLPackResult) {
	// No -f format: it would contain $ variables, which the
	// wsl.exe outer shell pass expands before the guest runs
	// (WSLPresentBatch trap). Default -W output is
	// "package<TAB>version" per line.
	argv := append([]string{"dpkg-query", "-W"}, pkgs...)
	out, err := runWSLGuest(ctx, guest.Distro, 60*time.Second, argv...)
	if err != nil {
		return
	}
	for _, line := range strings.Split(string(out), "\n") {
		f := strings.Fields(strings.TrimSpace(line))
		if len(f) == 2 {
			if t, ok := pkgOf[f[0]]; ok {
				res.Versions[t.Name] = f[1]
			}
		}
	}
}

// installWSLGo installs one go-method tool inside the guest.
// Requires golang in the guest; installs it via apt first when
// missing (same approved pack). GOSUMDB stays default-on, so
// module downloads are checksum-verified.
func installWSLGo(ctx context.Context, opts WSLPackOptions, guest *wslGuestInfo, state *wslInstallState, t *Tool, res *WSLPackResult) {
	pkg := t.Package
	if pkg == "" {
		reason := "go tool has no module path in the catalog"
		res.Blocked[t.Name] = reason
		res.emit(opts, "WARN", t.Name, reason)
		return
	}
	if !guest.HasGo {
		res.emit(opts, "INFO", t.Name, "golang missing in guest - apt install golang-go first")
		argv := append(append([]string{}, guest.sudoPrefix()...),
			"env", "DEBIAN_FRONTEND=noninteractive",
			"apt-get", "install", "-y", "--no-install-recommends", "golang-go")
		if out, err := runWSLGuest(ctx, guest.Distro, 15*time.Minute, argv...); err != nil {
			reason := "apt install golang-go failed: " + tailString(string(out), 300)
			res.Blocked[t.Name] = reason
			res.emit(opts, "FAIL", t.Name, reason)
			return
		}
		guest.HasGo = true
	}
	res.emit(opts, "INFO", t.Name, "go install "+pkg+" inside "+guest.Distro+" (checksum DB on)")
	argv := []string{"env", "GOBIN=/usr/local/bin", "GOFLAGS=-mod=mod", "go", "install", pkg}
	if !guest.IsRoot {
		argv = append([]string{"sudo", "-n"}, argv...)
	}
	out, err := runWSLGuest(ctx, guest.Distro, goInstallTimeout, argv...)
	if err != nil {
		reason := "go install failed: " + tailString(string(out), 300)
		state.Tools[t.Name] = wslToolState{Status: "failed", Package: pkg, Error: reason, At: time.Now()}
		state.save()
		res.emit(opts, "FAIL", t.Name, reason)
	}
}

// installWSLPip installs one pip-method tool inside the guest
// with pipx-style isolation fallback: plain pip3 --user first,
// --break-system-packages only on externally-managed distros
// (Kali/Debian PEP 668), named in the progress line.
func installWSLPip(ctx context.Context, opts WSLPackOptions, guest *wslGuestInfo, state *wslInstallState, t *Tool, res *WSLPackResult) {
	pkg := t.Package
	if pkg == "" {
		pkg = t.Binary
	}
	if !guest.HasPip {
		res.emit(opts, "INFO", t.Name, "pip3 missing in guest - apt install python3-pip first")
		argv := append(append([]string{}, guest.sudoPrefix()...),
			"env", "DEBIAN_FRONTEND=noninteractive",
			"apt-get", "install", "-y", "--no-install-recommends", "python3-pip")
		if out, err := runWSLGuest(ctx, guest.Distro, 15*time.Minute, argv...); err != nil {
			reason := "apt install python3-pip failed: " + tailString(string(out), 300)
			res.Blocked[t.Name] = reason
			res.emit(opts, "FAIL", t.Name, reason)
			return
		}
		guest.HasPip = true
	}
	res.emit(opts, "INFO", t.Name, "pip3 install "+pkg+" inside "+guest.Distro)
	out, err := runWSLGuest(ctx, guest.Distro, pipInstallTimeout, "pip3", "install", "--user", pkg)
	if err != nil && strings.Contains(string(out), "externally-managed-environment") {
		res.emit(opts, "WARN", t.Name, "PEP 668 externally-managed distro - retrying with --break-system-packages --user")
		out, err = runWSLGuest(ctx, guest.Distro, pipInstallTimeout,
			"pip3", "install", "--user", "--break-system-packages", pkg)
	}
	if err != nil {
		reason := "pip install failed: " + tailString(string(out), 300)
		state.Tools[t.Name] = wslToolState{Status: "failed", Package: pkg, Error: reason, At: time.Now()}
		state.save()
		res.emit(opts, "FAIL", t.Name, reason)
	}
}

// InstallWSLTool installs ONE linux-only tool inside WSL. It is
// the route InstallContext takes on Windows+WSL instead of the
// old blanket platform refusal.
func InstallWSLTool(ctx context.Context, entry *Tool) (*InstallResult, error) {
	res, err := InstallWSLPack(ctx, WSLPackOptions{Pack: entry.Name})
	if err != nil {
		return nil, err
	}
	if reason, blocked := res.Blocked[entry.Name]; blocked {
		return nil, fmt.Errorf("install %q in WSL %q: %s", entry.Name, res.Distro, reason)
	}
	status := "installed"
	if res.Already > 0 {
		status = "already installed"
	}
	return &InstallResult{
		Name:   entry.Name,
		Method: entry.Method,
		Path:   "wsl://" + res.Distro + "/" + entry.Binary,
		Status: status,
		Note:   "linux-only tool installed inside WSL distro " + res.Distro + versionSuffix(res.Versions[entry.Name]),
	}, nil
}
