package browser

// NEXT20 (auth/IDOR lane): Chrome failure diagnosis. Fresh-user
// sach: "Chrome set nahi ho raha" ki wajah se auth capture aur
// IDOR dono dead the, par error sirf "no Chrome binary found /
// check Chrome launches" bolta tha — user ko exact next step
// kabhi mila hi nahi. Har known failure mode yaha classify hota
// hai aur ek exact, copy-paste next step deta hai.

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

// MinChromeMajor is the oldest Chrome major SHIKARI's CDP layer
// is exercised against. Older builds may lack the CDP domains
// login capture needs (Network.getCookies shape, headless=new).
const MinChromeMajor = 109

// ChromeInstallGuidance is the exact per-OS install next step.
// Linux names the Ubuntu snap-stub trap explicitly: a present
// /usr/bin/chromium-browser that exits 1 is NOT Chrome.
func ChromeInstallGuidance(goos string) string {
	switch goos {
	case "windows":
		return "install Chrome: `winget install --id Google.Chrome -e` (or https://www.google.com/chrome/), then re-run `shikari setup --only chrome --probe`; already installed elsewhere? `shikari setup --chrome \"<path>\\chrome.exe\"`"
	case "darwin":
		return "install Chrome: `brew install --cask google-chrome` (or https://www.google.com/chrome/), then re-run `shikari setup --only chrome --probe`"
	default: // linux
		return "install Chrome: Debian/Ubuntu `sudo apt install ./google-chrome-stable_current_amd64.deb` from https://www.google.com/chrome/ (note: Ubuntu's /usr/bin/chromium-browser snap stub is not Chrome and SHIKARI rejects it), Fedora `sudo dnf install google-chrome-stable`, Arch `sudo pacman -S chromium`; then re-run `shikari setup --only chrome --probe`, or point at an existing build: `shikari setup --chrome /path/to/chrome` (CHROME_PATH also works)"
	}
}

// ChromeMajor parses the major version out of a dotted version
// string ("153.0.8010.12" -> 153). 0 = unparseable.
func ChromeMajor(version string) int {
	version = strings.TrimSpace(version)
	if i := strings.IndexByte(version, '.'); i > 0 {
		version = version[:i]
	}
	n, err := strconv.Atoi(version)
	if err != nil {
		return 0
	}
	return n
}

// ChromeVersionWarning returns "" when the version is fine, else
// the exact upgrade next step. Unparseable is named, not guessed.
func ChromeVersionWarning(version string) string {
	major := ChromeMajor(version)
	if major == 0 {
		return "Chrome version unreadable - if auth capture/browse then fails, upgrade Chrome (https://www.google.com/chrome/) and re-run `shikari setup --only chrome --probe`"
	}
	if major < MinChromeMajor {
		return fmt.Sprintf("Chrome %d is older than the supported floor %d - CDP login capture may fail silently; upgrade Chrome (https://www.google.com/chrome/ or your package manager), then re-run `shikari setup --only chrome --probe`", major, MinChromeMajor)
	}
	return ""
}

// ClassifyChromeLaunchError maps a raw Chrome/CDP launch failure
// to one exact next step. Unknown errors still get a concrete
// diagnostic command, never a bare "check Chrome".
func ClassifyChromeLaunchError(raw string) string {
	s := strings.ToLower(raw)
	switch {
	case strings.Contains(s, "running as root without --no-sandbox"):
		return "Chrome refuses to start as root without --no-sandbox (container/CI/root shell). SHIKARI now passes it automatically when euid=0; if you still see this, you are on an old build - update SHIKARI, or run as a normal user"
	case strings.Contains(s, "requires the chromium snap"):
		return "that binary is Ubuntu's chromium snap stub, not Chrome. " + ChromeInstallGuidance("linux")
	case strings.Contains(s, "singletonlock") || strings.Contains(s, "profile is already in use") || strings.Contains(s, "processsingleton"):
		return "Chrome profile is locked by another Chrome process. Close that Chrome window (or wait for the other SHIKARI run to finish), then re-run; SHIKARI uses a fresh isolated profile per capture, so never point --profile at your personal Chrome profile"
	case strings.Contains(s, "cannot open display") || strings.Contains(s, "no display") || strings.Contains(s, "missing x server") || strings.Contains(s, "$display") || strings.Contains(s, "ozone") && strings.Contains(s, "platform"):
		return "headed Chrome needs a display and none was found (SSH/headless box). Run auth capture on the machine with the desktop, or use the paste fallback: `shikari auth add --role test-a --paste`"
	case strings.Contains(s, "devtoolsactiveport") || strings.Contains(s, "websocket") && strings.Contains(s, "connection refused") || strings.Contains(s, "cdp") && strings.Contains(s, "port"):
		return "Chrome started but its CDP debug port never answered (often a locked profile or a crashed previous Chrome). Close stray Chrome processes, delete nothing by hand, re-run; if it repeats, run `shikari setup --only chrome --probe` and share that output"
	case strings.Contains(s, "no space left") || strings.Contains(s, "disk quota"):
		return "disk full/quota while creating the Chrome profile. Free disk space, then re-run `shikari setup --only chrome --probe`"
	case strings.Contains(s, "permission denied") && strings.Contains(s, "sandbox"):
		return "Chrome sandbox cannot start on this kernel/container. Run SHIKARI as a normal desktop user; in a container use --cap-add=SYS_ADMIN or accept headless-only browse (auth capture needs the desktop)"
	case strings.Contains(s, "shared memory") || strings.Contains(s, "/dev/shm"):
		return "Chrome ran out of /dev/shm (small container tmpfs). SHIKARI passes --disable-dev-shm-usage; if you still see this, update SHIKARI or enlarge /dev/shm"
	case strings.Contains(s, "err_tunnel_connection_failed") || strings.Contains(s, "err_proxy"):
		return "Chrome reached the login page through a proxy and the tunnel failed. For a local/lab target SHIKARI bypasses loopback automatically; for a real target check your proxy env (HTTP_PROXY/HTTPS_PROXY) or unset it for this shell, then re-run capture"
	case strings.Contains(s, "err_connection_refused") || strings.Contains(s, "err_name_not_resolved") || strings.Contains(s, "err_connection_timed_out"):
		return "the login page itself did not answer (connection refused / DNS / timeout) - Chrome is fine. Check the target is up and --login-url is exact (scheme, port, path), open it in your normal browser first, then re-run capture"
	case strings.Contains(s, "err_cert") || strings.Contains(s, "ssl_error") || strings.Contains(s, "certificate"):
		return "the login page TLS certificate was rejected by Chrome. Fix the target certificate (or use its http lab URL); SHIKARI never clicks through cert warnings for you"
	default:
		return "run `shikari setup --only chrome --probe` for the live browse test; if that FAILs, " + ChromeInstallGuidance(runtime.GOOS)
	}
}

// HeadedDisplayProblem returns "" when a headed browser can
// plausibly open, else the exact next step. Linux only: Windows
// and macOS always have a window station in a user session.
func HeadedDisplayProblem(goos string, getenv func(string) string) string {
	if goos != "linux" {
		return ""
	}
	if getenv("DISPLAY") == "" && getenv("WAYLAND_DISPLAY") == "" {
		return "auth capture opens a headed Chrome for YOUR login, but no display was found (DISPLAY/WAYLAND_DISPLAY empty - SSH or headless box). Run it on the desktop machine, or use the paste fallback: `shikari auth add --role test-a --paste` (DevTools > Application > Cookies, copy the session cookie)"
	}
	return ""
}

// ProfileLockProblem reports a SingletonLock in the profile dir
// before launch, so the user gets the exact step instead of a
// CDP hang. Fresh temp profiles never have one; a reused
// --profile dir can.
func ProfileLockProblem(profileDir string) string {
	if profileDir == "" {
		return ""
	}
	if _, err := os.Stat(filepath.Join(profileDir, "SingletonLock")); err == nil {
		return "Chrome profile " + profileDir + " is locked (SingletonLock present - another Chrome is using it). Close that Chrome, then re-run; never reuse your personal Chrome profile for capture"
	}
	return ""
}

// ChromeLaunchFlags are the extra flags every SHIKARI Chrome
// launch (setup probe, browse driver, login capture) must pass
// so root/container/small-shm machines work the same as a
// desktop. --no-sandbox only as root (desktop sandbox stays on).
func ChromeLaunchFlags() []string {
	flags := []string{"--disable-dev-shm-usage", "--disable-gpu", "--no-first-run"}
	if os.Geteuid() == 0 {
		flags = append(flags, "--no-sandbox")
	}
	return flags
}
