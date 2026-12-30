// Persistent apt installs (plan/71): the VM wipes the system apt
// layer on every replacement, so `apt-get install` into /usr is
// money thrown away — the tool was 199 installed, then 132 after
// one reboot. The persistent installer never installs into the
// system. Instead it downloads the package AND its dependency
// closure as .debs, caches them under <repo>/.apt-cache (home dir,
// survives), extracts them with `dpkg-deb --fsys-tarfile` piped
// into `tar --no-same-owner -x` into <repo>/.apt-root (home dir,
// survives), and writes a small launcher into the
// bundled bin/ dir that sets LD_LIBRARY_PATH to the prefix's lib
// dirs and execs the extracted binary. A VM restart then costs
// one re-extract from the cache — no apt lists, no mirror, no
// root package operation — and `tools repair` does exactly that.
//
// Tools whose .deb cannot run extracted (hardcoded /usr/share
// data paths with no env override, systemd units, kernel
// modules) are NOT faked as installed: the post-install Verify
// fails loudly and the tool lands on the cannot-persist list
// (plan/71). Packages that are not in the Ubuntu sources at all
// (Kali-only) cannot even be downloaded; they are listed in
// tools/apt-unavailable.json and repair reports them as
// "unavailable — reinstall on demand", never as installed.
package tools

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"
)

// AptRootEnv / AptCacheEnv override the persistent prefix and
// the .deb cache (tests).
const (
	AptRootEnv  = "SHIKARI_TOOLS_APT_ROOT"
	AptCacheEnv = "SHIKARI_TOOLS_APT_CACHE"
)

// AptRootDir is the persistent extraction prefix:
// <repo>/.apt-root (next to the bundled dir, inside the home
// dir, survives VM replacement). Dot-prefixed on purpose: the
// go tool ignores dot-directories, so `go build ./...` never
// tries to compile the Go sources some .debs ship (git's
// contrib, and friends) — plain "apt-root" leaked those into
// the build. The layout mirrors /usr: .apt-root/usr/bin,
// .apt-root/usr/lib/x86_64-linux-gnu, .apt-root/usr/share.
func AptRootDir() string {
	if d := os.Getenv(AptRootEnv); d != "" {
		return d
	}
	return filepath.Join(filepath.Dir(BundledDir()), ".apt-root")
}

// AptCacheDir is where downloaded .debs are kept persistently:
// <repo>/.apt-cache (dot-prefixed for the same go-tool reason).
// Repair re-extracts from here with no network and no apt lists.
func AptCacheDir() string {
	if d := os.Getenv(AptCacheEnv); d != "" {
		return d
	}
	return filepath.Join(filepath.Dir(BundledDir()), ".apt-cache")
}

// aptDataEnv maps a binary to extra environment assignments the
// launcher must set so the extracted binary finds its data
// files inside the prefix instead of the (wiped) /usr/share.
// A tool whose data path has no env override and is hardcoded
// to /usr/share fails Verify after install and goes on the
// cannot-persist list instead of being faked.
var aptDataEnv = map[string][]string{
	// nmap reads $NMAPDIR first, then its compiled-in datadir.
	"nmap": {"NMAPDIR=\"$ROOT/usr/share/nmap\""},
	// testssl.sh defaults TESTSSL_INSTALL_DIR to /etc/testssl;
	// the extracted package puts its data files (ca_hashes.txt,
	// client-simulation.txt, cipher-mapping.txt, …) in
	// $ROOT/etc/testssl. Without this the launcher verifies
	// (--version needs no data) but a real scan runs degraded.
	// Keyed by catalog binary, like every entry here.
	"testssl.sh": {"TESTSSL_INSTALL_DIR=\"$ROOT/etc/testssl\""},
	// commix usr/bin/commix hardcodes
	// sys.path.insert(0, "/usr/share/commix/") then
	// `from src.core.main import entry_point`; the extracted
	// tree keeps src/ under $ROOT/usr/share/commix, so put
	// that on PYTHONPATH (the hardcoded insert is harmless
	// when /usr/share/commix does not exist). Proven 25 Dec
	// kali9: without it ModuleNotFoundError: No module
	// named 'src'. Preserves the dist-packages PYTHONPATH
	// the interpreter-env block set just above.
	"commix": {"PYTHONPATH=\"$ROOT/usr/share/commix${PYTHONPATH:+:$PYTHONPATH}\""},
}

// aptClosureExtraPackages maps an apt package to extra
// packages that must join its download closure even though
// Debian does not declare them in Depends. Named entries only,
// proven per tool — a missing undeclared runtime import only
// surfaces at verify time inside the extracted prefix, where
// the system copy that masked it on the build host is absent:
//   - dnsrecon: `from dnsrecon import __main__` imports
//     pkg_resources, but the Ubuntu dnsrecon package does not
//     depend on python3-pkg-resources (on a stock host some
//     other package provides it in the system dist-packages,
//     which the prefix python does not see). Extracted verify
//     died ModuleNotFoundError: pkg_resources (25 Dec 2026
//     allrun-next-install); with the system dist-packages on
//     PYTHONPATH it printed "DNSRecon version 1.1.5", proving
//     the closure — not the extract — was incomplete.
//
// Both download routes (system aptDepClosure and Kali home-apt
// kaliDepClosure) merge these extras — including each extra's
// own dependency closure — via mergeAptClosureExtras, so the
// fix holds whichever route a package resolves through.
var aptClosureExtraPackages = map[string][]string{
	"dnsrecon": {"python3-pkg-resources"},
}

// mergeAptClosureExtras appends the named extra packages for
// pkg (aptClosureExtraPackages) and each extra's own closure
// (via expand, the route's raw closure function) to closure,
// deduped, original order preserved, extras after the declared
// closure. An extra already in the declared closure is skipped:
// its own deps are already there via the closure walk. An
// expand failure is a loud error — downloading a closure known
// to be incomplete would only fail later at verify with a
// misleading hardcoded-path message.
func mergeAptClosureExtras(closure []string, pkg string, expand func(string) ([]string, error)) ([]string, error) {
	extras := aptClosureExtraPackages[pkg]
	if len(extras) == 0 {
		return closure, nil
	}
	seen := make(map[string]bool, len(closure))
	out := make([]string, 0, len(closure)+len(extras))
	for _, p := range closure {
		if !seen[p] {
			seen[p] = true
			out = append(out, p)
		}
	}
	for _, extra := range extras {
		if seen[extra] {
			continue
		}
		sub, err := expand(extra)
		if err != nil {
			return nil, fmt.Errorf("apt closure extra %s for %s: %w", extra, pkg, err)
		}
		// The extra itself first, even if expand returned only
		// its deps (or nothing): the named package must land.
		for _, p := range append([]string{extra}, sub...) {
			if !seen[p] {
				seen[p] = true
				out = append(out, p)
			}
		}
	}
	return out, nil
}

// aptBinDirs are the prefix subdirs searched for the real
// binary, in order.
var aptBinDirs = []string{"usr/bin", "usr/sbin", "usr/games", "bin", "sbin"}

// aptLibDirs are the prefix subdirs that may hold shared
// libraries, in order. Only dirs that exist are added to
// LD_LIBRARY_PATH by the launcher.
var aptLibDirs = []string{
	"usr/lib/x86_64-linux-gnu",
	"usr/lib",
	"lib/x86_64-linux-gnu",
	"lib",
}

// aptBinaryAliases maps a catalog binary to the name the
// Debian package actually ships in the prefix, for the cases
// where the two differ by more than an update-alternatives
// variant suffix. Named entries only — no generic stem/extension
// guessing, which could silently bind a launcher to a different
// program. The launcher is still written under the catalog
// binary name and execs the aliased path.
//   - testssl.sh: catalog binary + apt package are "testssl.sh"
//     (upstream name), but the Debian package ships the script
//     as usr/bin/testssl (proven in the 24 Dec 2026 fresh
//     install: 43 .debs extracted, no testssl.sh anywhere).
var aptBinaryAliases = map[string]string{
	"testssl.sh": "testssl",
}

// aptRelocatedScripts maps a catalog binary to the /usr/share
// dir its extracted script hardcodes (cd /usr/share/<dir>).
// The launcher then execs a relocated copy of the script with
// that path rewritten to $SHIKARI_APT_ROOT/usr/share/<dir>
// (lane KALI, proven per tool — never guessed):
//   - urlcrazy: usr/bin/urlcrazy is `cd /usr/share/urlcrazy/`
//     then ruby; extracted verify failed on the cd (24 Dec).
var aptRelocatedScripts = map[string]string{
	"urlcrazy": "urlcrazy",
	// joomscan: usr/bin/joomscan is `cd /usr/share/joomscan/`
	// then `exec ./joomscan.pl` (proven 24 Dec fresh install).
	"joomscan": "joomscan",
	// xsser: same cd /usr/share/xsser/ shape (proven 24 Dec).
	"xsser": "xsser",
	// jadx: usr/bin/jadx is `cd /usr/share/jadx/bin` then
	// `exec ./jadx` (proven 25 Dec kali9 rerun: extracted
	// verify died on the cd, exit 2, no output). The rewrite
	// keeps the /bin suffix; JAVA_HOME comes from the
	// prefix-JVM launcher block.
	"jadx": "jadx",
	// zaproxy: real script is usr/bin/owasp-zap (see
	// aptShareBinaries), `cd /usr/share/zaproxy/` then
	// `exec ./zap.sh` (proven 25 Dec kali9 rerun).
	"zaproxy": "zaproxy",
	// burpsuite: usr/bin/burpsuite sources
	// /usr/lib/java-wrappers/java-wrappers.sh and run_java
	// -jar /usr/share/burpsuite/burpsuite.jar (proven 25 Dec
	// kali9 rerun). Relocation rewrites both prefixes.
	"burpsuite": "burpsuite",
	// msfconsole: shebang is the absolute
	// /usr/share/metasploit-framework/ruby wrapper (proven
	// 25 Dec kali9 rerun); relocation rewrites it to the
	// prefix wrapper, patched by fixPrefixMetasploitRuby.
	"msfconsole": "metasploit-framework",
	// nikto (Kali 2.6.1): usr/bin/nikto is
	// `exec /var/lib/nikto/nikto.pl` absolute (tools152
	// retest); relocation rewrites /var/lib/nikto too.
	"nikto": "nikto",
}

// aptShareBinaries maps a catalog binary to its exact
// prefix-relative path when the Debian package ships it
// outside the bin dirs. Named entries only, proven per tool:
//   - analyzeHeadless (ghidra): the Kali package ships no
//     usr/bin entry at all; the headless launcher lives at
//     usr/share/ghidra/support/analyzeHeadless (proven 25 Dec
//     kali9 rerun: 697M extracted, binary lookup failed).
var aptShareBinaries = map[string]string{
	"analyzeHeadless": "usr/share/ghidra/support/analyzeHeadless",
	// zaproxy: usr/bin/zaproxy is a wrapper exec'ing the
	// absolute /usr/bin/owasp-zap (ENOENT extracted); the real
	// script is owasp-zap, relocated per aptRelocatedScripts.
	"zaproxy": "usr/bin/owasp-zap",
	// msfconsole: no usr/bin entry; the console lives in the
	// framework share dir (25 Dec kali9 rerun).
	"msfconsole": "usr/share/metasploit-framework/msfconsole",
}

// findAptBinary locates the named binary inside an extraction
// prefix. It returns the path relative to the prefix root
// ("usr/bin/dig") and true, or ("", false).
// Some Debian packages ship the real binary under a variant
// name and create the plain name only via update-alternatives
// in postinst — which dpkg-deb -x never runs (socat:
// /usr/bin/nc.traditional; /usr/bin/nc is an alternatives
// symlink). When the exact name is absent it first tries the
// named aptBinaryAliases entry (testssl.sh -> testssl), then
// falls back to a single <binary>.<variant> match, preferring
// the .traditional / .openbsd variants; an ambiguous match
// returns false and the caller reports the candidates.
func findAptBinary(root, binary string) (string, bool) {
	// Named exact path wins over the bin-dir name: zaproxy's
	// usr/bin/zaproxy is a wrapper to the absolute
	// /usr/bin/owasp-zap and must not be picked.
	if rel, ok := aptShareBinaries[binary]; ok && isExecutableBinary(filepath.Join(root, rel)) {
		return rel, true
	}
	candidates := []string{binary}
	if alias, ok := aptBinaryAliases[binary]; ok {
		candidates = append(candidates, alias)
	}
	if runtime.GOOS == "windows" && !strings.HasSuffix(strings.ToLower(binary), ".exe") {
		candidates = append(candidates, binary+".exe")
	}
	// Candidate-major order: the exact catalog name anywhere in
	// the prefix wins over the alias in an earlier dir.
	for _, cand := range candidates {
		for _, dir := range aptBinDirs {
			rel := filepath.Join(dir, cand)
			if isExecutableBinary(filepath.Join(root, rel)) {
				return rel, true
			}
		}
	}
	var variants []string
	for _, dir := range aptBinDirs {
		entries, err := os.ReadDir(filepath.Join(root, dir))
		if err != nil {
			continue
		}
		for _, e := range entries {
			if e.IsDir() || !strings.HasPrefix(e.Name(), binary+".") {
				continue
			}
			rel := filepath.Join(dir, e.Name())
			if isExecutableBinary(filepath.Join(root, rel)) {
				variants = append(variants, rel)
			}
		}
	}
	if len(variants) == 1 {
		return variants[0], true
	}
	if len(variants) > 1 {
		for _, pref := range []string{".traditional", ".openbsd"} {
			for _, v := range variants {
				if strings.HasSuffix(v, pref) {
					return v, true
				}
			}
		}
	}
	return "", false
}

// existingAptLibDirs returns the lib dirs that exist under root,
// as $ROOT-relative paths.
func existingAptLibDirs(root string) []string {
	var out []string
	seen := map[string]bool{}
	add := func(d string) {
		if !seen[d] {
			seen[d] = true
			out = append(out, d)
		}
	}
	for _, d := range aptLibDirs {
		if st, err := os.Stat(filepath.Join(root, d)); err == nil && st.IsDir() {
			add(d)
			// Multiarch subdirs hold real libs (adb:
			// usr/lib/x86_64-linux-gnu/android/libbase.so.0);
			// without them the launcher dies on the loader.
			if entries, err := os.ReadDir(filepath.Join(root, d)); err == nil {
				for _, e := range entries {
					if e.IsDir() {
						add(d + "/" + e.Name())
					}
				}
			}
		}
	}
	return out
}

// highestVersionDirsOnly drops older version dirs when the
// prefix carries several interpreter versions side by side
// (ruby 3.2.0 + 3.3.0 from different closures, python3.14 +
// 3.15). Keeping both in RUBYLIB/GEM_PATH lets the prefix
// interpreter load the old rbconfig/gems and die (wpscan:
// "ruby lib version doesn't match", then activesupport URI
// NameError with both present, 25 Dec kali9 rerun). Dirs are
// grouped by the path up to the version segment
// (usr/lib/ruby/<ver>, usr/lib/<arch>/ruby/<ver>,
// var/lib/gems/<ver>); only the highest version per group
// survives. Non-version dirs pass through untouched.
func highestVersionDirsOnly(dirs []string) []string {
	isVersion := func(seg string) bool {
		parts := strings.Split(seg, ".")
		if len(parts) < 2 || len(parts) > 3 {
			return false
		}
		for _, p := range parts {
			if p == "" {
				return false
			}
			for _, c := range p {
				if c < '0' || c > '9' {
					return false
				}
			}
		}
		return true
	}
	best := map[string]string{}
	for _, d := range dirs {
		segs := strings.Split(d, "/")
		for i, seg := range segs {
			if isVersion(seg) {
				group := strings.Join(segs[:i], "/")
				if seg > best[group] {
					best[group] = seg
				}
				break
			}
		}
	}
	var out []string
	for _, d := range dirs {
		segs := strings.Split(d, "/")
		keep := true
		for i, seg := range segs {
			if isVersion(seg) {
				group := strings.Join(segs[:i], "/")
				keep = seg == best[group]
				break
			}
		}
		if keep {
			out = append(out, d)
		}
	}
	return out
}

// prefixRubyVersion returns the highest rubyX.Y interpreter
// version present in the prefix (usr/bin/ruby3.3 -> "3.3"), or
// "" when the prefix has no versioned ruby executable.
func prefixRubyVersion(root string) string {
	matches, _ := filepath.Glob(filepath.Join(root, "usr", "bin", "ruby[0-9].[0-9]"))
	best := ""
	for _, m := range matches {
		if isExecutableBinary(m) {
			if v := strings.TrimPrefix(filepath.Base(m), "ruby"); v > best {
				best = v
			}
		}
	}
	return best
}

// prefixRubySymlinkVersion returns the version usr/bin/ruby
// points at (ruby -> ruby3.2), or "" when there is no such
// symlink. Env-shebang ruby scripts (whatweb, cewl) resolve
// `ruby` through the launcher PATH, i.e. this symlink —
// their RUBYLIB must match IT, not the highest rubyX.Y in
// the prefix (kali ruby3.3 beside ubuntu ruby3.2 broke
// whatweb in the tools152 run2 even after the highest-match
// fix that saved wpscan). Kali-subset tools are the inverse:
// their closure is the kali ruby stack, launcher execs the
// highest rubyX.Y explicitly.
func prefixRubySymlinkVersion(root string) string {
	target, err := os.Readlink(filepath.Join(root, "usr", "bin", "ruby"))
	if err != nil {
		return ""
	}
	base := filepath.Base(target)
	if strings.HasPrefix(base, "ruby") && len(base) == len("ruby3.2") {
		return strings.TrimPrefix(base, "ruby")
	}
	return ""
}

// rubyVersionDirsOnly keeps version dirs matching the prefix
// ruby executable's major.minor. Highest-version-wins broke
// in the tools152 ek-run: wpscan's closure legitimately
// carries libruby3.3 (ruby-ostruct provider) beside the
// ubuntu ruby3.2 executable, so RUBYLIB pointing at 3.3.0
// rbconfig killed every ruby launcher written afterwards
// (wpscan + whatweb "ruby lib version doesn't match").
// The interpreter's own version is the only safe match;
// non-version dirs pass through.
func rubyVersionDirsOnly(dirs []string, exeVer string) []string {
	if exeVer == "" {
		return highestVersionDirsOnly(dirs)
	}
	var out []string
	for _, d := range dirs {
		keep := true
		for _, seg := range strings.Split(d, "/") {
			parts := strings.Split(seg, ".")
			if len(parts) >= 2 && len(parts) <= 3 {
				numeric := true
				for _, part := range parts {
					if part == "" {
						numeric = false
					}
					for _, c := range part {
						if c < '0' || c > '9' {
							numeric = false
						}
					}
				}
				if numeric {
					keep = parts[0]+"."+parts[1] == exeVer
					break
				}
			}
		}
		if keep {
			out = append(out, d)
		}
	}
	return out
}

// existingAptInterpreterEnv returns PYTHONPATH / RUBYLIB /
// GEM_PATH / PERL5LIB assignments pointing at the interpreter
// module dirs that actually exist in the extraction prefix.
// Debian python/ruby/perl packages install modules under
// usr/lib/python3/dist-packages, usr/lib/ruby/vendor_ruby,
// usr/share/perl5 & friends; an extracted script run by the
// system interpreter cannot see them without these. Only
// existing dirs are emitted, $ROOT-relative so the launcher
// stays relocatable.
func existingAptInterpreterEnv(root string) []string {
	return existingAptInterpreterEnvFor(root, "")
}

// existingAptInterpreterEnvFor is existingAptInterpreterEnv
// with an explicit ruby version to match RUBYLIB/GEM_PATH
// dirs to ("" = highest rubyX.Y in prefix).
func existingAptInterpreterEnvFor(root, rubyVer string) []string {
	globDirs := func(patterns ...string) []string {
		var out []string
		seen := map[string]bool{}
		for _, pat := range patterns {
			matches, _ := filepath.Glob(filepath.Join(root, pat))
			// Highest version dir first: a prefix carrying both
			// ruby 3.2 and 3.3 (or python3.14/3.15) must put the
			// newest lib dir ahead in RUBYLIB/PYTHONPATH, or the
			// prefix interpreter loads the old rbconfig and dies
			// "ruby lib version doesn't match executable version"
			// (wpscan, 25 Dec kali9 rerun).
			sort.Sort(sort.Reverse(sort.StringSlice(matches)))
			for _, m := range matches {
				if st, err := os.Stat(m); err == nil && st.IsDir() {
					rel, err := filepath.Rel(root, m)
					if err == nil && !seen[rel] {
						seen[rel] = true
						out = append(out, filepath.ToSlash(rel))
					}
				}
			}
		}
		return out
	}
	assign := func(key string, dirs []string) (string, bool) {
		dirs = highestVersionDirsOnly(dirs)
		if len(dirs) == 0 {
			return "", false
		}
		var parts []string
		for _, d := range dirs {
			parts = append(parts, "\"$ROOT/"+d+"\"")
		}
		return key + "=" + strings.Join(parts, ":") + "${" + key + ":+:$" + key + "}", true
	}
	assignRuby := func(key string, dirs []string) (string, bool) {
		ver := rubyVer
		if ver == "" {
			ver = prefixRubyVersion(root)
		}
		dirs = rubyVersionDirsOnly(dirs, ver)
		if len(dirs) == 0 {
			return "", false
		}
		var parts []string
		for _, d := range dirs {
			parts = append(parts, "\"$ROOT/"+d+"\"")
		}
		return key + "=" + strings.Join(parts, ":") + "${" + key + ":+:$" + key + "}", true
	}
	var out []string
	if kv, ok := assign("PYTHONPATH", globDirs(
		"usr/lib/python3/dist-packages",
		"usr/lib/python3.*/dist-packages",
		"usr/lib/python3.*/site-packages",
		"usr/local/lib/python3.*/dist-packages",
	)); ok {
		out = append(out, kv)
	}
	if kv, ok := assignRuby("RUBYLIB", globDirs(
		"usr/lib/ruby/vendor_ruby",
		// Version subdirs only: vendor_ruby/* also matches
		// stdlib subdirs (xmlrpc, rubygems, racc, ...) and
		// putting those on RUBYLIB shadows the real stdlib —
		// wpscan died "uninitialized constant URI" (25 Dec
		// kali9 rerun). Same for usr/lib/ruby/* (gems dir).
		"usr/lib/ruby/vendor_ruby/[0-9]*",
		"usr/lib/*/ruby/vendor_ruby/[0-9]*",
		"usr/lib/ruby/[0-9]*",
		// Arch version dir holds rbconfig.rb + native .so;
		// without it prefix ruby dies "cannot load such file
		// -- rbconfig" (wpscan, 25 Dec kali9 rerun).
		"usr/lib/*/ruby/[0-9]*",
	)); ok {
		out = append(out, kv)
	}
	if kv, ok := assignRuby("GEM_PATH", globDirs(
		"var/lib/gems/*",
		"usr/lib/ruby/gems/*",
		"usr/lib/*/rubygems-integration/*",
		// Debian gem specs for pure-ruby gems live here
		// (wpscan/ethon); without it Gem::MissingSpecError
		// (25 Dec kali9 rerun).
		"usr/share/rubygems-integration/*",
	)); ok {
		out = append(out, kv)
	}
	if kv, ok := assign("PERL5LIB", globDirs(
		"usr/share/perl5",
		"usr/lib/*/perl5/*",
		"usr/share/perl/*",
		"usr/lib/*/perl/*",
	)); ok {
		out = append(out, kv)
	}
	return out
}

// existingAptJavaEnv returns JAVA_HOME + PATH assignments when
// the extraction prefix carries a JVM (usr/lib/jvm/*/bin/java).
// Debian JRE packages create /usr/bin/java only via
// update-alternatives in postinst, which dpkg-deb extraction
// never runs, so an extracted jadx/zaproxy/burpsuite/ghidra
// launcher otherwise dies on "java: not found" even though the
// closure downloaded a JRE. Highest version dir wins.
func existingAptJavaEnv(root string) []string {
	matches, _ := filepath.Glob(filepath.Join(root, "usr/lib/jvm/*/bin/java"))
	var best string
	for _, m := range matches {
		if isExecutableBinary(m) && m > best {
			best = m
		}
	}
	if best == "" {
		return nil
	}
	rel, err := filepath.Rel(root, filepath.Dir(filepath.Dir(best)))
	if err != nil {
		return nil
	}
	rel = filepath.ToSlash(rel)
	return []string{
		"JAVA_HOME=\"$ROOT/" + rel + "\"",
		"PATH=\"$ROOT/" + rel + "/bin:$PATH\"",
	}
}

// aptScriptUsesSystemPython reports whether the extracted
// binary is a script whose shebang is the absolute system
// python3 (#!/usr/bin/python3, with optional args/space).
// env-shebang scripts already resolve via the prefix PATH.
func aptScriptUsesSystemPython(root, realRel string) bool {
	return aptScriptSystemInterpreter(root, realRel) == "python3"
}

// aptScriptSystemInterpreter returns the interpreter name when
// the extracted script's shebang is an absolute system
// interpreter (#!/usr/bin/python3|ruby|perl), else "". Such a
// shebang bypasses the prefix PATH entirely: on a host without
// that interpreter the exec dies ENOENT ("not found", wpscan
// #!/usr/bin/ruby on a ruby-less VM, 25 Dec kali9 rerun), and
// where it exists the tool runs under the host version against
// a closure built for the prefix version (sslyze python).
func aptScriptSystemInterpreter(root, realRel string) string {
	f, err := os.Open(filepath.Join(root, realRel))
	if err != nil {
		return ""
	}
	defer f.Close()
	buf := make([]byte, 128)
	n, _ := f.Read(buf)
	line := strings.SplitN(string(buf[:n]), "\n", 2)[0]
	line = strings.TrimSpace(line)
	for _, interp := range []string{"python3", "ruby", "perl"} {
		for _, prefix := range []string{"#!/usr/bin/", "#! /usr/bin/"} {
			if line == prefix+interp || strings.HasPrefix(line, prefix+interp+" ") {
				return interp
			}
		}
	}
	return ""
}

// writeAptLauncher writes <bundled>/<binary>: a small shell
// script that sets LD_LIBRARY_PATH to the prefix lib dirs (plus
// any per-tool data env) and execs the extracted binary. It
// mirrors the pip launcher pattern (same shape, same "do not
// edit by hand" header). ROOT is computed from $0, like the pip
// launcher, so the whole tree stays relocatable; moving the
// tree requires `tools repair` to rewrite launchers.
// fixPrefixJvmSymlinks rewrites absolute symlinks inside the
// prefix JVM (usr/lib/jvm/**) that point at system paths
// (/etc/java-25-openjdk/...) to relative links into the prefix
// when the target exists there. Debian OpenJDK conf/ is a farm
// of absolute /etc symlinks; extracted, they dangle and the JVM
// dies "Error loading java.security file" (zaproxy, 25 Dec
// kali9 rerun; jadx/ghidra happened not to trip it). Relative
// links keep the tree relocatable. Best-effort: a link that
// cannot be rewritten is left as-is and verify judges.
func fixPrefixJvmSymlinks(root string) {
	jvmRoot := filepath.Join(root, "usr", "lib", "jvm")
	_ = filepath.WalkDir(jvmRoot, func(path string, d os.DirEntry, err error) error {
		if err != nil || d.Type()&os.ModeSymlink == 0 {
			return nil
		}
		target, err := os.Readlink(path)
		if err != nil || !filepath.IsAbs(target) {
			return nil
		}
		prefixTarget := filepath.Join(root, target)
		if _, err := os.Stat(prefixTarget); err != nil {
			return nil
		}
		rel, err := filepath.Rel(filepath.Dir(path), prefixTarget)
		if err != nil {
			return nil
		}
		if os.Remove(path) == nil {
			_ = os.Symlink(rel, path)
		}
		return nil
	})
}

// collapseDoubledRoot undoes repeated prefix patching: each
// fixPrefix* run replaces "/usr/share/x" inside an already
// patched "<root>/usr/share/x" again, yielding
// "<root><root>/usr/share/x" (metasploit BUNDLE_GEMFILE triple
// prefix, 25 Dec kali9 rerun). Collapsing root+root -> root
// until stable makes the patch truly idempotent and repairs
// files already double-patched.
func collapseDoubledRoot(s, root string) string {
	for strings.Contains(s, root+root) {
		s = strings.ReplaceAll(s, root+root, root)
	}
	return s
}

// fixPrefixJavaWrappers rewrites the absolute system paths
// inside the prefix copy of Debian's java-wrappers.sh
// (. /usr/lib/java-wrappers/jvm-list.sh, JAVA_JARPATH=
// /usr/share/java, get-classpath) to prefix paths. Without it
// a relocated burpsuite script still dies sourcing the system
// jvm-list.sh that does not exist (25 Dec kali9 rerun).
// Best-effort and idempotent; repair re-extracts the file and
// writeAptLauncher patches it again.
func fixPrefixJavaWrappers(root string) {
	p := filepath.Join(root, "usr", "lib", "java-wrappers", "java-wrappers.sh")
	data, err := os.ReadFile(p)
	if err != nil {
		return
	}
	patched := strings.ReplaceAll(string(data),
		"/usr/lib/java-wrappers", filepath.Join(root, "usr", "lib", "java-wrappers"))
	patched = strings.ReplaceAll(patched,
		"/usr/share/java", filepath.Join(root, "usr", "share", "java"))
	patched = collapseDoubledRoot(patched, root)
	if patched != string(data) {
		_ = os.WriteFile(p, []byte(patched), 0o644)
	}
}

// fixPrefixMetasploitRuby rewrites the absolute system paths
// inside the prefix copy of metasploit-framework's ruby
// wrapper (BUNDLE_GEMFILE=/usr/share/metasploit-framework/
// Gemfile, vendor/bundle GEM_PATH, rubygems-integration) to
// prefix paths. Best-effort and idempotent, like
// fixPrefixJavaWrappers.
func fixPrefixMetasploitRuby(root string) {
	p := filepath.Join(root, "usr", "share", "metasploit-framework", "ruby")
	data, err := os.ReadFile(p)
	if err != nil {
		return
	}
	patched := strings.ReplaceAll(string(data),
		"/usr/share/metasploit-framework", filepath.Join(root, "usr", "share", "metasploit-framework"))
	patched = strings.ReplaceAll(patched,
		"/usr/share/rubygems-integration", filepath.Join(root, "usr", "share", "rubygems-integration"))
	patched = collapseDoubledRoot(patched, root)
	// The wrapper ends `exec ruby "$@"`: PATH ruby is the
	// ubuntu ruby3.2 symlink while the kali stack (RUBYLIB/
	// GEM_PATH in the launcher) is 3.3 — "ruby lib version
	// doesn't match" (metasploit verify-fail, tools152
	// run2+run3). Pin the wrapper to the highest rubyX.Y
	// actually in the prefix. Idempotent: re-patching an
	// already-pinned wrapper is a no-op.
	if v := prefixRubyVersion(root); v != "" {
		patched = regexp.MustCompile(`(?m)^exec ruby([0-9]\.[0-9])? `).
			ReplaceAllString(patched, "exec ruby"+v+" ")
	}
	if patched != string(data) {
		_ = os.WriteFile(p, []byte(patched), 0o755)
	}
}

// fixPrefixUrlcrazy rewrites the hardcoded
// /usr/share/urlcrazy require inside the inner share script
// (the relocated usr/bin wrapper only fixes its own cd;
// tools152 retest: LoadError /usr/share/urlcrazy/inflector.rb).
func fixPrefixUrlcrazy(root string) {
	p := filepath.Join(root, "usr", "share", "urlcrazy", "urlcrazy")
	data, err := os.ReadFile(p)
	if err != nil {
		return
	}
	patched := strings.ReplaceAll(string(data),
		"/usr/share/urlcrazy", filepath.Join(root, "usr", "share", "urlcrazy"))
	patched = collapseDoubledRoot(patched, root)
	if patched != string(data) {
		_ = os.WriteFile(p, []byte(patched), 0o755)
	}
}

// fixPrefixNikto rewrites hardcoded /var/lib/nikto +
// /etc/nikto paths inside the inner nikto.pl (Kali wrapper
// relocation only fixes usr/bin/nikto; tools152 retest:
// Can't locate /var/lib/nikto/plugins/LW2.pm).
func fixPrefixNikto(root string) {
	// nikto.pl reads PLUGINDIR/EXECDIR from etc/nikto.conf
	// (+ etc/nikto/config.txt), all absolute /var/lib/nikto.
	// BUT config priority puts $NIKTODIR/nikto.conf.default
	// (next to nikto.pl) ABOVE the system etc/nikto.conf, and
	// the Kali package ships that default with absolute
	// PLUGINDIR=/var/lib/nikto/plugins — rewriting only etc/
	// left the default winning and LW2.pm unfound (allrun
	// fresh install 25 Dec 2026, verify fail). Rewrite every
	// config nikto.pl can load first.
	for _, rel := range []string{
		"var/lib/nikto/nikto.pl",
		"var/lib/nikto/nikto.conf",
		"var/lib/nikto/nikto.conf.default",
		"etc/nikto.conf",
		"etc/nikto/config.txt",
	} {
		p := filepath.Join(root, filepath.FromSlash(rel))
		data, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		patched := strings.ReplaceAll(string(data),
			"/var/lib/nikto", filepath.Join(root, "var", "lib", "nikto"))
		patched = strings.ReplaceAll(patched,
			"/etc/nikto", filepath.Join(root, "etc", "nikto"))
		patched = collapseDoubledRoot(patched, root)
		if patched != string(data) {
			_ = os.WriteFile(p, []byte(patched), 0o644)
		}
	}
}

// fixPrefixSearchsploit rewrites the exploitdb rc inside the
// apt-extract prefix (NEXT138, nikto pattern). searchsploit
// only looks for $HOME/.searchsploit_rc, /etc/searchsploit_rc
// or .searchsploit_rc next to the script -- the prefix copy at
// etc/searchsploit_rc is invisible to all three, and its
// path_array entries are absolute /usr/share/exploitdb(-papers)
// besides. NEXT137 journal: every product lookup exit 1
// "Could not find: rc_file". Rewrite etc/searchsploit_rc to
// prefix paths AND drop the same content at
// usr/bin/.searchsploit_rc (the script-dir location
// searchsploit actually reads). The launcher additionally
// regenerates the script-dir rc from $ROOT on each run, so a
// moved prefix / SHIKARI_TOOLS_APT_ROOT override stays correct.
func fixPrefixSearchsploit(root string) {
	p := filepath.Join(root, "etc", "searchsploit_rc")
	data, err := os.ReadFile(p)
	if err != nil {
		return
	}
	patched := strings.ReplaceAll(string(data),
		"/usr/share/exploitdb-papers", filepath.Join(root, "usr", "share", "exploitdb-papers"))
	patched = strings.ReplaceAll(patched,
		"/usr/share/exploitdb", filepath.Join(root, "usr", "share", "exploitdb"))
	patched = collapseDoubledRoot(patched, root)
	if patched != string(data) {
		_ = os.WriteFile(p, []byte(patched), 0o644)
	}
	scriptRC := filepath.Join(root, "usr", "bin", ".searchsploit_rc")
	if err := os.MkdirAll(filepath.Dir(scriptRC), 0o755); err == nil {
		_ = os.WriteFile(scriptRC, []byte(patched), 0o644)
	}
}

func writeAptLauncher(entry *Tool, realRel string) (string, error) {
	fixPrefixJvmSymlinks(AptRootDir())
	fixPrefixJavaWrappers(AptRootDir())
	fixPrefixMetasploitRuby(AptRootDir())
	fixPrefixUrlcrazy(AptRootDir())
	fixPrefixNikto(AptRootDir())
	fixPrefixSearchsploit(AptRootDir())
	dest := filepath.Join(BundledDir(), entry.Binary)
	var b strings.Builder
	b.WriteString("#!/bin/sh\n")
	fmt.Fprintf(&b, "# shikari-managed launcher for %s (apt package %s)\n", entry.Name, entry.Package)
	b.WriteString("# Persistent .apt-root extract (plan/71); do not edit by hand.\n")
	// dirname is an external command: a restricted caller
	// PATH would break the launcher before it runs anything.
	// Bootstrap a working PATH first (same fix as the pip
	// launcher below).
	b.WriteString("PATH=\"/usr/bin:/bin${PATH:+:$PATH}\"\n")
	b.WriteString("export PATH\n")
	b.WriteString("BUNDLED_DIR=\"$(CDPATH= cd -- \"$(dirname -- \"$0\")\" && pwd)\"\n")
	// The launcher must honour the same override the Go code
	// does (SHIKARI_TOOLS_APT_ROOT): otherwise an override
	// points extraction at one prefix and execution at another
	// (caught by TestRepairAptFromCache after the .apt-root
	// rename). Default is the .apt-root next to the bundled
	// dir, so a moved repo still works.
	b.WriteString("ROOT=\"${SHIKARI_TOOLS_APT_ROOT:-$(CDPATH= cd -- \"$BUNDLED_DIR/..\" && pwd)/.apt-root}\"\n")
	libs := existingAptLibDirs(AptRootDir())
	if len(libs) > 0 {
		var parts []string
		for _, d := range libs {
			parts = append(parts, "\"$ROOT/"+d+"\"")
		}
		fmt.Fprintf(&b, "LD_LIBRARY_PATH=%s${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}\n", strings.Join(parts, ":"))
		b.WriteString("export LD_LIBRARY_PATH\n")
	}
	// Prefix interpreters/tools first: env-shebang scripts
	// (#!/usr/bin/env ruby|python3|perl) and child tools then
	// resolve inside the extracted prefix (lane KALI: wpscan,
	// commix, joomscan & friends are interpreter scripts whose
	// modules/gems live in the prefix, not the system).
	// Kali ruby tools whose inner scripts resolve `ruby`
	// via PATH (urlcrazy env-ruby, metasploit wrapper) hit
	// the ubuntu ruby3.2 symlink while RUBYLIB is kali 3.3.
	// A per-tool shim dir with ruby -> rubyX.Y, first on
	// PATH, makes PATH lookup match the stack.
	shimPath := ""
	if kaliSourceAptPackages[entry.Package] {
		if v := prefixRubyVersion(AptRootDir()); v != "" && v != prefixRubySymlinkVersion(AptRootDir()) {
			shimDir := filepath.Join(BundledDir(), ".interp-shim-"+entry.Binary)
			if err := os.MkdirAll(shimDir, 0o755); err == nil {
				link := filepath.Join(shimDir, "ruby")
				_ = os.Remove(link)
				if err := os.Symlink(filepath.Join(AptRootDir(), "usr", "bin", "ruby"+v), link); err == nil {
					shimPath = "$BUNDLED_DIR/.interp-shim-" + entry.Binary + ":"
				}
			}
		}
	}
	fmt.Fprintf(&b, "PATH=\"%s$ROOT/usr/bin:$ROOT/usr/sbin:$PATH\"\n", shimPath)
	b.WriteString("export PATH\n")
	rubyVer := prefixRubyVersion(AptRootDir())
	if !kaliSourceAptPackages[entry.Package] {
		if v := prefixRubySymlinkVersion(AptRootDir()); v != "" {
			rubyVer = v
		}
	}
	for _, kv := range existingAptInterpreterEnvFor(AptRootDir(), rubyVer) {
		fmt.Fprintf(&b, "%s\n", kv)
		if key, _, ok := strings.Cut(kv, "="); ok && key != "" {
			fmt.Fprintf(&b, "export %s\n", key)
		}
	}
	for _, kv := range existingAptJavaEnv(AptRootDir()) {
		fmt.Fprintf(&b, "%s\n", kv)
		if key, _, ok := strings.Cut(kv, "="); ok && key != "" {
			fmt.Fprintf(&b, "export %s\n", key)
		}
	}
	for _, kv := range aptDataEnv[entry.Binary] {
		fmt.Fprintf(&b, "%s\n", kv)
		// Export it: a plain shell assignment never reaches the
		// exec'd child, so the data-dir override was a no-op
		// (nmap's NMAPDIR included) until this line.
		if key, _, ok := strings.Cut(kv, "="); ok && key != "" {
			fmt.Fprintf(&b, "export %s\n", key)
		}
	}
	if entry.Binary == "searchsploit" {
		// NEXT138 relocated rc: searchsploit reads
		// .searchsploit_rc next to the script (usr/bin), never
		// the prefix etc/. Regenerate it from $ROOT each run
		// so the path_array entries track the actual prefix
		// (moved repo / apt-root override), papers first so
		// the shorter exploitdb prefix cannot shadow it.
		b.WriteString("if [ -f \"$ROOT/etc/searchsploit_rc\" ]; then\n")
		// Quote-anchored: an already prefix-patched etc rc
		// (fixPrefixSearchsploit) must not double the root.
		b.WriteString("  sed -e \"s|\\\"/usr/share/exploitdb-papers|\\\"$ROOT/usr/share/exploitdb-papers|g\" -e \"s|\\\"/usr/share/exploitdb|\\\"$ROOT/usr/share/exploitdb|g\" \"$ROOT/etc/searchsploit_rc\" > \"$ROOT/usr/bin/.searchsploit_rc.tmp\" 2>/dev/null && mv \"$ROOT/usr/bin/.searchsploit_rc.tmp\" \"$ROOT/usr/bin/.searchsploit_rc\"\n")
		b.WriteString("fi\n")
	}
	if shareDir, ok := aptRelocatedScripts[entry.Binary]; ok {
		// Relocated copy: rewrite the hardcoded /usr/share dir
		// to the prefix. Written next to the launcher so repair
		// rewrites it too; the original extracted script is
		// never modified.
		orig, rerr := os.ReadFile(filepath.Join(AptRootDir(), realRel))
		if rerr != nil {
			return "", fmt.Errorf("relocated script %s: %w", entry.Binary, rerr)
		}
		patched := strings.ReplaceAll(string(orig),
			"/usr/share/"+shareDir, "${SHIKARI_APT_ROOT}/usr/share/"+shareDir)
		patched = strings.ReplaceAll(patched,
			"/var/lib/"+entry.Binary, "${SHIKARI_APT_ROOT}/var/lib/"+entry.Binary)
		// Debian java-wrappers scripts source the absolute
		// /usr/lib/java-wrappers/java-wrappers.sh (burpsuite).
		patched = strings.ReplaceAll(patched,
			"/usr/lib/java-wrappers", "${SHIKARI_APT_ROOT}/usr/lib/java-wrappers")
		if patched == string(orig) {
			return "", fmt.Errorf("relocated script %s: no /usr/share/%s in %s — relocation map is stale", entry.Binary, shareDir, realRel)
		}
		relocated := filepath.Join(BundledDir(), ".relocated-"+entry.Binary)
		if err := os.WriteFile(relocated, []byte(patched), 0o755); err != nil {
			return "", err
		}
		b.WriteString("SHIKARI_APT_ROOT=\"$ROOT\"\n")
		b.WriteString("export SHIKARI_APT_ROOT\n")
		// A shebang that itself was relocated
		// (#!/usr/share/metasploit-framework/ruby) cannot be
		// exec'd directly: the kernel does not expand
		// ${SHIKARI_APT_ROOT} in a shebang line (ENOENT,
		// msfconsole 25 Dec kali9 rerun). Exec the prefix
		// interpreter explicitly with the ORIGINAL script
		// path, not the relocated copy: msfconsole resolves
		// config/boot relative to its own location, which
		// the bin/ copy breaks (LoadError .../bin/config/boot).
		firstLine := strings.SplitN(patched, "\n", 2)[0]
		if interp, ok := strings.CutPrefix(firstLine, "#!${SHIKARI_APT_ROOT}/"); ok {
			interp = strings.Fields(interp)[0]
			fmt.Fprintf(&b, "exec \"$ROOT/%s\" \"$ROOT/%s\" \"$@\"\n", interp, realRel)
		} else {
			fmt.Fprintf(&b, "exec \"$BUNDLED_DIR/.relocated-%s\" \"$@\"\n", entry.Binary)
		}
	} else if interp := aptScriptSystemInterpreter(AptRootDir(), realRel); interp != "" {
		// Absolute-interpreter shebang bypasses the prefix
		// PATH: a Kali Python tool would run under the host
		// python (3.12 on Ubuntu 24.04) against a closure
		// built for Kali's python3 (3.13/3.14): sslyze's
		// _nassl .so is cpython-313/314 only (25 Dec kali9);
		// a ruby tool on a ruby-less host dies ENOENT
		// (wpscan #!/usr/bin/ruby, 25 Dec kali9 rerun). Run
		// the script with the prefix interpreter the closure
		// actually downloaded. Falls back to direct exec
		// when the prefix has no such interpreter.
		interpBin := interp
		if interp == "ruby" {
			// usr/bin/ruby may be the ubuntu ruby3.2 symlink
			// while the closure's gems/libs are kali ruby3.3
			// (wpscan, tools152 ek-run): exec the highest
			// versioned ruby actually in the prefix, whose
			// version RUBYLIB is matched to above.
			v := prefixRubyVersion(AptRootDir())
			if !kaliSourceAptPackages[entry.Package] {
				if sv := prefixRubySymlinkVersion(AptRootDir()); sv != "" {
					v = sv
				}
			}
			if v != "" {
				interpBin = "ruby" + v
			}
		}
		fmt.Fprintf(&b, "if [ -x \"$ROOT/usr/bin/%s\" ]; then\n", interpBin)
		fmt.Fprintf(&b, "  exec \"$ROOT/usr/bin/%s\" \"$ROOT/%s\" \"$@\"\n", interpBin, realRel)
		b.WriteString("fi\n")
		fmt.Fprintf(&b, "exec \"$ROOT/%s\" \"$@\"\n", realRel)
	} else {
		fmt.Fprintf(&b, "exec \"$ROOT/%s\" \"$@\"\n", realRel)
	}
	if err := os.WriteFile(dest, []byte(b.String()), 0o755); err != nil {
		return "", err
	}
	return dest, nil
}

// AptSourcesEnv overrides the recorded apt-sources dir (tests).
const AptSourcesEnv = "SHIKARI_TOOLS_APT_SOURCES"

// AptCachePruneEnv, when "1", deletes each .deb from the
// persistent cache right after its extract lands (quota-safe
// install-all on a tight home dir). Default off: the cache is
// the offline repair path.
const AptCachePruneEnv = "SHIKARI_TOOLS_APT_CACHE_PRUNE"

func aptCachePruneEnabled() bool {
	return os.Getenv(AptCachePruneEnv) == "1"
}

// aptChunkFn consumes one chunk of downloaded .deb filenames
// (extract + prune in installAptPersistent). Streaming chunks
// are the quota root fix (25 Dec install-next3): with cache
// prune on, the old flow still downloaded the WHOLE closure
// first and only then extracted, so peak disk was
// extracted-prefix + every closure .deb at once — burpsuite
// (346M .deb + ~150-package Kali closure) died on EDQUOT
// mid-extract even with prune on. Chunked download -> extract
// -> delete keeps peak at extracted-prefix + one chunk.
type aptChunkFn func(files []string) error

// aptDownloadChunkPkgs bounds one download chunk. Small enough
// that a chunk of ordinary library .debs is a few MB; a single
// giant .deb (ghidra 488M) is its own unavoidable peak.
const aptDownloadChunkPkgs = 4

// errAptChunkFailed marks an extract/prune failure inside a
// chunk callback, so download retry logic (stale-lists refresh)
// does not mistake it for a download failure and re-burn quota.
var errAptChunkFailed = errors.New("apt chunk extract failed")

func aptChunks(pkgs []string, size int) [][]string {
	if size <= 0 || len(pkgs) == 0 {
		if len(pkgs) == 0 {
			return nil
		}
		return [][]string{pkgs}
	}
	var out [][]string
	for i := 0; i < len(pkgs); i += size {
		end := i + size
		if end > len(pkgs) {
			end = len(pkgs)
		}
		out = append(out, pkgs[i:end])
	}
	return out
}

// deliverAptChunks hands files to onChunk in bounded chunks.
func deliverAptChunks(files []string, onChunk aptChunkFn) error {
	if onChunk == nil {
		return nil
	}
	for _, chunk := range aptChunks(files, aptDownloadChunkPkgs) {
		if err := onChunk(chunk); err != nil {
			return fmt.Errorf("%w: %v", errAptChunkFailed, err)
		}
	}
	return nil
}

// aptExtractErrorIsCorruptDeb reports whether an extract
// failure means the .deb itself is truncated/corrupt (tar or
// dpkg-deb hitting EOF inside the data archive), as opposed to
// a quota/permission failure where the .deb is still good and
// must stay cached for the resume.
func aptExtractErrorIsCorruptDeb(err error) bool {
	if err == nil {
		return false
	}
	msg := err.Error()
	return strings.Contains(msg, "Unexpected EOF") ||
		strings.Contains(msg, "unexpected end of file")
}

// AptSourcesDir is where persistent copies of third-party apt
// source files live: <repo>/tools/apt-sources.
func AptSourcesDir() string {
	if d := os.Getenv(AptSourcesEnv); d != "" {
		return d
	}
	return filepath.Join(filepath.Dir(BundledDir()), "tools", "apt-sources")
}

// aptSourceRecord is one entry of tools/apt-sources.json.
type aptSourceRecord struct {
	File   string `json:"file"`
	Dest   string `json:"dest"`
	SHA256 string `json:"sha256"`
}

// aptSourcesFile is the record document.
type aptSourcesFile struct {
	Version int               `json:"version"`
	Sources []aptSourceRecord `json:"sources"`
}

// aptEnv returns an environment with a working system PATH
// for apt/dpkg subprocesses. dpkg shells out to tar/gzip, and
// apt methods shell out to dpkg — a restricted caller PATH
// would break them even when the binaries themselves resolve
// by absolute path (caught by TestRepairAptFromCache, whose
// PATH is emptied). apt also execs gpgv by PATH lookup only
// (Dir::Bin::gpgv is NOT honoured, proven 25 Dec tools152:
// PATH=/nonexistent + Dir::Bin::gpgv=/usr/bin/gpgv still
// failed "gpgv, gpgv2 or gpgv1 required for verification"),
// and its download methods drop to the _apt sandbox user,
// which cannot traverse a 2770 home dir to reach a caller
// PATH shim — so the PATH here must be system dirs only,
// never the caller's (freshverify 25 Dec: 12 ubuntu apt
// tools failed on exactly this).
func aptEnv() []string {
	out := make([]string, 0, len(os.Environ()))
	for _, kv := range os.Environ() {
		if strings.HasPrefix(kv, "PATH=") {
			continue
		}
		out = append(out, kv)
	}
	return InstallChildEnv(append(out, "PATH=/usr/bin:/bin:/usr/sbin:/sbin"))
}

// sysToolPath resolves a system tool (apt-get, dpkg-deb):
// PATH first, then the absolute /usr/bin + /bin locations.
// The persistent installer must not depend on the caller's
// PATH — a restricted PATH would otherwise break repair
// (caught by TestRepairAptFromCache, whose PATH is emptied).
func sysToolPath(name string) (string, error) {
	if p, err := exec.LookPath(name); err == nil {
		return p, nil
	}
	for _, dir := range []string{"/usr/bin", "/bin", "/usr/sbin", "/sbin"} {
		p := filepath.Join(dir, name)
		if isExecutableBinary(p) {
			return p, nil
		}
	}
	return "", fmt.Errorf("system tool %q not found (checked PATH, /usr/bin, /bin, /usr/sbin, /sbin)", name)
}

// runAptUpdate runs `apt-get update` (15 min timeout is set by
// the caller via ctx). Tests replace it with a stub that
// records the call — a real update is slow and needs the
// network.
var runAptUpdate = func(ctx context.Context) error {
	aptGet, err := sysToolPath("apt-get")
	if err != nil {
		return err
	}
	cmd := exec.CommandContext(ctx, aptGet, "update")
	cmd.Env = aptEnv()
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("apt-get update failed: %w\n%s", err, tailString(string(out), 2048))
	}
	return nil
}

// aptUpdateOnce caches one apt-get update per process: install
// all over 47 apt tools must not re-run a multi-minute update
// per tool when the lists are empty (fresh VM, 24 Dec 2026).
var aptUpdateOnce sync.Once
var aptUpdateErr error

func runAptUpdateOnce() error {
	aptUpdateOnce.Do(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
		defer cancel()
		aptUpdateErr = runAptUpdate(ctx)
	})
	return aptUpdateErr
}

// ensureAptSources restores recorded third-party apt source
// files that are missing from the system (a VM replacement
// wipes /etc/apt/sources.list.d and the keyring together with
// the apt lists). Each copy is SHA-256-verified against the
// record before it is placed — a tampered copy is a loud
// error, never installed. It returns whether anything was
// restored; when true it already ran one `apt-get update`, so
// the caller must not run another. When nothing is missing it
// does nothing. The record file itself is the only authority:
// no source is ever invented.
func ensureAptSources() (bool, error) {
	dir := AptSourcesDir()
	recordPath := filepath.Join(dir, "..", "apt-sources.json")
	data, err := os.ReadFile(recordPath)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, fmt.Errorf("apt sources: cannot read record %s: %w", recordPath, err)
	}
	var rec aptSourcesFile
	if err := json.Unmarshal(data, &rec); err != nil {
		return false, fmt.Errorf("apt sources: invalid record %s: %w", recordPath, err)
	}
	changed := false
	for _, s := range rec.Sources {
		if _, err := os.Stat(s.Dest); err == nil {
			continue
		}
		// System destinations (/etc/apt, /usr/share/keyrings)
		// need root to restore. SHIKARI never runs sudo: name
		// the block instead of dying on a raw EPERM.
		if aptRecoveryNeedsRoot() && (strings.HasPrefix(s.Dest, "/etc/") || strings.HasPrefix(s.Dest, "/usr/")) {
			return false, fmt.Errorf("apt sources: BLOCKED (named): restoring %s needs admin/root and SHIKARI never runs sudo — have an admin add the recorded source, or run on a system where it is already configured", s.Dest)
		}
		src := filepath.Join(dir, s.File)
		sum, err := sha256File(src)
		if err != nil {
			return false, fmt.Errorf("apt sources: cannot hash recorded copy %s: %w", src, err)
		}
		if sum != s.SHA256 {
			return false, fmt.Errorf("apt sources: recorded copy %s has SHA-256 %s, record says %s — refusing to restore a changed source file", src, sum, s.SHA256)
		}
		data, err := os.ReadFile(src)
		if err != nil {
			return false, fmt.Errorf("apt sources: cannot read recorded copy %s: %w", src, err)
		}
		if err := os.MkdirAll(filepath.Dir(s.Dest), 0o755); err != nil {
			return false, fmt.Errorf("apt sources: cannot create dir for %s: %w", s.Dest, err)
		}
		if err := os.WriteFile(s.Dest, data, 0o644); err != nil {
			return false, fmt.Errorf("apt sources: cannot restore %s: %w", s.Dest, err)
		}
		changed = true
	}
	if !changed {
		return false, nil
	}
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Minute)
	defer cancel()
	if err := runAptUpdate(ctx); err != nil {
		return false, fmt.Errorf("apt sources: restored source files but %w", err)
	}
	return true, nil
}
func aptDownloadList(dir string) ([]string, error) {
	ents, err := os.ReadDir(dir)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	var out []string
	for _, e := range ents {
		if e.IsDir() {
			continue
		}
		if strings.HasSuffix(e.Name(), ".deb") {
			out = append(out, e.Name())
		}
	}
	return out, nil
}

// aptSourceMissing reports whether an apt failure means the
// package (or one of its deps) is not in the configured
// sources — the case where restoring the recorded sources and
// running one update can fix it. Apt phrases this several
// ways depending on whether the package is installed, merely
// listed, or unknown entirely.
func aptSourceMissing(err error) bool {
	if err == nil {
		return false
	}
	s := err.Error()
	return strings.Contains(s, "Unable to locate package") ||
		strings.Contains(s, "Can't find a source to download") ||
		strings.Contains(s, "has no installation candidate")
}

// (Depends + PreDepends, recursive, no Recommends/Suggests),
// parsed from `apt-cache depends`. Virtual packages (<foo>)
// are dropped — they are satisfied by a real package that
// appears separately in the closure. The package itself is
// first in the list.
// parseAptDependsClosure extracts the dependency closure from
// `apt-cache depends --recurse` output. Virtual packages
// (<foo>) are satisfied by the provider package apt lists
// indented on the next line — that provider must be in the
// closure, or the extracted tool dies on the missing piece
// (python3-cryptography -> <python3-cffi-backend-api-min> ->
// python3-cffi-backend; dropping it made sslyze ImportError
// _cffi_backend, 25 Dec kali9). Alternatives ("|Depends:" groups) take the first
// member only; a literal
// "a | b" token is not downloadable.
func parseAptDependsClosure(out []byte, pkg string) []string {
	// Section-aware BFS (25 Dec tools152): `apt-cache depends
	// --recurse` expands EVERY alternative provider's section
	// (hashcat -> pocl + intel + 8 nvidia opencl providers, each
	// with its own deps). The old flat scan added all of their
	// Depends lines, exploding the closure to 100+ packages
	// (nvidia firmware, clang, gcc) and the download timed out.
	// Parse per-section dep choices first, then walk only from
	// pkg, taking the first alternative / first virtual provider
	// per choice.
	norm := func(name string) string {
		if i := strings.IndexByte(name, ':'); i >= 0 {
			name = name[:i]
		}
		return name
	}
	sections := map[string][]string{}
	section := ""
	groupSatisfied := false // inside a |Depends alternative group already taken
	expectProvider := false
	providerForGroup := false
	addChoice := func(dep string) {
		dep = norm(dep)
		if dep == "" || strings.HasPrefix(dep, "<") || strings.Contains(dep, "|") ||
			strings.Contains(dep, " ") || section == "" {
			return
		}
		sections[section] = append(sections[section], dep)
	}
	for _, raw := range strings.Split(string(out), "\n") {
		if raw != "" && !strings.HasPrefix(raw, " ") && !strings.HasPrefix(raw, "\t") {
			section = norm(strings.TrimSpace(raw))
			groupSatisfied = false
			expectProvider = false
			continue
		}
		line := strings.TrimSpace(raw)
		var dep string
		isDep, isAlt := false, false
		for _, prefix := range []string{"|Depends: ", "|PreDepends: ", "Depends: ", "PreDepends: "} {
			if strings.HasPrefix(line, prefix) {
				dep = strings.TrimSpace(strings.TrimPrefix(line, prefix))
				isDep = true
				isAlt = strings.HasPrefix(prefix, "|")
				break
			}
		}
		if isDep {
			if groupSatisfied && !isAlt {
				// Final member of an alternative group whose
				// earlier member was already taken: skip it
				// and any provider list under it.
				groupSatisfied = false
				expectProvider = false
				continue
			}
			if groupSatisfied && isAlt {
				expectProvider = false
				continue
			}
			if strings.HasPrefix(dep, "<") {
				expectProvider = true
				providerForGroup = isAlt
				continue
			}
			expectProvider = false
			addChoice(dep)
			groupSatisfied = isAlt
			continue
		}
		if expectProvider && strings.HasPrefix(raw, "    ") {
			// First provider of the virtual only; later
			// indented lines are alternatives for it.
			addChoice(line)
			expectProvider = false
			groupSatisfied = providerForGroup
			continue
		}
		expectProvider = false
	}
	seen := map[string]bool{pkg: true}
	closure := []string{pkg}
	for i := 0; i < len(closure); i++ {
		for _, dep := range sections[closure[i]] {
			if !seen[dep] {
				seen[dep] = true
				closure = append(closure, dep)
			}
		}
	}
	return closure
}

// aptDepClosure is the system-route closure: the declared
// Depends closure plus any named aptClosureExtraPackages for
// pkg (dnsrecon -> python3-pkg-resources), each extra expanded
// through the same raw closure walk.
func aptDepClosure(pkg string) ([]string, error) {
	closure, err := aptDepClosureRaw(pkg)
	if err != nil {
		return nil, err
	}
	return mergeAptClosureExtras(closure, pkg, aptDepClosureRaw)
}

func aptDepClosureRaw(pkg string) ([]string, error) {
	aptCache, err := sysToolPath("apt-cache")
	if err != nil {
		return []string{pkg}, nil // lists may be gone; the download step retries after update
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, aptCache, "depends", "--recurse",
		"--no-recommends", "--no-suggests", "--no-conflicts",
		"--no-breaks", "--no-replaces", "--no-enhances", pkg)
	cmd.Env = aptEnv()
	out, err := cmd.CombinedOutput()
	if err != nil {
		return []string{pkg}, nil
	}
	return parseAptDependsClosure(out, pkg), nil
}

// aptDownloadPkgs downloads every named package's .deb into
// cacheDir with `apt-get download` (which fetches the .deb even
// when the package is already installed at the candidate
// version — unlike `install --download-only`, which skips
// already-installed packages and would leave the closure
// half-empty). It returns the .deb filenames in the cache that
// belong to the closure.
func aptDownloadPkgs(pkgs []string, cacheDir string) ([]string, error) {
	return aptDownloadPkgsChunked(pkgs, cacheDir, nil)
}

// aptDownloadPkgsChunked is aptDownloadPkgs with an optional
// chunk consumer: with onChunk set, packages download in
// bounded chunks and each chunk's .debs are handed over
// (extract + prune) before the next chunk downloads, so the
// whole closure's .debs never sit in the cache at once.
// Without onChunk the behaviour is exactly the old single
// apt-get download of the full closure.
func aptDownloadPkgsChunked(pkgs []string, cacheDir string, onChunk aptChunkFn) ([]string, error) {
	aptGet, err := sysToolPath("apt-get")
	if err != nil {
		return nil, err
	}
	chunks := [][]string{pkgs}
	if onChunk != nil {
		chunks = aptChunks(pkgs, aptDownloadChunkPkgs)
	}
	var fetched []string
	seen := map[string]bool{}
	for _, chunk := range chunks {
		// 60m per chunk: slow-proxy giant .debs outlive a 10m
		// total cap and die truncated (ghidra lane, 25 Dec).
		ctx, cancel := context.WithTimeout(context.Background(), 60*time.Minute)
		args := append([]string{"download"}, chunk...)
		cmd := exec.CommandContext(ctx, aptGet, args...)
		cmd.Dir = cacheDir
		cmd.Env = aptEnv()
		out, err := cmd.CombinedOutput()
		cancel()
		if err != nil {
			return fetched, fmt.Errorf("apt-get download %s failed: %w\n%s", strings.Join(chunk, " "), err, tailString(string(out), 2048))
		}
		want := map[string]bool{}
		for _, p := range chunk {
			want[p] = true
		}
		files, err := aptDownloadList(cacheDir)
		if err != nil {
			return fetched, err
		}
		var chunkFiles []string
		for _, f := range files {
			name := strings.SplitN(strings.TrimSuffix(f, ".deb"), "_", 2)[0]
			if want[name] && !seen[f] {
				seen[f] = true
				chunkFiles = append(chunkFiles, f)
				fetched = append(fetched, f)
			}
		}
		if onChunk != nil {
			if err := onChunk(chunkFiles); err != nil {
				return fetched, fmt.Errorf("%w: %v", errAptChunkFailed, err)
			}
		}
	}
	return fetched, nil
}

// downloadAptClosure downloads pkg AND its dependency closure
// as .debs into cacheDir (created when needed) and returns the
// .deb filenames belonging to the closure. It uses `apt-get
// download` (not `install --download-only`, which silently
// skips already-installed packages — the base-image tools
// would come back with zero .debs). When a package is not in
// the sources it restores the recorded third-party sources
// (SHA-verified) and/or runs one `apt-get update`, then
// retries once; a second failure is a loud error naming the
// package.
// Seams for hermetic tests: the closure/download steps shell out
// to apt-cache/apt-get, which a unit test must never really run
// (a Kali test box would download a real closure).
var aptDepClosureFn = aptDepClosure
var aptDownloadPkgsFn = aptDownloadPkgs

func downloadAptClosure(pkg, cacheDir string) ([]string, error) {
	return downloadAptClosureChunked(pkg, cacheDir, nil)
}

// downloadAptClosureChunked is downloadAptClosure with an
// optional chunk consumer (see aptChunkFn). The hermetic seams
// (kaliHomeDownloadFn / aptDownloadPkgsFn) keep their old
// signatures and serve the non-streaming path; streaming calls
// the chunked implementations directly.
func downloadAptClosureChunked(pkg, cacheDir string, onChunk aptChunkFn) ([]string, error) {
	// Kali-source subset: home-dir apt state route first (lane
	// KALI, kali_home_apt.go) — sources+lists+cache inside the
	// home dir, Kali pinned below system sources, no sudo, no
	// /etc/apt or /var/lib/apt writes. Opt-out
	// (SHIKARI_DISABLE_KALI_HOME_APT=1) falls through to the
	// system route and its named-blocked error.
	if kaliSourceAptPackages[pkg] && kaliHomeAptEnabled() {
		if onChunk != nil {
			return downloadKaliHomeClosureChunked(pkg, cacheDir, onChunk)
		}
		return kaliHomeDownloadFn(pkg, cacheDir)
	}
	download := func(closure []string) ([]string, error) {
		if onChunk != nil {
			return aptDownloadPkgsChunked(closure, cacheDir, onChunk)
		}
		return aptDownloadPkgsFn(closure, cacheDir)
	}
	if err := os.MkdirAll(cacheDir, 0o755); err != nil {
		return nil, fmt.Errorf("apt download %s: cannot create cache dir %s: %w", pkg, cacheDir, err)
	}
	closure, _ := aptDepClosureFn(pkg)
	fetched, err := download(closure)
	if err == nil && len(fetched) > 0 {
		return fetched, nil
	}
	if err != nil && strings.Contains(err.Error(), "system tool") && strings.Contains(err.Error(), "not found") {
		// Non-Debian distro: no apt-get at all. Named block,
		// never a bare exec lookup tail.
		return nil, aptMissingToolError(pkg, err)
	}
	if err != nil && !aptSourceMissing(err) {
		return nil, err
	}
	// Not in the sources (or the lists are gone). Recovery —
	// restoring /etc/apt source files and `apt-get update` into
	// /var/lib/apt/lists — needs root. A normal fresh user does
	// not have it and SHIKARI never runs sudo, so this is a
	// named block (Kali-source subset called out by name),
	// never a doomed root-only attempt or a silent skip. The
	// restore+update path below runs only when this process
	// already is root (Kali/container), where no sudo is needed.
	if aptRecoveryNeedsRoot() {
		cause := err
		if cause == nil {
			cause = fmt.Errorf("no .deb landed for %s", pkg)
		}
		return nil, aptSourceBlockedError(pkg, cause)
	}
	// Root: restore the recorded sources first (SHA-verified),
	// then ALWAYS one `apt-get update` — restoring the .list
	// file is not enough when the cached package lists are
	// stale or missing for that source — then retry once.
	if _, serr := ensureAptSources(); serr != nil {
		return nil, fmt.Errorf("apt download %s: %w", pkg, serr)
	}
	if uerr := runAptUpdateOnce(); uerr != nil {
		// A partial update failure (one mirror down/slow,
		// a third-party repo unsigned) exits 100 even when
		// the lists that matter landed — same tolerance the
		// Kali home-apt lane already applies. Retry the
		// download once; only a failed retry is the verdict,
		// with the update error named alongside.
		closure, _ = aptDepClosureFn(pkg)
		fetched, err = download(closure)
		if err == nil && len(fetched) > 0 {
			return fetched, nil
		}
		return nil, fmt.Errorf("apt download %s: package not in sources and %w (download retry after partial update also failed: %v)", pkg, uerr, err)
	}
	closure, _ = aptDepClosureFn(pkg)
	fetched, err = download(closure)
	if err != nil {
		if aptSourceMissing(err) {
			// Even after restore+update the package is not in
			// any configured source: name it (Kali subset by
			// name), never a bare apt tail.
			return nil, aptSourceBlockedError(pkg, err)
		}
		return nil, fmt.Errorf("apt download %s: %w", pkg, err)
	}
	if len(fetched) == 0 {
		return nil, fmt.Errorf("apt download %s: download reported success but no .deb for the closure landed in %s", pkg, cacheDir)
	}
	return fetched, nil
}

// extractDeb extracts one .deb into root. It never runs
// maintainer scripts and never touches the system —
// extraction only. It streams `dpkg-deb --fsys-tarfile` into
// `tar --no-same-owner -x` instead of plain `dpkg-deb -x`:
// the latter asks tar to restore the recorded uid/gid, and
// that chown fails with EPERM on filesystems / user
// namespaces where the recorded id is not mappable (the
// test's fake .deb records gid 65534/nogroup; real .debs
// record root:root and happen to work). Ownership of the
// extracted files is irrelevant — the launcher execs them as
// the current user — so --no-same-owner is correct here, and
// it also makes extraction work as a non-root user.
func extractDeb(debPath, root string) error {
	if err := os.MkdirAll(root, 0o755); err != nil {
		return fmt.Errorf("cannot create .apt-root %s: %w", root, err)
	}
	dpkgDeb, err := sysToolPath("dpkg-deb")
	if err != nil {
		return err
	}
	tarBin, err := sysToolPath("tar")
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	dpkg := exec.CommandContext(ctx, dpkgDeb, "--fsys-tarfile", debPath)
	dpkg.Env = aptEnv()
	tarCmd := exec.CommandContext(ctx, tarBin, "--no-same-owner", "-xf", "-", "-C", root)
	tarCmd.Env = aptEnv()
	r, w, err := os.Pipe()
	if err != nil {
		return fmt.Errorf("extract %s: cannot create pipe: %w", filepath.Base(debPath), err)
	}
	dpkg.Stdout = w
	var dpkgErrBuf, tarErrBuf bytes.Buffer
	dpkg.Stderr = &dpkgErrBuf
	tarCmd.Stdin = r
	tarCmd.Stderr = &tarErrBuf
	if err := dpkg.Start(); err != nil {
		r.Close()
		w.Close()
		return fmt.Errorf("dpkg-deb --fsys-tarfile %s failed to start: %w", filepath.Base(debPath), err)
	}
	if err := tarCmd.Start(); err != nil {
		r.Close()
		w.Close()
		return fmt.Errorf("tar extract %s failed to start: %w", filepath.Base(debPath), err)
	}
	// The parent's copies of the pipe ends must close so the
	// children see EOF / a closed reader; the children's own
	// ends stay open until they exit.
	w.Close()
	r.Close()
	dpkgErr := dpkg.Wait()
	tarErr := tarCmd.Wait()
	if tarErr != nil {
		return fmt.Errorf("tar extract %s failed: %w\n%s", filepath.Base(debPath), tarErr, tailString(tarErrBuf.String(), 2048))
	}
	if dpkgErr != nil {
		return fmt.Errorf("dpkg-deb --fsys-tarfile %s failed: %w\n%s", filepath.Base(debPath), dpkgErr, tailString(dpkgErrBuf.String(), 2048))
	}
	return nil
}

// extractDebOnce extracts a .deb into root unless a marker
// proves this exact .deb (by SHA-256) was already extracted
// there. Closures run to hundreds of .debs (theharvester 201);
// re-extracting all of them on every retry/reinstall is slow
// and, on a tight home-dir quota, dies mid-tar on files that
// already exist (25 Dec kali9). The marker is written only
// after a successful extract, so a quota-interrupted deb is
// re-extracted next time. Repair passes force=true: its whole
// job is restoring files that may have been wiped, marker or
// not.
func extractDebOnce(debPath, root, sha256 string, force bool) error {
	marker := filepath.Join(root, ".shikari-extracted", filepath.Base(debPath)+".sha256")
	if !force && sha256 != "" {
		if data, err := os.ReadFile(marker); err == nil &&
			strings.TrimSpace(string(data)) == sha256 {
			return nil
		}
	}
	if err := extractDeb(debPath, root); err != nil {
		return err
	}
	if sha256 != "" {
		if err := os.MkdirAll(filepath.Dir(marker), 0o755); err == nil {
			_ = os.WriteFile(marker, []byte(sha256+"\n"), 0o644)
		}
	}
	return nil
}

// extractCachedDebs re-extracts the .debs recorded for a
// manifest entry from the persistent cache into the prefix.
// This is the fast repair path: no network, no apt lists.
// A deb missing from the cache is a loud error naming it.
func extractCachedDebs(entry *ManifestEntry) error {
	if len(entry.Debs) == 0 {
		return fmt.Errorf("no cached .debs recorded for %s — cannot repair without a download", entry.Name)
	}
	cache := AptCacheDir()
	root := AptRootDir()
	for _, d := range entry.Debs {
		p := filepath.Join(cache, d.File)
		if _, err := os.Stat(p); err != nil {
			return fmt.Errorf("cached .deb %s for %s is gone from %s — repair needs a download", d.File, entry.Name, cache)
		}
		if err := extractDebOnce(p, root, d.SHA256, true); err != nil {
			return err
		}
	}
	return nil
}

// debInfoFor returns the recorded info (name, version, sha256,
// size) for a cached .deb file.
func debInfoFor(cacheDir, file string) (DebInfo, error) {
	p := filepath.Join(cacheDir, file)
	sum, err := sha256File(p)
	if err != nil {
		return DebInfo{}, err
	}
	st, err := os.Stat(p)
	if err != nil {
		return DebInfo{}, err
	}
	// <name>_<version>_<arch>.deb — version is the middle part.
	name := strings.TrimSuffix(file, ".deb")
	ver := ""
	if parts := strings.SplitN(name, "_", 3); len(parts) == 3 {
		name, ver = parts[0], parts[1]
	}
	return DebInfo{Name: name, Version: ver, SHA256: sum, Size: st.Size(), File: file}, nil
}

// installAptPersistent is the persistent apt installer (plan/71).
// It replaces the old system `apt-get install` entirely: nothing
// is ever installed into /usr again. Flow: download the package
// + dependency closure into the persistent .deb cache, extract
// every fetched .deb into the persistent prefix, find the real
// binary, write the bin/ launcher, verify. The returned result
// carries the fetched .debs so the manifest can record them for
// repair.
func installAptPersistent(entry *Tool) (*InstallResult, error) {
	if _, err := CheckDiskFor(EstimateInstallBytes(entry.Name, entry.Method)); err != nil {
		return nil, err
	}
	cache := AptCacheDir()
	root := AptRootDir()
	var debs []DebInfo
	seenDeb := map[string]bool{}
	extractFiles := func(files []string) error {
		for _, f := range files {
			if seenDeb[f] {
				// A download retry re-delivered an already
				// extracted .deb: drop the fresh copy (prune
				// mode) instead of hashing/extracting twice.
				if aptCachePruneEnabled() {
					_ = os.Remove(filepath.Join(cache, f))
				}
				continue
			}
			info, err := debInfoFor(cache, f)
			if err != nil {
				return fmt.Errorf("install %s: cannot hash cached .deb %s: %w", entry.Name, f, err)
			}
			seenDeb[f] = true
			debs = append(debs, info)
			if err := extractDebOnce(filepath.Join(cache, f), root, info.SHA256, false); err != nil {
				if aptExtractErrorIsCorruptDeb(err) {
					// Truncated .deb in the cache (kill/quota
					// mid-download leaves a final-name partial
					// file; dpkg-deb --info still passes because
					// the control archive sits at the front, so
					// the cache-hit check cannot see it — ghidra
					// lane, 25 Dec: openjdk-25-jdk-headless
					// 67.1M of 89.2M). Keeping it poisons every
					// retry with the same tar EOF; delete it so
					// the retry re-downloads only this package
					// (extracted chunks stay marker-proven).
					_ = os.Remove(filepath.Join(cache, f))
					return fmt.Errorf("install %s: cached .deb %s is truncated/corrupt (extract EOF) — removed from cache, retry re-downloads it: %w", entry.Name, f, err)
				}
				return fmt.Errorf("install %s: %w", entry.Name, err)
			}
			if aptCachePruneEnabled() {
				// Quota-safe install-all (25 Dec tools152): the
				// .deb is deleted by the installer itself the
				// moment its extract lands, never by an external
				// mtime pruner — .deb mtimes are the server's
				// Last-Modified (often years old), so a find
				// -mmin pruner deletes fresh .debs mid-closure
				// and extracted binaries with them (merge16212
				// run: metasploit hash ENOENT, 13 apt tools
				// "no binary" after prune). Manifest still
				// records the .deb; repair then re-downloads
				// (aptDebsCached false) instead of faking cache.
				_ = os.Remove(filepath.Join(cache, f))
			}
		}
		return nil
	}
	// Prune mode streams download -> extract -> delete in
	// chunks (quota peak fix, aptChunkFn); default mode keeps
	// the whole closure cached for offline repair.
	var fetched []string
	var err error
	if aptCachePruneEnabled() {
		fetched, err = downloadAptClosureChunked(entry.Package, cache, extractFiles)
	} else {
		fetched, err = downloadAptClosure(entry.Package, cache)
		if err == nil {
			err = extractFiles(fetched)
		}
	}
	if err != nil {
		return nil, fmt.Errorf("install %s: %w", entry.Name, err)
	}
	realRel, ok := findAptBinary(root, entry.Binary)
	if !ok {
		return nil, fmt.Errorf("install %s: extracted %s (%d .debs) but no binary named %q under %s/{usr/bin,usr/sbin,usr/games,bin,sbin} — and no named apt alias or unambiguous <binary>.<variant> (update-alternatives) match either", entry.Name, entry.Package, len(fetched), entry.Binary, root)
	}
	dest, err := writeAptLauncher(entry, realRel)
	if err != nil {
		return nil, fmt.Errorf("install %s: cannot write launcher: %w", entry.Name, err)
	}
	if good, _ := Verify(entry.Binary); !good {
		return nil, fmt.Errorf("install %s: extracted to %s but verification failed (no --version/--help output) — likely a hardcoded /usr path or a maintainer-script dependency; see plan/71 cannot-persist list", entry.Name, dest)
	}
	return &InstallResult{Name: entry.Name, Method: entry.Method, Path: dest, Status: "installed", Debs: debs}, nil
}

// repairAptFromCache re-extracts a manifest entry's cached .debs
// and rewrites its launcher. Used by the fast repair path.
func repairAptFromCache(entry *ManifestEntry) (string, error) {
	if err := extractCachedDebs(entry); err != nil {
		return "", err
	}
	cat, err := DefaultCatalog()
	if err != nil {
		return "", err
	}
	tool := cat.Lookup(entry.Name)
	if tool == nil {
		return "", fmt.Errorf("repair %s: no longer in the catalog — cannot rewrite its launcher", entry.Name)
	}
	realRel, ok := findAptBinary(AptRootDir(), entry.Binary)
	if !ok {
		return "", fmt.Errorf("repair %s: re-extracted %d cached .debs but binary %q is still not in the prefix", entry.Name, len(entry.Debs), entry.Binary)
	}
	dest, err := writeAptLauncher(tool, realRel)
	if err != nil {
		return "", fmt.Errorf("repair %s: cannot rewrite launcher: %w", entry.Name, err)
	}
	if good, _ := Verify(entry.Binary); !good {
		return "", fmt.Errorf("repair %s: re-extracted but verification failed (no --version/--help output)", entry.Name)
	}
	return dest, nil
}
