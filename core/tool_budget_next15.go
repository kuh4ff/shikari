package core

// NEXT15 lease lane (26 Dec 2026): honest bounded cover 0
// -- lease-uncovered 40 waisa hi. Lekin NEXT14 fake-lease
// trap ke alias/wrapper bypass band hue.
//
// NEXT14 guard tool naam exact match karta tha
// (ToolNameFromArgv0(argv[0]) set me hai ya nahi). Probe
// is lane me (temp test, copy par): wahi invented
// --delay/--rate-limit in argv0 shapes se phir lease
// derive kar deta tha --
//   - hyphen alias: jwt-tool (set me jwt_tool hai)
//   - script extension: jwt_tool.py, dnsrecon.py,
//     smuggler.py, cewl.rb, joomscan.pl (upstream file
//     naam; flowToolFromArgv pehle se .py/.pl/.rb/.js
//     strip karta hai, lease derivation nahi karti thi)
//   - interpreter/wrapper prefix: python3 jwt_tool.py,
//     python3 -m jwt_tool, ruby cewl.rb, perl
//     joomscan.pl, wsl -d Ubuntu cewl, wsl testssl --
//     argv[0] wrapper hai, asal tool dusra token hai,
//     generic derivation flag-naam trust karke rate=1
//     de deti thi (7/7 wrapper probe derive hue).
// Wo lease bhi jhootha hota: tool ke paas delay/rate
// flag hai hi nahi (NEXT14 evidence), pacing kabhi
// hogi hi nahi.
//
// Fix fail-closed, teen hisse:
//   1. toolHasNoRateOrPacingFlag naam normalize karta
//      hai (basename, script extension strip,
//      hyphen/underscore dono form) -- journal tool
//      naam (ToolNameFromArgv0) waisa hi, sirf guard
//      lookup normalize hota hai.
//   2. argvHasNoRateOrPacingTool argv prefix scan karta
//      hai: pehle flag token se pehle ke token (wrapper
//      options -d/-m/-- ke value skip karke, bash/sh
//      -c string ka pehla shabd bhi) me koi token
//      normalize hoke set me aaye to poora argv
//      no-rate/pacing mana jata hai. Flag ke baad ke
//      token scan nahi hote -- nuclei -t testssl jaisa
//      template naam asal rate tool ka lease nahi
//      rokta (positive control pin hai).
//   3. Guard teeno jagah argv-level hai: BudgetFromArgv
//      rate loop, pacingRateFromArgv, RewriteArgvRate
//      (+ rewritePacingForGrant). Few-shot covered
//      shapes (testssl -h, sslyze --reneg, urlcrazy -r,
//      dnsrecon brt) waisi hi derive hoti hain --
//      invented flag unke saath bhi rewrite/pacing
//      nahi banta, lease asal shape se aata hai.
//
// Census-safe: seeded argv binary naam bare hain
// (jwt_tool/cloud_enum pehle se set me), title-only
// change ke saath census number badalna nahi chahiye
// -- discovery census test is lane me dobara PASS
// proof hai. Gate/approve/manual/scope untouched.

import "strings"

// normalizeNoRateToolName reduces an argv token to the
// bare tool name the NEXT14 set is keyed by: basename,
// lowercase, script extension stripped (same list
// flowToolFromArgv strips, plus .sh/.exe via
// ToolNameFromArgv0).
func normalizeNoRateToolName(tok string) string {
	name := ToolNameFromArgv0(tok)
	for _, suf := range []string{".py", ".pl", ".rb", ".js"} {
		name = strings.TrimSuffix(name, suf)
	}
	// NEXT19: versioned script extension (jwt_tool.py3)
	// bhi wahi tool hai.
	if i := strings.LastIndex(name, ".py"); i > 0 &&
		len(name) == i+4 && name[i+3] >= '0' &&
		name[i+3] <= '9' {
		name = name[:i]
	}
	// NEXT29: versioned interpreter (python3.12,
	// ruby3.2, perl5, node18) wahi wrapper hai --
	// digit/dot suffix strip karke base naam.
	for _, base := range []string{
		"python", "ruby", "perl", "node",
	} {
		if strings.HasPrefix(name, base) &&
			len(name) > len(base) {
			rest := name[len(base):]
			versioned := true
			for _, c := range rest {
				if c != '.' && (c < '0' || c > '9') {
					versioned = false
				}
			}
			if versioned {
				return base
			}
		}
	}
	return name
}

// noRateToolNameMatch reports whether a normalized name
// is in the NEXT14 set under either separator form
// (jwt-tool == jwt_tool, cloud-enum == cloud_enum).
func noRateToolNameMatch(name string) bool {
	if noRateOrPacingFlagTools[name] {
		return true
	}
	if strings.Contains(name, "-") &&
		noRateOrPacingFlagTools[strings.ReplaceAll(name, "-", "_")] {
		return true
	}
	if strings.Contains(name, "_") &&
		noRateOrPacingFlagTools[strings.ReplaceAll(name, "_", "-")] {
		return true
	}
	return false
}

// argvHasNoRateOrPacingTool reports whether argv launches
// a NEXT14 no-rate/pacing tool, directly or behind an
// interpreter/wrapper prefix (python3/ruby/perl/node
// script, python3 -m module, wsl [-d distro] [--] tool,
// env/sudo/timeout prefix, bash/sh -c string). Only the
// prefix before the first real flag token is scanned, so
// a later template/file token named like a tool cannot
// refuse a real rate tool's lease.
var argvWrapperNames = map[string]bool{
	"wsl": true, "bash": true, "sh": true, "python": true,
	"python3": true, "perl": true, "ruby": true, "node": true,
	"env": true, "sudo": true, "timeout": true, "xargs": true,
	// NEXT16B: aur prefix wrapper -- inke option ke peeche
	// chhupa tool bhi wahi hai (nice -n 10 cewl).
	"nice": true, "nohup": true, "stdbuf": true,
	"ionice": true, "taskset": true, "chrt": true,
	"parallel": true, "doas": true,
	// NEXT19: option-wale wrapper -- inke peeche chhupa
	// tool bhi wahi hai (exec -a x cewl, setsid -w cewl,
	// flock -n lock cewl, systemd-run --scope cewl,
	// script/powershell -c "cewl ...", py -3 jwt_tool.py).
	"exec": true, "setsid": true, "flock": true,
	"proxychains": true, "proxychains4": true,
	"torify": true, "systemd-run": true,
	"unshare": true, "bwrap": true, "firejail": true,
	"nsenter": true, "chroot": true, "busybox": true,
	"watch": true, "script": true, "cmd": true,
	"powershell": true, "pwsh": true, "py": true,
	"command": true,
	// NEXT29: option-wale wrapper round-3 -- inke
	// peeche chhupa tool bhi wahi hai (setpriv
	// --reuid=1 cewl, java -jar x.jar cewl,
	// python3.12 -m cewl versioned interpreter
	// normalize se).
	"setpriv": true, "runuser": true, "java": true,
	"dotnet": true, "mono": true, "wine": true,
	"deno": true, "bun": true,
}

// argvRateOrPacingFlagName reports whether tok is a rate
// or pacing flag name (value part stripped): wrapper
// scan yahan rukta hai, kyunki iske baad ke token asal
// tool ke argument hain, tool naam nahi.
func argvRateOrPacingFlagName(tok string) bool {
	name := tok
	if eq := strings.Index(tok, "="); eq > 0 && strings.HasPrefix(tok, "-") {
		name = tok[:eq]
	}
	if rateFlagNames[name] {
		return true
	}
	switch name {
	case "--delay", "-delay", "--throttle", "--sleep", "-Pause":
		return true
	}
	return false
}

func argvHasNoRateOrPacingTool(argv []string) bool {
	if len(argv) == 0 {
		return false
	}
	if noRateToolNameMatch(normalizeNoRateToolName(argv[0])) {
		return true
	}
	wrapper := argvWrapperNames[normalizeNoRateToolName(argv[0])]
	if !wrapper {
		// Asal tool argv[0] hai: pehle flag/URL se pehle
		// ke bare token hi dekho -- nuclei -t testssl
		// template naam lease nahi rokta (NEXT15 pin).
		for _, tok := range argv[1:] {
			if strings.HasPrefix(tok, "-") || strings.Contains(tok, "://") {
				return false
			}
			if noRateToolNameMatch(normalizeNoRateToolName(tok)) {
				return true
			}
		}
		return false
	}
	// NEXT16B: wrapper argv me option value-skip nahi --
	// python3 -u jwt_tool.py, env -i jwt_tool, wsl -e
	// cewl, sudo -n cewl, timeout -k 5 60 cewl sab pehle
	// scan band karke invented --delay se fake lease
	// dete the. Ab pehle rate/pacing flag ya URL token
	// tak har token dekho; wrapper option ke value
	// (distro/user/number) set me aate hi nahi. Keemat:
	// wsl nuclei -t testssl jaisa template naam bhi
	// refuse hoga -- safe disha, named hai.
	for i := 1; i < len(argv); i++ {
		tok := argv[i]
		if argvRateOrPacingFlagName(tok) || strings.Contains(tok, "://") {
			return false
		}
		// bash/sh -c bundle (-lc/-ec samet): command
		// string ke har shabd ko dekho -- "exec
		// jwt_tool ...", "cd /opt && jwt_tool ..." me
		// tool pehla shabd nahi hota.
		// NEXT19: script/powershell/pwsh/cmd -c string
		// bhi wahi command-string shape hai.
		shellName := normalizeNoRateToolName(argv[0])
		if i+1 < len(argv) &&
			(shellName == "bash" || shellName == "sh" ||
				shellName == "script" ||
				shellName == "powershell" ||
				shellName == "pwsh" || shellName == "cmd") &&
			(tok == "/c" || tok == "-Command" ||
				len(tok) >= 2 && tok[0] == '-' &&
					tok[1] != '-' &&
					strings.Contains(tok[1:], "c")) {
			for _, w := range strings.Fields(argv[i+1]) {
				w = strings.Trim(w, ";|&()<>")
				if noRateToolNameMatch(normalizeNoRateToolName(w)) {
					return true
				}
			}
			return false
		}
		if noRateToolNameMatch(normalizeNoRateToolName(tok)) {
			return true
		}
	}
	return false
}
