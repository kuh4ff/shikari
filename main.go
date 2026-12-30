// Command shikari is the SHIKARI Phase 0 MVP CLI.
// Canonical commands (see plan/09-BUILD-ROADMAP.md section 4):
//
//	shikari init | discover | matrix | hunt --modules a01,a05 --safe |
//	validate | report | version
//
// Phase 0 builds 5 layers only: L0 (flag), L1 Scope Guard, L2 Discovery
// stubs, L7 (H01 guest probe + H02/H05-config headers check), L10 stub.
// No automatic payload-trying, no auto-exploitation, no payload lists.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"shikari/burp"
	"shikari/core"
	"shikari/core/ai"
	"shikari/core/browser"
	"shikari/core/checkpoint"
	"shikari/core/detect"
	"shikari/core/env"
	"shikari/core/events"
	"shikari/core/fileacl"
	"shikari/core/gate"
	"shikari/core/hunters"
	"shikari/core/oast"
	"shikari/core/phasebudget"
	"shikari/core/planner"
	"shikari/core/proxy"
	"shikari/core/runlock"
	"shikari/core/selfheal"
	"shikari/core/store"
	"shikari/core/strategy"
	"shikari/core/targets"
	"shikari/core/targettype"
	"shikari/core/waf"
	"shikari/core/watchdog"
	"shikari/discovery"
	a01 "shikari/modules/a01_access"
	a05 "shikari/modules/a05_config"
	"shikari/modules/ai_pack"
	"shikari/modules/altflow"
	"shikari/modules/bugclasses"
	"shikari/modules/bugclasses/spec"
	"shikari/modules/external"
	h02 "shikari/modules/h02_bundle"
	h05 "shikari/modules/h05_flow"
	h06 "shikari/modules/h06_graphql"
	h08 "shikari/modules/h08_race"
	"shikari/modules/h60_truth"
	"shikari/modules/pack"
	"shikari/modules/psw"
	"shikari/modules/share_link"
	"shikari/tools"
	"shikari/tui"
	"shikari/twin"
)

// version is the SHIKARI version, stamped at ship time with
// -ldflags "-X main.version=0.117.0 -X main.buildCommit=<sha>
// -X main.buildDate=<rfc3339>" (wave-2 Worker L). It MUST stay a
// var: as a const, -X was silently ignored and every build
// identified as 0.1.0-phase0 / dev (unknown). The default is the
// honest unstamped dev identity. FileVersion in versioninfo.json
// tracks the ship number (0.147.0.0 at fix20261221); regenerate resource.syso
// with goversioninfo when it changes.
var (
	version     = "0.1.0-phase0"
	buildCommit = "dev"
	buildDate   = "unknown"
)

// syncVersion pushes the stamped version into core.Version, the
// single source every User-Agent derives from (core.UserAgent).
func syncVersion() {
	core.Version = version
}

// printVersion prints the full build identity (plan/47): version,
// build, hunter census and the default store path — the four facts
// a "which build is this" question needs.
func printVersion() {
	syncVersion()
	fmt.Println("shikari " + version)
	fmt.Printf("build: %s (%s)\n", buildCommit, buildDate)
	fmt.Printf("hunters: %d (%d H + %d BC + %d PSW)\n", len(env.HunterSpecs)+len(bugclasses.All)+len(psw.All), len(env.HunterSpecs), len(bugclasses.All), len(psw.All))
	fmt.Printf("store: %s\n", store.DefaultPath("."))
}

func main() {
	syncVersion()
	// Bare `shikari` opens the TUI (user order 15 Dec 2026);
	// maybeChdirHome makes config/keys/scope home-based when
	// invoked from an unrelated cwd (cmd_home.go).
	argv, homeFlag, herr := func() ([]string, string, error) {
		home, rest, err := extractHomeFlag(os.Args[1:])
		return rest, home, err
	}()
	if herr != nil {
		fmt.Fprintln(os.Stderr, "error:", herr)
		usage()
		os.Exit(2)
	}
	cmd, args := normalizeArgs(argv)
	maybeChdirHome(cmd, args, homeFlag)
	if len(argv) == 0 {
		// Bare `shikari`: update popup card before the TUI when
		// a newer release is known (NEXT25; fresh cache = no
		// network, stale/missing = one bounded named check,
		// SHIKARI_NO_UPDATE_CHECK opts out, non-TTY = plain
		// stderr line). Ctrl+C on the card quits outright.
		if maybeUpdatePopup() == "quit" {
			return
		}
	}
	if cmd == "--help" || cmd == "-h" {
		usage()
		return
	}
	if cmd == "help" {
		if len(args) == 0 || args[0] == "help" || isHelpFlag(args[0]) {
			usage()
			return
		}
		if printCommandHelp(args[0]) {
			return
		}
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", args[0])
		usage()
		os.Exit(2)
	}
	// Per-command --help prints THAT command's usage, never runs
	// the command. (Phase 0 close-out fix: `discover --help` used
	// to run a live scan; plan/23 section 2: every command printed the
	// same global usage. Fixed in plan/26 section 3.)
	if len(args) > 0 && isHelpFlag(args[0]) {
		if cmd == "--version" || cmd == "-v" {
			printCommandHelp("version")
			return
		}
		if printCommandHelp(cmd) {
			return
		}
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", cmd)
		usage()
		os.Exit(2)
	}
	// Nested --help (wave-2 audit defect 1): `db purge-labelled
	// --help` used to DELETE rows, `twin serve --help` started the
	// server, `tools repair --help` ran repairs - the intercept
	// above only saw args[0]. A help token anywhere after a known
	// group subcommand prints the group help and executes nothing.
	if nestedHelpRequested(cmd, args) {
		printCommandHelp(cmd)
		return
	}
	// Wave4: a previously-configured managed OAST client
	// auto-restarts at tool start (TUI/hunt/diff/validate/
	// auto/resume). Never-configured/stopped homes spawn
	// nothing; failure is one honest line, never a block.
	switch cmd {
	case "tui", "hunt", "diff", "validate", "auto", "resume", "doctor": // fix20261221: doctor saw dead-pid FAIL while bare start revived it
		maybeAutoRestartOAST(cmd, args)
	}
	var err error
	switch cmd {
	case "version", "--version", "-v":
		printVersion()
	case "init":
		err = cmdInit(args)
	case "discover":
		err = cmdDiscover(args)
	case "matrix":
		err = cmdMatrix(args)
	case "hunt":
		if hasFlag(args, "--tui") {
			err = cmdHuntTUI(args)
		} else {
			err = cmdHunt(args)
		}
	case "resume":
		err = cmdResume(args)
	case "graph":
		err = cmdGraph(args)
	case "validate":
		err = cmdValidate(args)
	case "report":
		err = cmdReport(args)
	case "auth":
		err = cmdAuth(args)
	case "idor":
		err = cmdIdor(args)
	case "burp":
		err = cmdBurp(args)
	case "truth":
		err = cmdTruth(args)
	case "ai":
		if len(args) > 0 && args[0] == "presets" {
			err = cmdAIPresets(args)
		} else {
			err = cmdAI(args)
		}
	case "flow":
		err = cmdFlow(args)
	case "h16":
		err = cmdH16(args)
	case "serve":
		err = cmdServe(args)
	case "twin":
		err = cmdTwin(args)
	case "auto":
		if hasFlag(args, "--tui") {
			err = cmdAutoTUI(args)
		} else {
			err = cmdAuto(args)
		}
	case "env":
		err = cmdEnv(args)
	case "h1":
		err = cmdH1(args)
	case "install-path":
		err = cmdInstallPath(args)
	case "payloads":
		err = cmdPayloads(args)
	case "provision":
		err = cmdProvision(args)
	case "tools":
		err = cmdTools(args)
	case "chains":
		err = cmdChains(args)
	case "keys":
		err = cmdKeys(args)
	case "db":
		err = cmdDB(args)
	case "tui":
		err = cmdTUI(args)
	case "proxy":
		err = cmdProxy(args)
	case "race":
		err = cmdRace(args)
	case "diff":
		err = cmdDiff(args)
	case "api":
		err = cmdAPI(args)
	case "plan":
		err = cmdPlan(args)
	case "browse":
		err = cmdBrowse(args)
	case "update":
		err = cmdUpdate(args)
	case "doctor":
		err = cmdDoctor(args)
	case "setup":
		err = cmdSetup(args)
	case "ca":
		err = cmdCA(args)
	case "dashboard":
		err = cmdDashboard(args)
	case "journal":
		err = cmdJournal(args)
	case "disk":
		err = cmdDisk(args)
	case "sessions-health":
		err = cmdSessionHealth(args)
	case "scope":
		err = cmdScope(args)
	case "preset":
		err = cmdProgramPreset(args)
	case "profile":
		err = cmdProfile(args)
	case "inbox":
		err = cmdInbox(args)
	case "repair":
		err = cmdRepairHealth(args)
	case "ondemand":
		err = cmdOnDemand(args)
	case "palette":
		err = cmdPalette(args)
	case "theme":
		err = cmdTheme(args)
	case "bundle":
		err = cmdBundle(args)
	case "selfupdate":
		err = cmdSelfUpdate(args)
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n", cmd)
		usage()
		os.Exit(2)
	}
	if err != nil {
		// --check-only "updates available" is a signal for a cron
		// watcher, not an error: exit 2, no error line (plan/77).
		if err == errUpdateAvailable {
			os.Exit(2)
		}
		healStartupErr(err)
		fmt.Fprintln(os.Stderr, "error:", core.Redact(err.Error()))
		os.Exit(1)
	}
}

// healMissingTools prints the selfheal diagnosis for each missing
// recon tool from a preflight (plan/63 section 4.2, #1): the resolved
// bundled source when the tool is there, else the exact install
// step. Best-effort — never fails a discover that already ran.
func healMissingTools(preflight []discovery.ToolStatus) {
	eng := &selfheal.Engine{}
	for _, st := range preflight {
		if st.Found {
			continue
		}
		out, ok := eng.HealText(st.Tool+" binary not on PATH", selfheal.HealContext{ToolName: st.Tool})
		if !ok {
			continue
		}
		fmt.Printf("selfheal [%s]: %s\n", out.Mode, out.Detail)
		if out.UserStep != "" {
			fmt.Printf("selfheal: fix: %s\n", out.UserStep)
		}
	}
}

// healStartupErr (plan/63 section 4.1): a startup failure the self-heal
// layer recognises (bad scope.yaml, bad targets file) gets its
// diagnosis + the ONE exact user step printed alongside the error,
// instead of the bare error alone. Unrecognised errors print
// nothing extra — the caller shows the redacted error itself.
func healStartupErr(err error) {
	d, ok := selfheal.Detect(core.Redact(err.Error()))
	if !ok {
		return
	}
	dg := selfheal.Diagnose(d)
	fmt.Fprintf(os.Stderr, "selfheal [%s]: %s\n", dg.Mode, dg.Reason)
	if dg.UserStep != "" {
		fmt.Fprintf(os.Stderr, "selfheal: fix: %s\n", dg.UserStep)
	}
}

func usage() {
	fmt.Printf("SHIKARI %s — OWASP testing for your own websites only.\n", version)
	fmt.Print(`Usage: shikari [command] [flags]
       shikari            (no command) open the TUI session screen
       shikari --home <dir> <command>   use <dir> as the data home
            (else $SHIKARI_HOME, else an existing home, else the
             OS config dir for tui/doctor/setup/keys/ai)

Commands:
  init      --target <your-host>   write config/scope.yaml
  setup     [--target <your-host> --authorize] [--non-interactive]
            [--probe] [--skip <steps>] guided wizard: target/scope,
            Chrome, CA trust, OAST, keys, AI, WSL, tools
            (each skippable, each live PASS/WARN/FAIL)
  ca        status | install | remove [--confirm]
            intercept CA trust in CurrentUser Root (explicit
            confirm, subject/thumbprint shown, undo documented)
  doctor    [--probe]   check this install: version, home, config,
            keys, tools, WSL, AI, Chrome, CA, OAST, disk,
            PATH (--probe = wizard-parity live tests)
  discover  [--scope config/scope.yaml] [--out .] [--deep] [--aggressive] [--auto-approve] [--target <host|URL>] [--require-keys] [--approve osint|graphql] [--auth-role test-a --own-account]
            ports, subdomains, endpoints -> inventory.json,
            graph.json, coverage.json (--deep adds katana + JS chunks)
  matrix    [--roles guest,usera,userb,admin]
            endpoint x role baseline -> role_matrix.json
  hunt      --modules a01,a05,h02,h06,h05,burp-otp,h08,h16_clientside,pack-live,pack-inventory,ai-pack,bugclasses,psw --safe [--approve graphql,race] [--payloads --approve payloads] [--aggressive] [--auto-approve] [--require-keys] [--plan <file>]
            run hunters -> candidates.json + evidence/
            (a01 replay runs only when config/sessions.json exists;
             h06 introspection needs --approve graphql;
             h05 needs --har <file> + config/flows.json;
             h08 needs --approve race + config/race-targets.json;
             h16_clientside runs the h16 taint hunter alone;
             pack-live/pack-inventory run the Wave 5 hunter pack;
             bugclasses runs all 46 bug-class hunters (plan/38);
             psw runs all 15 PortSwigger hunters (plan/58);
             --payloads sends safe-filtered payloads ONLY with
             --approve payloads (or --auto-approve, which
             auto-approves every gate for that run only);
             without approval no payload is sent;
             with the gate on it also probes in-scope POST JSON fields
             (state-changing/auth routes never probed) and the token
             param of a WS handshake (detection only, plan/25))
  h16       --trace [--url <js-url> | --file <path>]
            source->sink taint report for JS chunks (no findings are
            emitted; writes h16-trace.json). No args traces the
            inventory's JS chunks.
  truth     check plan-vs-code coverage (H60), self-scan (H36),
            payload-provenance check (H55)
  ai        status | --off | --plan | correlate --dir <dir>
            AI layer (OFF by default; status probes live; --plan needs
            config/ai.yaml enabled: true; writes ai-draft.md, advisory)
  auth      capture --role test-a --target <host> --own-account |
            add --role <role> --paste | import <file.json> | list |
            test | identify | remove <role> | --jwt <token>
            capture = browser login (headed Chrome opens, you log
            in with YOUR OWN test account, press Enter; HttpOnly
            cookie + storage token are read via CDP, values never
            shown; needs Chrome - shikari setup --only chrome
            --probe checks it). cookie editor (plan/56): paste a Cookie header or a JSON
            cookie file for one test account (0600 store, values
            never printed); list/test show masked views only;
            --jwt decodes a JWT read-only (signature redacted)
  idor      [--ai-select] | R2: --run-dir <dir> [--account-a <name>] [--account-b <name>]
            [--admin-account <name>] [--session-a/b/admin <path>] [--objects]
            [--import-session --account <name> --from <file>]
            [--think-time-ms 1500] [--limit 0] [--approve]
            deep IDOR flow (plan/56): extract all IDOR-candidate
            endpoints first, live-check every cookie, select the
            pair (rule engine, or AI planner with --ai-select),
            then test every candidate with both cookies
            (enumeration, field-level, encoded id). No sessions
            -> skipped, never faked; expired -> stops, re-prompts.
            Writes idor-report.json + merges into candidates.json.
            R2 mode (--run-dir): two-account authz replay over a
            proxy run dir; writes replay/authz-<run-id>.json,
            objects.jsonl, role-matrix.json,
            authz-candidates.md, summary.json/md.
  burp      --ping [--burp-mcp http://127.0.0.1:9876/mcp]
            handshake the local Burp MCP server (HAR fallback if absent)
  serve     [--addr 127.0.0.1:8765] [--dir .]
            read-only dashboard over the scan outputs in --dir
            (inventory, findings, coverage, graph); POST /api/scan
            runs discover + hunt --safe only, scope.yaml enforced
  resume    [--modules <list>] --safe [other hunt flags]
            resume an interrupted hunt from checkpoints.jsonl
            (skips checkpointed modules, keeps prior candidates)
  graph     [--top N] [--path <from> --to <to>] [--paths-to <node>]
            [--neighbors <node>]
            query the asset graph (graph.json) in memory:
            top central nodes, shortest path, attack paths to a
            node, or a node's neighbours
  twin      setup [--dir <dir>] [--port 12777] | serve [--port 12777]
            Digital Twin (plan/33): localhost-only seeded test
            target with 2 seeded issues (BOLA /api/deal/123,
            H13 /api/public) and clean routes that must not flag
  auto      --targets <file.txt|.json|.md> --safe [--out <dir>]
            full pipeline per target (discover, hunt, validate,
            report, ai --plan) with a run summary
  flow      --targets <file> --safe [--out <dir>] | --target <host> --safe
            info-flow pipeline (plan/64): the orchestration DAG per
            target with every step's artifacts on disk under
            --out/<slug>/ (subdomains.txt -> live-hosts.txt ->
            ports.json -> urls.txt -> endpoints.txt -> fingerprint ->
            hunters -> validate -> report); correlate with
            shikari ai correlate --dir <target-dir>
            R3 engine: --run-dir <dir> --learn | --flows <file> |
            --mark-refresh <id...>; see 'shikari help flow'
            [--modules <list>] [--payloads --approve payloads]
            [--resume] [--no-ai]
            FULLY AUTOMATIC (plan/36): runs the whole pipeline per
            target in the list — init, discover --deep, matrix,
            hunt --safe, validate, report, ai --plan — with a run
            summary in <out>/auto-summary.json + .md. The list IS
            the scope; destructive tests are always OFF.
  env       list | setup <class>
            environment setup for hunters (core/env): list shows
            per-class readiness; setup provisions one class
            (payload set, twin route, session/tool/config checks)
            and reports "skipped — environment missing: <reason>"
            when it cannot be set up
  tools     list [--category X] [--installed|--missing] |
            install <name|category:<cat>|all> [--yes] |
            verify [--name X] | status | repair | dir | pipelines [name]
            bundled recon-tools management (tools/catalog.json):
            resolution checks the bundled dir FIRST, so a tool
            installed there works from a fresh directory with
            no PATH setup
  payloads  fetch [--yes] | status
            payload wordlists (PayloadsAllTheThings subset, MIT):
            not bundled - fetch downloads the pinned-commit
            subset from upstream GitHub, SHA-256 verified, only
            with explicit --yes consent; status shows cache
            state. Without it payload mode is named-degraded
            and built-in magic payloads still run
  provision fetch [--yes] | status
            wordlists (SecLists subset, MIT) + nuclei templates
            subset (http/dast/helpers, MIT): not bundled - fetch
            downloads the pinned-commit data from upstream
            GitHub, SHA-256 verified, only with explicit --yes
            consent; status shows cache state. Without it the
            ffuf/arjun/nuclei/dnsx-brute multiflow flows stay
            named provision-missing argv-gap
  keys      list [--show-sources] | test <identity>|--all |
            add <identity> | remove <identity> |
            rotate <identity> | fix-perms | import <identity>|--all
            credential store (cred-lane Batch 1):
            config/keys.yaml (0600); values never printed
            (last-4 only); keys are saved only after live
            validation passes
  db        status [--dir <run-dir>] [--db <path>] | import <dir> [--db <path>] [--source <surface>]
            | purge-labelled [--dir <run-dir>] [--db <path>]
            shared SQLite store (core/store): status shows path,
            backend, counts and last writer per collection;
            import loads a run dir's JSON exports into <dir>/shikari.db
  validate  [--aggressive]
            re-confirm candidates -> findings.json
  report    --format md,html,sarif
            write reports/report.md/.html/.sarif
  tui       [--dir <dir>] | new --target <host|URL> | wizard | auth | live [--dir <dir>]
            interactive terminal UI over a scan directory
            (dashboard, init wizard, cookie editor, live scan screen);
            non-TTY prints a plain-text summary instead
  proxy     [--listen 127.0.0.1:8080] [--out runs/<run-id>]
            [--account <name>] [--rules <file>] [--canary H=v]
            [--regen-ca] [--via-pool] [--approve]
            live interception proxy (R1): MITM on loopback only,
            records in-scope browser traffic to requests.jsonl +
            responses.jsonl + summary.json/.md; out-of-scope hosts
            are forwarded untouched, never recorded; --account
            writes a 0600 session file for R2. The local CA
            (config/shikari-ca.pem) must be installed in the
            browser once. Ctrl-C stops with a summary.
  race      --run-dir <dir> --request <id> | --requests <id1,id2>
            [--burst 10] [--rounds 3]
            --state-url <url> --state-field <field>
            [--state-mode count|debit] [--account <name>]
            [--session <file>] [--allow-list <file>] --approve race
            race / concurrency testing (R5): start-gate burst over
            one shared HTTP/2 transport against a recorded request
            that is also a learned-flow step (R1 + R3); verdict
            from pre/post state reads, never statuses alone.
            --approve race is REQUIRED; payment operations need
            the request id on --allow-list too. NOT single-packet.
  diff      --run-dir runs/<run-id> [--out runs/<run-id>]
            [--approve] [--dry-run] [--stored] [--param-mine]
            [--cache-poison] [--oast] [--think-time-ms 1500]
            [--limit N]
            differential + blind detection (R4): replays recorded
            requests with one field mutated, diffs baseline vs
            mutant, and promotes candidates only on two
            independent signals; gated arms (stored plants,
            param guessing, OAST, cache-poisoning) need --approve.
  api       --run-dir runs/<run-id> [--out runs/<run-id>]
            [--graphql] [--mass-assign] [--version-diff] [--rest]
            [--approve] [--dry-run] [--think-time-ms 1500]
            [--limit N] [--session-a <file>] [--session-b <file>]
            API-surface engine (R8): GraphQL per-field authz,
            mass assignment, v1/v2 version diff, REST trust
            confusion over recorded API traffic; no arm flag
            means all four arms; mass assignment needs --approve.
  plan      --run-dir runs/<run-id> [--out runs/<run-id>]
            [--flows <file>] [--store <file>]
            [--target-type <type>] [--dry-run]
            hunt planner (R7): generate the ranked hypothesis
            list from the recorded inventory (endpoints, params,
            param classes, auth model) + learned flows; prints
            it and writes plan.json + summary.json/.md. Dry-run
            sends nothing and needs no --approve; --store enables
            cross-hunt memory (30-day window, advisory only).
            shikari hunt --plan <file> runs the hunt in plan
            order instead of the fixed order (opt-in until the
            side-by-side comparison + user approval, DESIGN section 9.5).
  browse    [--base <url>] [--depth 2] [--out runs/<run-id>]
            [--profile <path>] [--approve] [--scope ...]
            headless-browser crawl (R6): renders the target in
            headless Chrome, captures the network calls the page
            actually makes + DOM XSS sinks + JS-bundle endpoints
            as R1-format rows (requests.jsonl, sinks.jsonl,
            js-endpoints.jsonl + summary.json/.md). Fresh profile
            by default (unauthenticated); --profile uses the
            operator's own Chrome profile (real sessions) with
            his explicit say per run. --approve enables
            same-origin link clicking (depth-bounded); forms are
            never submitted. No Chrome = a clear error, never a
            silent fallback to static crawling.
  version   print version
  h1        [--dry-run] show the X-Bug-Bounty header every request
            carries (HackerOne program requirement, plan/74 section 1);
            --dry-run dumps the exact headers, sends nothing
  install-path [--write-ps1 [path]]
            print the exact steps that make "shikari" a global
            command (Linux ~/bin symlink; Windows user-PATH .ps1)
  update    [--check] [--yes]
            GitHub release self-update: check the latest release
            of github.com/kuh4ff/shikari; --check only reports
            (exit 0 up to date / 2 update available / 1 check
            failed). Installing needs consent (prompt or --yes),
            verifies the archive SHA-256 against the release
            checksums.txt before replacing the binary, and keeps
            a rollback copy. shikari update --local is the
            legacy local-state updater (plan/77: brains,
            payloads, tools catalog vs baseline, backup +
            self-verify + automatic rollback); its flags
            (--dry-run | --check-only | --source <dir> |
            [--rebuild] [--payloads] [--safe] [--port 12805])
            imply --local. See: shikari help update.

Rules: scope first, no out-of-scope requests, destructive OFF,
--aggressive is depth only: never approval, never a gate bypass, never default-on.
AI OFF by default. See plan/00-OVERVIEW.md.
`)
}

// commandHelp holds one usage text per command (plan/26 section 3). `shikari
// <cmd> --help` and `shikari help <cmd>` print only that command's
// entry; the global usage above is for bare `shikari --help`.
var commandHelp = map[string]string{
	"init": `Usage: shikari init --target <host> [--force]

Writes config/scope.yaml for the target (own website only).
Refuses to overwrite an existing scope.yaml unless --force is given.
Scope is mandatory: no scan runs without it.
`,
	"discover": `Usage: shikari discover [--scope config/scope.yaml] [--out <dir>] [--deep]

Finds ports (naabu/nmap when installed), subdomains (subfinder/dnsx/
httpx when installed) and endpoints (homepage crawl, robots.txt,
sitemap.xml) through the Scope Guard, rate-limited to 5 req/sec.
Writes inventory.json, graph.json, graph-centrality.json and
coverage.json to --out (default ".").
  --deep  also runs katana (writes discovery/katana.json), deep-JS
          chunk parsing, deep-page crawl, and SBOM + crypto inventory.
  --aggressive  depth only (DESIGN.md section 4.1): runs the full --deep
          recon set, unbounded deep pages / JS chunks, raised
          payload caps, sqlmap --level 2 --risk 2, nuclei full
          templates. Scope, rate cap, gates and the destructive
          ban are unchanged. Never implies --approve payloads.
  --target <host|URL>  scan this host instead of the scope target —
          refused unless the host is already in scope.yaml
          (target/in_scope, out_of_scope excluded).
  --base-url <url>  crawl this exact base instead of the scope
          target — http(s)://host[:port], for lab targets on a
          custom port (http://127.0.0.1:3000). Refused unless
          the host is already in scope.yaml. When set, the
          port scan does not feed the crawl.
  --approve graphql  deep only: GraphQL introspection in the
          schema pass (without it introspection is skipped and
          noted, never silently probed).
  --auto-approve  explicit per-run opt-in (default OFF, never
          saved, no env/config/scope enable): auto-approves
          every approve-gated gate in THIS run (osint, graphql,
          payloads, ...), each audited source=auto-approve.
          Scope/OOS, destructive ban and rate cap unchanged.
  --payloads --approve payloads  deep only: arm payload-class
          content discovery (dirsearch/ffuf/feroxbuster, rate
          capped) with the same explicit per-run approval hunt
          uses. Without both flags they skip needs-payloads.
          Exploitation is never armed by this pair.
  --auth-role <test-a|test-b> --own-account  deep only:
          authenticated OpenAPI/GraphQL schema discovery as
          your OWN captured test account, role-tagged in the
          inventory. Fail-closed: no attestation, no stored
          target-bound live session, or no usable auth
          material refuses the run (no anonymous fallback).
          Header values are never printed.
  --require-keys  fail fast before the run starts if a
          missing/invalid/expired key blocks a tool the run
          would use (prints 'shikari keys add <identity>' +
          signup link). Without it a missing/invalid key
          degrades or skips that tool and the run continues.
          A credential pre-flight table (tool -> credential ->
          status -> mode) prints at run start either way, and
          preflight-credentials.json is written to --out.
`,
	"matrix": `Usage: shikari matrix [--scope config/scope.yaml] [--run <dir>] [--roles guest,usera,userb,admin]

Probes every inventoried endpoint once per role and writes
role_matrix.json (status, can_call, can_call_others_object,
leaked_fields, proof_id). Roles other than guest need a session
cookie in config/sessions.json; without one they stay -1
(not measured). Requires inventory.json — run discover first.
  --run <dir>  read inventory.json + write role_matrix.json under <dir> (default ".").
`,
	"hunt": `Usage: shikari hunt --modules <list> --safe [--approve <what>] [--payloads --approve payloads] [--auto-approve] [--har <file>] [--target <host|URL>] [--run <dir>]

Runs hunters and writes candidates.json + evidence/ (candidates are
NOT findings — run validate next).
  --safe     required; without it hunt refuses to run.
  --hunt-timeout <dur>  overall hunt deadline (e.g. 90s, 10m, 2h;
             or SHIKARI_HUNT_TIMEOUT_SEC). On expiry in-flight
             requests cancel, unstarted steps skip by name
             (hunt-deadline), partial candidates merge and the
             hunt ends rc0 so validate/report still run. Unset =
             per-step watchdogs only.
  --run <dir>  read inventory.json + write candidates.json, payload-stats.json and evidence/ under <dir> (default ".").
  --target   hunt this host instead of the scope target — refused
             unless the host is already in scope.yaml.
  --modules  comma list: a01,a05,h02,h06,h05,burp-otp,h08,h16_clientside,
             pack-live,pack-inventory,ai-pack,bugclasses,psw (default: ALL of them = targets.DefaultModules, same as auto; gated modules named-skip on their own --approve/--har gate).
  --all-modules  schedule every top-level module (same as the default; explicit --modules overrides).
  --all-tools    --all-modules + execute the multiflow tool worklist (default observe = recorded only) and the external tail. Scheduling only: approve gates + scope guard unchanged; SHIKARI_MULTIFLOW=off is respected and named.
             bugclasses runs all 46 bug-class hunters (plan/38,
             BC01-BC46); psw runs all 15 PortSwigger hunters (plan/58,
             PSW01-PSW15); a single slug (e.g. xxe-injection,
             sql-injection-blind) runs one.
  --approve graphql   allows h06 GraphQL introspection.
  --approve race      allows h08 race (needs config/race-targets.json).
  --approve msf-scan   allows Metasploit tier-1 version scanners (auxiliary/scanner/* http/ssl/smb/ssh/ftp version; never default-on).
  --approve msf-auth   allows Metasploit auth scanners (smb_login, ssh_login, ftp_login, http_login) with --msf-user + SHIKARI_MSF_PASSWORD env (never argv).
  --approve msf-exploit allows Metasploit exploit modules (check first, exploit -z only after a Vulnerable check, session killed immediately; needs --msf-module + --msf-for).
  --msf-user <u>  test username for Metasploit auth scanners (tier 2); password via SHIKARI_MSF_PASSWORD env only, --msf-pass argv is refused.
  --msf-module <module> --msf-for <candidate-id>  the exploit module + the candidate it demonstrates (tier 3).
  --msf-payload <payload> --msf-lhost <ip>  optional payload + listener for the exploit run (lab/local targets only).
  --approve smtp      allows SMTP enumeration (swaks) on ports 25/587 (Batch 8).
  --approve commix    allows commix --os-cmd/--file-read on bc_command-injection candidates (Batch 8).
            Service-enum runners are port-gated on discovery/ports.json
            (run shikari discover first); swaks relay needs --swaks-to.
  --approve crack       allows offline hash cracking (Batch 7, john/hashcat).
  --strategy-seed <v>   Brain v2: override the run seed (deterministic replay — same seed + target + tool = same strategy).
  --strategy-budget <n> Brain v2: strategies per tool per hunt (default 3, max 10).
  --strategy-history-age <v> Brain v2: feedback aging window (e.g. 72h, 7d, 30d, 0 = no aging; default 30d).
  --strategy-off        Brain v2: disable the strategy engine (pilot tools run their fixed argv, old behaviour).
            Strategy selections + outcomes are recorded in strategy.json (audit) and strategy_history (feedback).
  --approve bruteforce  allows online login brute force (Batch 7, hydra).
            Credential approvals are two-step like the exploit approvals above:
            stage hashes.txt / crack-files/ in the run dir (or pass
            --crack-hashes <file>), then re-run with --resume
            --approve crack | --approve bruteforce — --approve takes one value.
  --crack-hashes <file>  hash file for --approve crack (default <rundir>/hashes.txt).
  --hashcat-mode <n>     hashcat -m mode for --approve crack (hashcat cannot auto-detect it).
  --approve zap       allows OWASP ZAP spider + active scan (Batch 5, opt-in only).
  --approve xsser-exploit   allows xsser --auto on h16 candidates (Batch 5).
  --approve sqlmap-exploit  allows sqlmap --os-cmd/--file-read/--sql-query on inj_sqli candidates (Batch 5).
             Exploit approvals are two-step: run a payload hunt first
             (--payloads --approve payloads), then re-run with
             --resume --approve <exploit> — --approve takes one value.
  --payloads --approve payloads   safe-filtered payload probing only
             (plan/24): state-changing/auth routes are never probed.
             Deep SSRF probes run under this approval, including
             non-interactive runs (wave8).
  --external    run the external-tools tail (nuclei/dalfox/nikto/
             wpscan) even on a single-module hunt. By default a
             single-module hunt (e.g. --modules a01) skips that
             tail; multi-module/default hunts run it under a
             deadline (SHIKARI_EXTERNAL_TIMEOUT_MINUTES, default
             15) with 30s heartbeats + checkpoint.
  --no-external  skip the external-tools tail on any hunt.
  --aggressive   depth only: payload caps raised (sample 5 -> 25,
             cap 600 -> 3000), deep-runner caps x5, sqlmap
             --level 2 --risk 2, nuclei full templates. Without
             --payloads --approve payloads the run stays
             payload-free. Never default-on, never persisted.
  --non-interactive   no TTY: Read/write operations are denied
             by default (fail closed) and logged; the run
             continues without them. Exception (wave8): an
             explicit --approve <capability> typed for this run
             confirms that capability's operations (e.g.
             --payloads --approve payloads runs deep SSRF probes
             non-interactively).
  --yes        install consent ONLY: at hunt start, install
             every missing installable tool (count + size
             estimate printed first) without the prompt, then
             hunt. Grants NO approve gate, payloads or
             auto-approve. Without --yes an interactive hunt
             asks once [y/N]; non-interactive/TUI hunts ask
             nothing, download nothing, and named-skip.
  --no-install never ask, never download missing tools this
             run; skips named in install-consent.json/report.
             An explicit Yes (prompt/card) is saved for exactly
             those tool names (config/install-consent-saved.json)
             so the same tools are not re-asked; new tool names
             always need fresh consent. --no-install and
             SHIKARI_INSTALL_CONSENT=off override it per run;
             --forget-install-consent revokes it. Typed --yes
             alone never persists.
  --install-tools core|<name,name>
             limit the install-consent plan to the core six
             or the named catalog tools.
  --auto-approve   explicit per-run opt-in (default OFF, never
             saved, no env/config/scope enable): auto-approves
             EVERY approve-gated gate in this run - payloads
             (armed), graphql, race, osint, smtp, zap,
             sqlmap/xsser/commix/msf exploit
             tiers, crack, bruteforce, write/replay and the
             confirmation gate - each audited
             (source=auto-approve, auto-approve-audit.jsonl +
             runs/<run-id>/allow-audit.jsonl) with a loud
             banner at run start. Scope/OOS guard, destructive
             ban and rate cap are UNCHANGED: out-of-scope work
             is still blocked. Next run is OFF again unless the
             flag is passed again.
             Each Read/write operation pauses for confirmation:
             allow once / allow always for this run / deny /
             deny+stop. Decisions are audited to
             runs/<run-id>/allow-audit.jsonl (hashes only).
  --har <file>   HAR trace for h05 FlowBreaker (needs config/flows.json) and H03 OTPwn.
  --tui        live TUI in the foreground, scan in the background
             (non-TTY: plain scan + plain-text summary).
  --require-keys  fail fast before the run starts if a
             missing/invalid/expired key blocks a tool the run
             would use. Without it wpscan runs degraded (p,t)
             without a token and nuclei runs offline without
             PDCP. A credential pre-flight table prints at run
             start either way (preflight-credentials.json).
a01 replay needs 2 sessions in config/sessions.json, otherwise it
is skipped with a reason, never faked. Before any auth-gated run
the stored cookies are live-checked (GET /api/user/me, plan/56):
expired sessions are excluded and their re-prompt printed; the
deep replay (extract-first, every live cookie in turn, ID
enumeration + field-level + encoded id) writes idor-report.json.
--sessions is accepted and means the same live-checked store.
Before each module runs, its environment is provisioned (core/env):
a module whose environment cannot be set up is reported with its
reason; modules with a part that runs without the missing piece
(a01 guest probe, bug-class static/inert probes) still run and
their own gates decide — see plan/45 section 2.
`,
	"validate": `Usage: shikari validate [--scope config/scope.yaml] [--run <dir>] [--auto-approve]

Re-confirms candidates.json with the 3-pass rules (confirm,
challenge, re-check) and writes findings.json + rejected.json.
  --aggressive  depth only: the run header and summary show
             aggression=aggressive; re-confirmation depth is
             raised the same way as in hunt. Never implies
             approval of any Read/write operation.
  Confirmation gate: re-confirmations that write (stored-XSS
  re-submit, fresh OAST token for SSRF) pause for confirmation;
  in a non-interactive run they are denied unless you typed
  --approve payloads for this validate run (wave8: that explicit
  capability approval confirms payload-class re-probes, SSRF
  included; without it the candidate is rejected with the
  reason "denied at confirmation gate").
  --approve payloads  confirm payload-class re-probes (SSRF
             fresh-token, stored-XSS, login-bypass) this run.
  --auto-approve   explicit per-run opt-in: auto-approves every
             gate in this validate run (audited); scope and
             destructive guards unchanged, never saved.
  --non-interactive   same fail-closed deny as in hunt.
  Candidates that cannot be confirmed or rejected land in
  needs-review.json, never "rejected by challenge": target
  unreachable / baseline fetch failure, signal not reproduced,
  registry-gate control pending, or policy qualification. The
  summary line buckets needs-review by its actual reason.
Info candidates never become findings. h16 candidates with an
unproven taint source are rejected — they need a live DOM trace.
Requires candidates.json — run hunt first.
  --run <dir>  read candidates.json + write findings.json/rejected.json under <dir> (default ".").
  --validate-timeout <dur>  overall validate deadline (e.g. 90s,
             10m, 2h; default 30m, env
             SHIKARI_VALIDATE_TIMEOUT_SEC; 0/none disables).
             Enforced between candidates: leftovers land in
             needs-review.json with the deadline named, never
             silently dropped. Per-candidate progress, a 30s
             heartbeat and incremental atomic save of
             findings/rejected/needs-review run always, so a
             timeout or Ctrl-C keeps every verdict decided.
A credential pre-flight table prints at run start (only when
an h07_ssrf candidate exists does validate need a PDCP key,
for the interactsh session); preflight-credentials.json is
written next to findings.json.
`,
	"report": `Usage: shikari report [--run <dir> | --dir <dir>] [--format md,html,sarif] [--bundle-out <root>]

Writes reports/report.md, reports/report.html and reports/report.sarif
from findings.json + coverage.json. Includes the H30 retest checklist
and H41 disclosure record when findings exist. Also saves the
professional report bundle (main-report.pdf, logs.pdf,
how-it-worked.pdf, index.html, findings.json, findings.sarif,
manifest.json, SHA256SUMS) under Downloads/SHIKARI/<target>-<runid>-
<timestamp>/ and prints its path; bundle failure exits nonzero.
  --run <dir> / --dir <dir>  run dir to read (default "."); --dir
                  regenerates the bundle from an existing run and
                  keeps it under <dir>/reports-bundle (scratch
                  stays scratch) unless --bundle-out is given.
  --bundle-out <root>  bundle root override (e.g. Downloads/SHIKARI).
  --no-report-bundle   skip the Downloads bundle.
--no-session-book    skip session book chapters/shards in bundle.
  --book-single-file   also write session-book-single.html (one-file export).
`,
	"version": `Usage: shikari version

Prints the SHIKARI version, build, hunter census (H + BC) and the
default store path.
`,
	"h1": `Usage: shikari h1 [--scope <path>] [--dry-run]

Shows the X-Bug-Bounty header every SHIKARI request carries
(HackerOne program requirement, plan/74 section 1). No request is sent
by this command, with or without --dry-run.
  --scope <path>  scope.yaml to read h1_user from (default
                  config/scope.yaml; a missing/unreadable file
                  falls back to env/default, never fails)
  --dry-run       also dump the exact request headers the client
                  will send (User-Agent + X-Bug-Bounty)
Username precedence: $SHIKARI_H1_USER > scope.yaml h1_user >
unset (no header is sent - there is no built-in default handle).
Set h1_user in config/scope.yaml to YOUR HackerOne username.
`,
	"doctor": `Usage: shikari doctor [--probe]

One honest health screen: version, home/data dir (and where it
resolved from), scope config parse, keys presence (count only,
values never shown), tool catalog counts, WSL, AI status, setup
state, Chrome, CA trust, session distinctness, OAST (managed
client auto-restarts at tool start; --probe PASS only on an
observed callback), disk
space, PATH, update (cached GitHub-release notice, 24h cache;
a stale cache refreshes once, bounded, offline named as WARN).
Doctor changes nothing and makes no other network call
unless --probe, which runs the setup-wizard live tests (Chrome
browse, proxy MITM chain, OAST callback, keys test, AI ping
both API shapes, WSL tool probe). Exit 1 only on a FAIL check;
a fresh install gets WARNs with the exact fix command.
`,
	"setup": `Usage: shikari setup [--target <your-host> --authorize]
       [--non-interactive] [--probe] [--plain] [--skip a,b] [--only a,b]
       [--status] [--chrome <path>] [--ca-install|--ca-remove]
       [--oast-managed [--oast-install] | --oast-url <url> |
        --oast-stop | --oast-restart]
       [--keys a,b] [--keys-test] [--key-from-env <id>=<VAR>]
       [--ai-provider xingchi|agentrouter] [--ai-base-url <url>]
       [--ai-model <model>] [--ai-key-env <VAR>] [--ai-off]
       [--tools-install all|category:<cat>|<tool>]

Guided setup wizard: upfront asks for everything external -
target/scope/authorization, Chrome (detect+version+local
browse test), CA trust (CurrentUser Root, explicit consent,
undo via shikari ca remove) + proxy MITM live test, two
distinct test-account sessions (hash-compared, values never
shown), OAST collaborator (managed interactsh detached or
manual URL; PASS only on an observed callback; saved to
config/oast.yaml, SHIKARI_OAST_URL overrides; a configured
managed client auto-restarts on every shikari/hunt/diff start -
--oast-stop persists the opt-out, SHIKARI_OAST_AUTOSTART=0
disables it per shell), API keys
(free-first, no-echo input, ACL store, live test per
identity), Luna AI (env-only key, both API shapes pinged),
WSL (guided install, never silent admin), tool pack (disk
checked first). Every step is skippable with the consequence
stated and ends PASS/WARN/FAIL with the exact issue + fix.
State persists in config/setup-state.json; re-runnable.
Interactive on a TTY opens the animated setup TUI screen
(stepper, live PASS/WARN/FAIL cards, spinner during checks,
guided session paste-capture, summary; ctrl+k palette, ? help,
t theme, ctrl+y copy fix/command); --plain (or
SHIKARI_SETUP_PLAIN=1) forces the plain-text wizard.
--non-interactive takes flags only and
needs --probe for external live tests. --target on the command
line records your authorization assertion: only hosts you own
or are authorized to test. Nothing is installed, trusted or
downloaded without an explicit consent flag/prompt.
`,
	"ca": `Usage: shikari ca status | shikari ca install [--confirm] |
       shikari ca remove [--confirm]

Intercept CA trust lifecycle. status shows subject, SHA-1
thumbprint, SHA-256, cert paths and whether the CA is trusted
in the CurrentUser Trusted Root store. install adds it (needs
the interactive consent UI - from SSH/session-0 it FAILs with
the exact command instead of claiming success); remove deletes
only this thumbprint. Both show subject/thumbprint first and
need a typed confirmation or --confirm. Undo of install is
remove; cert files stay in config/ either way.
`,
	"install-path": `Usage: shikari install-path [--write-ps1 [path]]

Prints the exact steps that make "shikari" a global command.
Nothing is changed unless --write-ps1 is given.
  Linux    symlink the binary into ~/bin (with PATH guidance).
  Windows  a PowerShell script that adds the folder holding this
           binary to the user PATH. --write-ps1 [path] WRITES it
           (default path: ./install-path.ps1) — it is never
           executed here; run it on the laptop yourself.
`,
	"update": `Usage: shikari update [--check] [--yes]
       shikari update --local [--dry-run | --check-only] [--source <dir>] [--rebuild] [--payloads] [--safe] [--port 12805]

GitHub release update (default): checks the latest release of
github.com/kuh4ff/shikari. When this build is older it shows a
notice and, only with your consent (prompt, or --yes), downloads
the archive for this OS/arch, verifies its SHA-256 against the
release checksums.txt BEFORE extracting, proves the staged
binary reports the expected version, then atomically replaces
the current binary (Windows: running .exe renamed aside first).
A rollback copy (shikari.bak-prev) is kept; config/data are
never touched. The running process keeps the old version; the
next run uses the new one.
  --check      notice only, download nothing. Exit 0 = up to
               date, 2 = update available, 1 = check failed
               (offline is named, never silent here).
  --yes, -y    consent without the prompt (scripts). Without a
               TTY and without --yes, nothing is downloaded.
Bare shikari and shikari doctor show a cached notice from
the last check (24h cache in the user cache dir; no network on
every start, offline silent at bare start, named in doctor).
SHIKARI_NO_UPDATE_CHECK=1 disables those passive notices.
  --local      legacy local-state updater (plan/77): brains,
               payloads, tools catalog and binaries checked
               against update-state.json, backup first, tools
               repaired, binaries rebuilt when source is newer,
               self-verify (gofmt, vet, build, truth, tests,
               twin gate), automatic rollback on regression.
               Its flags (--dry-run, --check-only, --source,
               --rebuild, --payloads, --port) imply --local.
config/scope.yaml, config/sessions.json and shikari.db are
never touched by either mode.
`,
	"auth": `Usage: shikari auth add --role <role> --paste | shikari auth import <file.json> |
       shikari auth list | shikari auth test | shikari auth identify |
       shikari auth remove <role> | shikari auth --jwt <token>

Cookie editor (plan/56): one session system for every auth-gated
hunter. Sessions live in config/sessions.json (0600); values are
never printed, logged or reported — list/test show masked views
(name + truncated hash + expiry + role + live state) only.
  add --role <role> --paste   paste a Cookie header ("name=value;
                              name2=value2") or JSON cookies on stdin
  add --role <role> --file <f> read the paste from a file instead
  import <file.json>          whole file: [{"role":...,"cookies":[...]}],
                              {"sessions":[...]}, or one session's cookies
                              with --role <role>
  list                        masked session list (no values)
  test                        live-check every session (GET /api/user/me);
                              expired sessions are listed with their
                              re-prompt instruction; exits 1 when any
                              session is expired
  identify                    live-probe each session to identify its
                              auth cookie (ranked signals; outcome
                              stored in config/sessions.json)
  remove <role>               delete one role's session
  --jwt <token>               decode a JWT read-only (algorithm, expiry,
                              role claim). The signature is redacted and
                              never stored. alg=none is flagged,
                              not proof — validate before reporting.
`,
	"idor": `Usage: shikari idor [--ai-select]

Deep IDOR flow (plan/56), in order:
  1. extract all IDOR-candidate endpoints from inventory.json
     (parameterized object routes: numeric/UUID path ids, id query
     params, gated paths) — never a blind generic pass;
  2. live-check every stored cookie (GET /api/user/me) — expired
     stops the run for that cookie with a re-prompt;
  3. select the pair: rule engine (first two live sessions, every
     live cookie tried in turn) or the AI planner with --ai-select
     (advisory only, roles only, never severity);
  4. deep-test every candidate with both cookies: cross-account
     replay + ID enumeration + field-level BOLA + encoded id.
Safe read-only GETs only, own test accounts, paced 5/sec.
No sessions -> skipped, never faked. Writes idor-report.json
and merges candidates into candidates.json.
Requires inventory.json — run discover first.

R2 mode (DESIGN.md section 4, Gap 10) — shikari idor --run-dir <dir>:
two-account authorization replay over an R1 proxy run dir
(requests.jsonl, responses.jsonl, sessions/). Reads R1 proxy
session files ONLY (Gap 1); the Wave-1 store is not read.
  --run-dir <dir>        REQUIRED — the R1 proxy run dir
  --account-a / --account-b <name>
                         account labels; default: the (up to) two
                         session files in <run-dir>/sessions/,
                         sorted by account name (A = first)
  --session-a / --session-b <path>
                         explicit session-file paths; override the
                         sessions/ lookup
  --admin-account <name> (+ --session-admin <path>)
                         admin arm, only if supplied; never inferred
  --objects              harvest-only: objects.jsonl + summary,
                         no replays
  --import-session --account <name> --from <file>
                         import a session INTO <run-dir>/sessions/
                         (0600); accepts the SessionFile-Hosts shape
                         and the EditThisCookie array shape
  --think-time-ms <n>    fixed pause between sends, default 1500
                         (Gap 3); negative rejected, 0 permitted
  --limit <n>            batch limit, default 0 = replay all;
                         filtered set (authRequired OR stateChanging)
                         replays first, then the rest, by Ts then ID
  --approve              bare flag: state-changing replays,
                         numeric enumeration, JWT manipulation
Missing session file -> "sessions: 0, authz not run", never
faked. Writes replay/authz-<run-id>.json, objects.jsonl,
role-matrix.json, authz-candidates.md, summary.json/md.
`,
	"burp": `Usage: shikari burp --ping [--burp-mcp http://127.0.0.1:9876/mcp]

Handshakes the local Burp MCP server. An absent Burp is not an
error: the client reports "unavailable" and hunts continue with
the HAR fallback.
`,
	"truth": `Usage: shikari truth

Runs H60 (plan-vs-code hunter coverage, 60/60), H36 (self-scan
for secret-looking assignments) and H55 (payload-provenance
check). Run from the repo root so plan/ is found.
`,
	"ai": `Usage: shikari ai status | shikari ai --off | --plan | correlate --dir <target-dir>

AI layer (OFF by default). status probes the gateway live (one tiny
model call) and prints one honest line: "AI: ON" only when the call
succeeds, else "AI: OFF — <exact reason>" with the deterministic
rule engine + lexical RAG named as the fallback (plan/81). --off
reports the AI state; --plan runs
the 4-agent DAG (Planner->Hunter->Validator->Reporter) and writes
ai-draft.md (ADVISORY ONLY). Requires config/ai.yaml enabled: true.
With SHIKARI_AI_API_KEY set, the DAG may call the configured model
(SHIKARI_AI_PROVIDER=xingchi|agentrouter; default xingchi/gpt-6.1-sol,
agentrouter=deepseek-v4-flash) for advisory text only — firewall + budget still
apply, severity is never set by AI. Without a key it falls back
to the deterministic rule engine. See plan/27-REAL-AI.md and plan/52-AGENTROUTER-AI.md.
  correlate --dir <target-dir>  correlation layer (plan/65): reads the
          per-target info-flow artifacts and prints the next moves
          (rule engine without a key; labelled model suggestions
          with SHIKARI_AI_API_KEY set). Advisory only. Also writes
          correlation.txt in the dir, which the live TUI shows as
          its brain lines (plan/81).
`,
	"flow": `Usage: shikari flow --targets <file> --safe [--out <dir>]
       shikari flow --target <host> --safe [--out <dir>]
       shikari flow --run-dir <dir> --learn [--approve]
       shikari flow --run-dir <dir> --flows <file> [--approve]
       shikari flow --run-dir <dir> --mark-refresh <req-id...>

Info-flow pipeline (plan/64): the orchestration DAG per target with
every step's structured artifacts on disk under --out/<slug>/
(subdomains.txt, live-hosts.txt, ports.json, urls.txt,
endpoints.txt, fingerprint.json, headers.json, js-inventory.json,
inventory.json, findings.json, flow.json, state.json). One target
failing never aborts the others.

Stateful flow engine (R3, DESIGN.md section 5): learns the normal
flow from recorded proxy traffic and flags deviations from it
(step-skip, out-of-order, replay, lifecycle, value). R3 mode
engages when ANY of --flows, --learn, or --mark-refresh is present;
DAG mode otherwise, UNCHANGED, still requiring --safe. --safe is
NOT required in R3 mode (R3's gate is --approve per run).
  --run-dir <dir>   the R1 proxy run dir (requests.jsonl,
                    responses.jsonl, sessions/)
  --learn           learn flows from traffic (default)
  --flows <file>    operator-declared flows + payment_allow_list
  --mark-refresh <id...>  mark request IDs as the refresh macro
  --approve         required for ALL deviation tests; learning +
                    GET-step replays need none
  --think-time-ms <n>  fixed pause between sends (default 1500)
Payment flows are learn-only by default; deviation-tested only
when named in the --flows file's payment_allow_list.
Outputs (run dir): flows.json, replay/flow-<run-id>.json,
flow-candidates.md, summary.json / summary.md.
Three different files named flow(s).json — do not confuse them:
flows.json is the R3 run-dir output (this command); flow.json is
the DAG artifact under --out/<slug>/; config/flows.json holds
the H05 declared state machines.
`,
	"h16": `Usage: shikari h16 --trace [--url <js-url> | --file <path>]

Source->sink taint report for JS chunks. No flags traces every JS
chunk in inventory.json. Writes h16-trace.json (occurrences with
verdicts: candidate / allowlisted / no-taint). Emits no findings.
--url fetches one in-scope chunk (scope-guarded).
`,
	"serve": `Usage: shikari serve [--addr 127.0.0.1:8765] [--dir <scan-dir>]

Serves a read-only dashboard over the scan outputs in --dir
(inventory.json, findings.json, candidates.json, coverage.json,
graph.json). Binds 127.0.0.1 by default — never 0.0.0.0.
  GET  /            dashboard (endpoints, findings, coverage, graph)
  GET  /api/status  JSON summary of the scan outputs
  POST /api/scan    runs discover + hunt --safe in the background;
                    refuses when config/scope.yaml is missing or
                    destructive_tests is true. GET /api/scan-status
                    reports the job state.
  Sessions (plan/56, cookie editor — localhost-only):
  GET /api/sessions       masked session list (values never returned)
  POST /api/sessions      {"role":...,"input":"<paste or JSON>"} — add/replace
  DELETE /api/sessions?role=<role>
  POST /api/sessions/test live-check all sessions (GET /api/user/me)
See plan/28-THREE-SURFACES.md.
`,
	"resume": `Usage: shikari resume [--modules <list>] --safe [--run <dir>] [other hunt flags]

Resumes an interrupted hunt from checkpoints.jsonl (plan/31):
modules already marked done are skipped, their candidates are
kept from the previous candidates.json, and only the missing
modules run. A fresh hunt (without --resume) truncates the log.
With no checkpoints at all, resume behaves like a full hunt.
Skipped modules (missing approval/input) are re-evaluated, not
treated as done.
  --run <dir>  same run dir as the hunt being resumed (default ".").
`,
	"graph": `Usage: shikari graph [--top N] [--path <from> --to <to>] [--paths-to <node>] [--neighbors <node>]

Queries the asset graph (graph.json, written by discover) in
memory (plan/31). No flags prints a summary: node/edge counts
and the top 5 nodes by degree centrality.
  --top N          top N nodes by degree centrality.
  --path A --to B  shortest directed path from A to B.
  --paths-to X     attack paths: shortest paths from any
                   subdomain node to X (cap 5).
  --neighbors X    out- and in-neighbours of X.
Node arguments match an exact ID, else a case-insensitive
substring of ID or label; ambiguous matches are listed and
refused instead of guessed.
`,
	"twin": `Usage: shikari twin setup [--dir <dir>] [--port 12777] | shikari twin serve [--port 12777]

Digital Twin (plan/33): a localhost-only seeded test target.
  twin setup  writes a self-contained twin run dir: scope.yaml
              (127.0.0.1 only), two seeded test sessions (0600),
              an inventory shaped like the twin's routes, README.
  twin serve  starts the twin server on 127.0.0.1:PORT (foreground,
              Ctrl-C stops it). Seeded data only — fake deals, fake
              users, fake amounts. No real data, no real site traffic.
Two routes SHOULD be flagged: /api/deal/123 (session B receives
session A's exact object — BOLA) and /api/public (cacheable only
with the Accept marker header — H13). Clean routes must produce
0 candidates. Run hunt + validate inside the twin dir.
`,
	"auto": `Usage: shikari auto --targets <file.txt|.json|.md> --safe [--out <dir>] [--modules <list>] [--payloads --approve payloads] [--resume] [--no-ai]

FULLY AUTOMATIC (plan/36): give a targets list and the tool runs
the whole pipeline per target, in order, with no manual step
between phases: init scope -> discover --deep -> matrix ->
hunt --safe -> validate -> report -> ai --plan.
  --targets  .txt (one host/URL per line, # comments),
             .json (array of strings, or objects with target /
             modules / notes / out_of_scope, or {"targets": [...]}),
             .md (list items + bare host lines; headings, code
             fences and prose are ignored). One bad line never
             kills the run — it is recorded and skipped.
  --out      output root (default auto-out). Each target gets
             <out>/<slug>/ with its own inventory, candidates,
             findings and reports; the run summary is
             <out>/auto-summary.json + auto-summary.md.
  --modules  hunt modules (default a01,a05,h02,h16_clientside,
             pack-live,pack-inventory,ai-pack,bugclasses). A JSON entry may
             name its own modules for that target.
  --resume   skip targets already checkpointed done in <out> and
             continue from the next unfinished one. A fresh run
             (no --resume) resets the auto checkpoint log.
  --no-ai    skip the ai --plan phase for every target.
  --tui      live TUI over --out in the foreground, auto run in
             the background (non-TTY: plain run + plain summary).
  --payloads --approve payloads   safe-filtered payload probing
             (plan/24). Needs third_party/ next to the binary or
             in the working directory, else auto refuses to run.
The list IS the scope: a host not in the list is never probed.
Destructive tests are always OFF — --destructive is refused.
AI is advisory only: with SHIKARI_AI_API_KEY set it may call
the model once per target; without a key it uses the
deterministic rule engine and says so. A failed target is
recorded with its reason and the run continues with the next.
The summary's ai column says "model" ONLY when a model call
actually succeeded; a failed model call falls back to the
rule engine and is labelled "rule-engine" (plan/45).
`,
	"env": `Usage: shikari env list | shikari env setup <class>

Environment setup for hunters (core/env).
  env list            readiness for every class (46 bug classes +
                      60 hunters + sqli/ssti).
  env setup <class>   provision one class (BC slug, BC id, H id,
                      or sqli/ssti): loads its payload set, seeds
                      its twin route (twin only), checks its session
                      / tool / config file. Prints what was loaded /
                      seeded / checked; reports "skipped —
                      environment missing: <reason>" when it cannot
                      be set up.
Scope guard respected; twin routes are seeded only on 127.0.0.1.
`,
	"db": `Usage: shikari db status [--dir <run-dir>] [--db <path>]
       shikari db import <dir> [--db <path>] [--source <surface>]
       shikari db purge-labelled [--dir <run-dir>] [--db <path>]

status  shows the store path, backend, row counts per collection and
        which surface last wrote each collection (and when). Never
        creates the store file.
import  loads a run directory's JSON exports (inventory.json,
        candidates.json, findings.json, auto-summary.json) into the
        store (default <dir>/shikari.db). The JSON files are only
        read, never modified or deleted.
purge-labelled
        deletes findings rows (and their evidence) that are labelled
        candidates - "(candidate)" in the title/proof, or h16
        reflection-only rows (plan/81). The rows stay in the
        candidates table; only the false "confirmed" rows go.
        One-shot cleanup for the Wave 6 H16 withdrawal.
`,
	"payloads": `Usage: shikari payloads fetch [--yes] | shikari payloads status

Payload wordlists are not bundled with SHIKARI. fetch downloads
the registry-mapped PayloadsAllTheThings subset (MIT) from
upstream GitHub at a pinned commit into the per-user cache,
archive + per-file SHA-256 verified, only mapped files kept.
Explicit consent only: without --yes it prints what would
happen and downloads nothing. status reports whether the
cached subset is ready. Without the fetch, payload mode is
named-degraded; built-in magic payloads still run.
  fetch --yes   consent to the one-time upstream download
  status        show cache state (fetched or not, and where)
`,
	"provision": `Usage: shikari provision fetch [--yes] | shikari provision status

Wordlists and nuclei templates are not bundled with SHIKARI.
fetch downloads the pinned SecLists wordlist subset (MIT:
web-content common, DNS subdomains, parameter names) and the
nuclei-templates http/dast/helpers subset (MIT) from upstream
GitHub at pinned commits into the per-user cache, per-file +
archive SHA-256 verified. Explicit consent only: without
--yes it prints what would happen and downloads nothing.
status reports whether the cache is ready. Without the fetch,
the tuned ffuf/arjun/nuclei/dnsx-brute multiflow flows stay
named provision-missing argv-gap (or set SHIKARI_WEB_WORDLIST
/ SHIKARI_DNS_WORDLIST / SHIKARI_PARAM_WORDLIST /
SHIKARI_NUCLEI_TEMPLATES to your own files).
  fetch --yes   consent to the one-time upstream download
  status        show cache state (fetched or not, and where)
`,
	"tools": `Usage: shikari tools list [--category X] [--installed|--missing]
       shikari tools install <name|category:<cat>|all> [--yes]
       shikari tools verify [--name X]
       shikari tools status
       shikari tools repair
       shikari tools dir
       shikari tools pipelines [name]
       shikari tools contracts [name]

Bundled recon-tools management (tools/catalog.json, embedded in
the binary; SHIKARI_TOOLS_CATALOG overrides the path).
  list     table of catalog tools with status: installed via
           <source> (bundled dir first) or missing.
  install  install one tool, one category, or everything.
           ` + "`all`" + ` asks for confirmation unless --yes.
           Never installs a tool with no catalog entry.
           go: go install with GOBIN=bundled dir. Tools with a
           pinned prebuilt asset (63: the core six and 10
           SHIKARI-hosted tools on linux/arm64+darwin+windows
           too, 47 more on linux/amd64) install
           prebuilt-first: pinned GitHub release asset
           (upstream, or kuh4ff/shikari-tools for the 10),
           SHA-256 verified,
           no Go toolchain needed; go install is only the
           fallback when Go is present.
           github-release: latest release asset matching the
           catalog pattern, SHA-256 verified when the release
           publishes a checksums file. apt: PERSISTENT
           (plan/71) — downloads the .deb closure into
           <repo>/.apt-cache and extracts it into
           <repo>/.apt-root, with a launcher in the bundled
           dir; nothing is ever installed into /usr.
           pip: --target <bundled>/pylibs plus a
           launcher script. Refuses when free space is below
           the tool estimate + safety margin (500 MB floor
           only for unknown-size / go-source builds).
           Every install is recorded in <bundled>/installed.json
           for auto-repair.
  verify   run --version/--help on every tool (or --name X).
  status   counts (total / installed / missing, per category),
           the bundled dir path and its free space. Runs the
           full auto-repair first and reports it.
  repair   reinstall every manifest entry whose binary is
           gone, from its recorded source (bounded).
  dir      print the bundled dir path.
  pipelines [name]
           per-tool pipeline definitions (tools/pipelines.json):
           with no name, one line per web-pipeline tool; with a
           name, the full definition. Non-web tools are listed
           as excluded with their reason, never as pipelines.
`,
	"keys": `Usage: shikari keys list [--show-sources] | shikari keys test <identity> | --all |
       shikari keys add <identity> [--from-env VAR] [--value-file <path>] |
       shikari keys remove <identity> [--revoke-note <text>] |
       shikari keys rotate <identity> | shikari keys fix-perms |
       shikari keys import <identity> | --all

Credential store (cred-lane Batch 1, DESIGN.md section 3.2): one entry
per identity in config/keys.yaml (0600). Values are NEVER
printed — list/test show the masked last-4 form (••••abcd)
only. A key is saved only after live validation passes (10s
timeout, 1 retry); placeholders and wrong-shaped values are
refused before any network call. keys list exits 0 even when
keys are missing; keys test exits non-zero if any tested key is
invalid/expired. keys remove deletes locally only — revoke at
the vendor first (the command prints the revoke URL).
keys rotate validates the new value live before swapping and
keeps the old value under previous_value until the new one has
one successful use, so rotation never leaves the user keyless.
keys import consolidates a value from the tool's own config
file (wpscan scan.yml, pdcp.yaml, uncover/cloudlist
provider-config.yaml) into the store after live validation.
Precedence: stored keys.yaml value > env var > tool's own
config file (Batch 3: the tool-config leg is wired — has*,
pre-flight and keys list all resolve the full chain).
`,
	"tui": `Usage: shikari tui [--dir <base>] | shikari tui new --target <host|URL> [--yes] [--dry-run] | shikari tui wizard [--dir <dir>] | shikari tui live [--dir <dir>] | shikari tui views [--dir <dir>]

Interactive terminal UI (Bubble Tea). It opens the SESSION screen
first — New session / past sessions / quit — never a stale
dashboard: a fresh session starts empty, old data appears only
when its session is opened. The session screen shows the honest
AI status line (ON only when a real model call succeeds).
  (no subcommand)  session screen, then: new session (type any
                   target, confirm adding it to scope.yaml, run
                   discover + hunt --safe in a fresh session dir
                   under <base>/sessions/) or resume a past
                   session (its own data only) or quit. d deletes
                   a session (asks once).
  new              scripted new session: --target normalizes the
                   host, prints the AI probe line, creates the
                   session dir + updates scope.yaml. --yes confirms
                   non-interactively; --dry-run stops before the
                   scan. Without --dry-run it runs the scan.
  wizard           Huh form: target host, extra in-scope hosts,
                   confirm --safe. Writes config/scope.yaml in
                   the same format as ` + "`shikari init`" + `.
  auth             Huh cookie editor (plan/56): role, paste field
                   for a Cookie header / JSON cookies, or a .json
                   file path. Stores the session 0600 in
                   config/sessions.json; the value is never shown.
  live             live scan screen: spinner + phases, per-hunter
                   progress, tools running now, latest URL probed,
                   payloads sent, brain lines, log tail — polling
                   the scan dir every 500ms. q detaches (scan keeps
                   running, resumable from the session screen);
                   Ctrl+C stops with a saved checkpoint.
  results          after a run: Confirmed (proof-backed only) vs
                   Candidates (unproven) vs Rejected — each
                   labelled, never mixed. Enter opens a finding's
                   detail (full fields + proof), Esc goes back.
                   Tab cycles panels, r refreshes, q quits.
  --dir <base>     base directory holding sessions/ (default ".").
On a non-TTY (pipe/CI) ` + "`shikari tui`" + ` prints the plain-text
session summary (new session + past sessions, AI probe line) and
exits 0 — it never starts the alt screen and never dumps old
scan numbers.
  --tui on hunt/auto runs the scan in the background with the
  live screen in the foreground, then shows the results.
`,
	"proxy": `Usage: shikari proxy [--listen 127.0.0.1:8080] [--out runs/<run-id>] [--account <name>] [--rules <file>] [--canary <Header=value>] [--regen-ca] [--via-pool] [--approve]

Live interception proxy (R1, DESIGN.md section 3). Point your browser at
it (127.0.0.1:8080) and browse your own in-scope target: every
in-scope request is recorded (requests.jsonl + responses.jsonl)
with headers/cookies/bodies redacted, out-of-scope hosts are
forwarded untouched and never recorded, blocked paths are refused.
The local CA (config/shikari-ca.pem, 0600) is generated on first
run and must be installed in the browser once; per-host MITM
certs are in-memory only. WebSocket upgrades become raw TCP
tunnels and are never recorded. Ctrl-C stops and writes
summary.json + summary.md.
  --listen <addr>  loopback only (default 127.0.0.1:8080); any
                   non-loopback address is refused.
  --out <dir>      run dir (default runs/<run-id>).
  --account <name> writes a 0600 session file
                   sessions/<name>.json on shutdown (live cookie
                   values, for R2); without it no session file is
                   written and R2 reports "sessions: 0, authz not
                   run".
  --rules <file>   Match & Replace rules (JSON); rules that swap
                   or strip auth material need --approve.
  --canary <H=v>   replay-only marker recorded in the summary;
                   never applied to live traffic.
  --regen-ca       regenerate the local CA (old CA kept as .bak).
  --via-pool       route upstream through the outbound proxy pool
                   (default: direct).
  --approve        approve auth-material rules for this run.
No replay happens here — R1's repeater is a library for later
phases; ` + "`shikari proxy`" + ` only records.
`,
	"race": `shikari race — race / concurrency testing (R5, DESIGN.md section 7).
Usage:
  shikari race --run-dir <dir> --request <id> | --requests <id1,id2>
    [--burst 10] [--rounds 3]
    --state-url <url> --state-field <field> [--state-mode count|debit]
    [--account <name>] [--session <file>] [--allow-list <file>]
    --approve race

Target list is R1 + R3: the request must be recorded
(requests.jsonl) AND a step in a learned flow (flows.json).
Verdict from pre/post state reads, never statuses alone:
applied >= 2 is race-won; applied == 1 is race-lost;
applied == 0, negative, or unreadable state is
inconclusive. --approve race is REQUIRED (bare --approve
does NOT grant it). Payment operations need the request id
on --allow-list too. Bursts do NOT go through doLimit
(explicit authorised budget, caps 5-20/request, <= 5
rounds, <= 100/run). NOT single-packet.
`,
	"diff": `Usage: shikari diff --run-dir runs/<run-id> [--out runs/<run-id>] [--approve] [--dry-run] [--stored] [--param-mine] [--cache-poison] [--oast] [--think-time-ms 1500] [--limit N]

Differential + blind detection engine (R4, DESIGN.md section 6). Replays
the recorded requests from an R1 proxy run dir with exactly one
field mutated, diffs baseline vs mutant (normalised, word-first,
byte only when words find nothing), and promotes a candidate only
on TWO independent signals (reflection + timing, boolean-pair +
error-oracle, any signal + OAST callback). Writes diffs.jsonl,
stored-xss.jsonl, hidden-params.jsonl, diff-candidates.md and
summary.json/.md into the output dir.
  --run-dir <dir>  R1 proxy run dir (requests.jsonl; REQUIRED).
  --out <dir>      output dir (default: the run dir).
  --scope <file>   scope file (default config/scope.yaml).
  --approve        approve the gated arms for this run.
  --dry-run        print the section 6.3.1 normalisation list + the
                   planned probe counts; send nothing.
  --stored         stored-XSS arm: plant a canary-marked payload
                   and revisit the recorded inventory (needs
                   --approve; test account only).
  --param-mine     hidden-param/header arm: one guess per request
                   from the small built-in wordlist (needs
                   --approve; confirm the endpoint list in
                   --dry-run first; at most 10 endpoints per run).
  --cache-poison   cache-poisoning oracle (needs --approve; every
                   probe carries a ?cb=<random> cache-buster, and
                   reflection alone is NOT poisoning).
  --oast           OAST arm (needs --approve AND a configured
                   collaborator URL; without one the arm reports
                   "not configured" and blind findings stay
                   needs-review — a callback is never invented).
  --think-time-ms <n>  fixed pause between sends (default 1500;
                   negative rejected, 0 permitted; R2 owns this
                   flag name + default).
  --limit <n>      max recorded requests probed (default 0 = all).
Diffing, boolean pairs and timing probes need no --approve
(read-only GETs). POST points probe only under --approve. The
driver is unauthenticated in v1: recorded cookies/headers are
redacted, so nothing is sent that could carry a live session.
`,
	"api": `Usage: shikari api --run-dir runs/<run-id> [--out runs/<run-id>] [--graphql] [--mass-assign] [--version-diff] [--rest] [--approve] [--dry-run] [--think-time-ms 1500] [--limit N] [--session-a <file>] [--session-b <file>]

API-surface engine (R8, DESIGN.md section 8). Tests the API as an
API over the recorded requests from an R1 proxy run dir:
GraphQL introspection + per-field authz + alias batching +
depth probes; mass assignment (extra fields the UI never
exposes, verdict only on follow-up GET persistence); v1/v2
version diffing via the R4 differ; REST header-based identity
trust + verb tampering. Writes api/graphql-schema.json,
api/*.jsonl, api-candidates.md and summary.json/.md into the
output dir. No arm flag means all four arms.
  --run-dir <dir>  R1 proxy run dir (requests.jsonl; REQUIRED).
  --out <dir>      output dir (default: the run dir).
  --scope <file>   scope file (default config/scope.yaml).
  --graphql        GraphQL arm: introspection, per-field authz
                   (account B + no-session replays), batching,
                   depth probes (bounded 2/4/8, stop at first
                   cap/error).
  --mass-assign    mass-assignment arm: re-POST/PATCH with extra
                   fields; needs --approve (state-changing).
  --version-diff   version-diff arm: same request against v1
                   and v2, diffed (read-only GETs).
  --rest           REST arm: header-based identity GETs
                   (read-only) + verb tampering (needs --approve).
  --approve        approve the gated arms for this run
                   (mass-assignment PATCH/POST, verb tampering,
                   GraphQL batching + depth probes).
  --dry-run        print the plan (arms + run dir); send nothing.
  --think-time-ms <n>  fixed pause between sends (default 1500;
                   negative rejected, 0 permitted; R2 owns this
                   flag name + default).
  --limit <n>      max recorded requests probed (default 0 = all).
  --session-a <file> / --session-b <file>  explicit session
                   files for the two accounts (default: the
                   sessions in the run dir).
Introspection, spec fetches, version-diff GETs and GraphQL
read-only replays need no --approve. Mass-assignment PATCH/POST,
verb tampering, batching and depth probes need --approve per
run; without it the gated sub-probes are skipped with a note
and the read-only arms still run — except an explicit
--mass-assign, which is refused outright without --approve.
`,
	"plan": `Usage: shikari plan --run-dir runs/<run-id> [--out runs/<run-id>] [--flows <file>] [--store <file>] [--target-type <type>] [--dry-run]

Hunt planner (R7, DESIGN.md section 9). Generates the ranked
hypothesis list from the recorded inventory in an R1 proxy
run dir (endpoints, params, param classes, auth model) and,
optionally, learned flows — and prints it. Writes plan.json
+ summary.json/.md into the output dir, and emits
hypothesis_planned events for the TUI plan status line.
  --run-dir <dir>    R1 proxy run dir (requests.jsonl; REQUIRED).
  --out <dir>        output dir (default: the run dir).
  --flows <file>     learned flows JSON (optional; enables
                     business-logic hypotheses for flow steps).
  --store <file>     strategy-history store (optional; enables
                     cross-hunt memory: a confirmed strategy on
                     this target type moves its hypotheses up;
                     an engine with zero confirmed in the
                     previous ledger is deferred-by-memory).
  --target-type <t>  target type for the memory lookup
                     (e.g. e-commerce; default "").
  --dry-run          print the ranked list; write nothing.
` + "`shikari plan` sends nothing and needs no --approve. " +
		"`shikari hunt --plan <file>` runs the hunt in plan order " +
		"instead of the fixed order (opt-in until the side-by-side " +
		"comparison + user approval, DESIGN section 9.5); without --plan " +
		"the fixed order runs. The planner adds no new gate and " +
		"removes none — each engine's own gates still apply.\n",
	"browse": `Usage: shikari browse [--base <url>] [--depth 2] [--max-requests 5000] [--max-pages 100] [--out runs/<run-id>] [--profile <path>] [--approve] [--scope ...] [--chrome <path>]

Headless-browser crawl (R6, DESIGN.md section 10). Renders the target
in a real headless Chrome and captures what the app actually
does: every XHR/fetch request + navigation as R1-format rows
(requests.jsonl, SessionID browser-<run-id>), DOM XSS
source->sink pairs (sinks.jsonl), and JS-bundle candidate
endpoints (js-endpoints.jsonl, confidence candidate — leads for
R1 replay, not confirmed endpoints). Scope-guarded on every
crawl/fetch (in-scope hosts only); headers/cookies/bodies
redacted per section 2.4 for storage; sink values redacted and page-URL fragments dropped before storage (see sinks.go).
  --base <url>     crawl entry URL(s), comma-separated (default:
                   the scope's crawl bases, https://<target>).
                   Every base must be on an in-scope host.
  --depth <n>      link-click depth, same-host only (default 2,
                   capped at 5).
  --max-requests <n>
                   cap on recorded request rows (default 5000,
                   capped at 100000; 0 = default).
  --max-pages <n>  cap on rendered pages (default 100, capped
                   at 1000; 0 = default).
  --out <dir>      run dir (default runs/<run-id>).
  --profile <path> the operator's OWN Chrome profile (real
                   sessions) — only with his explicit say per
                   run; default is a fresh temp profile
                   (unauthenticated crawl).
  --approve        approve same-origin link clicking for this
                   run; without it the crawl renders the bases
                   only. Forms are never submitted (v1).
  --chrome <path>  Chrome binary (default: resolved from PATH /
                   install locations). No Chrome = a clear error
                   naming the missing binary, never a silent
                   fallback to static crawling.
Ctrl-C stops with what was captured and writes summary.json +
summary.md (counts with the dedup rule stated).
`,
}

// printCommandHelp prints the usage for cmd. It reports whether the
// command is known.
func printCommandHelp(cmd string) bool {
	if h, ok := commandHelp[cmd]; ok {
		fmt.Print(h)
		return true
	}
	return false
}

func isHelpFlag(s string) bool { return s == "--help" || s == "-h" }

// nestedSubcommands lists, per group command, every subcommand verb
// its handler dispatches on (wave-2 audit defect 1). tui is absent
// on purpose: cobra/fang already handles `tui new --help` correctly
// and must not be shadowed by the group help. ai --plan/--off and
// auth --jwt are flag-shaped verbs of their groups, so they are
// listed too (`ai --plan --help` must not run the plan).
var nestedSubcommands = map[string][]string{
	"auth":     {"add", "list", "test", "remove", "import", "identify", "--jwt"},
	"tools":    {"list", "install", "verify", "status", "repair", "dir", "pipelines", "contracts"},
	"keys":     {"list", "test", "add", "remove", "rotate", "fix-perms", "import"},
	"env":      {"list", "setup"},
	"db":       {"status", "import", "purge-labelled"},
	"twin":     {"setup", "serve"},
	"ai":       {"status", "correlate", "--plan", "--off"},
	"ca":       {"status", "install", "remove"},
	"payloads": {"fetch", "status"},
}

// nestedValueFlags lists, per group command, the flags that consume
// the next token as their value (every flagVal/flagIntErr flag in
// the group handlers). A --help in that value position keeps its
// meaning (`tools verify --name --help` verifies a tool literally
// named --help and fails safely); a --help anywhere else after the
// subcommand is a help request and nothing executes.
var nestedValueFlags = map[string][]string{
	"auth":  {"--role", "--file", "--store", "--scope", "--jwt"},
	"tools": {"--category", "--name", "--store"},
	"keys":  {"--store", "--from-env", "--from-env-id", "--value-file", "--revoke-note"},
	"db":    {"--dir", "--db", "--source"},
	"twin":  {"--dir", "--port"},
	"ai":    {"--dir"},
}

// nestedNoPositionalHelp lists subcommands that take no positional
// argument, so a trailing bare "help" (`twin serve help`,
// `db purge-labelled help`) is unambiguously a help request. For
// positional-first subcommands (auth remove <role>, env setup
// <class>, tools install <name>, db import <dir>) a trailing "help"
// stays a value.
var nestedNoPositionalHelp = map[string][]string{
	"auth":     {"list", "test", "identify"},
	"tools":    {"list", "verify", "status", "repair", "dir"},
	"keys":     {"list", "fix-perms"},
	"env":      {"list"},
	"db":       {"status", "purge-labelled"},
	"twin":     {"setup", "serve"},
	"ai":       {"status"},
	"ca":       {"status", "install", "remove"},
	"payloads": {"fetch", "status"},
}

func nestedListHas(list []string, s string) bool {
	for _, v := range list {
		if v == s {
			return true
		}
	}
	return false
}

// nestedHelpRequested reports whether cmd+args is a help request
// for a group subcommand: `shikari <group> help [subcommand]`, or a
// known subcommand followed anywhere by --help/-h (after a
// positional or after flags, skipping known value-flag values), or
// a no-positional subcommand followed by bare "help". Non-group
// commands are never intercepted, so `hunt --target --help` keeps
// its meaning; an unknown subcommand is left to the handler's safe
// usage error.
// nestedValueFlagNames are flags that consume the next token,
// across all commands: a --help there is a value, not a request.
var nestedValueFlagNames = map[string]bool{
	"--target": true, "--modules": true, "--approve": true,
	"--scope": true, "--dir": true, "--out": true, "--run": true,
	"--file": true, "--plan": true, "--inventory": true,
	"--base": true, "--name": true, "--category": true,
	"--store": true, "--role": true, "--jwt": true,
	"--from-env": true, "--from-env-id": true,
	"--value-file": true, "--revoke-note": true, "--db": true,
	"--source": true, "--port": true, "--home": true,
	"--run-dir": true, "--base-url": true, "--chrome": true,
	"--oast-url": true, "--ai-model": true, "--ai-base-url": true,
}

func nestedHelpRequested(cmd string, args []string) bool {
	subs, ok := nestedSubcommands[cmd]
	if len(args) == 0 {
		return false
	}
	if !ok {
		// Wave4 (Worker B defect): `proxy replay --help`,
		// `plan show --help` etc. rc=1'd with a scope/flag
		// error instead of printing help. Any command with
		// help text + a --help token outside a value-flag
		// position is a help request; nothing executes.
		// tui is excluded (cobra handles it).
		if cmd == "tui" {
			return false
		}
		if _, hasHelp := commandHelp[cmd]; !hasHelp {
			return false
		}
		for i, a := range args {
			if isHelpFlag(a) {
				if i > 0 && nestedValueFlagNames[args[i-1]] {
					return false // value position: --target --help
				}
				return i > 0
			}
		}
		return false
	}
	if args[0] == "help" {
		return len(args) == 1 || nestedListHas(subs, args[1])
	}
	if !nestedListHas(subs, args[0]) {
		// Unknown subcommand of env/auth (`env status --help`,
		// `auth probe --help`): help flag anywhere after it
		// prints the group help instead of a usage error.
		// Other groups keep the wave2-K contract: unknown
		// subcommand stays a safe usage error even with --help.
		if cmd != "env" && cmd != "auth" {
			return false
		}
		for _, a := range args[1:] {
			if isHelpFlag(a) {
				return true
			}
		}
		return false
	}
	if len(args) > 1 && args[1] == "help" &&
		nestedListHas(nestedNoPositionalHelp[cmd], args[0]) {
		return true
	}
	valueFlags := nestedValueFlags[cmd]
	for i := 1; i < len(args); i++ {
		if isHelpFlag(args[i]) {
			return true
		}
		if nestedListHas(valueFlags, args[i]) {
			i++ // skip the flag value, even if it is "--help"
		}
	}
	return false
}

func flagVal(args []string, name, def string) string {
	for i, a := range args {
		if a == name && i+1 < len(args) {
			return args[i+1]
		}
		if strings.HasPrefix(a, name+"=") {
			return strings.TrimPrefix(a, name+"=")
		}
	}
	return def
}

func hasFlag(args []string, name string) bool {
	for _, a := range args {
		if a == name {
			return true
		}
	}
	return false
}

// checkAutoApproveFlags lives in autoapprove_laneA.go: --yes
// still does not exist (refused loudly); --auto-approve is
// the user's explicit per-run opt-in that auto-approves
// every gate in that one run (default OFF, never saved, no
// env/config/scope enable; scope/destructive/rate guards
// unchanged).

// testGatePrompter is a test-only override (Batch 9 winfix, Family 5):
// when set (only from _test.go in this package), newConfirmationGate
// uses it as the gate's prompter and treats the run as interactive,
// so a test can answer the confirmation gate deterministically.
// Production code never sets it; there is deliberately no flag or
// env var for it (--yes is still refused; --auto-approve is
// the separate explicit per-run opt-in, formerly refused by
// refuseAutoApprove /
// --auto-approve).
var testGatePrompter gate.Prompter

// newConfirmationGate creates one run's Batch 7 confirmation
// gate (DESIGN.md section 4.3“section 4.5). The gate is created once per
// hunt/validate run, with a fresh run id and an empty allow
// table; it is never reused by a later run. Non-interactive is
// --non-interactive OR no TTY on stdin: the gate then denies
// every Read/write operation by default (fail closed) and logs
// "gate denied: non-interactive". The audit file is
// runs/<run-id>/allow-audit.jsonl under dir ("." for hunt and
// validate). An audit-creation failure never fails the run: the
// gate still decides, it just cannot audit (the warning says
// so). The CLI inline prompt answers the gate on stdin; the TUI
// gate dialog is the same decision protocol in the live screen
// (tui/gate_dialog.go).
func newConfirmationGate(args []string, approve string, opts core.RunOptions) *gate.Gate {
	runID := gate.NewRunID()
	nonInteractive := hasFlag(args, "--non-interactive") || !gate.StdinIsTTY()
	prompter := gate.CLIPrompter(os.Stdin, os.Stdout)
	// Resilience Phase A (A1): in TUI mode the gate's
	// prompter is the TUI hook (card -> live-screen
	// dialog -> decision channel), NEVER CLIPrompter on
	// stdin - Bubble Tea owns stdin in TUI mode, so a
	// CLIPrompter read blocks forever (the 2026-11-29
	// stuck hunt: arjun gate, 1.5 h silent, 0 probes).
	// When no TUI program is registered TUIPrompter is
	// nil and the CLI prompter stays: CLI mode is
	// unchanged. A nil prompter fails closed in Consult
	// (deny, never hang).
	by := "cli"
	if tp := tui.TUIPrompter(); tp != nil {
		prompter = tp
		nonInteractive = false
		by = "tui"
	}
	if testGatePrompter != nil {
		prompter = testGatePrompter
		nonInteractive = false
	}
	audit, err := gate.NewAuditLogger(".", runID)
	if err != nil {
		fmt.Println("gate: audit log unavailable:", core.Redact(err.Error()), "— decisions will not be audited")
	}
	autoApprove := opts.AutoApprove || autoApproveOn(args)
	g := gate.New(gate.Options{
		RunID: runID, NonInteractive: nonInteractive, By: by,
		Prompter: prompter,
		Audit:    audit, Approve: approve, Aggressive: opts.Aggressive,
		AutoApprove: autoApprove,
	})
	if autoApprove {
		fmt.Printf("gate: AUTO-APPROVE ON - in-scope Read/write operations auto-approved + audited (source=auto-approve); out-of-scope/Banned still denied; audit runs/%s/allow-audit.jsonl\n", runID)
	} else if nonInteractive && approve != "" && approve != "none" {
		fmt.Printf("gate: non-interactive - only --approve %s capability cards are confirmed; other Read/write operations denied (fail closed)\n", approve)
	} else if nonInteractive {
		fmt.Println("gate: non-interactive — Read/write operations will be denied (fail closed)")
	} else {
		fmt.Printf("gate: confirmation on (%s) — audit runs/%s/allow-audit.jsonl\n", by, runID)
	}
	return g
}

// printGateSummary prints the run's gate allow/deny counts per
// tool (section 4.5) after the run summary. No lines when the gate was
// never consulted for a decision.
func printGateSummary(g *gate.Gate) {
	if g == nil {
		return
	}
	for _, line := range g.SummaryLines() {
		fmt.Println(line)
	}
	for _, line := range autoApproveSummaryLines() {
		fmt.Println(line)
	}
}

// proofToken returns the value after key in a candidate proof
// string ("param=text", "sha256:abc…"), "" when absent. Proofs
// are space-separated tokens, so a field scan is exact — no
// substring guessing. Batch 7 uses it to build gate cards for
// validate re-confirmations from the recorded proof, so the
// card's sha256 is the payload that will actually be re-sent.
// watchedDeep runs one pack deep runner under the 10-minute
// deep-runner deadline (Resilience Phase A, DESIGN.md
// section 6.1 A2). On timeout it returns no candidates and
// one "watchdog-timeout: ..." skip, and the checkpoint
// records `skipped: watchdog-timeout` - the hunt continues
// with the next runner. The timed-out runner keeps running
// in the background (see the watchdog package doc); its
// results are discarded, and it only reads the shared
// inventory, never writes it, so the abandon is safe.
// huntGatePending is the running hunt gate's Pending probe,
// set before the payloads step. watchedDeep passes it to the
// stall watchdog so a deep runner waiting on a human gate
// decision is never stall-skipped (Lane B run-2).
var huntGatePending func() bool

func watchedDeep[S any](step, item string, timeout time.Duration, ckpt *checkpoint.Log, run func(ctx context.Context) ([]core.Candidate, S, []string)) ([]core.Candidate, S, []string) {
	var cands []core.Candidate
	var stats S
	var skips []string
	// Hunt deadline: a runner that has not started when the
	// deadline fires skips by name instead of starting a fresh
	// 10m watchdog window; a running one's watchdog is capped
	// to the time left so the hunt ends at the deadline, not
	// deadline+runner-timeout.
	if huntDeadlineExceeded() {
		var zero S
		return nil, zero, []string{fmt.Sprintf("hunt-deadline: %s/%s not started - hunt deadline %s reached, partial candidates kept, hunt continues to validate/report", step, item, huntDeadlineDur)}
	}
	if rem, armed := huntRemaining(); armed && rem < timeout {
		timeout = rem
	}
	// Lane C: deep runner soft=timeout, hard=1.5x - a
	// progressing runner (real payload/request events)
	// earns extension instead of a flat kill; silent dies
	// at soft/stall as before. The step context IS threaded
	// into the runner now (23 Dec 2026 sqli-deep orphan:
	// watchdog timed out at 19:21, the goroutine ignored
	// cancellation and the payloads phase dragged to
	// 19:53): callers hand it to the pack runner via
	// opts.Ctx + client.WithContext, so timeout cancels
	// in-flight requests and the join in watchdog succeeds
	// instead of abandoning an orphan.
	err := watchdog.RunStep(step, item, watchdog.Options{Timeout: timeout, HardCap: timeout + timeout/2, GatePending: huntGatePending}, ckpt, ".", func(wstep *watchdog.Step) error {
		cands, stats, skips = run(wstep.Context())
		return nil
	})
	if err != nil {
		var zero S
		if errors.Is(err, watchdog.ErrTimeout) {
			return nil, zero, []string{fmt.Sprintf("watchdog-timeout: %s/%s did not finish within %s - degraded: runner cancelled via context, partial candidates kept via sink, hunt continues", step, item, timeout)}
		}
		if errors.Is(err, watchdog.ErrStall) {
			return nil, zero, []string{fmt.Sprintf("stall-no-progress: %s/%s made no progress - degraded: runner cancelled via context, hunt continues", step, item)}
		}
		if errors.Is(err, watchdog.ErrPanic) {
			return nil, zero, []string{fmt.Sprintf("watchdog-panic: %s/%s panicked and was recovered (%v) - degraded: runner skipped, hunt continues to validate/report", step, item, err)}
		}
		return nil, zero, []string{fmt.Sprintf("watchdog-error: %s/%s: %v - skipped, hunt continues", step, item, err)}
	}
	return cands, stats, skips
}

// deepOpts returns a copy of opts carrying the watchdog step
// context, so a deep runner can cancel its in-flight requests
// and stop between probes when the watchdog fires (lane C
// sqli-deep orphan fix). The shared opts value is never
// mutated: the next runner gets its own context.
func deepOpts(ctx context.Context, opts core.RunOptions) core.RunOptions {
	// Merge, never replace: ctx is the watchdog step context
	// (Background-rooted), the hunt context carries stop +
	// hunt deadline. Replacing lost stop/deadline cancellation
	// inside deep runners (suitefix-D unwind root cause).
	opts.Ctx = mergeContexts(ctx, huntContext())
	return opts
}

// cloneInventory deep-copies an inventory (JSON round-trip:
// Inventory is plain JSON data) so the payloads-step
// watchdog can work on the copy: arjun merges new params
// into the inventory it is given, and a timed-out step's
// late merge must never touch the hunt's own inventory.
// On a (theoretically impossible) marshal failure the
// original is returned - the watchdog still bounds the step.
func cloneInventory(inv discovery.Inventory) discovery.Inventory {
	data, err := json.Marshal(inv)
	if err != nil {
		return inv
	}
	var cp discovery.Inventory
	if err := json.Unmarshal(data, &cp); err != nil {
		return inv
	}
	return cp
}

// loadProxyPool loads config/proxies.yaml for the hunt
// (Resilience Phase A, A5). A missing file means an empty
// pool (direct connection, today's behaviour). A malformed
// file or a bad proxy URL fails the hunt start loudly.
func loadProxyPool() (*proxy.Pool, error) {
	cfg, err := proxy.Load(proxy.DefaultConfigPath)
	if err != nil {
		return nil, fmt.Errorf("proxy config: %w", err)
	}
	pool := proxy.New(cfg)
	if pool.Len() > 0 {
		fmt.Printf("proxy pool: %d proxy(ies) configured (%d healthy) - scope guard and rate cap still apply\n", pool.Len(), pool.Healthy())
	}
	return pool, nil
}

// checkProxyPoolHealth runs the startup health check for the
// hunt (Resilience Phase C C1, DESIGN.md section 1.3). The
// health_check_url is scope-checked against the loaded scope
// FIRST: an out-of-scope health-check URL fails the hunt start
// loudly (the health check must never send a request the scope
// guard would refuse). The check itself is best-effort: a
// proxy that fails cools down (warning printed, host only) and
// the hunt continues; all proxies failing means the hunt goes
// direct (pool effectively empty), never a failed hunt. No
// pool, or no health-check URL configured, is a no-op.
func checkProxyPoolHealth(pool *proxy.Pool, s *core.Scope) error {
	if pool == nil || pool.Len() == 0 {
		return nil
	}
	healthURL := pool.HealthCheckURL()
	if healthURL == "" {
		return nil
	}
	u, err := url.Parse(healthURL)
	if err != nil || u.Host == "" {
		return fmt.Errorf("proxy config: health_check_url %q is not a URL", healthURL)
	}
	if !s.HostAllowed(u.Hostname()) {
		return fmt.Errorf("proxy config: health_check_url host %s is out of scope (scope.yaml) — fix health_check_url or add the host to in_scope", u.Hostname())
	}
	warnings := pool.CheckAll()
	for _, w := range warnings {
		fmt.Println("proxy health-check:", w)
	}
	if len(warnings) == pool.Len() {
		fmt.Println("proxy health-check: all proxies failed — continuing direct (pool effectively empty)")
	}
	return nil
}

func proofToken(proof, key string) string {
	for _, field := range strings.Fields(proof) {
		if strings.HasPrefix(field, key) {
			return strings.TrimPrefix(field, key)
		}
	}
	return ""
}

// writeRunManifest writes run-manifest.json in dir: the run header
// in durable form — command, aggression state, target, and the
// scope rate (unchanged by aggression). Best-effort: a write
// failure never fails a run that already ran.
func writeRunManifest(dir, command string, opts core.RunOptions, s *core.Scope) {
	// Report P0 (24 Dec 2026): validate overwrote hunt's
	// finished=true stamp with finished=false and nothing
	// re-stamped it, so every pipeline manifest read
	// finished:false/command:validate. Preserve an existing
	// finished stamp across phase manifests.
	prevFinished, prevFinishedAt := false, ""
	{
		var prev struct {
			Finished   bool   `json:"finished"`
			FinishedAt string `json:"finished_at"`
		}
		if readJSONFile(filepath.Join(dir, "run-manifest.json"), &prev) && prev.Finished {
			prevFinished, prevFinishedAt = true, prev.FinishedAt
		}
	}
	_ = writeJSON(filepath.Join(dir, "run-manifest.json"), map[string]any{
		"command":     command,
		"aggressive":  opts.Aggressive,
		"aggression":  opts.Label(),
		"target":      s.Target,
		"rate_limit":  s.RateLimitPerSec,
		"scope_ok":    true,
		"destructive": false,
		// Auto-approve state as recorded for THIS run: on
		// only via the explicit --auto-approve opt-in, with
		// the distinct gate classes it auto-approved.
		"auto_approve":        opts.AutoApprove,
		"auto_approved_count": autoApprovedCount(),
		"auto_approved_gates": autoApprovedGates(),
		"auto_approve_source": map[bool]string{true: "explicit --auto-approve flag / TUI toggle, this run only (never saved)", false: "off (default)"}[opts.AutoApprove],
		// Lane C: a manifest is written at hunt END, but
		// discover/validate write theirs mid-flow; the
		// finished stamp is only set by
		// markRunManifestFinished on hunt exit, and stale
		// lock cleanup trusts nothing less.
		"finished":    prevFinished,
		"finished_at": prevFinishedAt,
	})
}

// markRunManifestFinished stamps run-manifest.json finished
// (merge, preserving every existing field) on hunt exit -
// finish, cancel, error and panic-unwind all defer it. When
// the hunt died before writeRunManifest (early refusal), a
// minimal finished manifest is created so stale cleanup can
// still prove the run ended. Best-effort: never fails a hunt.
func markRunManifestFinished(dir string) {
	path := filepath.Join(dir, "run-manifest.json")
	mf := map[string]any{}
	if data, err := os.ReadFile(path); err == nil {
		_ = json.Unmarshal(data, &mf)
	}
	mf["finished"] = true
	mf["finished_at"] = time.Now().UTC().Format(time.RFC3339)
	_ = writeJSON(path, mf)
}

// flagIntErr is flagInt with an error: a non-numeric value is a
// config error, not a silent fall back to the default (plan/47 —
// `--port abc` used to start the twin on the default port without
// a word). Display-only flags (--top) keep using flagInt.
func flagIntErr(args []string, name string, def int) (int, error) {
	s := flagVal(args, name, "")
	if s == "" {
		return def, nil
	}
	n := 0
	for _, ch := range s {
		if ch < '0' || ch > '9' {
			return 0, fmt.Errorf("flag %s: %q is not a number", name, s)
		}
		n = n*10 + int(ch-'0')
	}
	return n, nil
}

// flagInt reads an integer flag (--top 5, --top=5); def when absent
// or unparseable.
func flagInt(args []string, name string, def int) int {
	s := flagVal(args, name, "")
	if s == "" {
		return def
	}
	n := 0
	for _, ch := range s {
		if ch < '0' || ch > '9' {
			return def
		}
		n = n*10 + int(ch-'0')
	}
	return n
}

func loadScope(args []string) (*core.Scope, error) {
	path := flagVal(args, "--scope", "config/scope.yaml")
	s, err := core.LoadScope(path)
	if err != nil {
		return nil, err
	}
	// Production hardening (plan/47): a bad scope is a startup
	// error — the command exits 1 here, never starts a half-run
	// with an empty target or a rate above the 5/sec cap.
	if err := s.Validate(); err != nil {
		return nil, err
	}
	// X-Bug-Bounty header (plan/74 section 1): resolve the HackerOne
	// username once per run (env > scope > default) and keep it
	// on the scope so every client built from it sends the header.
	// The username is a public handle, not a secret.
	s.H1User, _ = core.ResolveH1User(s.H1User)
	// OAST collaborator (plan/84 Batch B): resolve once per run
	// (env > config/oast.yaml > scope > unset). Unset means the SSRF probe loop uses
	// example.com markers only; a set value is validated where it
	// is used (never a metadata host, never the target itself
	// outside a loopback lab run).
	// Wave3-W1 bridge: config/oast.yaml (the setup wizard /
	// provisioner convention) sits between env and the legacy
	// scope oast_url, so `diff --oast` uses the collaborator
	// the wizard actually wrote.
	oastHome := filepath.Dir(filepath.Dir(path))
	s.OASTURL, _ = core.ResolveOASTURLAt(oastHome, s.OASTURL)
	s.OASTHome = findManagedOASTHome(oastHome)
	if st, ok := loadOASTClientState(s.OASTHome); ok && !st.Stopped {
		s.OASTLogPaths = oastInteractionsLogs(s.OASTHome, &st)
		// Session scope may carry a stale oast_url from an
		// earlier client; the live managed URL wins when the
		// resolver fell back to scope.
		if s.OASTURL == "" || oast.IsInteractshPayloadURL(s.OASTURL) {
			if st.URL != "" && os.Getenv(core.OASTEnv) == "" && core.ReadOASTYAML(oastHome) == "" {
				s.OASTURL = st.URL
			}
		}
	} else {
		s.OASTLogPaths = oastInteractionsLogs(s.OASTHome, nil)
	}
	// No configured handle = no X-Bug-Bounty header. Flag it in
	// run output so HackerOne attribution is never silently lost.
	if s.H1User == "" {
		fmt.Fprintln(os.Stderr, "warning: "+h1UnsetWarning)
	}
	return s, nil
}

// applyTargetOverride honours `discover|hunt --target <host|URL>`
// (plan/80): it only ever NARROWS the run to a host that is
// already in scope.yaml — the normalized host must pass the same
// HostAllowed rule the HTTP client enforces on every request, so
// an out-of-scope target is refused before anything runs and the
// scope guard is not weakened. Without the flag the scope target
// is used unchanged.
func applyTargetOverride(s *core.Scope, args []string) error {
	raw := flagVal(args, "--target", "")
	if raw == "" {
		return nil
	}
	origin, host, err := core.ParseSeedOrigin(raw)
	if err != nil {
		return fmt.Errorf("--target: %w", err)
	}
	if !s.HostAllowed(host) {
		return fmt.Errorf("--target %q is not in scope.yaml (target/in_scope) — refusing to run", host)
	}
	s.Target = host
	// NEXT21: the port/scheme the user typed is the crawl base
	// (lab custom port), scope matching stays bare-host. A
	// bare --target clears any scope.yaml seed origin for a
	// different host so a stale port never follows a new target.
	if origin != "" {
		s.SeedOrigin = origin
	} else if s.SeedOrigin != "" {
		if _, oh, oerr := core.ParseSeedOrigin(s.SeedOrigin); oerr != nil || oh != host {
			s.SeedOrigin = ""
		}
	}
	return nil
}

// pinnedSchemeBases names the bases whose scheme the user
// typed explicitly (seed_origin from scope.yaml/--target, or
// --base-url Bases): reachability + crawl-base resolution must
// preserve that scheme end-to-end, never flip it
// (NEXT32-human, HUMAN16228-C section 6). Bare-host targets
// pin nothing and keep the default scheme order, named in
// the reachability line.
func pinnedSchemeBases(s *core.Scope) []string {
	if s == nil {
		return nil
	}
	var out []string
	if s.SeedOrigin != "" {
		out = append(out, s.SeedOrigin)
	}
	out = append(out, s.Bases...)
	return out
}

// applyBaseURLOverride honours `discover --base-url <url>`
// (plan/90): it pins the crawl to one explicit base — scheme,
// host and port — for lab targets on a custom port
// (http://127.0.0.1:3000). The host must pass the same
// HostAllowed rule as --target, so the override narrows, never
// widens. When set, the port scan does not feed the crawl (the
// user named the port). Without the flag the bases come from
// the port scan, defaulting to https://<target>.
func applyBaseURLOverride(s *core.Scope, args []string) error {
	raw := flagVal(args, "--base-url", "")
	if raw == "" {
		return nil
	}
	u, err := url.Parse(raw)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Hostname() == "" {
		return fmt.Errorf("--base-url %q must be http(s)://host[:port]", raw)
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return fmt.Errorf("--base-url %q must be a bare scheme://host[:port] (no user, query, fragment or path)", raw)
	}
	if !s.HostAllowed(u.Hostname()) {
		return fmt.Errorf("--base-url %q is not in scope.yaml (target/in_scope) — refusing to run", raw)
	}
	s.Bases = []string{strings.TrimSuffix(u.String(), "/")}
	return nil
}

// huntSource is the writing surface recorded in the shared store
// (core/store) for hunt/validate/report/ai runs: "cli" by default,
// "tui" when the TUI drives the hunt (cmdHuntTUI), "auto" inside
// auto mode (cmdAuto). Dashboard-triggered scans override it per
// process via SHIKARI_SOURCE=web (serve's defaultRunScan sets it
// for its subprocesses). See currentStoreSource.
var huntSource = "cli"

// currentStoreSource resolves the writing surface for this process.
func currentStoreSource() string {
	if v := os.Getenv("SHIKARI_SOURCE"); v != "" {
		return v
	}
	return huntSource
}

// openRunStore opens the shared SQLite store for a run directory.
// A failure prints one warning and returns nil: the JSON files stay
// the export format, and a store error must never fail a scan that
// already wrote its JSON.
func openRunStore(dir string) *store.Store {
	st, err := store.Open(store.DefaultPath(dir))
	if err != nil {
		fmt.Fprintf(os.Stderr, "store warning: cannot open %s: %s (JSON outputs unaffected)\n", store.DefaultPath(dir), core.Redact(err.Error()))
		return nil
	}
	return st
}

// storeWriteWarn names a failed best-effort store write instead of
// swallowing it (NEXT22 Lane C): on a full disk/quota the hunt used
// to die in the WAL index (SIGBUS) or silently lose every candidate
// row. Now the failure is one named degraded line on stderr (the
// scan log the live screen tails); JSON outputs stay authoritative
// and the scan itself is not failed after the fact.
func storeWriteWarn(what string, err error) {
	if err != nil {
		fmt.Fprintf(os.Stderr, "store warning: %s not recorded (degraded, JSON outputs unaffected): %s\n", what, core.Redact(err.Error()))
	}
}

// recordStoreRun records one pipeline run row, best-effort: a
// failure prints one warning and never fails the caller.
func recordStoreRun(st *store.Store, r store.Run) {
	if st == nil {
		return
	}
	if err := st.RecordRun(r); err != nil {
		fmt.Fprintf(os.Stderr, "store warning: run not recorded: %s\n", core.Redact(err.Error()))
	}
}

// writeJSON writes v as indented JSON atomically (wave2-T):
// temp file in the same directory + sync + rename, so a reader
// (the TUI live screen polling candidates.json) never sees a torn
// file and a Ctrl+C / disk-full mid-write leaves the previous
// complete file in place instead of a truncated one that resume
// would silently drop.
func writeJSON(path string, v any) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-*.json")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName) // no-op after a successful rename
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	_ = os.Chmod(tmpName, 0o644)
	// Rename over the target. On Windows a reader holding the old
	// file open can briefly block the replace, so retry a few
	// times before giving up (the old file stays intact either way).
	var renameErr error
	for i := 0; i < 5; i++ {
		if renameErr = os.Rename(tmpName, path); renameErr == nil {
			return nil
		}
		time.Sleep(100 * time.Millisecond)
	}
	return renameErr
}

// normalizeScopeTarget strips scheme, path, query, fragment and port
// from a user-typed target, leaving the bare host scope.yaml wants.
// "https://example.com/x" -> "example.com";
// "127.0.0.1:12802" -> "127.0.0.1"; "example.com" unchanged.
func normalizeScopeTarget(raw string) string {
	t := strings.TrimSpace(raw)
	if t == "" {
		return t
	}
	if !strings.Contains(t, "://") {
		t = "http://" + t
	}
	if u, err := url.Parse(t); err == nil && u.Hostname() != "" {
		return u.Hostname()
	}
	// Fallback: strip a trailing :port by hand.
	if h, _, ok := strings.Cut(t, ":"); ok {
		return h
	}
	return strings.TrimSpace(raw)
}

func cmdInit(args []string) error {
	target := flagVal(args, "--target", "")
	if target == "" {
		return fmt.Errorf("usage: shikari init --target <your-host> (a host you own or are authorized to test; there is no default target)")
	}
	// Final-test F1: normalize the target before writing it — a
	// scope.yaml holds the BARE host only (Scope.Validate rejects
	// anything containing : / ? # @). `init --target 127.0.0.1:12802`
	// used to write `target: 127.0.0.1:12802`, which every later
	// command then rejected as invalid — a fresh user could never
	// get past init. The port is a twin-serve concern, not a scope
	// concern (auto strips it the same way).
	seedOrigin, seedHost, seedErr := core.ParseSeedOrigin(target)
	if seedErr != nil {
		return fmt.Errorf("init --target: %w", seedErr)
	}
	if seedHost != target {
		// NEXT21: bare host stays the scope target, but the
		// typed scheme+port is preserved as seed_origin so
		// the hunt crawls the port the user named.
		fmt.Printf("note: scope target is the bare host %q (from %q); seed origin %q preserved for the crawl base\n", seedHost, target, seedOrigin)
		target = seedHost
	}
	if err := os.MkdirAll("config", 0o755); err != nil {
		return err
	}
	if _, err := os.Stat("config/scope.yaml"); err == nil && !hasFlag(args, "--force") {
		fmt.Println("config/scope.yaml already exists; edit it (use --force to overwrite). target:", target)
		return nil
	}
	seedLine := ""
	if seedOrigin != "" {
		seedLine = "seed_origin: " + seedOrigin + "\n"
	}
	content := "# SHIKARI scope.yaml — OWN WEBSITES ONLY.\n" +
		"# Accounts are NAMES ONLY. Never put a password, token or secret here.\n" +
		"target: " + target + "\n" + seedLine +
		"in_scope:\n  - " + target + "\n" +
		"out_of_scope:\n  - payments." + target + "\n" +
		"rate_limit: 5\n" +
		"accounts:\n  - test-a\n  - test-b\n  - test-admin\n" +
		"destructive_tests: false\n" +
		"allowed:\n  - GET\n  - HEAD\n" +
		"blocked_paths:\n  - /api/payment/complete\n  - /api/user/delete\n" +
		// X-Bug-Bounty header (plan/74): HackerOne requires
		// "X-Bug-Bounty: HackerOne-<username>" on all testing
		// traffic. No personal default is written (Worker Q):
		// the user sets their own handle.
		"# h1_user: your-hackerone-username  (uncomment + set yours; unset = no header)\n"
	// Owner-only: scope.yaml decides what may be tested.
	if err := fileacl.WriteFileOwnerOnly("config/scope.yaml", []byte(content)); err != nil {
		return err
	}
	fmt.Println("wrote config/scope.yaml for target:", target)
	return nil
}

func cmdDiscover(args []string) error {
	s, err := loadScope(args)
	if err != nil {
		return err
	}
	if err := applyTargetOverride(s, args); err != nil {
		return err
	}
	if err := applyBaseURLOverride(s, args); err != nil {
		return err
	}
	// NEXT32-human: capture the user-typed scheme bases NOW,
	// before the port scan fills s.Bases with derived bases
	// (derived bases keep the scheme-flip resolution; typed
	// ones are preserved end-to-end).
	explicitBases := pinnedSchemeBases(s)
	// Cred-lane Batch 6: per-run aggression (depth only). The
	// scope file cannot enable it (LoadScope refuses
	// `aggressive: true`); only --aggressive on this command
	// line, or the TUI per-run toggle, sets it.
	opts := core.ParseRunOptions(args)
	if err := checkAutoApproveFlags(args); err != nil {
		return err
	}
	// Wiring gap 2: authenticated schema discovery is
	// own-account fail-closed; validate before the long
	// recon block so a bad --auth-role request dies fast.
	// Options re-resolve at the schema call site, where the
	// crawl bases are final.
	if err := validateDiscoverSchemaAuth(args, s); err != nil {
		return err
	}
	fmt.Println(opts.HeaderLine("discover", s.Target))
	printAutoApproveBanner("discover", s.Target, args)
	out := flagVal(args, "--out", ".")
	if opts.AutoApprove {
		setAutoApproveAuditDir(out)
	}
	if err := os.MkdirAll(filepath.Join(out, "discovery"), 0o755); err != nil {
		return err
	}
	// NEXT122: discover cycle boundary -- iske baad wala hunt
	// isi window me gin-ega, purana hunt previous named alag.
	startJournalEpoch(out, "discover", false)
	// Next-wave A: capture starts at recon, not hunt -- discover
	// exchanges and recon/crawl coverage records land in the same
	// ledger hunt/validate/report append to. Best-effort.
	if cerr := core.StartCapture(out); cerr != nil {
		fmt.Println("discover: capture unavailable:", core.Redact(cerr.Error()))
	} else {
		core.SetCaptureIdentity("", s.Target)
		defer core.StopCapture()
	}
	// Brain v2 Phase C (C2, H1/H3): the strategy engine for the
	// discover block. --strategy-off disables it (exact old
	// behaviour); a missing profiles file degrades to no engine
	// (never fails the discover). Closed at discover end — the
	// fixround-3 cmdHunt leak (shikari.db handle left open,
	// TempDir cleanup failing on Windows) applies here too.
	strategyEng, strategyRunID, err := buildStrategyEngine(args, out)
	if err != nil {
		return err
	}
	if strategyEng != nil {
		defer strategyEng.Close()
	}
	// Plan/82 #4: discover checkpoints — the live screen's phase
	// states (discover/live/endpoints running) come from these.
	// Best-effort: a checkpoint failure never fails a discover
	// that already writes its JSON.
	ckpt, ckptErr := checkpoint.Open(out)
	if ckptErr != nil {
		fmt.Println("discover: checkpoint log unavailable:", core.Redact(ckptErr.Error()))
		ckpt = nil
	}
	// Plan/83: the event log lives next to the checkpoints (same
	// out dir). A fresh discover resets it — a new inventory, a
	// new event log. Best-effort like the checkpoints: a log
	// failure never fails a discover that already writes its JSON.
	evLog, evErr := events.Open(out)
	if evErr != nil {
		fmt.Println("discover: event log unavailable:", core.Redact(evErr.Error()))
	} else {
		_ = evLog.Reset()
		events.SetCurrent(evLog)
		events.SetStep("discover")
		defer func() { _ = evLog.Close(); events.SetCurrent(nil) }()
	}
	// Lane D hunt-first phase budget: discover soft cap 12m
	// default (--deep-discover raises, --discover-cap-minutes=N
	// sets), fingerprint/TLS sub-cap 3m. Optional tail tools past
	// the cap are skipped budget-exhausted:discover and deferred
	// (deferred-discover.json), never silently overrunning into
	// hunt time. Small targets finish well under the cap.
	events.ResetProgress()
	// Lane B surface-collapse fix: the budget clock starts
	// AFTER ports/subdomains/seed (below), not here. Those
	// pre-crawl phases are ungated sequential tool runs
	// (amass/subfinder/findomain/naabu/nextr4y/whois/dig/
	// traceroute, 120-300s timeouts each); starting the
	// clock here let them eat the Cap+EssentialCap hard
	// deadline (17m default) before crawl began, deferring
	// EVERY essential crawl/JS item and hunting the seed
	// alone (0.160 muse.ai: 4 endpoints, 0 params). The
	// cap now bounds the gated tail it actually controls;
	// pre-crawl time is named in the budget line at seed.
	emit := func(step, item, status, detail string) {
		// Plan/83: every discover checkpoint is also a
		// phase_change event in the live stream.
		events.Emit(events.Phase(step, item, status, detail))
		if ckpt == nil {
			return
		}
		_ = ckpt.Append(step, item, status, detail)
	}
	// Lane B (19 Dec 2026): every discover sub-phase checkpoints
	// running+done (or skipped with a named reason) from the one
	// phase table -- checkpoints used to stick at seq6 while
	// crawl/JS/fingerprint/schema/content-discovery ran silent.
	emitPhase := func(name, status, detail string) {
		if p, ok := discoverPhaseByName(name); ok {
			emit(p.Step, p.Item, status, detail)
		}
	}
	bus := core.NewBus()
	c := huntClient(s)
	// Resilience Phase C C1 (section 1.7): discover gets the pool
	// too (rotation R1/R3/R5 only — no WAF Session on this
	// path, so no R2). A malformed proxy config fails
	// discover loudly, like hunt. No startup health check
	// here (that is a hunt-start step); a dead proxy is
	// found by transport errors + lazy revalidation.
	if pool, err := loadProxyPool(); err != nil {
		return err
	} else {
		c.Pool = pool
	}
	// H24 Continuity (Wave 5): keep the previous inventory so the new
	// run can be diffed against it (new/vanished endpoints).
	var prevInv discovery.Inventory
	if pdata, err := os.ReadFile(filepath.Join(out, "inventory.json")); err == nil {
		// Batch13 H24: a corrupt previous inventory is named and
		// NOT copied over inventory-prev.json (the old code
		// silently overwrote the last good prev with corrupt data
		// and diffed against an empty inventory).
		if err := json.Unmarshal(pdata, &prevInv); err != nil {
			fmt.Println("H24: previous inventory.json is corrupt, continuity diff skipped:", core.Redact(err.Error()))
			prevInv = discovery.Inventory{}
		} else if err := os.WriteFile(filepath.Join(out, "inventory-prev.json"), pdata, 0o644); err == nil {
			fmt.Println("H24: previous inventory saved to inventory-prev.json")
		}
	}
	bus.Publish(core.Event{Kind: "scope.decision", Summary: "target " + s.Target + " in scope, rate " + fmt.Sprint(s.RateLimitPerSec) + "/sec"})
	// NEXT27 fail-fast: one bounded reachability probe BEFORE
	// ports/subdomains/crawl. A target that does not answer from
	// this machine used to burn the whole pipeline (142 exchanges,
	// 0 answered) and still read like a scan. --allow-unreachable
	// keeps the passive-research path, named in the log.
	if reach := discovery.ProbeReachabilityPinned(c, s.CrawlBases(), explicitBases); reach.Reachable {
		fmt.Println("discover:", reach.Line())
	} else if hasFlag(args, "--allow-unreachable") {
		fmt.Println("discover:", reach.Line(), "(--allow-unreachable: continuing passive-only, live results will be empty)")
	} else {
		return fmt.Errorf("discover refuses: %s", reach.Line())
	}
	// Cred-lane Batch 2: credential pre-flight (DESIGN section 3.4) —
	// per-tool credential check BEFORE the first request. A
	// missing/invalid key degrades or skips that tool only;
	// --require-keys makes it a hard error before the run starts.
	// The table prints here; the JSON manifest lands in <out>/.
	if _, err := runCredentialPreflight("discover", args, out); err != nil {
		return err
	}
	// Loud tool preflight (plan/50): a missing recon tool used to
	// surface only as a buried line in discovery/*.json. Say it
	// at the start, with paths, so a weaker run is visible.
	preflight := discovery.ToolPreflight()
	fmt.Println(discovery.PreflightLine(preflight))
	printToolsRunPreflight(args) // tools-run lane D: approve/missing/WSL queue up front
	// Self-heal (plan/63 section 4.2, #1): each missing recon tool gets
	// its diagnosis — the resolved bundled source when the tool
	// is there, else the exact install step. Never a silent gap.
	healMissingTools(preflight)
	// Bundled-dir preflight: the bundled dir is first on the
	// resolution path, so a tool installed there counts even
	// from a fresh directory with no PATH setup.
	bundledDir, resolved, total, repair := tools.Preflight(discovery.DiscoveryTools)
	fmt.Printf("tools: bundled dir %s, resolved %d/%d\n", bundledDir, resolved, total)
	if repair != nil && (repair.Missing > 0 || repair.Bootstrapped) {
		fmt.Println(tools.RepairLine(repair))
	}
	emitPhase("ports", "running", "")
	naabuStrat, naabuCtx := selectStrategy(strategyEng, strategyRunID, s.Target, "", "naabu", "discover", 16)
	nmapStrat, nmapCtx := selectStrategy(strategyEng, strategyRunID, s.Target, "", "nmap", "discover", 17)
	portResults, portTools := discovery.RunPorts(s, bus, filepath.Join(out, "discovery"), discovery.PortStrats{Naabu: stratFragments(naabuStrat), Nmap: stratFragments(nmapStrat)})
	recordStatusListOutcome(out, strategyEng, naabuStrat, naabuCtx, portTools, "naabu")
	recordStatusListOutcome(out, strategyEng, nmapStrat, nmapCtx, portTools, "nmap")
	emitPhase("ports", "done", fmt.Sprintf("%d open port(s)", len(portResults)))
	// Plan/90: the port scan feeds the crawl — one base per open
	// web port — unless --base-url named the base explicitly.
	// NEXT21: a user-named seed_origin (typed scheme+port) also
	// wins over port-scan derivation; the scan still ran and is
	// reported, it just does not move the crawl off the named
	// port.
	if len(s.Bases) == 0 && s.SeedOrigin != "" {
		s.Bases = []string{s.SeedOrigin}
		fmt.Printf("discover: seed origin %s named by target input - crawl base pinned there (port scan reported separately)\n", s.SeedOrigin)
	}
	if len(s.Bases) == 0 {
		s.Bases = discovery.CrawlBases(s.Target, portResults)
	}
	// Resolve the scheme once (HTTP first off-443, HTTPS on 443,
	// the other scheme on failure); a base that answers on
	// neither scheme is dropped, never silently replaced.
	s.Bases = discovery.ResolveCrawlBasesPinned(c, s.Bases, explicitBases)
	fmt.Printf("discover: crawl base(s): %s\n", strings.Join(s.Bases, ", "))
	emitPhase("subdomains", "running", "")
	// Subdomain expansion, wire-all Phase 2 Batch 1
	// (2026-11-28): the cred-lane runners chaos /
	// github-subdomains / gitlab-subdomains (modules/external)
	// run INSIDE RunSubdomains as extra enum sources — they
	// are passed as values because discovery cannot import
	// external (import cycle); see discovery.EnumSource.
	// Each is key-gated inside its own runner and skips
	// with a reason when its key or binary is missing.
	// Brain v2 Phase C (C2, H1): the cred-lane enum sources are
	// EnumSource values, so each is wrapped in a closure that
	// selects its strategy, runs it, and records the outcome.
	// discovery cannot import external (import cycle) — the
	// closure lives here, in main.
	chaosEnum := func(sc *core.Scope, outDir string) ([]string, discovery.ToolStatus) {
		chaosStrat, chaosCtx := selectStrategy(strategyEng, strategyRunID, sc.Target, "", "chaos", "discover", 0)
		names, st := external.RunChaos(sc, outDir, chaosStrat)
		recordRunnerOutcome(out, strategyEng, chaosStrat, chaosCtx, sliceOutcome(names, st), st.Note)
		return names, st
	}
	githubEnum := func(sc *core.Scope, outDir string) ([]string, discovery.ToolStatus) {
		ghStrat, ghCtx := selectStrategy(strategyEng, strategyRunID, sc.Target, "", "github-subdomains", "discover", 0)
		names, st := external.RunGitHubSubdomains(sc, outDir, ghStrat)
		recordRunnerOutcome(out, strategyEng, ghStrat, ghCtx, sliceOutcome(names, st), st.Note)
		return names, st
	}
	gitlabEnum := func(sc *core.Scope, outDir string) ([]string, discovery.ToolStatus) {
		glStrat, glCtx := selectStrategy(strategyEng, strategyRunID, sc.Target, "", "gitlab-subdomains", "discover", 0)
		names, st := external.RunGitLabSubdomains(sc, outDir, glStrat)
		recordRunnerOutcome(out, strategyEng, glStrat, glCtx, sliceOutcome(names, st), st.Note)
		return names, st
	}
	subfinderStrat, subfinderCtx := selectStrategy(strategyEng, strategyRunID, s.Target, "", "subfinder", "discover", 13)
	dnsxStrat, dnsxCtx := selectStrategy(strategyEng, strategyRunID, s.Target, "", "dnsx", "discover", 14)
	httpxStrat, httpxCtx := selectStrategy(strategyEng, strategyRunID, s.Target, "", "httpx", "discover", 15)
	subResults, subTools := discovery.RunSubdomains(s, bus, filepath.Join(out, "discovery"), discovery.SubdomainStrats{Subfinder: stratFragments(subfinderStrat), Dnsx: stratFragments(dnsxStrat), Httpx: stratFragments(httpxStrat)}, chaosEnum, githubEnum, gitlabEnum)
	recordStatusListOutcome(out, strategyEng, subfinderStrat, subfinderCtx, subTools, "subfinder")
	recordStatusListOutcome(out, strategyEng, dnsxStrat, dnsxCtx, subTools, "dnsx")
	recordStatusListOutcome(out, strategyEng, httpxStrat, httpxCtx, subTools, "httpx")
	emitPhase("subdomains", "done", fmt.Sprintf("%d subdomain(s)", len(subResults)))
	// Lane C: every live IN-SCOPE subdomain is full hunt
	// surface. Build the prioritised per-host queue first
	// (admin/dev/api/staging first, clones dedup-reduced but
	// queued, OOS listed never tested), write the per-host
	// coverage ledger, and order crawl bases by it so
	// sequential per-base loops cannot starve tail hosts.
	// Apex-only scope warns loudly with the exact scope.yaml
	// line to add; scope is never auto-widened.
	hostQueue := discovery.BuildHostQueue(subResults, discovery.Inventory{Target: s.Target}, s, 0, 0)
	for _, l := range discovery.RenderHostCoverage(hostQueue) {
		fmt.Println("hosts:", l)
	}
	if err := discovery.WriteHostQueue(out, hostQueue); err != nil {
		fmt.Println("discover: host-queue write failed:", err)
	}
	if liveBases := discovery.LiveInScopeBases(subResults, s); len(liveBases) > 0 {
		seenBase := map[string]bool{}
		for _, b := range s.Bases {
			seenBase[b] = true
		}
		addedBases := 0
		for _, b := range discovery.ResolveCrawlBases(c, liveBases) {
			if !seenBase[b] {
				seenBase[b] = true
				s.Bases = append(s.Bases, b)
				addedBases++
			}
		}
		if addedBases > 0 {
			fmt.Printf("discover: %d live in-scope subdomain base(s) added to crawl surface: %s\n", addedBases, strings.Join(s.Bases, ", "))
		}
	}
	s.Bases = discovery.OrderBasesByQueue(s.Bases, hostQueue)
	// Batch08: naabu every-live-subdomain pass. RunPorts ran
	// before enumeration and only scanned the apex; live
	// in-scope subdomains' ports are hunt surface too. One
	// naabu invocation, global rate budget, OOS never scanned.
	if hostPorts, hostSt := discovery.RunNaabuHosts(s, bus, filepath.Join(out, "discovery"), discovery.LiveInScopeHosts(subResults, s), stratFragments(naabuStrat)); hostSt.Ran || hostSt.Found {
		portResults = append(portResults, hostPorts...)
		portTools = append(portTools, hostSt)
		fmt.Println("tools:", hostSt.Note)
		// Non-standard web ports on live hosts become crawl bases.
		seenBase := map[string]bool{}
		for _, b := range s.Bases {
			seenBase[b] = true
		}
		for _, pr := range hostPorts {
			if discovery.WebPortSet[pr.Port] && pr.Port != 80 && pr.Port != 443 {
				base := fmt.Sprintf("http://%s:%d", pr.Host, pr.Port)
				if !seenBase[base] {
					seenBase[base] = true
					s.Bases = append(s.Bases, base)
				}
			}
		}
	} else {
		fmt.Println("tools skip (naabu-hosts):", hostSt.Note)
	}
	// Subdomain takeover check, Batch 5 (tools lane, 2026-11-27):
	// subjack checks the subdomains RunSubdomains just produced
	// (in-scope hosts only — subdomainInScope) for dangling-DNS
	// takeover fingerprints. Hits are CANDIDATES (Low/Medium)
	// written to discovery/subjack.json; cmdHunt converts them
	// to candidates — a fingerprint match is not a
	// takeover proof. The status joins subTools so the coverage
	// list carries it.
	subjackHits, subjackSt := discovery.RunSubjack(s, bus, subResults, filepath.Join(out, "discovery"))
	subTools = append(subTools, subjackSt)
	if !subjackSt.Ran {
		fmt.Println("tools skip (subjack):", subjackSt.Note)
	} else {
		fmt.Printf("tools: subjack %d takeover candidate(s)\n", len(subjackHits))
	}
	// Subdomain takeover corroboration, wire-all Phase 2
	// Batch 2 (2026-11-28): subzy, SubOver and subzy check
	// the same in-scope subdomain set subjack just checked,
	// each with its own fingerprint set - a second (and
	// third) opinion before any takeover is filed. Hits are
	// CANDIDATES (Low/Medium) written to
	// discovery/subzy.json, discovery/subover.json and
	// discovery/subzy.json; cmdHunt converts them - a
	// fingerprint match is not a takeover proof. The
	// statuses join subTools so the coverage list carries
	// them.
	for _, run := range []struct {
		name string
		fn   func(*core.Scope, *core.Bus, []discovery.SubdomainResult, string) ([]discovery.TakeoverHit, discovery.ToolStatus)
	}{
		{"subzy", discovery.RunSubzy},
		{"subover", discovery.RunSubOver},
	} {
		hits, st := run.fn(s, bus, subResults, filepath.Join(out, "discovery"))
		subTools = append(subTools, st)
		if !st.Ran {
			fmt.Println("tools skip ("+run.name+"):", st.Note)
		} else {
			fmt.Printf("tools: %s %d takeover candidate(s)\n", run.name, len(hits))
		}
	}
	// Recon context, Batch 7 (tools lane, 2026-11-27):
	// whois records the registration of the in-scope root
	// domain (context only, no candidates) and dig records
	// the DNS answers for the Live in-scope hosts (records
	// in dig.json, no findings). Both run on every discover,
	// right after the subdomain phase. Both skip with a
	// reason when their binary is missing. The statuses join
	// `tools` in Edit 1b below — `tools` does not exist yet
	// at this point (Batch 2 trap: before the `tools :=`
	// declaration the name is the imported shikari/tools
	// package, not a variable) — and dig's CNAME targets
	// merge into the inventory there too, after RunEndpoints
	// assembles it.
	// Next.js fingerprint, wire-all Phase 2 Batch 1
	// (2026-11-28): nextr4y scans the target site for Next.js
	// internals (versions, build ID, manifest routes). It is
	// NOT a subdomain tool — its output holds no hostnames —
	// so it adds nothing to the subdomain chain;
	// discovery/nextr4y.json is the record, same-origin routes
	// only. The status joins subTools so the coverage list
	// carries it.
	// NEXT137: prior inventory roots bhi scan bases hain --
	// sirf seed origin scan karne se alag service par khada
	// Next.js app (twin 18083) kabhi dikha hi nahi, "NOT
	// Next.js" jhootha negative bana. WhatWebBases wala hi
	// niyam: inventory roots, in-scope filter runner ke andar.
	nextr4yBases := s.CrawlBases()
	if priorInv, perr := discovery.LoadInventory(out); perr == nil {
		nextr4yBases = external.WhatWebBases(priorInv, s, nextr4yBases)
	}
	nextr4ySt := discovery.RunNextr4y(s, bus, filepath.Join(out, "discovery"), nil, nextr4yBases)
	subTools = append(subTools, nextr4ySt)
	if !nextr4ySt.Ran {
		fmt.Println("tools skip (nextr4y):", nextr4ySt.Note)
	} else {
		fmt.Println("tools:", nextr4ySt.Note)
	}
	whoisStrat, whoisCtx := selectStrategy(strategyEng, strategyRunID, s.Target, "", "whois", "discover", 0)
	whoisSt := external.RunWhois(s, filepath.Join(out, "discovery"), whoisStrat)
	recordStatusOutcome(out, strategyEng, whoisStrat, whoisCtx, whoisSt)
	digStrat, digCtx := selectStrategy(strategyEng, strategyRunID, s.Target, "", "dig", "discover", 0)
	digCNAMEs, digSt := external.RunDig(s, subResults, filepath.Join(out, "discovery"), digStrat)
	recordRunnerOutcome(out, strategyEng, digStrat, digCtx, sliceOutcome(digCNAMEs, digSt), digSt.Note)
	if !whoisSt.Ran {
		fmt.Println("tools skip (whois):", whoisSt.Note)
	} else {
		fmt.Println("tools:", whoisSt.Note)
	}
	if !digSt.Ran {
		fmt.Println("tools skip (dig):", digSt.Note)
	} else {
		fmt.Println("tools:", digSt.Note)
	}
	// Route-path context, wire-all Phase 2 Batch 2
	// (2026-11-28): traceroute traces the route to the
	// target (and up to 4 live in-scope subdomains) - path
	// info only, no payload, no candidates. Linux-only
	// (apt), so it runs through the WSL layer and warns
	// "install WSL or Linux" when WSL is absent. The status
	// joins `tools` with whois/dig below.
	tracerouteStrat, tracerouteCtx := selectStrategy(strategyEng, strategyRunID, s.Target, "", "traceroute", "discover", 0)
	tracerouteSt := external.RunTraceroute(s, subResults, filepath.Join(out, "discovery"), tracerouteStrat)
	recordStatusOutcome(out, strategyEng, tracerouteStrat, tracerouteCtx, tracerouteSt)
	if !tracerouteSt.Ran {
		fmt.Println("tools skip (traceroute):", tracerouteSt.Note)
	} else {
		fmt.Println("tools:", tracerouteSt.Note)
	}
	emitPhase("inventory-seed", "running", "")
	inv, err := discovery.RunEndpoints(c, s, bus, out)
	if err != nil {
		return err
	}
	// NEXT125: prior inventory surface survives discover. A
	// seeded/user inventory (twin https 8443/9443 rows) was
	// silently dropped because discover rebuilds from crawl
	// bases only -- TLS surface vanished, TLS tools starved.
	// Merge prior endpoints scope-filtered, same target only;
	// origin-aware dedup keeps https rows distinct from http.
	// prevInv is the H24 previous inventory read before any
	// checkpoint overwrote inventory.json -- LoadInventory(out)
	// here would read the seed checkpoint, not the prior surface.
	if prior := prevInv; len(prior.Endpoints) > 0 &&
		(prior.Target == "" || strings.EqualFold(prior.Target, s.Target)) {
		var urls []string
		for _, ep := range prior.Endpoints {
			if ep.URL != "" {
				urls = append(urls, ep.URL)
			}
		}
		if len(urls) > 0 {
			f := discovery.MergeURLs(&inv, s, "GET", urls, "prior-inventory")
			fmt.Printf("discover: prior inventory merge: %d URL(s) routed, %d endpoint(s) total (seeded surface preserved)\n", f.Routed, len(inv.Endpoints))
		}
	}
	seedEndpoints, seedGeneration := len(inv.Endpoints), inv.Generation
	discoverBudget = phasebudget.NewDiscover(args, 0)
	defer func() { discoverBudget = nil }()
	fmt.Printf("discover budget: soft cap %s (fingerprint/TLS sub-cap %s; --deep-discover raises; clock starts at seed, pre-crawl ports/subdomains excluded)\n",
		discoverBudget.Cap, discoverBudget.FingerprintCap)
	emitPhase("inventory-seed", "done", fmt.Sprintf("%d seed endpoint(s), inventory generation %d stage %s (before crawl; final inventory checkpoints as inventory-final)", seedEndpoints, seedGeneration, inv.Stage))
	// batch08: nextr4y ran before the inventory existed; merge
	// its discovered URLs/routes now (scope-filtered).
	if data, rerr := os.ReadFile(filepath.Join(out, "discovery", "nextr4y.json")); rerr == nil {
		var nsum discovery.Nextr4ySummary
		if json.Unmarshal(data, &nsum) == nil && len(nsum.URLs) > 0 {
			f := discovery.MergeURLs(&inv, s, "GET", nsum.URLs, "nextr4y")
			fmt.Printf("nextr4y merge: %d URL(s) routed into inventory\n", f.Routed)
		}
	}
	tools := append(append([]discovery.ToolStatus{}, portTools...), subTools...)
	// Wave9 graveyard wiring: summary-JSON tools merge into
	// inventory/assets with funnel counts (was: written, never read).
	assetStore := discovery.NewAssetStore(s.Target)
	mergeGrave := func(tool string) {
		data, err := os.ReadFile(filepath.Join(out, "discovery", tool+".json"))
		if err != nil {
			return
		}
		r := discovery.MergeGraveyard(&inv, assetStore, s, tool, data)
		if r.Funnel.Parsed > 0 {
			fmt.Println("funnel:", r.Funnel.Line(tool))
		}
		for i := range tools {
			if tools[i].Tool == tool {
				tools[i].Funnel = r.Funnel
				tools[i].Feed = discovery.ToolFeedLabel(tool)
			}
		}
	}
	// Recon summaries, Batch 2 (tools lane, 2026-11-27):
	// unfurl parses the assembled inventory (pure transform);
	// asnmap / uncover / cloudlist are passive third-party
	// lookups whose results are scope-filtered hints only;
	// mapcidr expands scope CIDRs (none in scope.yaml today,
	// so it skips). None of these merge into the inventory
	// and none probe a returned host.
	emitPhase("recon-osint", "running", fmt.Sprintf("seed inventory generation %d, %d endpoint(s)", inv.Generation, len(inv.Endpoints)))
	unfurlSeedSt := discoverToolStatus(out, strategyEng, strategyRunID, s.Target, "unfurl", 0, func(strat *strategy.Strategy) discovery.ToolStatus {
		return external.RunUnfurl(inv, s, filepath.Join(out, "discovery"), strat)
	})
	unfurlSeedSt.InventoryGeneration = inv.Generation
	tools = append(tools, unfurlSeedSt)
	tools = append(tools, discoverToolStatus(out, strategyEng, strategyRunID, s.Target, "asnmap", 0, func(strat *strategy.Strategy) discovery.ToolStatus {
		return external.RunASNMap(s, filepath.Join(out, "discovery"), strat)
	}))
	tools = append(tools, discoverToolStatus(out, strategyEng, strategyRunID, s.Target, "uncover", 0, func(strat *strategy.Strategy) discovery.ToolStatus {
		return external.RunUncover(s, filepath.Join(out, "discovery"), strat)
	}))
	tools = append(tools, discoverToolStatus(out, strategyEng, strategyRunID, s.Target, "cloudlist", 0, func(strat *strategy.Strategy) discovery.ToolStatus {
		return external.RunCloudlist(s, filepath.Join(out, "discovery"), strat)
	}))
	tools = append(tools, discoverToolStatus(out, strategyEng, strategyRunID, s.Target, "mapcidr", 0, func(strat *strategy.Strategy) discovery.ToolStatus {
		return external.RunMapCIDR(s, filepath.Join(out, "discovery"), strat)
	}))
	// Cloud / OSINT / external intel, Batch 6 (wire-all Phase 2,
	// 2026-11-28): shodan + censys are key-gated direct host
	// lookups on the scope target's IP (cred-lane Batch 9
	// runners - call sites only, never rewritten); cloud-enum
	// enumerates public cloud resources from the target keyword
	// and s3enum generates candidate bucket names - both feed
	// s3scanner's read-only public-read test (the write test
	// NEVER runs). theharvester (crtsh only), recon-ng
	// (certificate_transparency + hackertarget modules only)
	// and spiderfoot (sfp_crtsh + sfp_dnsresolve only) return
	// subdomains that merge below through the scope-guarded
	// addURL path; metagoofil + goofile are recon context only
	// (public docs on in-scope hosts; usernames masked).
	// Shodan/censys results are external-asset context, never
	// probed; out-of-scope hosts are recorded only.
	tools = append(tools, discoverToolStatus(out, strategyEng, strategyRunID, s.Target, "shodan", 0, func(strat *strategy.Strategy) discovery.ToolStatus {
		return external.RunShodan(s, filepath.Join(out, "discovery"), strat)
	}))
	tools = append(tools, discoverToolStatus(out, strategyEng, strategyRunID, s.Target, "censys", 0, func(strat *strategy.Strategy) discovery.ToolStatus {
		return external.RunCensys(s, filepath.Join(out, "discovery"), strat)
	}))
	tools = append(tools, discoverToolStatus(out, strategyEng, strategyRunID, s.Target, "cloud-enum", 0, func(strat *strategy.Strategy) discovery.ToolStatus {
		return external.RunCloudEnum(s, filepath.Join(out, "discovery"), strat)
	}))
	s3enumStrat, s3enumCtx := selectStrategy(strategyEng, strategyRunID, s.Target, "", "s3enum", "discover", 0)
	s3enumBuckets, s3enumSt := external.RunS3Enum(s, filepath.Join(out, "discovery"), s3enumStrat)
	recordRunnerOutcome(out, strategyEng, s3enumStrat, s3enumCtx, sliceOutcome(s3enumBuckets, s3enumSt), s3enumSt.Note)
	tools = append(tools, s3enumSt)
	harvStrat, harvCtx := selectStrategy(strategyEng, strategyRunID, s.Target, "", "theharvester", "discover", 0)
	harvHosts, harvSt := external.RunTheHarvester(s, filepath.Join(out, "discovery"), harvStrat)
	recordRunnerOutcome(out, strategyEng, harvStrat, harvCtx, sliceOutcome(harvHosts, harvSt), harvSt.Note)
	tools = append(tools, harvSt)
	// s3scanner chain: bucket candidates from cloud-enum's
	// cloud-enum.json + s3enum's run feed the read-only
	// public-read test. No candidates - the runner skips
	// with that reason.
	s3Buckets := append(external.CloudEnumNames(filepath.Join(out, "discovery")), s3enumBuckets...)
	tools = append(tools, discoverToolStatus(out, strategyEng, strategyRunID, s.Target, "s3scanner", 0, func(strat *strategy.Strategy) discovery.ToolStatus {
		return external.RunS3Scanner(s3Buckets, filepath.Join(out, "discovery"), strat)
	}))
	// OSINT subdomain merge (same shape as the dig CNAME merge
	// above): in-scope names only, through
	// discovery.MergeOSINTSubdomains - a name only becomes a
	// row when addURL accepts it (see its honest limit in
	// discovery/recon_extra.go); the names themselves are the
	// value, in theharvester.json / recon-ng.json /
	// spiderfoot.json.
	for _, gt := range []string{"unfurl", "asnmap", "uncover", "cloudlist", "mapcidr", "s3scanner"} {
		mergeGrave(gt)
	}
	mergedOSINT := discovery.MergeOSINTSubdomains(s, &inv, harvHosts, "theharvester")
	if mergedOSINT > 0 {
		fmt.Printf("tools: osint merged %d subdomain(s) into the inventory\n", mergedOSINT)
	}
	// Batch 7 (tools lane, 2026-11-27): dig's CNAME targets
	// merge into the inventory now that RunEndpoints has
	// assembled it, and the whois/dig statuses join `tools`
	// so coverage.json carries them. The merge is
	// best-effort through addURL: a CNAME root ("/")
	// collides with the inventory's existing GET "/" row
	// and adds nothing (see discovery.MergeDigCNAMEs) — the
	// records themselves are the value, in dig.json.
	mergedCNAMEs := discovery.MergeDigCNAMEs(s, &inv, digCNAMEs)
	if mergedCNAMEs > 0 {
		fmt.Printf("tools: dig merged %d CNAME target(s) into the inventory\n", mergedCNAMEs)
	}
	tools = append(tools, whoisSt, digSt, tracerouteSt)
	emitPhase("recon-osint", "done", fmt.Sprintf("%d endpoint(s) after recon/osint merges, inventory generation %d (seed file; merges not yet final-written)", len(inv.Endpoints), inv.Generation))
	// Batch 6: aggressive forces the --deep recon set even
	// without --deep (every wired recon tool, not the fast subset).
	deep := hasFlag(args, "--deep") || opts.ForceDeep()
	if deep {
		emitPhase("crawl", "running", fmt.Sprintf("%d endpoint(s) before crawl", len(inv.Endpoints)))
		katanaStrat, katanaCtx := selectStrategy(strategyEng, strategyRunID, s.Target, "", "katana", "discover", 0)
		// Lane D: katana is optional-tail for budget purposes;
		// past the discover cap it defers like every other tail
		// tool (inventory from RunEndpoints already exists).
		katanaSt := discovery.ToolStatus{Tool: "katana", Found: true, Ran: false, Status: "skipped", ExitCode: -1,
			Note: "katana skipped: " + discoverBudget.SkipReasonFor("katana")}
		if discoverBudget.Allow("katana") {
			katanaSt = discovery.RunKatana(c, s, bus, &inv, filepath.Join(out, "discovery"), stratFragments(katanaStrat))
		}
		recordStatusOutcome(out, strategyEng, katanaStrat, katanaCtx, katanaSt)
		// Self-heal (plan/63 section 4.2, #2): katana crawled 0 URLs —
		// the JS-chunk fallback (RunDeepJS + RunDeepPages below)
		// is the working path; name it instead of silently
		// continuing on an empty crawl.
		if katanaSt.Ran && strings.Contains(katanaSt.Note, "0 URLs crawled") {
			if out, ok := (&selfheal.Engine{}).HealText("katana ran OK, 0 URLs crawled", selfheal.HealContext{}); ok {
				fmt.Printf("selfheal [%s]: %s\n", out.Mode, out.Detail)
			}
		}
		tools = append(tools, katanaSt)
		// Crawl enrichment (tools lane, 2026-11-27): gospider +
		// hakrawler run right after katana and merge their URLs
		// into the inventory the same way (scope-guarded, with
		// their own <tool>.json summaries).
		tools = append(tools, discoverToolStatus(out, strategyEng, strategyRunID, s.Target, "hakrawler", 2, func(strat *strategy.Strategy) discovery.ToolStatus {
			return discovery.RunHakrawler(s, bus, &inv, filepath.Join(out, "discovery"), s.CrawlBases(), stratFragments(strat))
		}))
		// Crawl enrichment, Batch 1 (tools lane, 2026-11-27):
		// cariddi crawls each base after hakrawler; subjs
		// enumerates the JS corpus from the bases; getJS is
		// subjs's fallback and only runs when subjs is missing
		// (skip=true writes a skipped summary otherwise).
		tools = append(tools, discoverToolStatus(out, strategyEng, strategyRunID, s.Target, "cariddi", 3, func(strat *strategy.Strategy) discovery.ToolStatus {
			return discovery.RunCariddi(s, bus, &inv, filepath.Join(out, "discovery"), s.CrawlBases(), stratFragments(strat))
		}))
		// next2 sequencing: gospider LAST in the crawl lane. It is
		// the slowest crawler (0.148: 270s timeout) and running it
		// second ate the essential window, deferring hakrawler +
		// cariddi and costing endpoints (493 vs 813). Fast
		// crawlers first, gospider partial yield last.
		tools = append(tools, discoverToolStatus(out, strategyEng, strategyRunID, s.Target, "gospider", 1, func(strat *strategy.Strategy) discovery.ToolStatus {
			return discovery.RunGospider(s, bus, &inv, filepath.Join(out, "discovery"), s.CrawlBases(), stratFragments(strat))
		}))
		emitPhase("crawl", "done", fmt.Sprintf("%d endpoint(s) after crawl", len(inv.Endpoints)))
		emitPhase("js-extract", "running", fmt.Sprintf("%d endpoint(s) before JS extraction", len(inv.Endpoints)))
		subjsSt := discoverToolStatus(out, strategyEng, strategyRunID, s.Target, "subjs", 4, func(strat *strategy.Strategy) discovery.ToolStatus {
			return discovery.RunSubjs(s, bus, &inv, filepath.Join(out, "discovery"), s.CrawlBases(), stratFragments(strat))
		})
		tools = append(tools, subjsSt)
		tools = append(tools, discoverToolStatus(out, strategyEng, strategyRunID, s.Target, "getJS", 5, func(strat *strategy.Strategy) discovery.ToolStatus {
			return discovery.RunGetJS(s, bus, &inv, filepath.Join(out, "discovery"), s.CrawlBases(), subjsSt.Found && subjsSt.Ran && subjsSt.Funnel.Parsed > 0, stratFragments(strat))
		}))
		// next4 sequencing: deep-js/deep-pages FIRST in the JS
		// lane, right after subjs/getJS corpus. 0.155 ran
		// urlfinder/archive/page-fetch/sourcemapper/uro/cewl
		// (0/0/-/0/0 yield) before deep-js, hit the 17m hard
		// deadline, and deep-js (+257 endpoints) only ran in
		// the post-hunt budget-tail -- this hunt never saw it.
		// Highest-yield JS pass first, low-yield tail after.
		if discoverBudget.Allow("deep-js") {
			discovery.RunDeepJS(c, s, bus, &inv)
		} else {
			// Bina-wajah skip fix: budget deferral of the
			// highest-yield JS pass was silent (no status,
			// no checkpoint); name it like katana/archive.
			fmt.Println("tools skip (deep-js):", discoverBudget.SkipReasonFor("deep-js"))
			emitPhase("js-extract", "skipped", "deep-js skipped: "+discoverBudget.SkipReasonFor("deep-js"))
		}
		emitPhase("endpoint-probe", "running", fmt.Sprintf("%d endpoint(s) before deep-page probing", len(inv.Endpoints)))
		if discoverBudget.Allow("deep-pages") {
			discovery.RunDeepPagesOpts(c, s, bus, &inv, opts)
		} else {
			fmt.Println("tools skip (deep-pages):", discoverBudget.SkipReasonFor("deep-pages"))
			emitPhase("endpoint-probe", "skipped", "deep-pages skipped: "+discoverBudget.SkipReasonFor("deep-pages"))
		}
		emitPhase("endpoint-probe", "done", fmt.Sprintf("%d endpoint(s) after deep-page probing", len(inv.Endpoints)))
		// Crawl / JS enrichment, Batch 3 (wire-all Phase 2, 2026-11-28):
		// urlfinder pulls archived URLs (passive), page-fetch
		// fetches inventory pages for linked JS, sourcemapper
		// unpacks source maps for the JS corpus, uro normalises
		// everything merged so far (hygiene stage, last - the
		// hunters consume the cleaned list), and cewl spiders
		// the bases into a wordlist (external package: CeWL is
		// Linux-only, so it runs through the WSL layer).
		tools = append(tools, discoverToolStatus(out, strategyEng, strategyRunID, s.Target, "urlfinder", 8, func(strat *strategy.Strategy) discovery.ToolStatus {
			return discovery.RunURLFinder(s, bus, &inv, filepath.Join(out, "discovery"), s.CrawlBases(), stratFragments(strat))
		}))
		// Root-cause lane B: gau/waybackurls archive URLs merge
		// here (installed + DAG-wired before, but production
		// discover never ran them and auto discarded DAG output).
		// next2: wayback first (gau 115s in 0.148 ate JS window, wayback deferred)
		for _, archiveTool := range []string{"waybackurls", "gau"} {
			if !discoverBudget.Allow(archiveTool) {
				tools = append(tools, discovery.ToolStatus{Tool: archiveTool, Found: true, Ran: false,
					Status: "skipped", ExitCode: -1, Note: archiveTool + " skipped: " + discoverBudget.SkipReasonFor(archiveTool)})
				continue
			}
			archiveSt := discovery.RunArchiveTool(s, bus, &inv, filepath.Join(out, "discovery"), archiveTool)
			tools = append(tools, archiveSt)
			fmt.Println("tools:", archiveSt.Note)
		}
		tools = append(tools, discoverToolStatus(out, strategyEng, strategyRunID, s.Target, "page-fetch", 6, func(strat *strategy.Strategy) discovery.ToolStatus {
			return discovery.RunPageFetch(s, bus, &inv, filepath.Join(out, "discovery"), stratFragments(strat))
		}))
		tools = append(tools, discoverToolStatus(out, strategyEng, strategyRunID, s.Target, "sourcemapper", 7, func(strat *strategy.Strategy) discovery.ToolStatus {
			return discovery.RunSourceMapper(s, bus, &inv, filepath.Join(out, "discovery"), stratFragments(strat))
		}))
		uroSt := discoverToolStatus(out, strategyEng, strategyRunID, s.Target, "uro", 9, func(strat *strategy.Strategy) discovery.ToolStatus {
			return discovery.RunUro(s, bus, &inv, filepath.Join(out, "discovery"), stratFragments(strat))
		})
		uroSt.InventoryGeneration = inv.Generation
		tools = append(tools, uroSt)
		tools = append(tools, discoverToolStatus(out, strategyEng, strategyRunID, s.Target, "cewl", 0, func(strat *strategy.Strategy) discovery.ToolStatus {
			return external.RunCewl(s, s.CrawlBases(), filepath.Join(out, "discovery"), strat)
		}))
		emitPhase("js-extract", "done", fmt.Sprintf("%d endpoint(s) after JS extraction", len(inv.Endpoints)))
		emitPhase("fingerprint", "running", fmt.Sprintf("%d endpoint(s) before fingerprint batch", len(inv.Endpoints)))
		// Web-scanner fingerprint phase, Batch 4 (tools lane, 2026-11-27):
		// whatweb fingerprints each crawl base; tlsx probes the
		// in-scope HTTPS hosts; sslscan is the fast TLS pass (up
		// to 2 hosts) and testssl the deep audit (target root
		// only, 900s). All four write <tool>.json under
		// discovery/ and return a ToolStatus for coverage.
		// They run in --deep only, after the inventory is
		// assembled (RunDeepPages) and before RunOpenAPI.
		tools = append(tools, discoverToolStatus(out, strategyEng, strategyRunID, s.Target, "whatweb", 0, func(strat *strategy.Strategy) discovery.ToolStatus {
			return external.RunWhatWeb(s, external.WhatWebBases(inv, s, s.CrawlBases()), filepath.Join(out, "discovery"), strat)
		}))
		// Lane I1 (H2 coordinator wiring): webanalyze is the
		// Windows-native fingerprint alternate when whatweb is
		// WSL-missing; its tech signal feeds wpprobe/wpscan/
		// shortscan gating.
		tools = append(tools, discoverToolStatus(out, strategyEng, strategyRunID, s.Target, "webanalyze", 0, func(strat *strategy.Strategy) discovery.ToolStatus {
			return external.RunWebanalyzeLaneH2(s, s.CrawlBases(), filepath.Join(out, "discovery"), strat)
		}))
		tools = append(tools, discoverToolStatus(out, strategyEng, strategyRunID, s.Target, "tlsx", 0, func(strat *strategy.Strategy) discovery.ToolStatus {
			return external.RunTLSX(inv, s, s.CrawlBases(), filepath.Join(out, "discovery"), strat)
		}))
		tools = append(tools, discoverToolStatus(out, strategyEng, strategyRunID, s.Target, "sslscan", 0, func(strat *strategy.Strategy) discovery.ToolStatus {
			return external.RunSSLScan(inv, s, s.CrawlBases(), filepath.Join(out, "discovery"), strat)
		}))
		tools = append(tools, discoverToolStatus(out, strategyEng, strategyRunID, s.Target, "testssl", 0, func(strat *strategy.Strategy) discovery.ToolStatus {
			return external.RunTestSSL(inv, s, s.CrawlBases(), filepath.Join(out, "discovery"), strat)
		}))
		// batch11 P133: sslyze TLS context pass (cap 2 hosts,
		// explicit commands, hints only). Previously no runner
		// existed despite the feeds-hunt contract.
		tools = append(tools, discoverToolStatus(out, strategyEng, strategyRunID, s.Target, "sslyze", 0, func(strat *strategy.Strategy) discovery.ToolStatus {
			return external.RunSSLyze(inv, s, s.CrawlBases(), filepath.Join(out, "discovery"), strat)
		}))
		// TLS fallback, Batch 7 (tools lane, 2026-11-27):
		// openssl s_client checks the in-scope HTTPS hosts'
		// certificates — but ONLY when BOTH testssl and sslscan
		// (Batch 4, above) are unavailable. When either is
		// present the run skips with "covered by testssl" /
		// "covered by sslscan" and no binary is invoked. A cert
		// expiring within 30 days becomes a Low candidate in
		// cmdHunt (module tools_openssl); validate re-checks
		// the expiry with a fresh s_client run. Never a High.
		tools = append(tools, discoverToolStatus(out, strategyEng, strategyRunID, s.Target, "openssl", 0, func(strat *strategy.Strategy) discovery.ToolStatus {
			return external.RunOpenSSLFallback(inv, s, s.CrawlBases(), filepath.Join(out, "discovery"), strat)
		}))
		// Web fingerprinting, wire-all Phase 2 Batch 4 (2026-11-28):
		// cdncheck detects a CDN; lbd / wafme0w / favirecon /
		// shortscan fingerprint LB / WAF / favicon / 8.3
		// behaviour; cut-cdn reveals origin IPs (cdnstrip is
		// its fallback, only when cut-cdn found 0); cvemap /
		// exploitdb map the fingerprinted products
		// (whatweb.json, written above) to known CVEs /
		// exploit-db rows as correlation input only; urlcrazy
		// generates lookalike domains as context only. All
		// ten write <tool>.json under discovery/ and return a
		// ToolStatus for coverage. None emits a finding.
		// Origin IPs and lookalike domains are NEVER fed to
		// a prober (scope care — see fingerprint.go).
		tools = append(tools, discoverToolStatus(out, strategyEng, strategyRunID, s.Target, "cdncheck", 0, func(strat *strategy.Strategy) discovery.ToolStatus {
			return external.RunCDNCheck(inv, s, s.CrawlBases(), filepath.Join(out, "discovery"), strat)
		}))
		tools = append(tools, discoverToolStatus(out, strategyEng, strategyRunID, s.Target, "lbd", 0, func(strat *strategy.Strategy) discovery.ToolStatus {
			return external.RunLBD(s, s.CrawlBases(), filepath.Join(out, "discovery"), strat)
		}))
		tools = append(tools, discoverToolStatus(out, strategyEng, strategyRunID, s.Target, "wafme0w", 0, func(strat *strategy.Strategy) discovery.ToolStatus {
			return external.RunWAFMe0w(s, s.CrawlBases(), filepath.Join(out, "discovery"), strat)
		}))
		tools = append(tools, discoverToolStatus(out, strategyEng, strategyRunID, s.Target, "favirecon", 0, func(strat *strategy.Strategy) discovery.ToolStatus {
			return external.RunFaviRecon(s, s.CrawlBases(), filepath.Join(out, "discovery"), strat)
		}))
		tools = append(tools, discoverToolStatus(out, strategyEng, strategyRunID, s.Target, "shortscan", 0, func(strat *strategy.Strategy) discovery.ToolStatus {
			return external.RunShortScan(inv, s, s.CrawlBases(), filepath.Join(out, "discovery"), strat)
		}))
		tools = append(tools, discoverToolStatus(out, strategyEng, strategyRunID, s.Target, "cdnstrip", 0, func(strat *strategy.Strategy) discovery.ToolStatus {
			return external.RunCDNStrip(inv, s, s.CrawlBases(), filepath.Join(out, "discovery"), 0, strat)
		}))
		tools = append(tools, discoverToolStatus(out, strategyEng, strategyRunID, s.Target, "exploitdb", 0, func(strat *strategy.Strategy) discovery.ToolStatus {
			return external.RunExploitDB(filepath.Join(out, "discovery"), strat)
		}))
		tools = append(tools, discoverToolStatus(out, strategyEng, strategyRunID, s.Target, "urlcrazy", 0, func(strat *strategy.Strategy) discovery.ToolStatus {
			return external.RunURLCrazy(s, s.CrawlBases(), filepath.Join(out, "discovery"), strat)
		}))
		emitPhase("fingerprint", "done", fmt.Sprintf("%d endpoint(s) after fingerprint batch", len(inv.Endpoints)))
		emitPhase("schema", "running", fmt.Sprintf("%d endpoint(s) before schema discovery", len(inv.Endpoints)))
		// Schema-first OpenAPI + GraphQL (plan/88, lane B,
		// wiring gap 2): a published spec / introspected
		// schema is the most direct endpoint source -- its
		// operations (method, path/query/body params,
		// security) become injectable points. Anonymous by
		// default; --auth-role test-a --own-account runs it
		// as the operator's own session (fail-closed, no
		// anonymous fallback); GraphQL introspection only
		// with --approve graphql.
		schemaOpts, serr := discoverSchemaOptions(args, s)
		if serr != nil {
			return serr
		}
		fmt.Println(discoverSchemaBanner(schemaOpts))
		discovery.RunOpenAPI(c, s, bus, &inv, schemaOpts)
		emitPhase("schema", "done", fmt.Sprintf("%d endpoint(s) after schema discovery", len(inv.Endpoints)))
		emitPhase("content-discovery", "running", fmt.Sprintf("%d endpoint(s) before content discovery", len(inv.Endpoints)))
		// Content discovery, Batch 3 (tools lane, 2026-11-27): dirsearch
		// brute-forces paths under each crawl base with its bundled
		// default wordlist (db/dicc.txt, so -w is omitted on purpose).
		// Payload-gated like every probe-sending tool in this batch:
		// discover has no payload mode of its own, so the gate is the
		// same --payloads + --approve payloads pair cmdHunt uses.
		// Found paths are recorded in discovery/dirsearch.json; they
		// are NOT merged into the inventory yet — addURL is unexported
		// and no exported merge helper exists (see params.go).
		dirsearchPayloads := (hasFlag(args, "--payloads") || autoApproveOn(args)) && approveHas(args, "payloads")
		dirsearchStrat, dirsearchCtx := selectStrategy(strategyEng, strategyRunID, s.Target, "", "dirsearch", "discover", 0)
		dirsearchSum, dirsearchSkip := external.RunDirsearch(s, s.CrawlBases(), dirsearchPayloads, filepath.Join(out, "discovery"), dirsearchStrat)
		recordRunnerOutcome(out, strategyEng, dirsearchStrat, dirsearchCtx, dirsearchOutcome(dirsearchSum, dirsearchSkip), dirsearchSkip)
		if dirsearchSkip != "" {
			tools = append(tools, discovery.ToolStatus{Tool: "dirsearch", Found: dirsearchSum.Found, Ran: false, Note: dirsearchSkip})
		} else {
			tools = append(tools, discovery.ToolStatus{Tool: "dirsearch", Found: true, Ran: true, Note: dirsearchSum.Note})
		}
		// Wave9: dirsearch/tlsx outputs merge; ffuf runs in
		// discover-deep alongside dirsearch (was DAG-only).
		mergeGrave("dirsearch")
		mergeGrave("tlsx")
		mergeGrave("favirecon")
		mergeGrave("cdncheck")
		ffufSt := external.RunFFUFDiscover(s, &inv, s.CrawlBases(), dirsearchPayloads, filepath.Join(out, "discovery"))
		tools = append(tools, ffufSt)
		if ffufSt.Ran {
			fmt.Println("funnel:", ffufSt.Funnel.Line("ffuf"))
		} else {
			fmt.Println("tools skip (ffuf):", ffufSt.Note)
		}
		// phase374: feroxbuster recursion lane (was no runner).
		feroxSt := external.RunFeroxbusterDiscover(s, &inv, s.CrawlBases(), dirsearchPayloads, filepath.Join(out, "discovery"))
		tools = append(tools, feroxSt)
		if feroxSt.Ran {
			fmt.Println("funnel:", feroxSt.Funnel.Line("feroxbuster"))
		} else {
			fmt.Println("tools skip (feroxbuster):", feroxSt.Note)
		}
		// Lane I1 (H2 coordinator wiring): gobuster is the
		// payload-gated content-discovery fallback only when
		// ffuf+feroxbuster both did not run; otherwise it records
		// named superseded, never a second brute pass.
		tools = append(tools, discoverToolStatus(out, strategyEng, strategyRunID, s.Target, "gobuster", 0, func(strat *strategy.Strategy) discovery.ToolStatus {
			return external.RunGobusterLaneH2(s, &inv, s.CrawlBases(), dirsearchPayloads, ffufSt.Ran || feroxSt.Ran, filepath.Join(out, "discovery"), strat)
		}))
		emitPhase("content-discovery", "done", fmt.Sprintf("%d endpoint(s) after content discovery", len(inv.Endpoints)))
		// Final-test F2: same guard as RunEndpoints — a 0-endpoint
		// deep run must not overwrite a good inventory.json.
		if len(inv.Endpoints) > 0 {
			written, err := discovery.WriteInventoryGen(out, inv, "final")
			if err != nil {
				return err
			}
			inv = written
		}
	} else {
		// Lane B: no deep phase is silently absent -- each is
		// checkpointed skipped with its named reason.
		for _, p := range discoverPhases {
			if p.DeepOnly {
				emitPhase(p.Name, "skipped", "skipped: non-deep discover -- deep phase not run (use discover --deep)")
			}
		}
	}
	// Self-heal (plan/63 section 4.2, #11): an empty inventory must stop
	// the run loudly — hunting an empty surface proves nothing.
	if len(inv.Endpoints) == 0 {
		if out, ok := (&selfheal.Engine{}).HealText("inventory has 0 endpoints", selfheal.HealContext{InventoryEndpoints: 0}); ok {
			fmt.Printf("selfheal [%s]: %s\n", out.Mode, out.Detail)
			if out.UserStep != "" {
				fmt.Printf("selfheal: fix: %s\n", out.UserStep)
			}
		}
		return fmt.Errorf("discover: inventory has 0 endpoints — check the target is up and in scope, then re-run `shikari discover --deep` from the repo root")
	}
	// Gowitness screenshots (tools lane, Batch 6, 2026-11-27):
	// visual evidence for the report step — one screenshot
	// per distinct in-scope host, under <out>/screenshots/,
	// with discovery/gowitness.json as the record. Runs in
	// --deep only, after the inventory is assembled (the deep
	// re-write above is the last inventory change), and only
	// appends its status to `tools` so coverage.json carries
	// it. Screenshots are evidence, never findings.
	if deep {
		gwStrat, gwCtx := selectStrategy(strategyEng, strategyRunID, s.Target, "", "gowitness", "discover", 0)
		// next5: gowitness is evidence-only (screenshots,
		// never findings) and ran 124s non-gated past the
		// soft cap in 0.156 (discover 23m34 vs soft 12m).
		// Optional tail now: past cap it defers named to
		// the budget-tail runner, hunt start not delayed.
		gwSt := discovery.ToolStatus{Tool: "gowitness", Found: true, Ran: false, Status: "skipped", ExitCode: -1,
			Note: "gowitness skipped: " + discoverBudget.SkipReasonFor("gowitness")}
		if discoverBudget.Allow("gowitness") {
			gwSt = external.RunGowitness(s, inv, out, gwStrat)
		}
		recordStatusOutcome(out, strategyEng, gwStrat, gwCtx, gwSt)
		tools = append(tools, gwSt)
		if !gwSt.Ran {
			fmt.Println("tools skip (gowitness):", gwSt.Note)
		} else {
			fmt.Println("tools:", gwSt.Note)
		}
	}
	// Wave9 asset store + funnel: typed hosts/services/endpoints
	// with provenance, per-tool funnel, orphan rate. Dead-end
	// tools are printed as WARN, never green.
	for _, sr := range subResults {
		assetStore.AddHost(discovery.HostAsset{Name: sr.Name, Live: sr.Live, Status: sr.Status,
			URL: sr.URL, Title: sr.Title, Tech: sr.Tech, CNAME: sr.CNAME, IPs: sr.IPs, Sources: sr.Sources})
	}
	for _, pr := range portResults {
		assetStore.AddService(discovery.ServiceAsset{Host: pr.Host, Port: pr.Port, Service: pr.Service,
			Product: pr.Product, Version: pr.Version, CPE: pr.CPE, Sources: pr.Sources})
	}
	for _, ep := range inv.Endpoints {
		assetStore.AddEndpoint(ep)
	}
	for _, ts := range tools {
		if ts.Funnel.Parsed > 0 {
			assetStore.AddFunnel(ts.Tool, ts.Funnel)
		}
	}
	assetStore.RouteAll(s)
	assetStoreOK := true
	if err := assetStore.Write(filepath.Join(out, "discovery")); err != nil {
		assetStoreOK = false
		fmt.Println("discover: assets.json write failed:", err)
	} else {
		hc, sc, ec, pc := assetStore.DistinctCounts()
		fmt.Printf("assets: %d distinct host(s), %d service(s), %d endpoint(s), %d param(s); orphan rate %.0f%%\n",
			hc, sc, ec, pc, assetStore.OrphanRate()*100)
		for _, ts := range tools {
			if ts.Funnel.Parsed > 0 {
				label := ts.Feed
				if label == "" {
					label = discovery.ToolFeedLabel(ts.Tool)
				}
				fmt.Printf("funnel [%s] %s\n", label, ts.Funnel.Line(ts.Tool))
				if ts.Funnel.DeadEnd() {
					fmt.Printf("WARN dead-end: %s parsed %d record(s), routed 0 — output does not feed hunt\n", ts.Tool, ts.Funnel.Parsed)
				}
			}
		}
		if assetStore.OrphanRate() > 0.05 {
			fmt.Printf("WARN orphan rate %.0f%% > 5%% — some tool output is not routing\n", assetStore.OrphanRate()*100)
		}
	}
	// Lane C: final per-host ledger with inventory signals
	// (endpoints/api/auth/params per host) for hunt + report.
	hostQueue = discovery.BuildHostQueue(subResults, inv, s, 0, 0)
	for _, l := range discovery.RenderHostCoverage(hostQueue) {
		fmt.Println("hosts:", l)
	}
	if err := discovery.WriteHostQueue(out, hostQueue); err != nil {
		fmt.Println("discover: host-queue write failed:", err)
	}
	// Next-wave A: recon + crawl coverage accounting in the same
	// ledger hunt/validate/report use; missing tools stay in the
	// denominator, dead-end tools are degraded, never green.
	appendCoverageBestEffort("recon+crawl", out,
		discoverCoverageRecords(s.Target, tools, assetStoreOK, len(inv.Endpoints)))
	for _, g := range assetStore.AssetGaps() {
		fmt.Println("asset gap:", g)
	}
	// Lane B: inventory-final -- the last inventory write carries
	// stage=final and the next monotonic generation; the pure
	// transform unfurl is re-run on the FINAL inventory (seed run
	// stamped generation seedGeneration) so its output covers
	// crawl/JS/schema endpoints, not only the seed.
	emitPhase("inventory-final", "running", fmt.Sprintf("seed %d endpoint(s) generation %d -> final %d endpoint(s)", seedEndpoints, seedGeneration, len(inv.Endpoints)))
	if len(inv.Endpoints) > 0 {
		if written, werr := discovery.WriteInventoryGen(out, inv, "final"); werr == nil {
			inv = written
		} else {
			fmt.Println("discover: final inventory write failed:", core.Redact(werr.Error()))
		}
	}
	unfurlFinalSt := discoverToolStatus(out, strategyEng, strategyRunID, s.Target, "unfurl", 1, func(strat *strategy.Strategy) discovery.ToolStatus {
		return external.RunUnfurl(inv, s, filepath.Join(out, "discovery"), strat)
	})
	unfurlFinalSt.InventoryGeneration = inv.Generation
	tools = append(tools, unfurlFinalSt)
	emitPhase("inventory-final", "done", fmt.Sprintf("%d final endpoint(s), inventory generation %d stage %s (seed was %d endpoint(s) generation %d; delta %+d endpoint(s)); unfurl re-run on final inventory generation %d", len(inv.Endpoints), inv.Generation, inv.Stage, seedEndpoints, seedGeneration, len(inv.Endpoints)-seedEndpoints, unfurlFinalSt.InventoryGeneration))
	graph := discovery.BuildGraph(inv)
	if err := discovery.WriteJSON(out, "graph.json", graph); err != nil {
		return err
	}
	// Attack-path centrality (Wave 4): degree ranking + top-5
	// shortest paths from subdomains to id-param nodes.
	centrality := struct {
		Centrality []discovery.NodeScore `json:"centrality"`
		AttackPath [][]string            `json:"attack_paths"`
	}{
		Centrality: discovery.DegreeCentrality(graph),
		AttackPath: discovery.ShortestPaths(graph),
	}
	if err := discovery.WriteJSON(out, "graph-centrality.json", centrality); err != nil {
		return err
	}
	// H24 diff (Batch13): host+method+path+params key, static
	// excluded, target-mismatch / current-empty / config-missing
	// named skips, full new/vanished list persisted to
	// continuity.json as the next hunt's regression surface.
	{
		diff := pack.DiffContinuity(prevInv, inv)
		_ = discovery.WriteJSON(out, "continuity.json", diff)
		fmt.Println(pack.ContinuityLine(diff))
	}
	// H18 SBOM + H22 crypto inventory (Wave 5): fetch JS chunks.
	if deep {
		chunks := pack.FetchJSChunks(c, inv, opts.JSChunksMax())
		pack.WriteSBOM(out, chunks)
		pack.WriteCryptoInventory(out, chunks)
		corpus := pack.BuildJSCorpus(chunks, pack.JSChunkUniverse(inv), 0, 0)
		_ = pack.WriteJSCorpus(out, corpus)
		fmt.Println(corpus.Headline())
		fmt.Printf("H18/H22: sbom.json + crypto-inventory.json written (%d JS chunks)\n", len(chunks))
	}
	// Lane A skip truth: every tool that did not run gets a
	// taxonomy reason, a guaranteed discovery/<tool>.json
	// (richer runner summaries are never overwritten) and, for
	// missing tools, one deduped missing-tools.json entry.
	// Degraded/failed tools get their reason stamped too.
	for i := range tools {
		if !tools[i].Ran {
			tools[i] = discovery.EnsureSkipRecord(filepath.Join(out, "discovery"), tools[i])
		} else if tools[i].Reason == "" && (tools[i].Status == "degraded-empty" || tools[i].Status == "failed" || tools[i].Status == "timeout") {
			tools[i].Reason = core.OutcomeReason(toolStatusOutcome(tools[i]), tools[i].Note)
		}
	}
	cov := discovery.ComputeCoverage(inv, tools)
	if err := discovery.WriteJSON(out, "coverage.json", cov); err != nil {
		return err
	}
	// Shared store (core/store, plan/45): record after the final
	// inventory write (the --deep re-write above is the last one).
	// Best-effort — a store error never fails a discover that
	// already wrote its JSON.
	if st := openRunStore(out); st != nil {
		defer st.Close()
		storeWriteWarn("discover target", st.RecordTarget(inv.Target, currentStoreSource()))
		storeWriteWarn("discover endpoints", st.RecordEndpoints(inv.Target, inv.Endpoints, currentStoreSource()))
		recordStoreRun(st, store.Run{Kind: "discover", Target: inv.Target, Status: "done",
			Endpoints: len(inv.Endpoints), Source: currentStoreSource()})
	}
	nonStatic, total, static := inv.EndpointCounts()
	if path, derr := discoverBudget.WriteDeferred(out); derr != nil {
		fmt.Println("discover: deferred list write failed:", derr)
	} else if path != "" {
		fmt.Printf("discover budget: %d item(s) deferred to deep-discover lane (%s): %s\n",
			len(discoverBudget.Deferred()), path, strings.Join(discoverBudget.Deferred(), ", "))
	}
	// Lane B thin-surface guard: a deep discover landing on a
	// handful of endpoints (or collapsing vs the previous
	// inventory) is DEGRADED by name, never a quiet hunt on
	// the seed. 0.160 muse.ai hunted 4 endpoints/0 params
	// with no such line.
	if deep && (total < 10 || (len(prevInv.Endpoints) >= 50 && total*5 < len(prevInv.Endpoints))) {
		fmt.Printf("discover: DEGRADED-THIN-SURFACE final %d endpoint(s) (seed %d, previous inventory %d, deferred %d: %s) -- hunt surface is NOT proven complete; re-run discover --deep-discover or check target/WAF before trusting a clean hunt\n",
			total, seedEndpoints, len(prevInv.Endpoints), len(discoverBudget.Deferred()), strings.Join(discoverBudget.Deferred(), ", "))
		emitPhase("inventory-final", "degraded", fmt.Sprintf("DEGRADED-THIN-SURFACE final %d endpoint(s), seed %d, previous %d", total, seedEndpoints, len(prevInv.Endpoints)))
	}
	writeRunManifest(out, "discover", opts, s)
	core.RecordHunterRan("H24", "discover", "discover command ran inline in pipeline: continuity inventory/graph written")
	fmt.Printf("discover done: %d endpoints (%d inventory rows incl. %d static assets), graph.json (%d nodes, %d edges), coverage: %s [aggression=%s]\n",
		nonStatic, total, static, len(graph.Nodes), len(graph.Edges), cov.Summary(), opts.Label())
	return nil
}

func cmdMatrix(args []string) error {
	s, err := loadScope(args)
	if err != nil {
		return err
	}
	// Gap-fix (hunt --run): matrix reads/writes the run dir,
	// not the CWD — config (scope/sessions) stays CWD-relative.
	runDir := flagVal(args, "--run", ".")
	inv, err := discovery.LoadInventory(runDir)
	if err != nil {
		return fmt.Errorf("run `shikari discover` first: %w", err)
	}
	roles := strings.Split(flagVal(args, "--roles", "guest,usera,userb,admin"), ",")
	c := huntClient(s)
	// Sessions (Wave 3): when config/sessions.json exists, each role
	// is measured with its own session cookie. Without sessions,
	// non-guest roles stay -1 (not measured), as before.
	// Cookie fix (3 Dec 2026, G2): the structured form is kept
	// so each role is measured with only the cookies scoped to
	// that endpoint's URL (HeaderForURL); the lossy loader
	// (LoadSessions) is still the reader, but its structured
	// cookies now survive it (see core/sessions.go).
	sessions, _ := core.LoadSessions("config/sessions.json")
	byRole := map[string]core.Session{}
	for _, ss := range sessions {
		byRole[strings.ToLower(ss.Role)] = ss
	}
	// Role Matrix 3D cell (canonical, see plan/03-AUTH-PROTOCOL.md section 1):
	// can_call + can_call_others_object + leaked_fields + proof_id.
	// Ownership replay (Wave 2, H01) fills can_call_others_object.
	type cell struct {
		Status              int      `json:"status"`
		CanCall             bool     `json:"can_call"`
		CanCallOthersObject bool     `json:"can_call_others_object"`
		LeakedFields        []string `json:"leaked_fields"`
		ProofID             string   `json:"proof_id"`
		// Note explains an unmeasured cell (plan/29 section 3): a bare -1
		// said nothing about WHY the role was not measured.
		Note string `json:"note,omitempty"`
	}
	matrix := map[string]map[string]cell{}
	var unmeasured []string
	seenUnmeasured := map[string]bool{}
	for _, ep := range inv.Endpoints {
		row := map[string]cell{}
		for _, r := range roles {
			role := strings.TrimSpace(r)
			if role == "guest" {
				status := 0
				if res, err := c.Get(ep.URL); err == nil {
					status = res.Status
				}
				row[role] = cell{Status: status, CanCall: status == 200,
					CanCallOthersObject: false, LeakedFields: []string{}, ProofID: ""}
			} else if sess, ok := byRole[strings.ToLower(role)]; ok {
				status := 0
				if res, err := c.GetWithCookie(ep.URL, sess.HeaderForURL(ep.URL)); err == nil {
					status = res.Status
				}
				row[role] = cell{Status: status, CanCall: status == 200,
					CanCallOthersObject: false, LeakedFields: []string{}, ProofID: ""}
			} else {
				// -1 = not measured (no session for this role).
				if !seenUnmeasured[role] {
					seenUnmeasured[role] = true
					unmeasured = append(unmeasured, role)
				}
				row[role] = cell{Status: -1, CanCall: false,
					CanCallOthersObject: false, LeakedFields: []string{}, ProofID: "",
					Note: "not measured — no session in config/sessions.json for role " + role}
			}
		}
		matrix[ep.Method+" "+ep.Path] = row
	}
	if err := writeJSON(filepath.Join(runDir, "role_matrix.json"), matrix); err != nil {
		return err
	}
	fmt.Printf("matrix done: %d endpoints x %d roles -> role_matrix.json (guest measured; others status -1 = not measured)\n", len(matrix), len(roles))
	if len(unmeasured) > 0 {
		fmt.Printf("matrix note: roles not measured (%s) — no session in config/sessions.json; add 2 test sessions to measure them\n", strings.Join(unmeasured, ", "))
	}
	return nil
}

// brainRegistry is the embedded per-hunter brains registry (plan/67).
// It is advisory: if it fails to load, hunt prints one warning and
// continues exactly as before — a brain never changes a hunt outcome.
var brainRegistry, brainRegistryErr = hunters.LoadEmbedded()

// brainLine renders the one-line brain summary hunt prints before a
// module runs: step order (count), env needs and payload strategy.
// Group modules (pack-live, pack-inventory, ai-pack) list every
// hunter they run. "" when the registry is unavailable.
func brainLine(mod string) string {
	if brainRegistryErr != nil || brainRegistry == nil {
		return ""
	}
	brains := brainRegistry.ByModule(mod)
	if len(brains) == 0 {
		// Single bug-class / PSW slug, or the bugclasses/psw groups
		// (fanned out per slug inside their case).
		if b := brainRegistry.BySlug(mod); b != nil {
			brains = []*hunters.Brain{b}
		}
	}
	if len(brains) == 0 {
		return ""
	}
	if len(brains) == 1 {
		b := brains[0]
		gen := b.Payloads.Generator
		if gen == "" {
			gen = "none"
		}
		return fmt.Sprintf("brain: %s %s [%s, ceiling %s] — %d step(s); env: %s; payloads: %s",
			b.ID, b.Name, b.Mode, b.Ceiling, len(b.Steps),
			strings.Join(b.EnvKinds(), ", "), gen)
	}
	ids := make([]string, 0, len(brains))
	for _, b := range brains {
		ids = append(ids, b.ID)
	}
	return fmt.Sprintf("brain: %s runs %d hunters (%s)",
		mod, len(brains), strings.Join(ids, ", "))
}

// brainSkipLine renders a named skip from a brain: "brain skip H06:
// approval-missing — <recorded reason>". "" when the brain or the
// code is unknown.
func brainSkipLine(b *hunters.Brain, code string) string {
	if b == nil {
		return ""
	}
	if reason := b.SkipReason(code); reason != "" {
		return fmt.Sprintf("brain skip %s: %s — %s", b.ID, code, reason)
	}
	return ""
}

// Modules with no env dependency (a05, pack-live, pack-inventory,
// ai-pack) return ok=false and run exactly as before. "bugclasses"
// is fanned out per slug inside its case, not here.
func moduleEnvKey(mod string) (string, bool) {
	switch mod {
	case "a01":
		return "H01", true
	case "h02":
		return "H02", true
	case "h05":
		return "H05", true
	case "burp-otp":
		return "H03", true
	case "h06":
		return "H06", true
	case "h08":
		return "H08", true
	case "h16_clientside":
		return "H16", true
	}
	if bugclasses.BySlug(mod) != nil {
		return mod, true
	}
	return "", false
}

// envSkipOnFailure reports whether a provision failure for this env
// key means the hunter cannot run at all, so the hunt hook may skip
// it. True only when every requirement that can block is a config
// file or an external tool: h05 needs config/flows.json, BC07/BC14
// need sbom.json — and each of those hunters skips identically
// without it, so a hook skip changes no outcome, only the message.
// A session, payload-set, twin-route, OAST, approval, or
// identification-only requirement never makes a failure fatal: the
// hunter has a part that runs without it (a01 guest probe; BC02
// reset-token entropy check; BC30/BC39 session-free probes;
// BC28/BC31/BC37 built-in inert probes; H16 static taint), so the
// hook reports the gap and the module runs — its own gates decide.
// Unknown kinds and unknown keys default to "run anyway": the hook
// must never newly skip a module that used to run (plan/45 section 2).
// Note the twin-auto consequence: per-target dirs have no vendored
// payload tree (auto symlinks it only in payload mode), so
// payload-set provisions fail there — with a literal skip-everything
// hook the twin run would lose BC28/BC31/BC37/H16 and break 30/30.
func envSkipOnFailure(key string) bool {
	spec := env.ByKey(key)
	if spec == nil {
		return false
	}
	fatal := false
	for _, r := range spec.Requirements {
		switch r.Kind {
		case env.KindConfigFile, env.KindExternalTool:
			fatal = true
		case env.KindIdentificationOnly, env.KindApproval:
			// Never block readiness; ignore.
		default:
			// Session, payload set, twin route, OAST, unknown:
			// the hunter can still do part of its work.
			return false
		}
	}
	return fatal
}

// countInventoryRowsForTarget counts inventory rows whose URL host
// is target or a subdomain of target (P0, plan/82). Rows with an
// unparsable or empty URL never count — they cannot be proven to
// belong to the target.
// Gap-fix (section 4.1B): this is the SECONDARY check only. The suffix
// rule let a same-apex subdomain inventory (hpanel.hostinger.com)
// pass for hostinger.com, so cmdHunt now compares the inventory's
// top-level target field exactly FIRST and only calls this after
// that passed — the suffix rule alone never authorizes a hunt.
// inventoryTargetMatches compares an inventory target with the
// scope target by HOST only (wave4, Worker B defect): discover
// records host:port for lab/custom-port targets
// (127.0.0.1:18931) while scope holds the bare host, and hunt
// refused its own inventory while idor accepted it. Exact host
// still required - a subdomain inventory stays refused (P0).
func inventoryTargetMatches(invTarget, scopeTarget string) bool {
	host := func(raw string) string {
		raw = strings.TrimSpace(raw)
		if u, err := url.Parse(raw); err == nil && u.Host != "" {
			return strings.ToLower(u.Hostname())
		}
		if h, _, err := net.SplitHostPort(raw); err == nil {
			return strings.ToLower(h)
		}
		return strings.ToLower(strings.TrimSuffix(raw, "/"))
	}
	return host(invTarget) != "" && host(invTarget) == host(scopeTarget)
}

func countInventoryRowsForTarget(inv discovery.Inventory, target string) int {
	target = strings.ToLower(strings.TrimSpace(target))
	n := 0
	for _, ep := range inv.Endpoints {
		u, err := url.Parse(ep.URL)
		if err != nil || u.Host == "" {
			continue
		}
		host := strings.ToLower(u.Hostname())
		if host == target || strings.HasSuffix(host, "."+target) {
			n++
		}
	}
	return n
}

// classifyHuntTarget classifies the hunt target from the
// discovery artifacts in dir (Resilience Phase C C4b, DESIGN
// section 5.2 — the hunt-path mirror of the DAG's StepTargetType
// runner). It builds the SAME targettype.Input shape the DAG
// runner builds (Target, Fingerprint, Headers, JSChunks,
// Endpoints — targettype.LoadDir reads them from the same
// inventory.json / fingerprint.json / headers.json /
// js-inventory.json the DAG state was built from; no new Input
// type), runs the same BuildPlan, writes targettype-plan.json
// into the run dir (best-effort — a write failure logs and the
// hunt continues, auto.go's rule), and sets the engine's Plan
// field in place (no engine rebuild — seed/budget/history
// unchanged). It returns plan.Class for the payloads block
// (opts.WAFTargetType) and runExternalTools (eng.Plan.Class).
// Classification NEVER fails the hunt: with no usable input
// the classifier itself returns "unknown" (confidence "none").
// countInventoryParams totals the Params lists across all
// inventory rows (gap-fix section 4.1B: the startup log line reports
// rows + params, the headline the fix verification checks).
func countInventoryParams(inv discovery.Inventory) int {
	n := 0
	for _, ep := range inv.Endpoints {
		n += len(ep.Params)
	}
	return n
}

func classifyHuntTarget(dir, target string, eng *strategy.Engine) string {
	var plan *targettype.Plan
	in, err := targettype.LoadDir(dir)
	if err != nil {
		plan = targettype.BuildPlan(targettype.Input{Target: target})
		plan.Reason = "classification input unavailable (" + core.Redact(err.Error()) + ") — " + plan.Reason
	} else {
		// The hunt's effective target wins (the DAG runner
		// builds its Input from st.Target, not from the
		// file's Target field).
		in.Target = target
		plan = targettype.BuildPlan(*in)
	}
	if werr := targettype.WritePlan(dir, plan); werr != nil {
		fmt.Printf("targettype: plan write failed (continuing): %s\n", core.Redact(werr.Error()))
	} else {
		fmt.Printf("targettype: %s (%s) — %s\n", plan.Class, plan.Confidence, plan.Reason)
	}
	if eng != nil {
		eng.Plan = plan
	}
	return plan.Class
}

// browseJSEnrichment counts what the hunt's browse-JS enrichment did.
type browseJSEnrichment struct {
	Added       int
	Total       int
	JunkSkipped int
	BadLines    int
	Err         error
}

// MaxBrowseJSInventoryAdd bounds the enrichment: the loader
// already caps at 500 URLs; the inventory takes at most 200 of
// them (the hunters only ever fetch the first 20 chunks).
const MaxBrowseJSInventoryAdd = 200

// enrichInventoryWithBrowseJS appends JS bundle URLs captured by
// a prior `browse` into the same run dir as inventory endpoints,
// so the hunters that fetch JS chunks from the inventory (h16,
// xss-deep, bugclasses) finally see them (fix-all 2026-12-03,
// gap 1 — r6/r7 proved browse output was write-only: hunt never
// invoked browse and no hunter read js-endpoints.jsonl, so the
// inventory's 0 JS URLs meant 0 chunks in both runs).
//
// The enrichment is in-memory only: inventory.json is never
// rewritten (provenance — the file stays the discover output),
// and it is recomputed from the run dir's browse files on every
// hunt, so it is idempotent. Added rows are Kind "static" (the
// headline endpoint count excludes them) with Source "browse-js"
// (the marker FetchJSChunks/spec.JSChunks accept for no-suffix
// bundles). A run dir with no browse output adds nothing.
func enrichInventoryWithBrowseJS(inv discovery.Inventory, runDir string, s *core.Scope) (discovery.Inventory, browseJSEnrichment) {
	var enr browseJSEnrichment
	urls, stats, err := browser.LoadBrowseJSURLs(runDir, func(host string) bool {
		if s == nil {
			return false
		}
		return s.HostAllowed(host)
	})
	enr.Total = len(urls)
	enr.JunkSkipped = stats.JunkSkipped
	enr.BadLines = stats.BadLines
	if err != nil {
		enr.Err = err
		return inv, enr
	}
	seen := map[string]bool{}
	for _, ep := range inv.Endpoints {
		seen[ep.URL] = true
	}
	for _, raw := range urls {
		if enr.Added >= MaxBrowseJSInventoryAdd {
			break
		}
		if seen[raw] {
			continue
		}
		u, err := url.Parse(raw)
		if err != nil || u.Hostname() == "" {
			continue
		}
		seen[raw] = true
		enr.Added++
		inv.Endpoints = append(inv.Endpoints, discovery.Endpoint{
			Subdomain: u.Hostname(),
			Method:    "GET",
			Path:      u.Path,
			URL:       raw,
			Source:    "browse-js",
			FirstSeen: time.Now().UTC().Format(time.RFC3339),
			Kind:      "static",
		})
	}
	return inv, enr
}

// partialCandsMu guards candidates-partial.jsonl: the payloads
// step's abandoned goroutine may still append after the watchdog
// fired, while the hunt merges the file back on the main goroutine.
var partialCandsMu sync.Mutex

// appendPartialCandidates appends new candidates to
// <runDir>/candidates-partial.jsonl (one JSON object per line),
// skipping IDs already in the file. It is safe to call from the
// payloads-step goroutine after the watchdog fired: the file is
// the mutex-guarded sink the watchdog doc blesses, and the hunt
// merges it back afterwards (fix-all 2026-12-03, gap 2 — r6/r7
// lost every payloads-step candidate to the 30m watchdog cliff
// because localCands was only merged on success).
func appendPartialCandidates(runDir string, cands []core.Candidate) {
	if len(cands) == 0 {
		return
	}
	partialCandsMu.Lock()
	defer partialCandsMu.Unlock()
	path := filepath.Join(runDir, "candidates-partial.jsonl")
	seen := map[string]bool{}
	if data, err := os.ReadFile(path); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			var cd core.Candidate
			if json.Unmarshal([]byte(line), &cd) == nil && cd.ID != "" {
				seen[cd.ID] = true
			}
		}
	}
	f, err := os.OpenFile(path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return
	}
	defer f.Close()
	for _, cd := range cands {
		if cd.ID == "" || seen[cd.ID] {
			continue
		}
		seen[cd.ID] = true
		data, err := json.Marshal(cd)
		if err != nil {
			continue
		}
		_, _ = f.Write(append(data, '\n'))
	}
}

// mergePartialCandidates reads <runDir>/candidates-partial.jsonl
// and appends any candidate whose ID is not already in *cands.
// It returns how many were added. A missing file adds 0; a
// corrupt line is skipped, never fatal.
func mergePartialCandidates(runDir string, cands *[]core.Candidate) int {
	partialCandsMu.Lock()
	defer partialCandsMu.Unlock()
	data, err := os.ReadFile(filepath.Join(runDir, "candidates-partial.jsonl"))
	if err != nil {
		return 0
	}
	seen := map[string]bool{}
	for _, cd := range *cands {
		seen[cd.ID] = true
	}
	added := 0
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var cd core.Candidate
		if json.Unmarshal([]byte(line), &cd) != nil || cd.ID == "" || seen[cd.ID] {
			continue
		}
		seen[cd.ID] = true
		*cands = append(*cands, cd)
		added++
	}
	return added
}

// sqliDeepSink returns the per-candidate sink the sqli-deep call
// site hands to the runner via opts.OnDeepCandidate (defect (f),
// 2026-12-03): each candidate the runner finds is appended to
// <runDir>/candidates-partial.jsonl the moment it is found, so a
// 10m watchdog timeout on the runner no longer discards its own
// partial work — the hunt merges the file back afterwards (the
// gap-2 pattern, main.go:3941/4693). appendPartialCandidates
// dedups by ID, so the post-return append of the same candidates
// is harmless, and the sink is safe to call from the runner's
// goroutine after the watchdog fired (mutex-guarded, never
// blocks on the hunt).
func sqliDeepSink(runDir string) func(core.Candidate) {
	return func(cd core.Candidate) {
		appendPartialCandidates(runDir, []core.Candidate{cd})
	}
}

// huntOfflineOnly reports whether every selected module is
// static/offline (burp-otp HAR analysis only). Any live
// module in the list keeps the reachability fail-fast.
func huntOfflineOnly(mods []string) bool {
	if len(mods) == 0 {
		return false
	}
	for _, m := range mods {
		if strings.TrimSpace(m) != "burp-otp" {
			return false
		}
	}
	return true
}

func cmdHunt(args []string) error {
	// Default modules (plan/45 section 3): bare `shikari hunt --safe`
	// used to run only a01,a05 — it never ran bugclasses (plan/44
	// section 4.1). The default now includes the bugclasses group; an
	// explicit --modules still overrides it completely.
	mods := strings.Split(flagVal(args, "--modules", strings.Join(targets.DefaultModules, ",")), ",")
	mods = resolveAllRunModules(args, mods) // Lane C ALLRUN: --all-modules/--all-tools/--modules all
	applyAllToolsMode(args)
	for _, l := range scheduleAuditLines(mods, args) {
		fmt.Println(l)
	}
	safe := hasFlag(args, "--safe")
	if !safe {
		return fmt.Errorf("refusing to hunt without --safe in Phase 0")
	}
	// Hunt deadline (suitefix-D): opt-in overall bound. Armed
	// before any client/module work so every request, deep
	// runner and subprocess shares the one context; disarmed
	// on return so later phases in this process (auto/TUI)
	// are not poisoned by an expired hunt context.
	huntTimeout, err := parseHuntTimeout(args)
	if err != nil {
		return err
	}
	if huntTimeout > 0 {
		defer armHuntDeadline(huntTimeout)()
		fmt.Printf("hunt: deadline %s armed (--hunt-timeout/SHIKARI_HUNT_TIMEOUT_SEC) - on expiry steps skip by name, partial candidates merge, hunt ends rc0 for validate/report\n", huntTimeout)
	}
	// R7 (DESIGN section 9.5): --plan consumes a plan instead of the
	// fixed hunter order. The plan is loaded + validated
	// BEFORE any request is sent; a missing or invalid plan
	// refuses the hunt outright. Without --plan the fixed
	// order runs unchanged. The planner adds no new gate and
	// removes none — each engine's own gates still apply.
	planFile := flagVal(args, "--plan", "")
	var huntPlan *planner.Plan
	if planFile != "" {
		p, err := planner.LoadPlan(planFile)
		if err != nil {
			return fmt.Errorf("hunt: --plan: %w", err)
		}
		huntPlan = p
		mods = planner.PlanModuleOrder(mods, huntPlan)
		fmt.Printf("hunt: plan %s — %d hypotheses, engine order %s\n",
			planFile, len(huntPlan.Hypotheses), strings.Join(planner.EngineOrder(huntPlan), ","))
	}
	// Final-test F4: --destructive must be REFUSED, never silently
	// ignored. A human typing it expects destructive tests; the
	// tool runs safe-only, so accepting the flag and running a safe
	// hunt anyway lies about what ran. (auto already refuses it
	// the same way; resume inherits this via cmdHunt.)
	if hasFlag(args, "--destructive") {
		return fmt.Errorf("hunt refuses --destructive: destructive tests are always OFF")
	}
	s, err := loadScope(args)
	if err != nil {
		return err
	}
	if err := applyTargetOverride(s, args); err != nil {
		return err
	}
	// Cred-lane Batch 6: per-run aggression (depth only). The
	// scope file cannot enable it (LoadScope refuses
	// `aggressive: true`); only --aggressive on this command
	// line, or the TUI per-run toggle, sets it.
	opts := core.ParseRunOptions(args)
	if err := checkAutoApproveFlags(args); err != nil {
		return err
	}
	// Gap-fix (hunt --run): the run dir. Default "." keeps
	// every existing single-dir workflow and test working;
	// --run <dir> points hunt at a discover --out dir instead.
	// Config stays CWD-relative (scope, sessions, flows,
	// race-targets, skills) — only run artifacts move.
	runDir := flagVal(args, "--run", ".")
	// Wave2-T concurrent-run guard: two hunts in one run dir
	// interleave checkpoint appends and candidates.json rewrites
	// and corrupt both. The OS lock is released automatically if
	// this process dies, so Ctrl+C never leaves a stale guard.
	// SHIKARI_RUN_LOCK_WAIT (set by the TUI detach handover, whose
	// child starts while the parent scan still holds the lock)
	// bounds a wait for the previous holder to exit.
	lockWait := time.Duration(0)
	if v := os.Getenv("SHIKARI_RUN_LOCK_WAIT"); v != "" {
		if d, perr := time.ParseDuration(v); perr == nil && d > 0 && d <= 2*time.Minute {
			lockWait = d
		}
	}
	runLock, err := runlock.AcquireWait(runDir, lockWait)
	if err != nil {
		if errors.Is(err, runlock.ErrHeld) {
			return fmt.Errorf("hunt refuses: %w - wait for the other hunt to finish or use a different --run dir", err)
		}
		return fmt.Errorf("hunt refuses: %w", err)
	}
	defer runLock.Release()
	// Lane C (23 Dec 2026): the hunt itself owns the .running
	// marker and the finished stamp, on EVERY exit path
	// (finish, cancel, error, panic unwind). Before this only
	// the TUI wrapper removed the marker, and only when the
	// TUI exited - a finished hunt under an open finished
	// screen kept saying "running" for hours, and a detached
	// child hunt had no marker at all. Defer order (LIFO):
	// finished stamp, marker removal, lock release+removal.
	writeRunningMarker(runDir)
	defer removeRunningMarker(runDir)
	defer markRunManifestFinished(runDir)
	// NEXT122: per-hunt journal epoch boundary, capture/install
	// se pehle -- report sirf is cycle ka hisaab gin-ega.
	startJournalEpoch(runDir, "hunt", hasFlag(args, "--resume"))
	// Session-book capture: exchanges + tool runs recorded
	// redacted into the run dir for the book. Best-effort --
	// capture failure never fails the hunt.
	if !hasFlag(args, "--no-session-book") && os.Getenv("SHIKARI_SESSION_BOOK") != "0" {
		if cerr := core.StartCapture(runDir); cerr != nil {
			fmt.Println("session-book capture unavailable:", core.Redact(cerr.Error()))
		} else {
			core.SetCaptureIdentity("", s.Target)
			defer core.StopCapture()
		}
	}
	fmt.Println(opts.HeaderLine("hunt", s.Target))
	printAutoApproveBanner("hunt", s.Target, args)
	if opts.AutoApprove {
		setAutoApproveAuditDir(runDir)
	}
	// Cred-lane Batch 7: one confirmation gate for the run.
	// The gate is consulted at each Read/write operation site
	// below (arjun, race, the pack deep runners via opts, the
	// sqlmap/kxss confirms); Read operations run free, Banned
	// operations are refused. The allow table starts empty.
	g := newConfirmationGate(args, approveList(args), opts)
	defer g.Close() // audit log: release the file handle at run end (family4)
	opts.Gate = g
	// NEXT132: profile live-enrichment collector (maujooda
	// probe observation hi, extra request 0) + adaptive
	// ladder journal sink (ladder.jsonl hash-chained).
	profileObs := &profileObsCollector{}
	opts.OnProfileObservation = profileObs.add
	if ladderSink, lerr := core.OpenLadderFileSink(runDir); lerr != nil {
		fmt.Println("hunt: ladder journal sink unavailable (rungs not recorded):", core.Redact(lerr.Error()))
	} else {
		opts.OnLadder = ladderSink.Emit
		defer func() {
			ladderSink.Close()
			recs, verify, corrupt, rerr := core.ReadLadderJournal(runDir)
			if rerr == nil {
				for _, line := range core.LadderLines(recs) {
					fmt.Println("hunt:", line)
				}
				if !verify.OK {
					fmt.Printf("hunt: ladder.jsonl hash chain BROKEN at line %d: %s\n", verify.BrokenSeq, verify.Reason)
				}
				if corrupt > 0 {
					fmt.Printf("hunt: ladder.jsonl corrupt lines: %d\n", corrupt)
				}
			}
			if ladderSink.Refused > 0 {
				fmt.Printf("hunt: ladder journal refused %d invalid rung(s) (runner bug, not filed)\n", ladderSink.Refused)
			}
		}()
	}
	// NEXT124 cell ledger: wired deep runners emit one cell
	// per endpoint x param x class x method; the sink appends
	// hash-chained to cells.jsonl as cells close, so watchdog
	// kills keep closed-cell proof. Sink failure is named,
	// never silent, and never fails the hunt.
	if cellSink, cerr := core.OpenCellFileSink(runDir); cerr != nil {
		fmt.Println("hunt: cell ledger sink unavailable (cells not recorded):", core.Redact(cerr.Error()))
	} else {
		opts.OnCell = cellSink.Emit
		defer func() {
			cellSink.Close()
			if recs, verify, corrupt, rerr := core.ReadCellLedger(runDir); rerr == nil && len(recs) > 0 {
				for _, line := range core.CellLedgerLines(recs) {
					fmt.Println("hunt:", line)
				}
				if !verify.OK {
					fmt.Printf("hunt: cells.jsonl hash chain BROKEN at line %d: %s\n", verify.BrokenSeq, verify.Reason)
				}
				if corrupt > 0 {
					fmt.Printf("hunt: cells.jsonl corrupt lines: %d\n", corrupt)
				}
			} else {
				fmt.Println("hunt: cells: not-tested - no cell records this hunt (payload deep runners did not run or owned no points)")
			}
			if cellSink.Refused > 0 {
				fmt.Printf("hunt: cell ledger refused %d invalid cell(s) (runner bug, not filed)\n", cellSink.Refused)
			}
		}()
	}
	// Brain v2 Phase B: the strategy engine (nuclei pilot).
	// --strategy-off disables it (exact old behaviour); a
	// missing profiles file degrades to no engine (never fails
	// the hunt). The engine is threaded to runExternalTools.
	strategyEng, strategyRunID, err := buildStrategyEngine(args, runDir)
	if err != nil {
		return err
	}
	// Brain v2 Phase B fixround 3: the engine owns its History
	// store (opened by buildStrategyEngine above); release it at
	// hunt end. Without this the shikari.db handle stays open for
	// the process lifetime — on Windows the file cannot be
	// deleted while it is open, which failed TempDir cleanup in
	// every hunt test (the engine is built before the inventory
	// check, so even a hunt that refuses in 1.5s leaked it).
	// Close is nil-safe and idempotent; a nil engine means
	// --strategy-off / profiles missing. The auto path is NOT
	// changed: there the engine shares autoSt and must not close
	// it while the run uses it (autoSt.Close() at cmdAuto exit
	// releases it).
	if strategyEng != nil {
		defer strategyEng.Close()
	}
	// NEXT21: install consent runs BEFORE the inventory
	// precondition. A card/CLI Yes used to be swallowed
	// whole when inventory.json was missing: no download,
	// no consent record, no named skip - the user said Yes
	// and nothing happened. Consent now installs (progress
	// named), then the hunt precondition still refuses by
	// name and the tools are ready for the re-run. Scope +
	// --safe + auto-approve flag checks above already ran;
	// no target request happens here.
	if err := huntInstallConsent(args, runDir); err != nil {
		return err
	}
	printToolsRunPreflight(args) // post-consent truth, before any precondition refusal
	inv, err := discovery.LoadInventory(runDir)
	if err != nil {
		return fmt.Errorf("run `shikari discover` first: %w", err)
	}
	// Gap-fix (section 4.1B): always log which inventory was loaded —
	// the R6 hunt silently loaded a stale 24-Nov file because
	// the log never named it. Rows + params are the headline
	// the fix verification checks (475 rows / 32 params).
	fmt.Printf("hunt: inventory %s target=%s generated=%s rows=%d params=%d\n",
		filepath.Join(runDir, "inventory.json"), inv.Target, inv.Generated, len(inv.Endpoints), countInventoryParams(inv))
	// Fix-all 2026-12-03 gap 1 (layer-2 browse wiring): a prior
	// `browse` into this run dir captured JS bundles the
	// inventory never carried — enrich the in-memory inventory
	// from them so h16/xss-deep/bugclasses fetch real chunks.
	inv, browseEnr := enrichInventoryWithBrowseJS(inv, runDir, s)
	if browseEnr.Err != nil {
		fmt.Println("hunt: browse JS enrichment unavailable:", browseEnr.Err)
	} else if browseEnr.Total > 0 {
		fmt.Printf("hunt: browse JS enrichment: %d bundle URL(s) added (%d total distinct, %d junk skipped, %d bad lines)\n",
			browseEnr.Added, browseEnr.Total, browseEnr.JunkSkipped, browseEnr.BadLines)
	}
	// P0 (plan/82), tightened (gap-fix section 4.1B): the PRIMARY check
	// compares the inventory's top-level target field exactly
	// against the scope target. A same-apex subdomain from
	// another run (hpanel.hostinger.com vs hostinger.com) used
	// to pass the row-count check below and hunt the wrong
	// host's rows — refuse loudly BEFORE any request is sent
	// (no client, no live check, no probes).
	if !inventoryTargetMatches(inv.Target, s.Target) {
		return fmt.Errorf("hunt refuses: inventory target %q != scope target %q — no rows for target %q — run `shikari discover --target %s` first (stale inventory from another host?)", inv.Target, s.Target, s.Target, s.Target)
	}
	// Secondary: the row-count check still applies, but only
	// after the exact-target check passed — the suffix rule
	// below can no longer authorize a hunt on its own.
	if n := countInventoryRowsForTarget(inv, s.Target); n == 0 {
		return fmt.Errorf("hunt refuses: inventory has no rows for target %q (%d row(s) for other host(s)) — run `shikari discover --target %s` first", s.Target, len(inv.Endpoints), s.Target)
	}
	// Hunt-next4: external tail/multiflow ko inventory
	// origin wala asal base (scheme+port), fabricated
	// https://target nahi. --base-url pehle se set ho to
	// wohi jeet-ta hai (helper nil deta hai).
	if bases := huntBasesFromInventory(inv, s); len(bases) > 0 {
		s.Bases = bases
		fmt.Printf("hunt: bases inventory origin se: %s\n", strings.Join(bases, ", "))
	}
	// NEXT27 fail-fast: bounded reachability probe before any
	// hunter/tool spends requests on a target that does not
	// answer from this machine (142-exchange 0-answered class).
	// --allow-unreachable keeps offline/passive work, named.
	// Merge fix: an explicitly offline-only module selection
	// (burp-otp = static HAR analysis, sends nothing) never
	// needed a live target; refusing it broke HAR work on a
	// now-dead host. Named line, live hunters still refused.
	if huntOfflineOnly(mods) {
		fmt.Println("hunt: offline-only module(s) selected (burp-otp HAR analysis) — reachability probe not required, no live hunter runs")
	} else if reach := discovery.ProbeReachabilityPinned(huntClient(s), s.CrawlBases(), pinnedSchemeBases(s)); reach.Reachable {
		fmt.Println("hunt:", reach.Line())
	} else if hasFlag(args, "--allow-unreachable") {
		fmt.Println("hunt:", reach.Line(), "(--allow-unreachable: continuing, live hunters will find nothing)")
	} else {
		return fmt.Errorf("hunt refuses: %s", reach.Line())
	}
	// Lane C: hunt every live in-scope subdomain, not just the
	// apex. Load the discovery union, build the prioritised
	// per-host queue (scope fail-closed, OOS listed never
	// tested, apex-only scope warns loudly), fair-interleave
	// inventory rows per host so hunter/tool caps cover every
	// host before depth, and write the per-host ledger.
	subResults, subErr := discovery.LoadSubdomainResults(runDir)
	if subErr != nil {
		fmt.Println("hunt: subdomain results unavailable (inventory hosts only):", subErr)
	}
	hostQueue := discovery.BuildHostQueue(subResults, inv, s, 0, 0)
	for _, l := range discovery.RenderHostCoverage(hostQueue) {
		fmt.Println("hosts:", l)
	}
	inv.Endpoints = discovery.InterleaveEndpoints(inv, hostQueue)
	if err := discovery.WriteHostQueue(runDir, hostQueue); err != nil {
		fmt.Println("hunt: host-queue write failed:", err)
	}
	// NEXT126 endpoint profile offline charan (design 2
	// priority 1): inventory se per-endpoint andaza-record,
	// profiles.jsonl hash-chained, koi naya request nahi.
	// Live enrichment charan B named baki; profile finding
	// nahi, hypothesis/ladder ka khana hai.
	var huntProfiles []discovery.EndpointProfile
	{
		profiles, psum := discovery.BuildProfiles(inv)
		huntProfiles = profiles
		if len(profiles) > 0 {
			if n, err := discovery.WriteProfiles(runDir, profiles); err != nil {
				fmt.Println("hunt: profile journal write failed (profile hisaab not recorded):", core.Redact(err.Error()))
			} else {
				fmt.Printf("hunt: profiles: %d distinct endpoint profile(s) offline (%d auth-required + %d auth-unknown, %d state-changing hint, %d param(s), %d secret noted spray-0, %d static named-skip) -> profiles.jsonl (%d row); live enrichment hunt-end par maujooda probe observation se (NEXT132)\n",
					psum.Profiles, psum.AuthRequired, psum.AuthUnknown, psum.StateChanging, psum.Params, psum.SecretParams, psum.StaticSkipped, n)
			}
		} else {
			fmt.Printf("hunt: profiles: 0 (inventory me non-static endpoint nahi, %d static named-skip) -- named, chhupa nahi\n", psum.StaticSkipped)
		}
	}
	defer finishProfileEnrichment(runDir, huntProfiles, profileObs)
	var huntBudget *planner.BudgetPlan // NEXT133 design 4 lease plan
	var huntHyps []planner.Hypothesis  // NEXT146 reserve consumer demand
	var huntDeepTable []deepRunnerEntry
	var huntExecuted []runnerExecutedRecord
	huntPayloadsOK := false
	// NEXT124 hypothesis loop default: bina --plan ke bhi
	// inventory se payoff-ranked hypotheses banti hain,
	// hypotheses.jsonl me planned journal hoti hain, aur hunt
	// ke aakhir me cell ledger se falsified/still-open hisaab
	// band hota hai. --plan diya ho to wahi override hai.
	// NEXT133 design 4: rank ab runner budget lease +
	// chain/authz reserve tay karta hai (budget.jsonl);
	// execution order badalna named baki hai.
	{
		hypSource := "default-inventory"
		var hyps []planner.Hypothesis
		if huntPlan != nil {
			hypSource = "plan-file"
			hyps = append(hyps, huntPlan.Hypotheses...)
		} else {
			hyps = generateDefaultHypotheses(inv)
		}
		// NEXT143 Seam D: memory wire budget se PEHLE, dono
		// source (default-inventory + plan-file) par. Engine
		// memory named-off (TargetType uplabdh nahi), pattern
		// re-rank band ke andar; wajah journal me named.
		var memoryNote143 string
		hyps, memoryNote143 = applyHuntMemory143(runDir, hyps)
		fmt.Println("hunt:", memoryNote143)
		huntHyps = hyps
		// NEXT166 planner driver pul: default run me ranked
		// hypotheses governed-module order bhi drive karti
		// hain (slot-preserving); explicit --modules aur
		// --plan file ke kram sammanit, wajah named print +
		// budget journal. Order approval nahi -- har module
		// ka apna approve gate waisa hi lagu.
		{
			var orderNote string
			var orderChanged bool
			mods, orderNote, orderChanged = applyPlannerModuleOrder166(args, mods, hyps, huntPlan != nil)
			fmt.Println("hunt:", orderNote)
			appendBudgetJournalRow(runDir, map[string]any{
				"event": "planner-module-order", "changed": orderChanged,
				"modules": append([]string{}, mods...), "note": orderNote,
			})
		}
		huntBudget = computeBudgetPlan(runDir, hyps) // NEXT133 design 4
		if len(hyps) > 0 {
			fmt.Println("hunt:", hypothesisHeadline(hypSource, hyps))
			for i, h := range hyps {
				if i >= 5 {
					break
				}
				fmt.Printf("hunt: hypothesis #%d [payoff %d %s] %s param=%s -- %s\n", i+1, h.PayoffRank, h.Class, h.Endpoint, h.Param, h.Claim)
			}
			if err := appendHypothesisEventsNote(runDir, hypSource, hyps, "planned", memoryNote143); err != nil {
				fmt.Println("hunt: hypothesis journal write failed (planned hisaab not recorded):", core.Redact(err.Error()))
			}
			defer func() {
				recs, _, _, _ := core.ReadCellLedger(runDir)
				falsified, open := closeHypothesesFromCells(hyps, recs)
				var closed, still []planner.Hypothesis
				for _, h := range hyps {
					if h.Status == planner.StatusFalsified {
						closed = append(closed, h)
					} else if h.Status == planner.StatusOpen {
						still = append(still, h)
					}
				}
				_ = appendHypothesisEvents(runDir, hypSource, closed, "closed")
				_ = appendHypothesisEvents(runDir, hypSource, still, "still-open")
				// NEXT136 pattern hisaab: match/candidate/
				// falsified/still-open distinct gin-ti
				// patterns.jsonl me (prep C7 seekhne ka loop).
				if pm, pc, pf, po, perr := writePatternAccounting(runDir, hyps, recs); perr != nil {
					fmt.Println("hunt: pattern accounting journal write failed (hisaab not recorded):", core.Redact(perr.Error()))
				} else if pm > 0 {
					fmt.Printf("hunt: patterns matched %d, candidate %d, falsified %d, still-open %d (journal patterns.jsonl; match andaza hai daava nahi)\n", pm, pc, pf, po)
				}
				fmt.Printf("hunt: hypotheses closed: %d falsified by cell evidence, %d still-open (reason hypotheses.jsonl me; candidate != confirmed)\n", falsified, open)
			}()
		} else {
			fmt.Println("hunt: hypotheses: 0 planned (inventory me param/api/state-changing surface nahi) -- named, chhupa nahi")
		}
	}
	// Resilience Phase C C4b (section 5.2): classify the target from
	// the discovery artifacts (inventory + fingerprint +
	// headers + JS chunks) BEFORE the payloads block and
	// runExternalTools, so the WAF Sessions and the strategy
	// engine see the real plan.Class instead of "unknown".
	// Best-effort — classification never fails the hunt (an
	// empty inventory classifies "unknown").
	targetType := classifyHuntTarget(runDir, s.Target, strategyEng)
	// Cred-lane Batch 2: credential pre-flight (DESIGN section 3.4) —
	// before the first request (the live session check below
	// included). wpscan runs degraded (p,t) without a token;
	// nuclei runs offline without PDCP. --require-keys fails
	// fast here instead of degrading.
	if _, err := runCredentialPreflight("hunt", args, runDir); err != nil {
		return err
	}
	// NEXT5 install-consent already ran above (NEXT21 moved
	// it before the inventory precondition); credential
	// preflight above stays before the first target request.
	c := huntClient(s)
	// Resilience Phase A (A5): proxy pool from
	// config/proxies.yaml. A missing file (or an empty
	// list) means an empty pool - direct connection,
	// exactly as today. A malformed file fails the hunt
	// start loudly (loadProxyPool), never a half-run.
	pool, err := loadProxyPool()
	if err != nil {
		return err
	}
	c.Pool = pool
	// Resilience Phase C C1 (section 1.3): startup health check
	// (best-effort — a failed proxy cools down, the hunt
	// continues direct if all fail) + the rotation hook
	// that writes proxy-stats.json every 50 rotations.
	if err := checkProxyPoolHealth(pool, s); err != nil {
		return err
	}
	if pool != nil && pool.Len() > 0 {
		pool.OnRotate = func(total int) {
			if total%50 == 0 {
				_ = pool.WriteStatsFile(runDir)
			}
		}
	}
	var cands []core.Candidate
	// Sessions are user-supplied (config/sessions.json, 0600). Absent
	// file means replay is skipped — logged, never faked. Loaded
	// structured (loadStoredSessions) so a recorded past expiry is
	// honoured by the live check below.
	sessions, err := loadStoredSessions("config/sessions.json")
	if err != nil {
		return err
	}
	// Live check (plan/56): every stored cookie is validated with
	// the /api/user/me probe BEFORE any auth-gated run. Expired
	// sessions are excluded (their re-prompt is printed by the
	// checker); unknown ones are kept with their uncertainty
	// recorded. The deep replay below uses liveSessions only.
	liveSessions, liveResults, selReason := liveCheckSessions(c, probeBaseFromInv(inv, s), sessions, true)
	_ = liveResults
	// Lane D: name the authenticated coverage hole at target
	// choice, with the existing capture flow, before hunting
	// unauthenticated. Never invents a session.
	if prompt := authSessionPrompt(len(liveSessions)); prompt != "" {
		fmt.Println(prompt)
	}
	// Resumable scans (plan/31): --resume loads checkpoints.jsonl
	// and keeps the previous candidates.json; a fresh hunt truncates
	// the log so stale checkpoints never leak into a new scan.
	resume := hasFlag(args, "--resume")
	ckpt, err := checkpoint.Open(runDir)
	if err != nil {
		return err
	}
	if resume {
		if len(ckpt.Events()) == 0 {
			fmt.Println("resume: no checkpoints found — running a full hunt")
		} else {
			fmt.Printf("resume: %d checkpoint event(s), %d module(s) done — skipping those\n", len(ckpt.Events()), ckpt.DoneCount())
		}
		if data, err := os.ReadFile(filepath.Join(runDir, "candidates.json")); err == nil {
			var prior []core.Candidate
			if json.Unmarshal(data, &prior) == nil && len(prior) > 0 {
				cands = append(cands, prior...)
				fmt.Printf("resume: keeping %d candidate(s) from the previous run\n", len(prior))
			}
		}
	} else {
		// Plan/82 #4: a fresh hunt resets the log, but the
		// discover-phase done events still describe the inventory
		// this hunt runs on — keep them so the live screen's
		// phase history survives the reset. Validate/report
		// events are stale once a fresh hunt runs and are NOT
		// kept; running events are stale by definition.
		// Fixround-3 (section 4.1C follow-up): a hand-written or
		// legacy inventory carries no Generated stamp (seedHuntDir
		// and the FAIL-1 literal both omit it), so
		// discoverDoneEvents' fail-closed parse drops every event
		// -- including the fresh discover events this hunt's own
		// inventory describes
		// (TestHuntPreservesDiscoverCheckpoints). Anchor the
		// window at hunt time instead: events from the last 24h
		// survive, anything older (e.g. 24-Nov) is still dropped,
		// so the P0 stale-drop is preserved. discoverDoneEvents
		// itself is unchanged -- its fail-closed contract (an
		// unparseable Generated drops everything at the unit
		// level) stays pinned by
		// TestGapfixDiscoverDoneEventsDropStale.
		invForCkpt := inv
		if _, err := time.Parse(time.RFC3339, strings.TrimSpace(invForCkpt.Generated)); err != nil {
			fmt.Println("hunt: inventory has no usable generated timestamp -- checkpoint window anchored at hunt time")
			invForCkpt.Generated = time.Now().UTC().Format(time.RFC3339)
		}
		kept := discoverDoneEvents(ckpt.Events(), invForCkpt)
		// Lane B: history is append-only. The previous log is
		// archived verbatim before truncating, kept discover
		// events keep their ORIGINAL timestamps (AppendEvent,
		// never re-stamped), and a history marker names the
		// archive + kept count.
		archive, err := ckpt.ResetArchiving()
		if err != nil {
			return err
		}
		for _, ev := range kept {
			_ = ckpt.AppendEvent(ev)
		}
		archiveNote := archive
		if archiveNote == "" {
			archiveNote = "(no previous checkpoint history to archive)"
		}
		_ = ckpt.Append("hunt", "checkpoint-history", "done",
			fmt.Sprintf("previous checkpoint history archived to %s; kept %d discover done event(s) with original timestamps", archiveNote, len(kept)))
	}
	// Plan/83: the event log mirrors the checkpoint reset — a
	// fresh hunt keeps the discover-phase events and drops
	// hunt/validate/report ones; a resume appends.
	evLog, evErr := events.Open(runDir)
	if evErr != nil {
		fmt.Println("hunt: event log unavailable:", core.Redact(evErr.Error()))
	} else {
		if !resume {
			_ = evLog.Reset("discover", "live", "endpoints", "fingerprint")
		}
		events.SetCurrent(evLog)
		events.SetStep("hunt")
		if !resume {
			// Lane D single-source payload counter: fresh hunt,
			// fresh count (resume keeps counting its journal).
			events.ResetPayloadCounter()
		}
		defer func() { _ = evLog.Close(); events.SetCurrent(nil) }()
	}
	// Plan/82 #3: write the payload artifact BEFORE the module
	// loop, so the live screen knows the payload mode from hunt
	// start — a hunt with --payloads shows "mode on, none sent
	// yet" while the modules run, instead of "mode off" until
	// the first probe flies. Fresh hunt: always (re)write;
	// resume: only when the file is absent (a resumed run keeps
	// its previous counts).
	payloadArmed := (hasFlag(args, "--payloads") || autoApproveOn(args)) && approveHas(args, "payloads") // --auto-approve arms payloads too (banner says so)
	// phase374 integrate-b711: publish the explicit payload
	// approval + own account name to gated probe hunters
	// (PSW01/02/11/14, BC02/03/30/39). Default denied; hunters
	// send nothing payload-class without both flags.
	spec.SetPayloadsApproved(payloadArmed)
	if len(s.Accounts) > 0 {
		spec.SetKnownAccount(s.Accounts[0])
	} else {
		spec.SetKnownAccount("")
	}
	// Batch 6 (section 4.4): aggression NEVER implies approval — an
	// aggressive run without --approve payloads still runs
	// payload-free, and says so.
	if opts.Aggressive && !payloadArmed {
		fmt.Println("aggressive mode ON — depth only: payloads still OFF (needs --payloads --approve payloads); no payload is sent")
	}
	if !resume {
		writePayloadStats(runDir, payloadArmed, 0, 0, 0, 0)
	} else if _, err := os.Stat(filepath.Join(runDir, "payload-stats.json")); os.IsNotExist(err) {
		writePayloadStats(runDir, payloadArmed, 0, 0, 0, 0)
	}
	replayRan := false
	// env auto-provisioning (core/env, plan/45 section 2): one provisioner
	// for the whole hunt. The vendor root resolves next to the
	// binary first (auto per-target dirs have no third_party/),
	// then the working directory; when neither resolves, the
	// relative vendored path is used and payload-set provisions
	// report the gap instead of failing the hunt.
	// Plan/81: the probe calls below MUST use this same resolved
	// root — the raw relative constant loaded 0 vendor lines from
	// any non-repo scan dir.
	vendorRoot := resolvedVendorRoot()
	// Self-heal (plan/63 section 4.3, #10): a vendor root that points at
	// the parent third_party/ dir is repaired to the tree itself
	// before the provisioner is built — otherwise every payload-set
	// provision loads 0 lines and is recorded as ready.
	if selfheal.VendorRootIsParent(vendorRoot) {
		if out, ok := (&selfheal.Engine{}).HealText("vendor root is parent dir", selfheal.HealContext{VendorRoot: vendorRoot}); ok {
			fmt.Printf("selfheal [%s]: %s\n", out.Mode, out.Detail)
			if out.Action == selfheal.ActionAutoFixed && out.ResolvedPath != "" {
				vendorRoot = out.ResolvedPath
			}
		}
	}
	prov := env.NewProvisioner(runDir, vendorRoot, s, s.Target == "127.0.0.1", 0)
	// R7: a plan-driven hunt announces its hypotheses in
	// plan order into the event stream before the first
	// module runs — the event stream is the assertion the
	// plan order was consumed (and the TUI plan counter).
	if huntPlan != nil {
		for _, h := range huntPlan.Hypotheses {
			events.Emit(events.HypothesisPlanned(h.ID, h.Endpoint, h.Class, h.Engine))
		}
	}
	// Root-cause lane C: surface selections describe this run;
	// queued chain next hops from the previous chains.json
	// reprioritise the selected modules (never add modules,
	// never bypass an approve gate); families not selected are
	// named on stdout and in the coverage ledger instead of
	// silently not running.
	pack.ResetSurfaceSelections()
	// next20261222 OAST gate at hunt start: blind classes
	// named blocked when no valid collaborator, never
	// sprayed into a dead callback channel.
	oastValid := s.OASTURL != "" && oast.Valid(s.OASTURL, s.Target) == nil
	fmt.Println(pack.EvaluateOASTGate(s.OASTURL, oastValid).Line)
	mods = consumeChainNextHops(runDir, mods)
	{
		selected := map[string]bool{}
		for _, m := range mods {
			selected[strings.TrimSpace(m)] = true
		}
		// Lane B (B4): totals derive from the brains registry --
		// the old literal table overcounted by 3 (pack-inventory
		// 25 vs 23 brains, a05 1 vs 0: a05 is a non-hunter
		// module). Families sum to the 112 hunt-runnable hunters.
		families := huntFamilies()
		var notRun []string
		for _, fam := range families {
			if !selected[fam.name] {
				notRun = append(notRun, fam.name)
				core.RecordCoverage(core.CoverageRecord{Stage: core.StageHunt, Host: s.Target,
					Family: fam.name, Hunter: fam.name, Outcome: "skipped",
					Reason: "module-not-selected", HuntersTotal: fam.total})
				core.RecordToolSkip(fam.name, fam.name, core.ToolStatusSkipped,
					"module-not-selected")
			}
		}
		// Lane B (B5): non-hunt-module hunters (burp-otp/validate/
		// discover/report/truth) get an explicit skipped record
		// naming their owning command, H30 pattern -- H03/H12/
		// H24/H36/H41/H60 used to leave no record at all.
		for _, nh := range nonHuntHunterSkips() {
			core.RecordCoverage(core.CoverageRecord{Stage: core.StageHunt, Host: s.Target,
				Family: nh.module, Hunter: nh.id, Outcome: "skipped",
				Reason: nh.reason, HuntersTotal: 1})
			core.RecordToolSkip(nh.id, strings.ToLower(nh.id), core.ToolStatusSkipped, nh.reason)
		}
		fmt.Printf("hunt modules: %s\n", strings.Join(mods, ","))
		if len(notRun) > 0 {
			fmt.Printf("hunt not in this run (coverage: not-tested): %s\n", strings.Join(notRun, ","))
		}
	}
	// Per-tool flow routing Phase 2 (lane B): deterministic
	// selection + flow-decisions ledger + journal stamps,
	// only under SHIKARI_ROUTING=flows. Default OFF is a strict
	// no-op; selection never adds/removes/reorders modules and
	// never bypasses an approve gate. See flow_routing_hunt.go.
	maybeJournalFlowRouting(runDir, inv, args, len(liveSessions))
	// Multiflow (SHIKARI_MULTIFLOW off|observe|on, default
	// observe): payload-signal worklist hisaab; on executes
	// the nmap/naabu pilot variants. See multiflow_wire.go.
	maybeMultiflow(runDir, "hunt-start", s, inv, args, len(liveSessions), oastValid, liveSessions)
	// Lane C run-2: huntStartNoSkip existed but had NO caller,
	// so h05 config/flows.json was never generated and
	// coverage-holes.json never written. Generate defaults in
	// the hunt home ("." -- where h05/h08 read config/) from
	// the real inventory BEFORE the module loop / env
	// provisioning, and write the holes file into runDir.
	{
		var invPaths, stateChanging []string
		for _, ep := range inv.Endpoints {
			if ep.Path != "" {
				invPaths = append(invPaths, ep.Path)
			}
			switch strings.ToUpper(ep.Method) {
			case "POST", "PUT", "PATCH", "DELETE":
				if ep.URL != "" {
					stateChanging = append(stateChanging, ep.URL)
				}
			}
		}
		if banner := huntStartNoSkip(".", runDir, invPaths, stateChanging); banner != "" {
			fmt.Println(banner)
		}
	}
	for _, m := range mods {
		mod := strings.TrimSpace(m)
		// Batch 7 gate: a Deny+stop decision recorded in an
		// earlier module stops the hunt here — no further
		// module runs, no further prompt. Results so far are
		// kept (persistence below still runs).
		if g.Stopped() {
			fmt.Println("hunt stopped at confirmation gate — keeping results so far")
			break
		}
		if resume && ckpt.IsDone("hunt", mod) {
			fmt.Printf("resume: skipping %s (checkpointed)\n", mod)
			continue
		}
		// env auto-provisioning: provision the module's
		// environment before it runs. A failure is reported with
		// its reason; the module is skipped (checkpoint Skipped,
		// so --resume re-evaluates it) ONLY when the environment
		// is fatal to that module — envSkipOnFailure. Every other
		// module runs anyway and its own gates decide (a01 guest
		// probe, BC02 reset-token check, BC30/BC39 session-free
		// probes, built-in inert probes): skipping those would
		// newly silence hunters that used to run.
		if key, ok := moduleEnvKey(mod); ok {
			if _, err := prov.Provision(key); err != nil {
				fmt.Printf("hunt: %s environment not fully set up: %s\n", mod, err)
				if envSkipOnFailure(key) {
					fmt.Printf("hunt: %s skipped — environment missing: %s\n", mod, err)
					_ = ckpt.Skipped("hunt", mod, err.Error())
					// Hunters lane (2026-11-27): a skipped module must be
					// visible in the event stream, not only in checkpoints
					// and stdout - h05 never emitted any event, so the TUI
					// board showed it as "not run" instead of "skipped".
					events.Emit(events.HunterResult(mod, 0, false, 0, "environment missing: "+err.Error()))
					// Integration: same decision in the run journal,
					// so scorecard/registry name it blocked-why.
					core.RecordToolSkip(mod, mod, core.ToolStatusBlocked,
						"environment missing: "+err.Error())
					continue
				}
			}
		}
		// Brain consult (plan/67): before a module runs, print its
		// execution profile — step order, env needs, payload
		// strategy. Advisory only: a brain never changes what runs.
		// The registry failing to load is a warning, never a hunt
		// failure (the line is empty and the hunt proceeds).
		if line := brainLine(mod); line != "" {
			fmt.Println(line)
		} else if brainRegistryErr != nil && mod == mods[0] {
			fmt.Println("brain registry unavailable:", brainRegistryErr)
		}
		if huntDeadlineExceeded() {
			fmt.Printf("hunt: %s skipped - hunt deadline %s reached (partial candidates kept)\n", mod, huntDeadlineDur)
			_ = ckpt.Skipped("hunt", mod, "hunt-deadline reached")
			events.Emit(events.HunterResult(mod, 0, false, 0, "hunt-deadline reached"))
			continue
		}
		before := len(cands)
		ran := true
		skipReason := ""
		// Plan/82 #4: the module is running NOW — the live
		// screen shows it as running until the done event lands
		// below.
		_ = ckpt.Running("hunt", mod, "")
		// Plan/83: hunter fire is visible live.
		modStart := time.Now()
		events.Emit(events.HunterStart(mod))
		// Per-module capture label (remaining-D): every exchange
		// this module sends is attributed to it in the book;
		// bugclasses refines the label per slug below.
		core.SetCaptureLabel(mod)
		c.CaptureLabel = mod
		switch mod {
		case "a01":
			got, _ := a01.GuestProbe(c, inv)
			cands = append(cands, got...)
			// NEXT25: auth-only vertical BAC - low-privilege
			// own session reading an admin surface guest is
			// refused. Needs live sessions; none = no claim.
			if len(liveSessions) > 0 {
				adm := a01.AuthenticatedAdminProbe(c, inv, liveSessions)
				if len(adm) > 0 {
					fmt.Printf("a01: authenticated admin probe: %d candidate(s) (guest refused, low-privilege session 200)\n", len(adm))
				}
				cands = append(cands, adm...)
			}
			// Deep IDOR replay (plan/56): extract-first, then
			// test every candidate with every live cookie in
			// turn. liveSessions excludes expired cookies (the
			// live check above printed their re-prompt); with
			// fewer than 2 live the replay is skipped, never faked.
			if len(liveSessions) >= 2 {
				// Advanced IDOR lane: discovery + swap matrix +
				// two-signal always run; stateful arms (body-id
				// POST, write method-swap) need their own gates.
				replayed, deepRep := a01.DeepReplayWithOpts(c, inv, liveSessions, selReason, a01.DeepReplayOpts{
					ApproveBodyID: approveWithConsent(args, ".", "idor-body"),
					ApproveWrite:  approveWithConsent(args, ".", "idor-write"),
					// NEXT141: wahi collector/sink jo pack runner
					// istemal karte hain, dusra collector nahi.
					OnProfileObservation: opts.OnProfileObservation,
					OnCell:               opts.OnCell,
				})
				cands = append(cands, replayed...)
				replayRan = true
				updateMatrixWithReplay(replayed, runDir)
				if deepRep != nil {
					rep := newIDORReport(liveResults, selReason, deepRep)
					if err := writeJSON(filepath.Join(runDir, "idor-report.json"), rep); err != nil {
						fmt.Println("idor report warning:", core.Redact(err.Error()))
					} else {
						fmt.Printf("idor: extracted %d candidate endpoint(s), tested %d, leaked %d -> idor-report.json\n", deepRep.Extracted, deepRep.Tested, deepRep.Leaked)
					}
				}
			} else if len(sessions) == 0 {
				// Self-heal (plan/63 section 4.3, #7): the skip is
				// recorded uniformly through the healer — the
				// auth-gated replay stays skipped, never faked,
				// with the exact step to add sessions.
				if out, ok := (&selfheal.Engine{}).HealText("skipped — no session", selfheal.HealContext{}); ok {
					fmt.Printf("selfheal [%s]: %s\n", out.Mode, out.Detail)
					if out.UserStep != "" {
						fmt.Printf("selfheal: fix: %s\n", out.UserStep)
					}
				}
				fmt.Println("h01 replay skipped: config/sessions.json missing or <2 sessions (see config/sessions.json.example)")
				if brainRegistry != nil {
					fmt.Println(brainSkipLine(brainRegistry.ByID("H01"), "no-two-live-sessions"))
				}
				a01.EmitAuthzBlockedCells(a01.ExtractCandidates(inv),
					"skipped — no session: auth-gated, never faked", a01.DeepReplayOpts{OnCell: opts.OnCell})
				rep := a01.SkippedReport(a01.ExtractCandidates(inv), selReason, "skipped — no session: auth-gated, never faked")
				_ = writeJSON(filepath.Join(runDir, "idor-report.json"), newIDORReport(liveResults, selReason, rep))
				fmt.Printf("idor: extracted %d candidate endpoint(s), tested 0 — no session -> idor-report.json\n", rep.Extracted)
			} else {
				fmt.Printf("h01 replay skipped: degraded - only %d live session(s) after live-check, IDOR swap NOT tested (see expired role above) - re-capture: `shikari auth capture --role test-b --target %s --own-account`, verify `shikari auth test`, re-run hunt\n", len(liveSessions), s.Target)
				if brainRegistry != nil {
					fmt.Println(brainSkipLine(brainRegistry.ByID("H01"), "no-two-live-sessions"))
				}
				a01.EmitAuthzBlockedCells(a01.ExtractCandidates(inv),
					"skipped — no session: too few live sessions after live-check, never faked", a01.DeepReplayOpts{OnCell: opts.OnCell})
				rep := a01.SkippedReport(a01.ExtractCandidates(inv), selReason, "skipped — no session: too few live sessions after live-check, never faked")
				_ = writeJSON(filepath.Join(runDir, "idor-report.json"), newIDORReport(liveResults, selReason, rep))
				fmt.Printf("idor: extracted %d candidate endpoint(s), tested 0 — too few live sessions -> idor-report.json\n", rep.Extracted)
			}
		case "a05":
			cands = append(cands, a05.HeaderCheck(c, inv)...)
		case "h02":
			cands = append(cands, h02.HiddenEndpointProbe(c, inv)...)
		case "h06":
			// Hunters lane (2026-11-27): approval is value-specific -
			// any --approve (e.g. payloads) used to authorize GraphQL
			// introspection too. Only --approve graphql approves h06.
			approved := approveWithConsent(args, ".", "graphql") // phase374: comma lists honoured
			if !approved {
				fmt.Println("h06 introspection skipped: needs --approve graphql")
				if brainRegistry != nil {
					fmt.Println(brainSkipLine(brainRegistry.ByID("H06"), "approval-missing"))
				}
				skipReason = "needs --approve graphql"
				ran = false
				// NEXT141: har graphql endpoint not-tested cell, ran 0.
				h06.IntrospectWithCells(c, inv, false, opts.OnCell)
			} else {
				cands = append(cands, h06.IntrospectWithCells(c, inv, true, opts.OnCell)...)
			}
		case "h05":
			har := flagVal(args, "--har", "")
			if har == "" {
				// Lane C: config is generated at hunt start;
				// the trace is this run's own captured
				// exchanges (observed sequence), so h05 runs
				// without a hand-supplied HAR. Candidates
				// stay Low model-gap leads (generated model).
				if tracePath, n, terr := synthesizeHARFromExchanges(runDir); terr == nil && n > 0 {
					har = tracePath
					fmt.Printf("h05 flow: no --har given; using %d captured exchange(s) from this run as the trace (%s) against config/flows.json\n", n, tracePath)
				}
			}
			if har == "" {
				fmt.Println("h05 flow skipped: needs --har <trace.har> (config/flows.json generated) and no captured exchanges.jsonl trace in run dir")
				if brainRegistry != nil {
					fmt.Println(brainSkipLine(brainRegistry.ByID("H05"), "config-missing"))
				}
				skipReason = "needs --har <trace.har>; no captured exchanges trace available"
				ran = false
			} else if defs, err := h05.LoadFlows("config/flows.json"); err != nil {
				fmt.Println("h05 flow skipped: config/flows.json missing:", err)
				if brainRegistry != nil {
					fmt.Println(brainSkipLine(brainRegistry.ByID("H05"), "config-missing"))
				}
				skipReason = "config/flows.json missing or unparseable"
				ran = false
			} else {
				// NEXT163: detailed trace -> logic cells ledger
				// me, taaki planner logic hypothesis ko asal
				// cell saboot mile (producer named baki band).
				h05Cands, h05Obs := h05.CheckTraceDetailed(har, defs)
				cands = append(cands, h05Cands...)
				if n := emitLogicCells(h05Obs, opts.OnCell); n > 0 {
					fmt.Printf("h05 flow: %d distinct transition observation(s) -> %d business-logic cell(s) (not-tested, live step-skip replay baki named)\n", len(h05Obs), n)
				} else {
					fmt.Println("h05 flow: transition observation 0, business-logic cell 0 named gap (endpoint ghada nahi)")
				}
			}
		case "burp-otp":
			// Census-deep (2026-11-27): H03 OTPwn was dead code -
			// ExtractOTPFlow had no caller anywhere, so the hunter
			// never emitted in any command. It takes the same --har
			// input as h05 and models OTP states only (no guessing,
			// no live verification).
			har := flagVal(args, "--har", "")
			if har == "" {
				fmt.Println("h03 otp skipped: needs --har <trace.har>")
				if brainRegistry != nil {
					fmt.Println(brainSkipLine(brainRegistry.ByID("H03"), "config-missing"))
				}
				skipReason = "needs --har <trace.har>"
				ran = false
			} else if states, err := burp.ExtractOTPFlow(har); err != nil {
				fmt.Println("h03 otp skipped: HAR unreadable:", core.Redact(err.Error()))
				if brainRegistry != nil {
					fmt.Println(brainSkipLine(brainRegistry.ByID("H03"), "config-missing"))
				}
				skipReason = "HAR trace unreadable or unparseable"
				ran = false
			} else {
				cands = append(cands, burp.CheckOTPAnomalies(states)...)
			}
		case "h16_clientside":
			// Hunters lane (2026-11-27): the base comes from the
			// inventory (scheme+host+port), not "https://"+target -
			// on localhost/custom-port targets the old base made
			// H04/H09/H25/H26 hit a dead :443 and report done-0
			// without probing anything.
			base := probeBaseFromInv(inv, s)
			h16Cands, traces := pack.RunH16(c, inv, base)
			cands = append(cands, h16Cands...)
			if data, err := json.MarshalIndent(traces, "", "  "); err == nil {
				_ = os.WriteFile(filepath.Join(runDir, "h16-trace.json"), data, 0o644)
			}
			fmt.Printf("h16 taint: %d candidate(s), %d sink occurrence(s) traced -> h16-trace.json\n", len(h16Cands), len(traces))
		case "pack-live":
			base := probeBaseFromInv(inv, s)
			// H16 dedup (2026-12-03, defect (e)): the hunt runs
			// the H16 taint hunter twice when both h16_clientside
			// and pack-live are in --modules — once in the
			// h16_clientside case above, once inside RunLive —
			// and each run restarts its ID counter, so every
			// EV-H16-* ID is emitted twice (r8: 110 rows / 90
			// distinct IDs). Skip the H16 section inside RunLive
			// when the dedicated module is in this hunt; a
			// pack-live-only hunt still runs H16 itself. The
			// check is membership, not order, so it holds
			// whichever of the two modules runs first.
			skipH16 := false
			for _, m := range mods {
				if strings.TrimSpace(m) == "h16_clientside" {
					skipH16 = true
					break
				}
			}
			live, skips := pack.RunLiveOpts(c, inv, base, skipH16)
			cands = append(cands, live...)
			for _, sk := range skips {
				fmt.Println("pack-live skip:", sk)
			}
		case "pack-inventory":
			invCands, skips := pack.RunInventory(c, inv, s)
			cands = append(cands, invCands...)
			for _, sk := range skips {
				fmt.Println("pack-inventory skip:", sk)
			}
		case "ai-pack":
			aiCands, skips := ai_pack.Run(inv, s)
			cands = append(cands, aiCands...)
			for _, sk := range skips {
				fmt.Println("ai-pack skip:", sk)
			}
		case "share-link":
			// NEXT30 dedicated share-link scope-creep hunter:
			// own share links from inventory only, guest/test-a/
			// test-b matrix, two-signal + clean control. Write
			// probe only under --approve share-write (ran 0
			// without it, named in the report line).
			shareCands, shareRep := share_link.Run(c, inv, s, liveSessions,
				share_link.Options{ApproveWrite: approveWithConsent(args, ".", "share-write")})
			cands = append(cands, shareCands...)
			fmt.Printf("share-link: %d own link(s), %d angle(s) tested, %d candidate(s) (%d high two-signal+control, %d needs-review), %d angle(s) rejected-clean, write probes ran %d\n",
				shareRep.ShareLinks, shareRep.AnglesTested, shareRep.Candidates,
				shareRep.HighConfidence, shareRep.NeedsReview, shareRep.RejectedAngles, shareRep.WriteProbesRan)
			for _, row := range shareRep.Matrix {
				fmt.Println("share-link", row)
			}
			for _, sk := range shareRep.Skips {
				fmt.Println("share-link skip:", sk)
			}
		case "h08":
			// NEXT164: core/race state-delta evidence (is run
			// dir me pehle se races.jsonl ho) ledger me judti
			// hai — local file read hi hai, extra request 0,
			// approve gate burst par hai evidence padhne par
			// nahi. Variance cell iske baad bhi alag method
			// se banta hai; dono distinct gin-te hain.
			if n, recs, skipped, rerr := emitRaceStateDeltaCells(runDir, opts.OnCell); rerr != nil {
				fmt.Println("h08 race state-delta: races.jsonl unreadable:", core.Redact(rerr.Error()))
			} else if recs > 0 {
				fmt.Printf("h08 race state-delta: %d round record -> %d distinct state-delta cell(s) ledger me (endpoint-bina purane record skip %d named)\n", recs, n, skipped)
			}
			if !approveWithConsent(args, ".", "race") {
				fmt.Println("h08 race skipped: needs --approve race + config/race-targets.json")
				// NEXT141: known target par not-tested cell, ran 0;
				// target list hi na ho to named gap, endpoint ghada nahi.
				if data, rerr := os.ReadFile("config/race-targets.json"); rerr == nil {
					var urls []string
					if json.Unmarshal(data, &urls) == nil && len(urls) > 0 {
						emitRaceNotTested(urls, "needs --approve race", opts.OnCell)
					} else {
						fmt.Println("h08 race cell: target list khaali/unparseable, cell 0 named gap")
					}
				} else if cand, cerr := os.ReadFile("config/race-targets.candidates.json"); cerr == nil {
					var urls []string
					if json.Unmarshal(cand, &urls) == nil && len(urls) > 0 {
						emitRaceNotTested(urls, "needs --approve race", opts.OnCell)
					}
				} else {
					fmt.Println("h08 race cell: target list hi nahi, cell 0 named gap (endpoint ghada nahi)")
				}
				if brainRegistry != nil {
					fmt.Println(brainSkipLine(brainRegistry.ByID("H08"), "approval-missing"))
				}
				skipReason = "needs --approve race + config/race-targets.json"
				ran = false
			} else {
				// Lane Q: saved race consent hai to candidates
				// auto-promote (consent hi user confirmation hai;
				// candidates apne inventory ke state-changing
				// in-scope URL, scope-filter ke baad). Consent
				// bina kabhi auto nahi - upar named blocked sach.
				if _, err := os.Stat("config/race-targets.json"); err != nil {
					if cand, cerr := os.ReadFile("config/race-targets.candidates.json"); cerr == nil {
						var candURLs []string
						if json.Unmarshal(cand, &candURLs) == nil {
							var inScope []string
							for _, u := range candURLs {
								if scopeOKForURL(s, u) {
									inScope = append(inScope, u)
								}
							}
							if len(inScope) > 0 {
								if data, merr := json.Marshal(inScope); merr == nil && os.WriteFile("config/race-targets.json", data, 0o644) == nil {
									fmt.Printf("h08 race: auto-generated config/race-targets.json from %d in-scope candidate(s) under saved race consent\n", len(inScope))
								}
							}
						}
					}
				}
				data, err := os.ReadFile("config/race-targets.json")
				if err != nil {
					fmt.Println("h08 race skipped: config/race-targets.json missing")
					if brainRegistry != nil {
						fmt.Println(brainSkipLine(brainRegistry.ByID("H08"), "config-missing"))
					}
					skipReason = "config/race-targets.json missing"
					ran = false
					if cand, cerr := os.ReadFile("config/race-targets.candidates.json"); cerr == nil {
						var urls []string
						if json.Unmarshal(cand, &urls) == nil && len(urls) > 0 {
							emitRaceNotTested(urls, "config-missing: config/race-targets.json missing", opts.OnCell)
						}
					} else {
						fmt.Println("h08 race cell: target list hi nahi, cell 0 named gap (endpoint ghada nahi)")
					}
				} else {
					var urls []string
					if err := json.Unmarshal(data, &urls); err != nil {
						fmt.Println("h08 race skipped: config/race-targets.json unparseable")
						skipReason = "config/race-targets.json unparseable"
						ran = false
					} else {
						for _, u := range urls {
							// Batch 7 gate: a race probe sends
							// concurrent GETs that may each
							// change state (race:probe, Read/write).
							// Capability is --approve race
							// (already checked above); the gate
							// decides each target. Deny skips
							// the target; Deny+stop ends the
							// target loop (the module-loop check
							// above then stops the hunt).
							raceGate, _ := g.Check(gate.CapabilityCard("race", "race", "probe", "GET", u, "", "race", "", "sends concurrent requests that may each change state", scopeOKForURL(s, u)), true)
							if !raceGate.Allowed() {
								fmt.Println("h08 race skipped:", gate.DeniedReason, "-", u)
								emitRaceNotTested([]string{u}, gate.DeniedReason, opts.OnCell)
								if raceGate == gate.DecisionDenyStop {
									break
								}
								continue
							}
							res, err := h08.Send(u, 5)
							emitRaceCell(u, res, err, opts.OnCell)
							if err != nil {
								fmt.Println("h08 race error:", core.Redact(err.Error()))
								continue
							}
							differ := res.BodiesDiffer
							statusSet := map[int]bool{}
							for _, st := range res.Statuses {
								statusSet[st] = true
							}
							// Remaining-B H08: variance alone is an Info timing note,
							// never Medium; error statuses inconclusive, mint nothing.
							if !res.Inconclusive && (res.NormalisedDiffer || len(statusSet) > 1) {
								cands = append(cands, core.Candidate{
									ID: fmt.Sprintf("EV-H08-%03d", len(cands)+1), Module: "h08_race",
									Title: "Race timing variance observed (note, not a finding)", URL: u,
									Severity: "Info", Confidence: "Low",
									OWASP: "OWASP:2025 A01", CWE: "CWE-362",
									Proof: fmt.Sprintf("Last-byte sync x%d: send spread %s, statuses %v, normalised bodies differ %v (raw %v). Variance alone proves no double-spend; confirm via core/race state-delta on own account.", res.Count, res.SendSpread, res.Statuses, res.NormalisedDiffer, differ),
								})
							}
						}
					}
				}
			}
		case "bugclasses":
			// All 46 bug-class hunters (plan/38, BC01-BC46),
			// each provisioned first (core/env): a slug whose
			// environment is fatal (BC07/BC14 without sbom.json)
			// is skipped with its reason; every other slug runs
			// and its own gates decide (plan/45 section 2). Running the
			// slugs one by one is exactly what RunAll does.
			for _, h := range bugclasses.All {
				slug := h.Meta().Slug
				if _, err := prov.Provision(slug); err != nil {
					fmt.Printf("hunt: bugclasses/%s environment not fully set up: %s\n", slug, err)
					if envSkipOnFailure(slug) {
						fmt.Printf("bugclasses skip: %s — environment missing: %s\n", slug, err)
						if brainRegistry != nil {
							fmt.Println(brainSkipLine(brainRegistry.BySlug(slug), "config-missing"))
						}
						events.Emit(events.HunterResult(h.Meta().ID, 0, false, 0, "environment missing: "+err.Error()))
						core.RecordCoverage(core.CoverageRecord{Stage: core.StageHunt, Host: s.Target, Family: "bugclasses", Hunter: slug, Outcome: "blocked", Reason: "environment-missing", HuntersTotal: len(bugclasses.All)})
						continue
					}
				}
				slugStart := time.Now()
				events.Emit(events.HunterStart(h.Meta().ID))
				core.SetCaptureLabel(slug)
				c.CaptureLabel = slug
				got, sk := h.Run(c, inv, s)
				core.RecordCoverage(core.CoverageRecord{Stage: core.StageHunt, Host: s.Target, Family: "bugclasses", Hunter: slug, Outcome: "ran", HuntersTotal: len(bugclasses.All), CandidateCount: len(got)})
				cands = append(cands, got...)
				for _, sk := range sk {
					fmt.Println("bugclasses skip:", sk)
				}
				events.Emit(events.HunterResult(h.Meta().ID, len(got), true, time.Since(slugStart).Milliseconds(), strings.Join(sk, "; ")))
			}
		case "psw":
			// All 15 PortSwigger hunters (plan/58, PSW01-PSW15).
			// No env provisioning: PSW hunters have no env spec
			// (moduleEnvKey returns ok=false for them) and run
			// on their own gates, like the bugclasses slugs.
			got, sk := psw.RunAll(c, inv, s)
			cands = append(cands, got...)
			for _, sk := range sk {
				fmt.Println("psw skip:", sk)
			}
		default:
			// A single bug-class slug (e.g. --modules xxe-injection).
			if h := bugclasses.BySlug(mod); h != nil {
				got, sk := h.Run(c, inv, s)
				cands = append(cands, got...)
				for _, sk := range sk {
					fmt.Println("bugclasses skip:", sk)
				}
			} else if h := psw.BySlug(mod); h != nil {
				// A single PortSwigger slug (plan/58).
				got, sk := h.Run(c, inv, s)
				cands = append(cands, got...)
				for _, sk := range sk {
					fmt.Println("psw skip:", sk)
				}
			} else {
				return fmt.Errorf("module %q not available (available: a01, a05, h02, bugclasses, psw, or a bug-class / psw slug — see plan/38, plan/58)", strings.TrimSpace(m))
			}
		}
		// Integration: a gated module that did not run journals
		// the same skip decision (classified: approve/input gate
		// = blocked) so the registry names it instead of
		// no-record. Deduped in RecordToolRun.
		if !ran {
			reason := skipReason
			if reason == "" {
				reason = "skipped"
			}
			core.RecordToolSkip(mod, mod, core.ClassifyToolSkip(reason), reason)
		}
		// Coverage accounting (remaining-D): one record per module
		// outcome. bugclasses already recorded per slug above.
		// Next-wave A: psw is 15 hunters behind one RunAll call --
		// its denominator stays 15 so one aggregate "ran" can never
		// fold as fully tested.
		if mod == "psw" {
			outcome, reason := "ran", ""
			if !ran {
				outcome, reason = "skipped", skipReason
				if reason == "" {
					reason = "skipped"
				}
			}
			core.RecordCoverage(core.CoverageRecord{Stage: core.StageHunt, Host: s.Target, Family: "psw", Hunter: "psw-runall", Outcome: outcome, Reason: reason, HuntersTotal: 15, CandidateCount: len(cands) - before})
		} else if mod != "bugclasses" {
			outcome, reason := "ran", ""
			if !ran {
				outcome, reason = "skipped", skipReason
				if reason == "" {
					reason = "skipped"
				}
			}
			core.RecordCoverage(core.CoverageRecord{Stage: core.StageHunt, Host: s.Target, Family: mod, Hunter: mod, Outcome: outcome, Reason: reason, HuntersTotal: 1, CandidateCount: len(cands) - before})
		}
		core.SetCaptureLabel("")
		c.CaptureLabel = ""
		// Checkpoint the module: done means "ran, do not repeat";
		// skipped means "evaluated but not runnable", so a later
		// resume re-evaluates it (a flag added between runs counts).
		if ran {
			if err := ckpt.Done("hunt", mod, fmt.Sprintf("%d new candidate(s)", len(cands)-before)); err != nil {
				return err
			}
		} else if err := ckpt.Skipped("hunt", mod, "missing approval or input"); err != nil {
			return err
		}
		events.Emit(events.ModuleResult(mod, len(cands)-before, ran, time.Since(modStart).Milliseconds(), skipReason))
		// Plan/82 #3: candidates.json is the live screen's
		// "latest URL probed" source — write it after every
		// module, not only at hunt end, so the screen moves
		// during the run. Best effort; the final write below
		// still owns the error.
		if cands == nil {
			cands = []core.Candidate{}
		}
		_ = writeJSON(filepath.Join(runDir, "candidates.json"), cands)
	}
	// Lane H3: alternate flows for no-surface/blocked/starved
	// hunters (43 distinct in the 0.143 real test). Runs after
	// the primary modules, mints zero candidates, emits one
	// altflow_done per hunter (never hunter_done: distinct
	// counting must not inflate) with degraded:partial
	// alternate-only detail + the one user action that
	// unblocks the primary flow. NEXT17: the journal loader
	// folds altflow_done into the registry; before that the
	// events were dropped and alternate work was invisible.
	// Benign GET/HEAD shape checks only; exploitation gated.
	{
		modSet := map[string]bool{}
		for _, m := range mods {
			modSet[strings.TrimSpace(m)] = true
		}
		altRes := altflow.Run(c, inv, s, probeBaseFromInv(inv, s), modSet)
		if len(altRes) > 0 {
			ranAlt := 0
			for _, r := range altRes {
				if r.Ran {
					ranAlt++
				}
				events.Emit(events.AltflowResult(r.ID, r.Ran, r.Detail))
			}
			_ = writeJSON(filepath.Join(runDir, "altflow.json"), altRes)
			fmt.Printf("hunt: altflow %d hunter(s), %d alternate-ran (degraded:partial, 0 candidates), %d no-surface\n", len(altRes), ranAlt, len(altRes)-ranAlt)
		}
	}
	// Lane D: mid-hunt flow re-selection checkpoint (flag OFF = strict no-op).
	maybeReselectFlowRouting(runDir, "post-modules", inv, args, len(liveSessions), nil)
	maybeMultiflow(runDir, "post-modules", s, inv, args, len(liveSessions), oastValid, liveSessions)
	_ = replayRan
	// Payload mode (plan/24): OFF unless BOTH --payloads and
	// --approve payloads are given. Without both flags the hunt
	// behaves exactly as before — no payload is ever sent.
	// payloadArmed was computed before the module loop (plan/82
	// #3) and the stats file was already written there; the
	// per-phase writes below update it as probes fly.
	payloadMode := payloadArmed
	if hasFlag(args, "--payloads") && !payloadMode {
		fmt.Println("payload mode OFF: --payloads needs --approve payloads (no payloads sent)")
	}
	// On resume, a checkpointed payload pass is skipped like any
	// other module (plan/31).
	payloadDone := resume && ckpt.IsDone("hunt", "payloads")
	if payloadMode && payloadDone {
		fmt.Println("resume: skipping payloads (checkpointed)")
	}
	// gf routing hints, Batch 2 (tools lane, 2026-11-27): gf
	// pattern-matches the inventory URLs (pure parsing, no
	// requests) before the deep runners. The summary is hints
	// only — no candidate is created from a gf match alone.
	gfSum, gfSkip := external.RunGF(inv, s, runDir)
	if gfSkip != "" {
		fmt.Println("hunt skip (gf):", gfSkip)
	} else {
		// Wave9: gf matches ROUTE payload hunters (xss/sqli/
		// ssrf/redirect URLs first), not hints only.
		inv = discovery.GFRouteOrder(inv, gfSum.Patterns)
		fmt.Printf("hunt: gf %d input URL(s), %d total match(es) (xss=%d sqli=%d ssrf=%d redirect=%d) — routed first into payload queue\n",
			gfSum.InputURLs, gfSum.Total(), gfSum.Count("xss"), gfSum.Count("sqli"), gfSum.Count("ssrf"), gfSum.Count("redirect"))
	}
	if payloadMode && !payloadDone && huntDeadlineExceeded() {
		fmt.Printf("payload skip (hunt-deadline): payloads step not started - hunt deadline %s reached, partial candidates kept\n", huntDeadlineDur)
		_ = ckpt.Skipped("hunt", "payloads", "hunt-deadline reached")
	}
	if payloadMode && !payloadDone && !huntDeadlineExceeded() {
		_ = ckpt.Running("hunt", "payloads", "")
		// Resilience Phase A (watchdog, A2): the whole
		// payloads step runs under a deadline
		// (watchdog.PayloadsTimeout, 60m by default,
		// SHIKARI_PAYLOADS_TIMEOUT_MINUTES 10-180). On timeout the
		// checkpoint records `skipped: watchdog-timeout`,
		// stuck.json is written, and the hunt continues to
		// the next step. The step works on a deep-copied
		// inventory (arjun merges into the inventory it is
		// given) and a closure-local candidate slice, so a
		// timed-out step's late writes can never touch the
		// hunt's shared state - see the watchdog package doc.
		blockInv := cloneInventory(inv)
		localCands := []core.Candidate{}
		// Resilience Phase B (WAF bypass): the pilot runners
		// (sqli-deep, xss-deep) get a WAF session. The audit
		// dir is the run dir (runDir, the session dir the
		// checkpoint already uses — strategy.json lands
		// beside checkpoints.jsonl); the recorder is the
		// run's store (best-effort: a store failure means no
		// history rows, but the audit JSON still records
		// every bypass). The target type is the classified
		// plan.Class (Resilience Phase C C4b, section 5.2 — the
		// hunt-path classification step above threads the
		// real class; "unknown" only when classification
		// found nothing); the per-hunt cap is the default
		// (50). The nil guard matters: a nil *store.Store
		// assigned to the interface would be a non-nil
		// interface and panic on use.
		if wafStore := openRunStore(runDir); wafStore != nil {
			defer wafStore.Close()
			opts.WAFRecorder = wafStore
		}
		opts.WAFAuditDir = runDir
		// Resilience Phase C C4b (section 5.2): the payloads block
		// gets the classified target type (unset before C4 —
		// every WAF Session recorded "unknown"). The Session
		// carries it into Report + the variant-order history
		// lookup.
		opts.WAFTargetType = targetType
		// Resilience Phase C C3 (section 3.5): ONE shared bypass
		// budget for the whole hunt (max from WAFMaxPerHunt,
		// 0 -> 50). Both pilot Sessions draw from it via
		// opts.WAFBudget — the pre-C3 behaviour was 50+50 =
		// 100/hunt, double the approved bound. The budget
		// lives on RunOptions (not closed over) so C4's
		// login-bypass can draw from the same counter.
		opts.WAFBudget = waf.NewHuntBudget(opts.WAFMaxPerHunt)
		huntGatePending = g.Pending
		payloadOpts := watchdog.Options{Timeout: watchdog.PayloadsTimeout(), HardCap: watchdog.PayloadsTimeout() + watchdog.PayloadsTimeout()/2, GatePending: g.Pending} // lane C soft extension on measured progress
		payloadOpts.StallTimeout = 6 * time.Minute                                                                                                                       // next20261222 arjun subprocess heartbeat
		// Hunt deadline caps the payloads step too: without this
		// the step watchdog (60m) outlived a 90s hunt deadline
		// and only the deep-runner guards ended it.
		if rem, armed := huntRemaining(); armed && rem < payloadOpts.Timeout {
			payloadOpts.Timeout = rem
			payloadOpts.HardCap = rem
		}
		savedOptsCtx := opts.Ctx
		payloadsErr := watchdog.RunStep("hunt", "payloads", payloadOpts, ckpt, runDir, func(wstep *watchdog.Step) error {
			// Non-deep payload stages read opts.Ctx directly;
			// give them the merged watchdog+hunt context too
			// (deep runners re-merge via deepOpts).
			opts.Ctx = mergeContexts(wstep.Context(), huntContext())
			// Lane B run-2: name every sub-step with Beat so
			// heartbeat/stuck.json say WHERE the step is, and
			// build every gate card in this step through
			// gate.PayloadCard (Approve="payloads"): a plain
			// NewCard here prompted on the TUI dialog, blocked
			// the first sub-step, and the stall watchdog then
			// skipped the whole payloads step with 0 probes.
			wstep.Beat("arjun", 0)
			// Parameter discovery, Batch 3 (tools lane, 2026-11-27): arjun
			// mines hidden GET params on the inventory's endpoints and
			// merges new ones into the inventory BEFORE the deep runners
			// build their injectable points, so the new params get probed
			// in this same hunt. Payload-gated (arjun sends probes).
			// Batch 7 gate: arjun mines hidden params by sending
			// probes the target may log (arjun:param-mine,
			// Read/write). Capability is the payloads approval;
			// the gate decides the individual run. Deny skips
			// arjun; Deny+stop is honoured by the gate itself
			// (later consults stop without re-prompting).
			arjunGate, _ := g.Check(gate.PayloadCard("arjun", "param-mine", "GET", "https://"+s.Target, "", "magic:arjun", "", "sends probe requests that may be logged by the target", true), payloadMode)
			var arjunSum external.ArjunSummary
			arjunSkip := ""
			if !arjunGate.Allowed() {
				arjunSkip = gate.DeniedReason
			} else {
				arjunStrat, arjunCtx := selectStrategy(strategyEng, strategyRunID, s.Target, "", "arjun", "hunt", 0)
				// Lane B run-2 isolation: arjun is optional
				// param-mining in front of the payload probe.
				// It runs under its own sub-watchdog on a
				// cloned inventory, merged back only on
				// success, so a silent/hung arjun skips arjun
				// alone and payload probes still fly. (Before:
				// one stall in front of the probe skipped the
				// entire payloads step, 0 probes.)
				type arjunResult struct {
					sum  external.ArjunSummary
					skip string
					inv  discovery.Inventory
				}
				res := &arjunResult{inv: cloneInventory(blockInv)}
				arjunOpts := watchdog.Options{Timeout: external.ArjunWatchdogTimeout(), GatePending: g.Pending}
				arjunOpts.StallTimeout = external.ArjunWatchdogTimeout()
				arjunErr := watchdog.RunStep("hunt", "arjun", arjunOpts, ckpt, runDir, func(_ *watchdog.Step) error {
					res.sum, res.skip = external.RunArjun(&res.inv, s, payloadMode, runDir, arjunStrat)
					return nil
				})
				if arjunErr != nil {
					arjunSkip = fmt.Sprintf("arjun watchdog: %v - arjun skipped, payload probes continue", arjunErr)
				} else {
					blockInv = res.inv
					arjunSum, arjunSkip = res.sum, res.skip
				}
				recordRunnerOutcome(runDir, strategyEng, arjunStrat, arjunCtx, arjunOutcome(arjunSum, arjunSkip), arjunSkip)
			}
			if arjunSkip != "" {
				fmt.Println("payload skip (arjun):", arjunSkip)
			} else {
				fmt.Printf("payload mode ON (arjun): %d endpoint(s) scanned, %d new param(s) merged — see arjun.json\n", arjunSum.EndpointsScanned, arjunSum.NewParamsTotal)
			}
			// Fuzzable URLs, Batch 3: qsreplace rewrites the inventory's
			// param-bearing URLs with the [PAYLOAD] marker (append mode,
			// so original values survive) and writes
			// endpoints-fuzzable.txt for the hunter. The deep runners do
			// NOT consume that list yet — they build probe URLs in Go
			// (pack.probeURL); wiring it in needs a pack change (see
			// params.go). Payload-gated (the list exists to be probed).
			wstep.Beat("qsreplace", 0)
			qsSum, qsSkip := external.BuildFuzzableURLs(blockInv, s, payloadMode, runDir)
			if qsSkip != "" {
				fmt.Println("payload skip (qsreplace):", qsSkip)
			} else {
				// Wave9: consume endpoints-fuzzable.txt — fuzzable
				// URLs route first into the payload probe.
				if fdata, ferr := os.ReadFile(filepath.Join(runDir, "endpoints-fuzzable.txt")); ferr == nil {
					var fuzz []string
					for _, l := range strings.Split(string(fdata), "\n") {
						if l = strings.TrimSpace(l); l != "" {
							fuzz = append(fuzz, l)
						}
					}
					blockInv = discovery.FuzzableOrder(blockInv, fuzz)
				}
				fmt.Printf("payload mode ON (qsreplace): %d input URL(s) -> %d fuzzable URL(s) — routed first into payload probe\n", qsSum.InputURLs, qsSum.OutputURLs)
			}
			// NEXT146 table-driven rank order: sessionCookies
			// table se pehle ek jagah (sqli/xss dono closure
			// padhte hain, koi closure dusre ke var par nirbhar
			// nahi). 10 phase-1 closure verbatim (session loop +
			// confirm jodi + sink andar), hpp phase-2 pin wajah
			// ke saath payloads block ke bahar waisa hi.
			type sessionCookieRole struct{ cookie, role string }
			sessionCookies := []sessionCookieRole{}
			if storedSessions, _ := core.LoadSessions("config/sessions.json"); len(storedSessions) > 0 {
				for _, ss := range storedSessions {
					if h := ss.HeaderFor(s.Target); h != "" {
						sessionCookies = append(sessionCookies,
							sessionCookieRole{h, core.ProfileRoleFor(ss.Role)})
					}
				}
			}
			if len(sessionCookies) == 0 {
				sessionCookies = []sessionCookieRole{{"", ""}}
			}
			huntDeepTable = []deepRunnerEntry{
				{Name: "ssrf-deep", Phase: 1, FixedIndex: 0, Run: func(ctx context.Context, runInv discovery.Inventory, leaseOverride int) deepResult {
					// SSRF deep (plan/88): its own runner, own budget — GET
					// query + POST form + POST JSON sinks, 8 markers per sink.
					// Silent-exit P0 (24 Dec 2026): payload-stats.json is
					// rewritten after EVERY deep runner, not only after
					// xpath/post/ws. The 0.159 session died inside
					// xpath-deep and its payload-stats.json still read
					// probes_sent_total=0 after ~2600 deep probes -- a
					// death in any runner must leave honest counts.
					ssrfCands, ssrfStats, ssrfSkips := pack.RunSSRFDeepOpts(c, runInv, s, payloadMode, deepOpts(ctx, budgetLeaseOverrideOpts(opts, huntBudget, "ssrf-deep", leaseOverride)))
					fmt.Printf("payload mode ON (SSRF deep): %d sinks (%d POST), %d probes sent, %d candidate(s), oast %v\n",
						ssrfStats.Sinks, ssrfStats.POSTSinks, ssrfStats.Probes, len(ssrfCands), ssrfStats.OAST)
					for _, sk := range ssrfSkips {
						fmt.Println("payload skip (SSRF deep):", sk)
					}
					return deepResult{Candidates: ssrfCands, Probes: ssrfStats.Probes, Skips: ssrfSkips, Capped: ssrfStats.Capped}
				}},
				{Name: "open-redirect-deep", Phase: 1, FixedIndex: 1, Run: func(ctx context.Context, runInv discovery.Inventory, leaseOverride int) deepResult {
					// Open-redirect deep (plan/88): its own runner, own
					// budget — GET query + POST form + POST JSON points,
					// 12 payloads per point, chain-follow confirmation.
					h15Cands, h15Stats, h15Skips := pack.RunOpenRedirectDeepOpts(c, runInv, s, payloadMode, deepOpts(ctx, budgetLeaseOverrideOpts(opts, huntBudget, "open-redirect-deep", leaseOverride)))
					fmt.Printf("payload mode ON (open-redirect deep): %d points (%d POST), %d probes sent, %d candidate(s)\n",
						h15Stats.Points, h15Stats.POSTPoints, h15Stats.Probes, len(h15Cands))
					for _, sk := range h15Skips {
						fmt.Println("payload skip (open-redirect deep):", sk)
					}
					return deepResult{Candidates: h15Cands, Probes: h15Stats.Probes, Skips: h15Skips, Capped: h15Stats.Capped}
				}},
				{Name: "sqli-deep", Phase: 1, FixedIndex: 2, Run: func(ctx context.Context, runInv discovery.Inventory, leaseOverride int) deepResult {
					// SQLi deep (plan/88): its own runner, own budget —
					// error + boolean + time-based, GET + POST form +
					// POST JSON.
					// Cookie points (plan/89 v2, fixed 3 Dec 2026 G8):
					// the runner used to take only the FIRST stored
					// session's Cookie header. It now runs once per
					// stored session and merges, deduped by module+URL
					// — a second account's cookie points are different
					// coverage, not duplicates. Headers are
					// target-host-filtered (G2): another domain's
					// cookies never become SQLi points for this target.
					// No sessions -> one run with "" (the runner skips
					// cookie points). Headers stay in memory, never logged.
					var sqliCands []core.Candidate
					var sqliStats pack.SQLIDeepStats
					var sqliSkips []string
					seenSqli := map[string]bool{}
					// Defect (f), 2026-12-03: the runner's candidates
					// must reach candidates-partial.jsonl the moment
					// they are found — watchedDeep discards the whole
					// in-memory return on a 10m timeout (r8: 0/0/0),
					// so a copy of opts with the sink attached is what
					// the runner gets. The copy keeps the sink confined
					// to sqli-deep: no other runner sees it.
					sqliOpts := opts
					sqliOpts.OnDeepCandidate = sqliDeepSink(runDir)
					for _, sessionCookie := range sessionCookies {
						sc := sessionCookie.cookie
						runOpts := sqliOpts
						runOpts.ProfileRole = sessionCookie.role
						cands, stats, skips := pack.RunSQLIDeepOpts(c, runInv, s, payloadMode, sc, deepOpts(ctx, budgetLeaseOverrideOpts(runOpts, huntBudget, "sqli-deep", leaseOverride)))
						for _, cd := range cands {
							key := cd.Module + "|" + cd.URL
							if !seenSqli[key] {
								seenSqli[key] = true
								sqliCands = append(sqliCands, cd)
							}
						}
						sqliStats.Points += stats.Points
						sqliStats.Probes += stats.Probes
						sqliStats.POSTPoints += stats.POSTPoints
						sqliStats.HeaderPoints += stats.HeaderPoints
						sqliStats.CookiePoints += stats.CookiePoints
						sqliStats.ErrorHits += stats.ErrorHits
						sqliStats.BoolHits += stats.BoolHits
						sqliStats.UnionHits += stats.UnionHits
						sqliStats.TimeHits += stats.TimeHits
						sqliStats.ExtractHits += stats.ExtractHits
						sqliStats.BypassHits += stats.BypassHits
						sqliStats.WAFAttempts += stats.WAFAttempts
						sqliStats.WAFWorked += stats.WAFWorked
						sqliStats.WAFBlocked += stats.WAFBlocked
						sqliStats.WAFChallenges += stats.WAFChallenges
						if stats.Capped {
							sqliStats.Capped = true
						}
						if sqliStats.DBMS == "" {
							sqliStats.DBMS = stats.DBMS
						}
						sqliSkips = append(sqliSkips, skips...)
					}
					// SQLi confirm (tools lane, 2026-11-27): sqlmap re-tests
					// the deep runner's own inj_sqli candidates with an
					// independent engine and annotates their proofs. It
					// strengthens, never vetoes - validate still replays the
					// deep-runner scenario.
					// Batch 7 gate, consulted (Read): sqlmap detection is
					// Read-class, so the gate allows it without prompting
					// and without an audit entry — the taxonomy decided.
					// (sqlmap --dump/--os-shell are Read/write and are NOT
					// unlocked; Batch 8, user decision pending.)
					sqlmapGate, _ := g.Consult(gate.PayloadCard("sqlmap", "detect", "GET", "https://"+s.Target, "", "magic:sqli", "", "", scopeOKForURL(s, "https://"+s.Target)))
					sqlmapStrat, sqlmapCtx := selectStrategy(strategyEng, strategyRunID, s.Target, "", "sqlmap", "validate", 0)
					var sqlmapSkip string
					if sqlmapGate.Allowed() {
						sqliCands, sqlmapSkip = external.ConfirmSQLIWithSQLMapOpts(sqliCands, payloadMode, h1Header(s), opts, sqlmapStrat, approveHas(args, "sqlmap-deep"))
					} else {
						sqlmapSkip = gate.DeniedReason
					}
					sqlmapOutcome := store.StrategyEmpty
					if sqlmapSkip != "" {
						sqlmapOutcome = store.StrategySkipped
					} else if countSQLMapConfirmed(sqliCands) > 0 {
						sqlmapOutcome = store.StrategyConfirmed
					}
					recordRunnerOutcome(runDir, strategyEng, sqlmapStrat, sqlmapCtx, sqlmapOutcome, sqlmapSkip)
					if sqlmapSkip != "" {
						fmt.Println("payload skip (sqlmap confirm):", sqlmapSkip)
					}
					// Ghauri confirm (wire-all Phase 2 Batch 5, 2026-11-28):
					// second SQLi confirmer on the same inj_sqli candidates.
					// Detection only (--batch, no --dbs); strengthens, never
					// vetoes — a negative only annotates the candidate.
					ghauriStrat, ghauriCtx := selectStrategy(strategyEng, strategyRunID, s.Target, "", "ghauri", "validate", 0)
					ghauriStats, ghauriSkips := external.ConfirmSQLIWithGhauri(c, s, sqliCands, payloadMode, runDir, ghauriStrat)
					recordRunnerOutcome(runDir, strategyEng, ghauriStrat, ghauriCtx, confirmStatsOutcome(ghauriStats.Confirmed, ghauriStats.SkippedAll), joinSkipReasons(ghauriSkips))
					for _, sk := range ghauriSkips {
						fmt.Println("payload skip (ghauri confirm):", sk)
					}
					for _, d := range ghauriStats.Details {
						fmt.Println("payload (ghauri confirm):", d)
					}
					fmt.Printf("payload mode ON (sqli deep): %d points (%d POST, %d header, %d cookie), %d probes sent, %d candidate(s) [error %d, bool %d, union %d, time %d, extract %d, bypass %d] [waf %d attempts / %d worked / %d blocked]\n",
						sqliStats.Points, sqliStats.POSTPoints, sqliStats.HeaderPoints, sqliStats.CookiePoints, sqliStats.Probes, len(sqliCands), sqliStats.ErrorHits, sqliStats.BoolHits, sqliStats.UnionHits, sqliStats.TimeHits, sqliStats.ExtractHits, sqliStats.BypassHits, sqliStats.WAFAttempts, sqliStats.WAFWorked, sqliStats.WAFBlocked)
					for _, sk := range sqliSkips {
						fmt.Println("payload skip (sqli deep):", sk)
					}
					return deepResult{Candidates: sqliCands, Probes: sqliStats.Probes, Skips: sqliSkips, Capped: sqliStats.Capped}
				}},
				{Name: "xss-deep", Phase: 1, FixedIndex: 3, Run: func(ctx context.Context, runInv discovery.Inventory, leaseOverride int) deepResult {
					// XSS deep (plan/88): its own runner, own budget —
					// reflection + sink-context classification, GET +
					// POST form + POST JSON. Only an exploitable context
					// becomes a candidate.
					// Cookie fix (3 Dec 2026, G8 class): like the SQLi
					// runner above, this shared the old single
					// `sessionCookie` (first session only). It now runs
					// once per stored session (sessionCookies, built in
					// the SQLi block) and merges, deduped by module+URL.
					var xssCands []core.Candidate
					var xssStats pack.XSSDeepStats
					var xssSkips []string
					seenXSS := map[string]bool{}
					for _, sessionCookie := range sessionCookies {
						sc := sessionCookie.cookie
						runOpts := opts
						runOpts.ProfileRole = sessionCookie.role
						cands, stats, skips := pack.RunXSSDeepOpts(c, runInv, s, payloadMode, sc, deepOpts(ctx, budgetLeaseOverrideOpts(runOpts, huntBudget, "xss-deep", leaseOverride)))
						for _, cd := range cands {
							key := cd.Module + "|" + cd.URL
							if !seenXSS[key] {
								seenXSS[key] = true
								xssCands = append(xssCands, cd)
							}
						}
						xssStats.Points += stats.Points
						xssStats.Probes += stats.Probes
						xssStats.POSTPoints += stats.POSTPoints
						xssStats.HeaderPoints += stats.HeaderPoints
						xssStats.CookiePoints += stats.CookiePoints
						xssStats.Reflections += stats.Reflections
						xssStats.Exploitable += stats.Exploitable
						xssStats.NotExploit += stats.NotExploit
						xssStats.PayloadHits += stats.PayloadHits
						xssStats.BypassHits += stats.BypassHits
						xssStats.StoredHits += stats.StoredHits
						xssStats.BlindHits += stats.BlindHits
						xssStats.DOMHits += stats.DOMHits
						xssStats.WAFAttempts += stats.WAFAttempts
						xssStats.WAFWorked += stats.WAFWorked
						xssStats.WAFBlocked += stats.WAFBlocked
						xssStats.WAFChallenges += stats.WAFChallenges
						if stats.Capped {
							xssStats.Capped = true
						}
						xssSkips = append(xssSkips, skips...)
					}
					// XSS confirm, Batch 3 (tools lane, 2026-11-27): kxss re-tests
					// the deep runner's own h16_payload candidates with an
					// independent reflection check and annotates their proofs.
					// Same strengthen-never-veto contract as the sqlmap confirm
					// above — validate still replays the deep-runner scenario.
					// Batch 7 gate, consulted (Read): kxss reflection is
					// Read-class — allowed without prompting, no audit
					// entry, same as the sqlmap confirm above.
					kxssGate, _ := g.Consult(gate.PayloadCard("kxss", "reflect-check", "GET", "https://"+s.Target, "", "magic:xss", "", "", scopeOKForURL(s, "https://"+s.Target)))
					var kxssSkip string
					if kxssGate.Allowed() {
						xssCands, kxssSkip = external.ConfirmXSSWithKXSS(xssCands, payloadMode)
					} else {
						kxssSkip = gate.DeniedReason
					}
					if kxssSkip != "" {
						fmt.Println("payload skip (kxss confirm):", kxssSkip)
					}
					fmt.Printf("payload mode ON (xss deep): %d points (%d POST, %d header, %d cookie), %d probes sent, %d candidate(s) [%d reflections, %d exploitable, %d payload, %d bypass, %d stored, %d blind, %d dom] [waf %d attempts / %d worked / %d blocked]\n",
						xssStats.Points, xssStats.POSTPoints, xssStats.HeaderPoints, xssStats.CookiePoints, xssStats.Probes, len(xssCands), xssStats.Reflections, xssStats.Exploitable, xssStats.PayloadHits, xssStats.BypassHits, xssStats.StoredHits, xssStats.BlindHits, xssStats.DOMHits, xssStats.WAFAttempts, xssStats.WAFWorked, xssStats.WAFBlocked)
					for _, sk := range xssSkips {
						fmt.Println("payload skip (xss deep):", sk)
					}
					return deepResult{Candidates: xssCands, Probes: xssStats.Probes, Skips: xssSkips, Capped: xssStats.Capped}
				}},
				{Name: "crlf-deep", Phase: 1, FixedIndex: 4, Run: func(ctx context.Context, runInv discovery.Inventory, leaseOverride int) deepResult {
					// CRLF deep (plan/88): its own runner, own budget —
					// unique marker header + value control, several CRLF
					// encodings, GET + POST form + POST JSON.
					crlfCands, crlfStats, crlfSkips := pack.RunCRLFDeepOpts(c, runInv, s, payloadMode, deepOpts(ctx, budgetLeaseOverrideOpts(opts, huntBudget, "crlf-deep", leaseOverride)))
					fmt.Printf("payload mode ON (crlf deep): %d points (%d POST), %d probes sent, %d candidate(s) [%d header hits, %d value-controlled]\n",
						crlfStats.Points, crlfStats.POSTPoints, crlfStats.Probes, len(crlfCands), crlfStats.HeaderHits, crlfStats.ValueHits)
					for _, sk := range crlfSkips {
						fmt.Println("payload skip (crlf deep):", sk)
					}
					return deepResult{Candidates: crlfCands, Probes: crlfStats.Probes, Skips: crlfSkips, Capped: crlfStats.Capped}
				}},
				{Name: "ssti-deep", Phase: 1, FixedIndex: 5, Run: func(ctx context.Context, runInv discovery.Inventory, leaseOverride int) deepResult {
					// SSTI deep (plan/88): its own runner, own budget —
					// several engines + blind confirmation + error
					// detection, GET + POST form + POST JSON.
					sstiCands, sstiStats, sstiSkips := pack.RunSSTIDeepOpts(c, runInv, s, payloadMode, deepOpts(ctx, budgetLeaseOverrideOpts(opts, huntBudget, "ssti-deep", leaseOverride)))
					fmt.Printf("payload mode ON (ssti deep): %d points (%d POST), %d probes sent, %d candidate(s) [math %d, blind %d, error %d]\n",
						sstiStats.Points, sstiStats.POSTPoints, sstiStats.Probes, len(sstiCands), sstiStats.MathHits, sstiStats.BlindHits, sstiStats.ErrorHits)
					for _, sk := range sstiSkips {
						fmt.Println("payload skip (ssti deep):", sk)
					}
					return deepResult{Candidates: sstiCands, Probes: sstiStats.Probes, Skips: sstiSkips, Capped: sstiStats.Capped}
				}},
				{Name: "ldap-deep", Phase: 1, FixedIndex: 6, Run: func(ctx context.Context, runInv discovery.Inventory, leaseOverride int) deepResult {
					// LDAP deep (plan/88): its own runner, own budget —
					// error + boolean + blind, GET + POST form + POST JSON.
					ldapCands, ldapStats, ldapSkips := pack.RunLDAPDeepOpts(c, runInv, s, payloadMode, deepOpts(ctx, budgetLeaseOverrideOpts(opts, huntBudget, "ldap-deep", leaseOverride)))
					fmt.Printf("payload mode ON (ldap deep): %d points (%d POST), %d probes sent, %d candidate(s) [error %d, bool %d]\n",
						ldapStats.Points, ldapStats.POSTPoints, ldapStats.Probes, len(ldapCands), ldapStats.ErrorHits, ldapStats.BoolHits)
					for _, sk := range ldapSkips {
						fmt.Println("payload skip (ldap deep):", sk)
					}
					return deepResult{Candidates: ldapCands, Probes: ldapStats.Probes, Skips: ldapSkips, Capped: ldapStats.Capped}
				}},
				{Name: "nosql-deep", Phase: 1, FixedIndex: 7, Run: func(ctx context.Context, runInv discovery.Inventory, leaseOverride int) deepResult {
					// NoSQL deep (plan/88): its own runner, own budget —
					// error + boolean, GET + POST form + POST JSON.
					nosqlCands, nosqlStats, nosqlSkips := pack.RunNoSQLDeepOpts(c, runInv, s, payloadMode, deepOpts(ctx, budgetLeaseOverrideOpts(opts, huntBudget, "nosql-deep", leaseOverride)))
					// NoSQL confirm (wire-all Phase 2 Batch 5, 2026-11-28):
					// nosqli re-tests the same inj_nosql candidates.
					// Detection only; strengthens, never vetoes. POST points
					// carry no fields= token in their proof, so they skip
					// with that reason instead of being rebuilt wrong.
					nosqlStrat, nosqlCtx := selectStrategy(strategyEng, strategyRunID, s.Target, "", "nosqli", "validate", 0)
					nosqlConfirmStats, nosqlConfirmSkips := external.ConfirmNoSQLWithNosqli(c, s, nosqlCands, payloadMode, runDir, nosqlStrat)
					recordRunnerOutcome(runDir, strategyEng, nosqlStrat, nosqlCtx, confirmStatsOutcome(nosqlConfirmStats.Confirmed, nosqlConfirmStats.SkippedAll), joinSkipReasons(nosqlConfirmSkips))
					for _, sk := range nosqlConfirmSkips {
						fmt.Println("payload skip (nosqli confirm):", sk)
					}
					for _, d := range nosqlConfirmStats.Details {
						fmt.Println("payload (nosqli confirm):", d)
					}
					fmt.Printf("payload mode ON (nosql deep): %d points (%d POST), %d probes sent, %d candidate(s) [error %d, bool %d]\n",
						nosqlStats.Points, nosqlStats.POSTPoints, nosqlStats.Probes, len(nosqlCands), nosqlStats.ErrorHits, nosqlStats.BoolHits)
					for _, sk := range nosqlSkips {
						fmt.Println("payload skip (nosql deep):", sk)
					}
					return deepResult{Candidates: nosqlCands, Probes: nosqlStats.Probes, Skips: nosqlSkips, Capped: nosqlStats.Capped}
				}},
				{Name: "ssi-deep", Phase: 1, FixedIndex: 8, Run: func(ctx context.Context, runInv discovery.Inventory, leaseOverride int) deepResult {
					// SSI deep (plan/88): its own runner, own budget —
					// four echo vars, GET + POST form + POST JSON.
					ssiCands, ssiStats, ssiSkips := pack.RunSSIDeepOpts(c, runInv, s, payloadMode, deepOpts(ctx, budgetLeaseOverrideOpts(opts, huntBudget, "ssi-deep", leaseOverride)))
					fmt.Printf("payload mode ON (ssi deep): %d points (%d POST), %d probes sent, %d candidate(s) [echo %d]\n",
						ssiStats.Points, ssiStats.POSTPoints, ssiStats.Probes, len(ssiCands), ssiStats.EchoHits)
					for _, sk := range ssiSkips {
						fmt.Println("payload skip (ssi deep):", sk)
					}
					return deepResult{Candidates: ssiCands, Probes: ssiStats.Probes, Skips: ssiSkips, Capped: ssiStats.Capped}
				}},
				{Name: "xpath-deep", Phase: 1, FixedIndex: 9, Run: func(ctx context.Context, runInv discovery.Inventory, leaseOverride int) deepResult {
					// XPath deep (plan/88): its own runner, own budget —
					// error + boolean, GET + POST form + POST JSON.
					xpathCands, xpathStats, xpathSkips := pack.RunXPathDeepOpts(c, runInv, s, payloadMode, deepOpts(ctx, budgetLeaseOverrideOpts(opts, huntBudget, "xpath-deep", leaseOverride)))
					fmt.Printf("payload mode ON (xpath deep): %d points (%d POST), %d probes sent, %d candidate(s) [error %d, bool %d]\n",
						xpathStats.Points, xpathStats.POSTPoints, xpathStats.Probes, len(xpathCands), xpathStats.ErrorHits, xpathStats.BoolHits)
					for _, sk := range xpathSkips {
						fmt.Println("payload skip (xpath deep):", sk)
					}
					return deepResult{Candidates: xpathCands, Probes: xpathStats.Probes, Skips: xpathSkips, Capped: xpathStats.Capped}
				}},
				{Name: "hpp-deep", Phase: 2, FixedIndex: 10, PinReason: hppPinReason146},
			}
			orderedDeep := orderDeepRunners(huntDeepTable[:10], huntBudget)
			writeExecutionOrderJournal(runDir, append(append([]deepRunnerEntry{}, orderedDeep...), huntDeepTable[10]), huntBudget, opts.Aggressive)
			wstep.Beat("payload-probe", 0)
			pcands, pstats, pskips := pack.RunPayloadProbeOpts(c, blockInv, s, vendorRoot, payloadMode, opts)
			localCands = append(localCands, pcands...)
			appendPartialCandidates(runDir, pcands)
			fmt.Printf("payload mode ON: %d payloads loaded (%d magic), %d injectable points (%d POST forms recorded, not probed), %d probes sent, %d candidate(s)\n",
				pstats.PayloadsLoaded, pstats.MagicPayloadsLoaded, pstats.Points, pstats.POSTForms, pstats.ProbesSent, len(pcands))
			for _, sk := range pskips {
				fmt.Println("payload skip:", sk)
			}
			deepSent := 0
			noteDeep := func(probes int) {
				deepSent += probes
				writePayloadStatsDeep(runDir, true, pstats.ProbesSent, 0, 0, len(localCands), deepSent)
			}
			// NEXT146 ek loop: Beat + watchedDeep + partial-sink
			// + noteDeep + runner-executed journal har runner par.
			huntExecuted = runDeepTable(runDir, orderedDeep, blockInv, ckpt,
				func(name string) { wstep.Beat(name, 0) }, noteDeep,
				func(cands []core.Candidate) { localCands = append(localCands, cands...) })
			// Plan/82 #3: running total after the GET phase.
			writePayloadStatsDeep(runDir, true, pstats.ProbesSent, 0, 0, len(localCands), deepSent)
			// POST/WS probing (plan/25): the same gate, the same
			// safe payloads. POST probes JSON fields of in-scope API
			// routes (state-changing/auth routes are never probed);
			// WS probes the token param of a WS handshake, detection
			// only (one close frame after a 101, nothing more).
			wstep.Beat("post-probe", 0)
			postCands, postStats, postSkips := pack.RunPostProbeOpts(c, blockInv, s, vendorRoot, payloadMode, opts)
			localCands = append(localCands, postCands...)
			appendPartialCandidates(runDir, postCands)
			fmt.Printf("payload mode ON (POST): %d payloads loaded (%d magic), %d JSON-field points (%d routes skipped), %d probes sent, %d candidate(s)\n",
				postStats.PayloadsLoaded, postStats.MagicPayloadsLoaded, postStats.Points, postStats.PointsSkipped, postStats.ProbesSent, len(postCands))
			for _, sk := range postSkips {
				fmt.Println("payload skip (POST):", sk)
			}
			// Plan/82 #3: running total after the POST phase.
			writePayloadStatsDeep(runDir, true, pstats.ProbesSent, postStats.ProbesSent, 0, len(localCands), deepSent)
			wstep.Beat("ws-probe", 0)
			wsCands, wsStats, wsSkips := pack.RunWSProbeOpts(c, blockInv, s, vendorRoot, payloadMode, opts)
			localCands = append(localCands, wsCands...)
			appendPartialCandidates(runDir, wsCands)
			fmt.Printf("payload mode ON (WS): %d payloads loaded (%d magic), %d WS points (%d skipped), %d handshakes sent, %d candidate(s)\n",
				wsStats.PayloadsLoaded, wsStats.MagicPayloadsLoaded, wsStats.Points, wsStats.PointsSkipped, wsStats.ProbesSent, len(wsCands))
			for _, sk := range wsSkips {
				fmt.Println("payload skip (WS):", sk)
			}
			// Plan/82 #3: the final per-mode counts (the GET/POST
			// phases already wrote their own running totals above).
			writePayloadStatsDeep(runDir, true, pstats.ProbesSent, postStats.ProbesSent, wsStats.ProbesSent,
				len(localCands), deepSent)
			// A late finish after the watchdog fired must not
			// contradict the skip: no Done, no done event.
			if !wstep.TimedOut() {
				_ = ckpt.Done("hunt", "payloads", fmt.Sprintf("%d payload candidate(s)", len(localCands)))
				events.Emit(events.Phase("hunt", "payloads", "done", fmt.Sprintf("%d payload candidate(s)", len(pcands)+len(postCands)+len(wsCands))))
			}

			return nil
		})
		opts.Ctx = savedOptsCtx
		if payloadsErr != nil {
			if huntDeadlineExceeded() {
				fmt.Printf("payload skip (hunt-deadline): payloads step ended at hunt deadline %s - partial candidates kept via sink, continuing to validate/report\n", huntDeadlineDur)
			} else if errors.Is(payloadsErr, watchdog.ErrStall) {
				fmt.Printf("payload skip (watchdog): payloads step stalled (no progress, stall watchdog) - continuing to the next step (see stuck.json)\n")
			} else if errors.Is(payloadsErr, watchdog.ErrTimeout) {
				fmt.Printf("payload skip (watchdog): payloads step timed out after %s — continuing to the next step (see stuck.json)\n", watchdog.PayloadsTimeout())
			} else {
				fmt.Println("payload skip (watchdog):", payloadsErr)
			}
		} else {
			huntPayloadsOK = true
			inv = blockInv
			cands = append(cands, localCands...)
		}
		// Fix-all 2026-12-03 gap 2: the payloads step's deep
		// candidates were persisted per runner above, so a
		// watchdog timeout no longer discards them — merge the
		// partial file back (dedup by ID; on success this adds
		// 0, the merge is a no-op).
		if n := mergePartialCandidates(runDir, &cands); n > 0 {
			fmt.Printf("payloads: recovered %d candidate(s) from candidates-partial.jsonl\n", n)
		}
	} else if !payloadMode {
		fmt.Println("payload mode OFF: no payloads sent")
	}

	// HPP deep (plan/88): its own runner, own budget —
	// GET + POST form + POST JSON, masked detection, join
	// classification. Replaces the generic HPP loop.
	hppCands, hppStats, hppSkips := watchedDeep("hunt", "hpp-deep", watchdog.DeepRunnerTimeout(), ckpt, func(ctx context.Context) ([]core.Candidate, pack.HPPDeepStats, []string) {
		return pack.RunHPPDeepOpts(c, inv, s, payloadMode, deepOpts(ctx, budgetLeaseOpts(opts, huntBudget, "hpp-deep")))
	})
	cands = append(cands, hppCands...)
	if huntDeepTable != nil {
		huntExecuted = append(huntExecuted, runnerExecutedRecord{Name: "hpp-deep", Probes: hppStats.Probes, Candidates: len(hppCands), Capped: hppStats.Capped, Skips: len(hppSkips)})
		appendBudgetJournalRow(runDir, map[string]any{
			"event": "runner-executed", "name": "hpp-deep", "probes": hppStats.Probes,
			"candidates": len(hppCands), "capped": hppStats.Capped, "skips": len(hppSkips),
			"skip_reasons": hppSkips, "pin_reason": hppPinReason146,
			"reason": "hpp phase-2 pinned payloads-block ke bahar inv par waisa hi chala; value journal me hai par kram pin se bandha",
		})
	}
	fmt.Printf("payload mode ON (hpp deep): %d points (%d POST), %d probes sent, %d candidate(s) [join %d, diff %d]\n",
		hppStats.Points, hppStats.POSTPoints, hppStats.Probes, len(hppCands), hppStats.JoinHits, hppStats.DiffHits)
	for _, sk := range hppSkips {
		fmt.Println("payload skip (hpp deep):", sk)
	}
	if payloadMode {
		bumpPayloadStats(runDir, hppStats.Probes, len(hppCands))
	}
	// External scanners (plan/84 Batch C): nuclei (read-only
	// templates) + dalfox (payload-armed only). Wave8 tail
	// contract: candidates so far are merged to candidates.json
	// BEFORE the tail (a kill/timeout never loses payload
	// candidates), the step is checkpointed + heartbeated on
	// stdout every 30s, it runs under a deadline
	// (SHIKARI_EXTERNAL_TIMEOUT_MINUTES, default 15), and an
	// explicit single-module hunt (e.g. --modules a01) does NOT
	// silently run the full external tail -- pass --external to
	// opt in, --no-external to opt out of any hunt.
	// Lane D: re-select flows on the grown surface before the external tail.
	maybeReselectFlowRouting(runDir, "pre-external", inv, args, len(liveSessions), nil)
	maybeMultiflow(runDir, "pre-external", s, inv, args, len(liveSessions), oastValid, liveSessions)
	externalWanted, externalWhy := externalTailWanted(args, mods)
	if externalWanted && huntDeadlineExceeded() {
		externalWanted = false
		externalWhy = fmt.Sprintf("hunt deadline %s reached - external tail skipped, partial candidates kept", huntDeadlineDur)
	}
	writeCandidatesSnapshot(runDir, cands, "pre-external")
	var toolCands []core.Candidate
	var toolSkips []string
	if !externalWanted {
		fmt.Println("tools skip (external tail):", externalWhy)
		_ = ckpt.Skipped("hunt", "external-tools", externalWhy)
	} else {
		_ = ckpt.Running("hunt", "external-tools", "nuclei/dalfox/... deadline "+externalTailTimeout().String())
		fmt.Printf("tools: external tail starting (deadline %s, heartbeat 30s; %d candidate(s) already merged to candidates.json)\n", externalTailTimeout(), len(cands))
		var localToolCands []core.Candidate
		var localToolSkips []string
		huntGatePending = g.Pending
		// fix20261221: deadline-aware tail. The old single 15m
		// watchdog discarded every candidate the tail had found
		// and left remaining tools unnamed. Now runExternalTools
		// checks the deadline between tools (nuclei/dalfox first),
		// returns partial candidates + named skips, and the
		// watchdog is only a grace backstop.
		extDeadline := time.Now().Add(externalTailTimeout())
		extErr := watchdog.RunStep("hunt", "external-tools", watchdog.Options{Timeout: externalTailTimeout() + 2*time.Minute, StallTimeout: 6 * time.Minute, GatePending: g.Pending}, ckpt, runDir, func(wstep *watchdog.Step) error {
			wstep.Beat("external-tools", 0)
			stopHB := startExternalHeartbeat(externalTailTimeout())
			defer stopHB()
			localToolCands, localToolSkips = runExternalTools(c, inv, payloadMode, s, opts, runDir, strategyEng, strategyRunID, extDeadline)
			return nil
		})
		if extErr != nil {
			fmt.Printf("tools skip (external tail): watchdog timeout after %s - hunt continues, candidates so far kept (see stuck.json)\n", externalTailTimeout())
			toolCands = localToolCands
			toolSkips = append(localToolSkips, "external-tools: watchdog-timeout (partial candidates kept)")
		} else {
			toolCands, toolSkips = localToolCands, localToolSkips
			_ = ckpt.Done("hunt", "external-tools", fmt.Sprintf("%d candidate(s)", len(toolCands)))
		}
	}
	cands = append(cands, toolCands...)
	writeCandidatesSnapshot(runDir, cands, "post-external")
	// Web scanners, Batch 4 (tools lane, 2026-11-27): nikto
	// scans each crawl base (payload-gated — it sends
	// signature probes) and returns Low/Medium hint
	// candidates; wpscan scans the first base ONLY when the
	// target is fingerprinted as WordPress (payload-gated +
	// WP-gated, never blind). Both write <tool>.json in the
	// hunt run dir next to candidates.json.
	if externalWanted {
		niktoStrat, niktoCtx := selectStrategy(strategyEng, strategyRunID, s.Target, "", "nikto", "hunt", 0)
		niktoCands, niktoSkip, niktoErr := external.RunNikto(s, s.CrawlBases(), payloadMode, runDir, niktoStrat)
		recordRunnerOutcome(runDir, strategyEng, niktoStrat, niktoCtx, candsOutcome(niktoCands, niktoSkip, niktoErr), candsSkipReason(niktoSkip, niktoErr))
		if niktoErr != nil {
			fmt.Println("tools skip (nikto):", niktoErr)
		} else if niktoSkip != "" {
			fmt.Println("tools skip (nikto):", niktoSkip)
		} else {
			cands = append(cands, tagCandidates(niktoCands, niktoStrat)...)
			fmt.Printf("tools: nikto %d finding(s)\n", len(niktoCands))
		}
		wpscanStrat, wpscanCtx := selectStrategy(strategyEng, strategyRunID, s.Target, "", "wpscan", "hunt", 0)
		wpscanCands, wpscanSkip, wpscanErr := external.RunWPScan(s, inv, external.WhatWebBases(inv, s, s.CrawlBases()), payloadMode, runDir, wpscanStrat)
		recordRunnerOutcome(runDir, strategyEng, wpscanStrat, wpscanCtx, candsOutcome(wpscanCands, wpscanSkip, wpscanErr), candsSkipReason(wpscanSkip, wpscanErr))
		if wpscanErr != nil {
			fmt.Println("tools skip (wpscan):", wpscanErr)
		} else if wpscanSkip != "" {
			fmt.Println("tools skip (wpscan):", wpscanSkip)
		} else {
			cands = append(cands, tagCandidates(wpscanCands, wpscanStrat)...)
			fmt.Printf("tools: wpscan %d finding(s)\n", len(wpscanCands))
		}
	} else {
		fmt.Println("tools skip (nikto/wpscan):", externalWhy)
	}
	// Batch 5 web hunters (wire-all Phase 2, 2026-11-28):
	// joomscan + wpprobe run only on their CMS fingerprint
	// (never blind); bxss + interactsh-server are OAST-gated
	// (never invent a URL); zaproxy is opt-in only
	// (--approve zap); kiterunner + x8 are payload-gated and
	// record-only (routes/params in <tool>.json, no candidates).
	// All write <tool>.json in the hunt run dir.
	joomStrat, joomCtx := selectStrategy(strategyEng, strategyRunID, s.Target, "", "joomscan", "hunt", 0)
	joomCands, _, joomSkips := external.RunJoomscan(c, inv, s, payloadMode, runDir, joomStrat)
	recordRunnerOutcome(runDir, strategyEng, joomStrat, joomCtx, mapOutcome(joomCands, joomSkips), joinSkipReasons(joomSkips))
	if len(joomSkips) > 0 {
		for _, sk := range joomSkips {
			fmt.Println("tools skip (joomscan):", sk)
		}
	} else {
		cands = append(cands, tagCandidates(joomCands, joomStrat)...)
		fmt.Printf("tools: joomscan %d finding(s)\n", len(joomCands))
	}
	wpStrat, wpCtx := selectStrategy(strategyEng, strategyRunID, s.Target, "", "wpprobe", "hunt", 0)
	wpCands, _, wpSkips := external.RunWPProbe(c, inv, s, payloadMode, runDir, wpStrat)
	recordRunnerOutcome(runDir, strategyEng, wpStrat, wpCtx, mapOutcome(wpCands, wpSkips), joinSkipReasons(wpSkips))
	if len(wpSkips) > 0 {
		for _, sk := range wpSkips {
			fmt.Println("tools skip (wpprobe):", sk)
		}
	} else {
		cands = append(cands, tagCandidates(wpCands, wpStrat)...)
		fmt.Printf("tools: wpprobe %d finding(s)\n", len(wpCands))
	}
	// interactsh-server readiness (never a local start — the
	// server binds 53/80/443 and needs a VPS; see
	// interactsh-server.json for the start command).
	isStrat, isCtx := selectStrategy(strategyEng, strategyRunID, s.Target, "", "interactsh-server", "hunt", 0)
	isStats, isSkips := external.RunInteractshServer(c, s, runDir, isStrat)
	recordRunnerOutcome(runDir, strategyEng, isStrat, isCtx, statsOutcome(isStats.Skipped, isSkips), statsSkipReason(isSkips))
	for _, sk := range isSkips {
		fmt.Println("tools skip (interactsh-server):", sk)
	}
	bxssStrat, bxssCtx := selectStrategy(strategyEng, strategyRunID, s.Target, "", "bxss", "hunt", 0)
	bxssCands, _, bxssSkips := external.RunBXSS(c, inv, s, payloadMode, runDir, bxssStrat)
	recordRunnerOutcome(runDir, strategyEng, bxssStrat, bxssCtx, mapOutcome(bxssCands, bxssSkips), joinSkipReasons(bxssSkips))
	if len(bxssSkips) > 0 {
		for _, sk := range bxssSkips {
			fmt.Println("tools skip (bxss):", sk)
		}
	} else {
		cands = append(cands, tagCandidates(bxssCands, bxssStrat)...)
		fmt.Printf("tools: bxss %d finding(s)\n", len(bxssCands))
	}
	// Lane I1 (H2 coordinator wiring): interactsh-client polls
	// the configured OAST host once for blind-callback evidence.
	// No configured host = named blocked record, server never
	// invented or started here.
	oastHost := ""
	if u, err := url.Parse(s.OASTURL); err == nil && u.Host != "" {
		oastHost = u.Hostname()
	}
	icStrat, icCtx := selectStrategy(strategyEng, strategyRunID, s.Target, "", "interactsh-client", "hunt", 0)
	icStats, icSkips := external.RunInteractshClientLaneH2Logs(oastHost, runDir, icStrat, s.OASTLogPaths)
	recordRunnerOutcome(runDir, strategyEng, icStrat, icCtx, statsOutcome(icStats.Skipped, icSkips), statsSkipReason(icSkips))
	for _, sk := range icSkips {
		fmt.Println("tools skip (interactsh-client):", sk)
	}
	if icStats.Ran {
		fmt.Printf("tools: interactsh-client %d callback(s)\n", len(icStats.Callbacks))
	}
	// ZAP: opt-in only. The gate uses the first crawl base as
	// the representative target; a denied gate never runs ZAP.
	zapApproved := false
	if approveHas(args, "zap") {
		zapTarget := ""
		if zb := s.CrawlBases(); len(zb) > 0 {
			zapTarget = zb[0]
		}
		zapDecision, _ := g.Check(gate.CapabilityCard("zap", "zaproxy", "active-scan", "GET", zapTarget, "", "zap", "", "spider + active scan against the base", scopeOKForURL(s, zapTarget)), true)
		zapApproved = zapDecision.Allowed()
	}
	zapStrat, zapCtx := selectStrategy(strategyEng, strategyRunID, s.Target, "", "zaproxy", "hunt", 0)
	zapStats, zapSkips := external.RunZAP(c, inv, s, zapApproved, runDir, zapStrat)
	recordRunnerOutcome(runDir, strategyEng, zapStrat, zapCtx, statsOutcome(zapStats.Skipped, zapSkips), statsSkipReason(zapSkips))
	for _, sk := range zapSkips {
		fmt.Println("tools skip (zaproxy):", sk)
	}
	// Kiterunner + x8 (record-only, wordlist-gated).
	krStrat, krCtx := selectStrategy(strategyEng, strategyRunID, s.Target, "", "kiterunner", "hunt", 0)
	krStats, krSkips := external.RunKiterunner(c, inv, s, payloadMode, runDir, krStrat)
	recordRunnerOutcome(runDir, strategyEng, krStrat, krCtx, statsOutcome(krStats.Skipped, krSkips), statsSkipReason(krSkips))
	for _, sk := range krSkips {
		fmt.Println("tools skip (kiterunner):", sk)
	}
	x8Strat, x8Ctx := selectStrategy(strategyEng, strategyRunID, s.Target, "", "x8", "hunt", 0)
	x8Stats, x8Skips := external.RunX8(c, &inv, s, payloadMode, runDir, x8Strat) // batch09: pointer so found params merge into inventory
	recordRunnerOutcome(runDir, strategyEng, x8Strat, x8Ctx, statsOutcome(x8Stats.Skipped, x8Skips), statsSkipReason(x8Skips))
	for _, sk := range x8Skips {
		fmt.Println("tools skip (x8):", sk)
	}
	// Lane J1: x8 param feed -> dalfox. Dalfox ran in the
	// external tail BEFORE x8, so x8-merged params could
	// never reach it same-hunt (0.144: dalfox probe-only).
	// New merged params get one bounded dalfox pass now
	// (payload gate + reflection pre-flight + rate lease
	// inside RunDalfox unchanged); zero merged = first-pass
	// signal verdict stands, named on stdout.
	if payloadMode && x8Stats.Merged > 0 {
		fmt.Printf("tools: x8 merged %d new param(s) -- dalfox feed pass\n", x8Stats.Merged)
		df2Strat, df2Ctx := selectStrategy(strategyEng, strategyRunID, s.Target, "", "dalfox", "hunt", 1)
		core.SetCaptureLabel("tools_dalfox")
		df2Cands, df2Skip, df2Err := external.RunDalfox(inv, payloadMode, h1Header(s), df2Strat)
		core.SetCaptureLabel("")
		recordRunnerOutcome(runDir, strategyEng, df2Strat, df2Ctx, candsOutcome(df2Cands, df2Skip, df2Err), candsSkipReason(df2Skip, df2Err))
		if df2Err != nil {
			fmt.Println("tools skip (dalfox x8-feed):", df2Err)
		} else if df2Skip != "" {
			journalTailSkip("dalfox", df2Skip)
			fmt.Println("tools skip (dalfox x8-feed):", df2Skip)
		} else {
			cands = append(cands, tagCandidates(df2Cands, df2Strat)...)
			fmt.Printf("tools: dalfox x8-feed %d finding(s)\n", len(df2Cands))
		}
	} else if payloadMode {
		fmt.Println("tools: dalfox x8-feed not run: x8 merged 0 new params (first-pass dalfox signal verdict stands)")
	}
	// Batch 8 service enumeration (wire-all Phase 2, 2026-11-28):
	// SMB/SNMP/SMTP enumeration, record-only braa, and
	// analyze-only responder. All are port-gated on
	// discovery/ports.json: no verified open port = skip with a
	// reason, never a blind probe. Each family has its own
	// --approve gate (never on by default). Responder and the
	// swaks relay probe get one extra g.Check each (ZAP
	// precedent). All write <tool>.json in the hunt run dir.
	// On a web target these ports are essentially never open —
	// the runners will normally skip, and that is the honest
	// outcome.
	b8Ports, b8Scanned, b8PortsErr := external.LoadOpenPorts(runDir)
	if b8PortsErr != nil {
		fmt.Println("tools skip (svc-enum):", b8PortsErr)
	} else {
		b8SMTPApproved := approveHas(args, "smtp")
		// Swaks relay probe: one extra gate (ZAP precedent).
		// MAIL FROM probe sender, RCPT TO the hunter's own
		// mailbox, quit before DATA — no mail is ever
		// delivered. The gate runs only when --approve smtp
		// is on AND --swaks-to names the mailbox; a denied
		// gate prints one skip line and the runner runs
		// the EHLO probe only.
		b8SwaksTo := flagVal(args, "--swaks-to", "")
		b8RelayApproved := false
		if b8SMTPApproved && b8SwaksTo != "" {
			b8FirstSMTP := ""
			for _, p := range b8Ports {
				if p.Port == 25 || p.Port == 587 {
					b8FirstSMTP = p.Host
					break
				}
			}
			if b8FirstSMTP != "" && s.HostAllowed(b8FirstSMTP) {
				b8RelayDecision, _ := g.Check(gate.CapabilityCard("smtp", "swaks", "relay-probe", "SMTP", "smtp://"+b8FirstSMTP, "", "smtp", "", "sends MAIL FROM/RCPT TO and quits before DATA — no mail is ever delivered", true), true)
				b8RelayApproved = b8RelayDecision.Allowed()
				if !b8RelayApproved {
					fmt.Println("tools skip (swaks relay): denied at confirmation gate")
				}
			}
		}
		swaksStrat, swaksCtx := selectStrategy(strategyEng, strategyRunID, s.Target, "", "swaks", "hunt", 0)
		swaksCands, _, swaksSkips := external.RunSwaks(s, b8Ports, b8Scanned, b8SMTPApproved, b8RelayApproved, b8SwaksTo, runDir, swaksStrat)
		recordRunnerOutcome(runDir, strategyEng, swaksStrat, swaksCtx, mapOutcome(swaksCands, swaksSkips), joinSkipReasons(swaksSkips))
		if len(swaksSkips) > 0 {
			for _, sk := range swaksSkips {
				fmt.Println("tools skip (swaks):", sk)
			}
		} else {
			cands = append(cands, tagCandidates(swaksCands, swaksStrat)...)
			fmt.Printf("tools: swaks %d finding(s)\n", len(swaksCands))
		}
	}
	for _, sk := range toolSkips {
		fmt.Println("tools skip:", sk)
	}
	// Metasploit scanners, Batch 9 (tools lane, 2026-11-28):
	// read-only auxiliary/scanner/* version modules.
	// Approve-gated since 22 Dec 2026 (--approve msf-scan):
	// catalog/flow always said never auto-run, the runner
	// was the contradiction. Without the token the runner
	// returns a named skip and msfconsole never resolves.
	// Port-gated on discovery/ports.json
	// (inventory web ports as fallback); no open port in a
	// module's set = skip with a reason, never a blind
	// probe. Writes msf.json in the hunt run dir.
	msfScanStrat, msfScanCtx := selectStrategy(strategyEng, strategyRunID, s.Target, "", "msfconsole", "hunt", 0)
	msfScanCands, _, msfScanSkips := external.RunMSFScanners(s, inv, runDir, approveHas(args, "msf-scan"), msfScanStrat)
	recordRunnerOutcome(runDir, strategyEng, msfScanStrat, msfScanCtx, mapOutcome(msfScanCands, msfScanSkips), joinSkipReasons(msfScanSkips))
	for _, sk := range msfScanSkips {
		fmt.Println("tools skip (msf-scanner):", sk)
	}
	if len(msfScanCands) > 0 {
		cands = append(cands, tagCandidates(msfScanCands, msfScanStrat)...)
		fmt.Printf("tools: msf-scanner %d version candidate(s)\n", len(msfScanCands))
	}
	// TLS-expiry candidates, Batch 7 (tools lane,
	// 2026-11-27): openssl ran in discover (fingerprint
	// phase, fallback only) and wrote
	// discovery/openssl.json; a cert expiring within 30
	// days is a Low candidate (module tools_openssl), never
	// a finding — expiry alone is not an exploitable flaw.
	// A run dir without openssl.json (discover ran before
	// Batch 7, or the fallback was covered) simply adds
	// nothing.
	if tsCands, tsErr := external.LoadTestSSLCandidates(runDir, len(cands)); tsErr != nil {
		fmt.Println("tools skip (testssl):", tsErr)
	} else if len(tsCands) > 0 {
		cands = append(cands, tsCands...)
		fmt.Printf("tools: testssl %d HIGH/CRITICAL candidate(s)\n", len(tsCands))
	}
	if sslExp, sslErr := external.LoadOpenSSLExpiring(runDir); sslErr != nil {
		fmt.Println("tools skip (openssl):", sslErr)
	} else if len(sslExp) > 0 {
		cands = append(cands, external.OpenSSLCandidates(sslExp, len(cands))...)
		fmt.Printf("tools: openssl %d expiring cert(s)\n", len(sslExp))
	}
	// Subdomain takeover candidates, Batch 5 (tools lane,
	// 2026-11-27): subjack ran in discover (after RunSubdomains)
	// and wrote discovery/subjack.json; a fingerprint hit is a
	// CANDIDATE (Low/Medium), never a finding — the takeover
	// still needs the hunter's manual proof. A run dir without
	// subjack.json (discover ran before Batch 5, or subjack was
	// missing) simply adds nothing.
	if sjHits, sjErr := discovery.LoadSubjackHits(runDir); sjErr != nil {
		fmt.Println("tools skip (subjack):", sjErr)
	} else if len(sjHits) > 0 {
		cands = append(cands, discovery.SubjackCandidates(sjHits, len(cands))...)
		fmt.Printf("tools: subjack %d takeover candidate(s)\n", len(sjHits))
	}
	// Wave9: s3scanner public buckets + tlsx cert issues +
	// dangling-CNAME (dnsx) become candidates (was: summary JSON
	// nobody read). Validate re-checks each class.
	for _, gt := range []string{"s3scanner", "tlsx"} {
		if gc, gerr := external.LoadGraveyardCandidates(runDir, gt, s, len(cands)); gerr != nil {
			fmt.Println("tools skip ("+gt+"):", gerr)
		} else if len(gc) > 0 {
			cands = append(cands, gc...)
			fmt.Printf("tools: %s %d candidate(s)\n", gt, len(gc))
		}
	}
	if store, _, aerr := discovery.LoadAssetStore(runDir); aerr == nil {
		{
			if dc := discovery.DanglingCNAMECandidates(store.Hosts, len(cands)); len(dc) > 0 {
				cands = append(cands, dc...)
				fmt.Printf("tools: dnsx-cname %d dangling-CNAME candidate(s)\n", len(dc))
			}
		}
	}
	// Subdomain takeover corroboration candidates, wire-all
	// Phase 2 Batch 2 (2026-11-28): subzy / SubOver /
	// subzy ran in discover (after subjack) and wrote
	// discovery/subzy.json, discovery/subover.json and
	// discovery/subzy.json; a fingerprint hit is a
	// CANDIDATE (Low/Medium), never a finding. A run dir
	// without one of the files (discover ran before Batch 2,
	// or the tool was missing) simply adds nothing for it.
	for _, conv := range []struct {
		name  string
		load  func(string) ([]discovery.TakeoverHit, error)
		cands func([]discovery.TakeoverHit, int) []core.Candidate
	}{
		{"subzy", discovery.LoadSubzyHits, discovery.SubzyCandidates},
		{"subover", discovery.LoadSubOverHits, discovery.SubOverCandidates},
	} {
		if hits, err := conv.load(runDir); err != nil {
			fmt.Println("tools skip ("+conv.name+"):", err)
		} else if len(hits) > 0 {
			cands = append(cands, conv.cands(hits, len(cands))...)
			fmt.Printf("tools: %s %d takeover candidate(s)\n", conv.name, len(hits))
		}
	}
	// Batch 5 exploit phases (wire-all Phase 2, 2026-11-28):
	// sqlmap-exploit + xsser-exploit run AFTER the external
	// tools, on `cands` — which on --resume is seeded from the
	// previous hunt's candidates.json. Two-step flow:
	//   hunt --payloads --approve payloads
	//   hunt --safe --resume --approve sqlmap-exploit [--sqlmap-os-cmd id | --sqlmap-file-read /path | --sqlmap-query]
	//   hunt --safe --resume --approve xsser-exploit
	// --approve takes ONE value, so an exploit run has
	// payloadMode OFF and no current-run candidates; that is
	// why these phases read the resumed list. Each operation
	// gets its own g.Check with its own opclass card; a denied
	// gate prints a skip and runs nothing. Exploit runners
	// strengthen, never veto: a positive annotates the
	// candidate, a negative only annotates it.
	if approveHas(args, "sqlmap-exploit") {
		var sqliExploit []core.Candidate
		for _, cd := range cands {
			if cd.Module == "inj_sqli" {
				sqliExploit = append(sqliExploit, cd)
			}
		}
		if len(sqliExploit) == 0 {
			fmt.Println("sqlmap-exploit skip: no inj_sqli candidates — run a payload hunt first (or --resume)")
		} else {
			repURL := sqliExploit[0].URL
			if osCmd := flagVal(args, "--sqlmap-os-cmd", ""); osCmd != "" {
				osDecision, _ := g.Check(gate.CapabilityCard("sqlmap-exploit", "sqlmap", "os-shell", "GET", repURL, "os-cmd", "sqlmap-exploit", osCmd, "runs one read-only OS command via sqlmap --os-cmd", scopeOKForURL(s, repURL)), true)
				if osDecision.Allowed() {
					osStrat, osCtx := selectStrategy(strategyEng, strategyRunID, s.Target, "", "sqlmap", "hunt", 0)
					osStats, osSkips := external.RunSQLMapOSCmd(c, s, cands, true, osCmd, runDir, osStrat)
					recordRunnerOutcome(runDir, strategyEng, osStrat, osCtx, sqlmapExploitOutcome(osStats, osSkips), joinSkipReasons(osSkips))
					for _, sk := range osSkips {
						fmt.Println("sqlmap-exploit skip (os-cmd):", sk)
					}
				} else {
					fmt.Println("sqlmap-exploit skip (os-cmd): denied at confirmation gate")
				}
			}
			if frPath := flagVal(args, "--sqlmap-file-read", ""); frPath != "" {
				frDecision, _ := g.Check(gate.CapabilityCard("sqlmap-exploit", "sqlmap", "file-read", "GET", repURL, "file-read", "sqlmap-exploit", frPath, "reads one hunter-approved file via sqlmap --file-read", scopeOKForURL(s, repURL)), true)
				if frDecision.Allowed() {
					frStrat, frCtx := selectStrategy(strategyEng, strategyRunID, s.Target, "", "sqlmap", "hunt", 0)
					frStats, frSkips := external.RunSQLMapFileRead(c, s, cands, true, frPath, runDir, frStrat)
					recordRunnerOutcome(runDir, strategyEng, frStrat, frCtx, sqlmapExploitOutcome(frStats, frSkips), joinSkipReasons(frSkips))
					for _, sk := range frSkips {
						fmt.Println("sqlmap-exploit skip (file-read):", sk)
					}
				} else {
					fmt.Println("sqlmap-exploit skip (file-read): denied at confirmation gate")
				}
			}
			if hasFlag(args, "--sqlmap-query") {
				sqDecision, _ := g.Check(gate.CapabilityCard("sqlmap-exploit", "sqlmap", "sql-shell", "GET", repURL, "sql-query", "sqlmap-exploit", "SELECT version()", "runs the fixed read-only query SELECT version() via sqlmap --sql-query", scopeOKForURL(s, repURL)), true)
				if sqDecision.Allowed() {
					sqStrat, sqCtx := selectStrategy(strategyEng, strategyRunID, s.Target, "", "sqlmap", "hunt", 0)
					sqStats, sqSkips := external.RunSQLMapSQLQuery(c, s, cands, true, runDir, sqStrat)
					recordRunnerOutcome(runDir, strategyEng, sqStrat, sqCtx, sqlmapExploitOutcome(sqStats, sqSkips), joinSkipReasons(sqSkips))
					for _, sk := range sqSkips {
						fmt.Println("sqlmap-exploit skip (sql-query):", sk)
					}
				} else {
					fmt.Println("sqlmap-exploit skip (sql-query): denied at confirmation gate")
				}
			}
			if flagVal(args, "--sqlmap-os-cmd", "") == "" && flagVal(args, "--sqlmap-file-read", "") == "" && !hasFlag(args, "--sqlmap-query") {
				fmt.Println("sqlmap-exploit skip: no operation requested — pass --sqlmap-os-cmd <cmd>, --sqlmap-file-read <path>, or --sqlmap-query")
			}
		}
	}
	if approveHas(args, "xsser-exploit") {
		var xssExploit []core.Candidate
		for _, cd := range cands {
			switch cd.Module {
			case "h16_payload", "post_h16_payload", "ws_h16_payload":
				xssExploit = append(xssExploit, cd)
			}
		}
		if len(xssExploit) == 0 {
			fmt.Println("xsser-exploit skip: no h16 candidates — run a payload hunt first (or --resume)")
		} else {
			xsDecision, _ := g.Check(gate.CapabilityCard("xsser-exploit", "xsser", "exploit", "GET", xssExploit[0].URL, "auto", "xsser-exploit", "--auto", "runs xsser --auto exploitation modules on h16 candidates", scopeOKForURL(s, xssExploit[0].URL)), true)
			if xsDecision.Allowed() {
				_, xsSkips := external.ConfirmXSSWithXsser(c, s, cands, true, runDir)
				for _, sk := range xsSkips {
					fmt.Println("xsser-exploit skip:", sk)
				}
			} else {
				fmt.Println("xsser-exploit skip: denied at confirmation gate")
			}
		}
	}
	// Batch 7 credentials (wire-all Phase 2, 2026-11-28):
	// --approve crack runs the offline phase (john, hashcat,
	// ophcrack over the staged hash file; fcrackzip, pdfcrack,
	// rarcrack, truecrack over staged protected files);
	// --approve bruteforce runs the online phase (hydra,
	// medusa, patator, ncrack against in-scope login ports
	// from discovery/ports.json). Both are two-step: stage
	// hashes.txt / crack-files/ in the run dir first, then
	// re-run with --resume --approve <crack|bruteforce>.
	// Neither phase consumes candidates, so payloadMode being
	// OFF on an --approve run is fine. Each phase gets its
	// own g.Check; a denied gate runs nothing.
	if approveHas(args, "crack") {
		crackRep := ""
		if cb := s.CrawlBases(); len(cb) > 0 {
			crackRep = cb[0]
		}
		crackHashFlag := flagVal(args, "--crack-hashes", "")
		crackCardTarget := crackHashFlag
		if crackCardTarget == "" {
			crackCardTarget = "hashes.txt"
		}
		crackDecision, _ := g.Check(gate.CapabilityCard("crack", "crack", "offline-crack", "GET", crackRep, "hashes.txt", "crack", crackCardTarget, "cracks staged in-scope hashes offline (john/hashcat)", scopeOKForURL(s, crackRep)), true)
		if crackDecision.Allowed() {
			crackStrat, crackCtx := selectStrategy(strategyEng, strategyRunID, s.Target, "", "hashcat", "hunt", 0)
			crackCands, _, crackSkips := external.RunCrackAll(c, s, true, crackHashFlag, os.Getenv("SHIKARI_CRACK_WORDLIST"), flagVal(args, "--hashcat-mode", ""), runDir, crackStrat)
			recordRunnerOutcome(runDir, strategyEng, crackStrat, crackCtx, mapOutcome(crackCands, crackSkips), joinSkipReasons(crackSkips))
			for _, sk := range crackSkips {
				fmt.Println("tools skip (crack):", sk)
			}
			if len(crackCands) > 0 {
				cands = append(cands, tagCandidates(crackCands, crackStrat)...)
				fmt.Printf("tools: crack %d finding(s)\n", len(crackCands))
			}
		} else {
			fmt.Println("tools skip (crack): denied at confirmation gate")
		}
	}
	if approveHas(args, "bruteforce") {
		bruteRep := ""
		if cb := s.CrawlBases(); len(cb) > 0 {
			bruteRep = cb[0]
		}
		brutePlan, brutePlanErr := external.BruteGateEnumeration(runDir, s)
		if brutePlanErr != "" {
			fmt.Println("tools skip (bruteforce):", brutePlanErr)
		}
		bruteAllowed := false
		if brutePlanErr == "" {
			bruteDecision, _ := g.Check(gate.CapabilityCard("bruteforce", "bruteforce", "online-bruteforce", "GET", bruteRep, "login", "bruteforce", brutePlan.Summary, "online login attempts EXACTLY as enumerated (hydra, per-target combo cap, stop on first valid pair or lockout signal): "+brutePlan.Summary, scopeOKForURL(s, bruteRep)), true)
			bruteAllowed = bruteDecision.Allowed()
		}
		if bruteAllowed {
			bruteStrat, bruteCtx := selectStrategy(strategyEng, strategyRunID, s.Target, "", "bruteforce-online", "hunt", 0)
			bruteCands, _, bruteSkips := external.RunBruteForce(c, s, true, runDir, bruteStrat)
			recordRunnerOutcome(runDir, strategyEng, bruteStrat, bruteCtx, mapOutcome(bruteCands, bruteSkips), joinSkipReasons(bruteSkips))
			for _, sk := range bruteSkips {
				fmt.Println("tools skip (bruteforce):", sk)
			}
			if len(bruteCands) > 0 {
				cands = append(cands, tagCandidates(bruteCands, bruteStrat)...)
				fmt.Printf("tools: bruteforce %d finding(s)\n", len(bruteCands))
			}
		} else {
			fmt.Println("tools skip (bruteforce): denied at confirmation gate")
		}
	}
	// Batch 8 exploit phases (wire-all Phase 2, 2026-11-28):
	// commix + sqli-exploit (sqlmap, sqlmap) + webshell
	// (weevely) run AFTER the external tools, on `cands` —
	// which on --resume is seeded from the previous hunt's
	// candidates.json. Two-step flow:
	//   hunt --payloads --approve payloads
	//   hunt --safe --resume --approve commix --commix-os-cmd id
	//   hunt --safe --resume --approve commix --commix-file-read /etc/hostname
	// --approve takes ONE value, so an exploit run has
	// payloadMode OFF and no current-run candidates; that is
	// why these phases read the resumed list. Each operation
	// gets its own g.Check with its own opclass card; a denied
	// gate prints a skip and runs nothing. Exploit runners
	// strengthen, never veto: a positive annotates the
	// candidate, a negative only annotates it. No Batch 8
	// opclass entries exist yet, so the cards carry explicit
	// effect text (opclass.go is NOT touched).
	if approveHas(args, "commix") {
		// phase374 BC09 P1: name-only / feature-context / JS-sink
		// identification must NOT feed exploitation. Eligible =
		// tier=error-diff, or an explicit human pick via
		// --commix-for <candidate-id>. BC09 confirms nothing;
		// gate card wording says so.
		commixFor := flagVal(args, "--commix-for", "")
		var b8CommixCands []core.Candidate
		var b8Ineligible int
		for _, cd := range cands {
			if cd.Module != "bc_command-injection" {
				continue
			}
			if strings.Contains(cd.Proof, "tier=error-diff") || (commixFor != "" && cd.ID == commixFor) {
				b8CommixCands = append(b8CommixCands, cd)
			} else {
				b8Ineligible++
			}
		}
		if len(b8CommixCands) == 0 {
			fmt.Printf("commix skip: no eligible bc_command-injection candidates (%d identify-only name/context/JS-sink rows are not commix-eligible; pick one explicitly with --commix-for <id> after manual reasoning)\n", b8Ineligible)
		} else {
			b8RepURL := b8CommixCands[0].URL
			if osCmd := flagVal(args, "--commix-os-cmd", ""); osCmd != "" {
				cxDecision, _ := g.Check(gate.CapabilityCard("commix", "commix", "os-cmd", "GET", b8RepURL, "os-cmd", "commix", osCmd, "runs one read-only command from the fixed allowlist {id, whoami, hostname, pwd} via an UNCONFIRMED injection point (BC09 identification only - no execution proven)", scopeOKForURL(s, b8RepURL)), true)
				if cxDecision.Allowed() {
					cxStrat, cxCtx := selectStrategy(strategyEng, strategyRunID, s.Target, "", "commix", "hunt", 0)
					cxSum, cxSkips := external.RunCommixOSCmd(s, cands, true, osCmd, runDir, cxStrat)
					recordRunnerOutcome(runDir, strategyEng, cxStrat, cxCtx, mapStatsOutcome(cxSum, cxSkips), joinSkipReasons(cxSkips))
					for _, sk := range cxSkips {
						fmt.Println("commix skip (os-cmd):", sk)
					}
				} else {
					fmt.Println("commix skip (os-cmd): denied at confirmation gate")
				}
			}
			if frPath := flagVal(args, "--commix-file-read", ""); frPath != "" {
				frDecision, _ := g.Check(gate.CapabilityCard("commix", "commix", "file-read", "GET", b8RepURL, "file-read", "commix", frPath, "reads one hunter-approved absolute path via an UNCONFIRMED injection point (BC09 identification only - no execution proven)", scopeOKForURL(s, b8RepURL)), true)
				if frDecision.Allowed() {
					cxFrStrat, cxFrCtx := selectStrategy(strategyEng, strategyRunID, s.Target, "", "commix", "hunt", 0)
					cxFrSum, frSkips := external.RunCommixFileRead(s, cands, true, frPath, runDir, cxFrStrat)
					recordRunnerOutcome(runDir, strategyEng, cxFrStrat, cxFrCtx, mapStatsOutcome(cxFrSum, frSkips), joinSkipReasons(frSkips))
					for _, sk := range frSkips {
						fmt.Println("commix skip (file-read):", sk)
					}
				} else {
					fmt.Println("commix skip (file-read): denied at confirmation gate")
				}
			}
			if flagVal(args, "--commix-os-cmd", "") == "" && flagVal(args, "--commix-file-read", "") == "" {
				fmt.Println("commix skip: no operation requested — pass --commix-os-cmd <cmd> or --commix-file-read <path>")
			}
		}
	}
	// Metasploit auth + exploit phases, Batch 9 (tools lane,
	// 2026-11-28): each tier has its own --approve gate, never
	// default-on, always scope-guarded, never destructive.
	// Auth (tier 2) runs the credential-checking scanners
	// with the hunter's own test credentials; exploit (tier 3)
	// runs check first and exploit -z only after a
	// Vulnerable/Appears check, one target per invocation.
	if approveHas(args, "msf-auth") {
		if hasFlag(args, "--msf-pass") {
			fmt.Println("tools skip (msf-auth): --msf-pass argv refused (visible in process list/history/session book) - set SHIKARI_MSF_PASSWORD in the environment instead")
		} else {
			msfUser := flagVal(args, "--msf-user", "")
			msfPass := os.Getenv("SHIKARI_MSF_PASSWORD")
			msfAuthDecision, _ := g.Check(gate.CapabilityCard("msf-auth", "metasploit", "auth-login", "msfconsole -q -r <rc>", "https://"+s.Target, "", "credential-check", "", "login attempt with the hunter-supplied test credentials against in-scope hosts with open service ports", scopeOKForURL(s, "https://"+s.Target)), true)
			if !msfAuthDecision.Allowed() {
				fmt.Println("tools skip (msf-auth): denied at confirmation gate")
			} else {
				msfAuthStrat, msfAuthCtx := selectStrategy(strategyEng, strategyRunID, s.Target, "", "msfconsole", "hunt", 0)
				msfAuthCands, _, msfAuthSkips := external.RunMSFAuth(s, inv, runDir, true, msfUser, msfPass, msfAuthStrat)
				recordRunnerOutcome(runDir, strategyEng, msfAuthStrat, msfAuthCtx, mapOutcome(msfAuthCands, msfAuthSkips), joinSkipReasons(msfAuthSkips))
				for _, sk := range msfAuthSkips {
					fmt.Println("tools skip (msf-auth):", sk)
				}
				if len(msfAuthCands) > 0 {
					cands = append(cands, tagCandidates(msfAuthCands, msfAuthStrat)...)
					fmt.Printf("tools: msf-auth %d login candidate(s)\n", len(msfAuthCands))
				}
			}
		}
	}
	if approveHas(args, "msf-exploit") {
		msfModule := flagVal(args, "--msf-module", "")
		msfFor := flagVal(args, "--msf-for", "")
		msfPayload := flagVal(args, "--msf-payload", "")
		msfLHost := flagVal(args, "--msf-lhost", "")
		// The gate card names the exact operation (the
		// module + the candidate it demonstrates); the
		// target URL is the candidate's URL when it
		// exists, else the scope target.
		msfExploitURL := "https://" + s.Target
		for _, cd := range cands {
			if cd.ID == msfFor {
				msfExploitURL = cd.URL
				break
			}
		}
		msfExploitDecision, _ := g.Check(gate.CapabilityCard("msf-exploit", "metasploit", "exploit", "msfconsole -q -r <rc>", msfExploitURL, "", msfModule, "exploit-check", "check first, then exploit -z only after a Vulnerable check; a session is recorded and killed immediately", scopeOKForURL(s, msfExploitURL)), true)
		if !msfExploitDecision.Allowed() {
			fmt.Println("tools skip (msf-exploit): denied at confirmation gate")
		} else {
			msfExploitStrat, msfExploitCtx := selectStrategy(strategyEng, strategyRunID, s.Target, "", "msfconsole", "hunt", 0)
			msfNewCands, _, msfExploitSkips := external.RunMSFExploit(s, cands, msfFor, msfModule, msfPayload, msfLHost, runDir, msfExploitStrat, approveHas(args, "msf-exploit"))
			recordRunnerOutcome(runDir, strategyEng, msfExploitStrat, msfExploitCtx, mapOutcome(msfNewCands, msfExploitSkips), joinSkipReasons(msfExploitSkips))
			for _, sk := range msfExploitSkips {
				fmt.Println("tools skip (msf-exploit):", sk)
			}
			if len(msfNewCands) > 0 {
				cands = append(cands, tagCandidates(msfNewCands, msfExploitStrat)...)
				fmt.Printf("tools: msf-exploit %d session candidate(s)\n", len(msfNewCands))
			}
		}
	}
	// Batch 7 gate: a Deny+stop recorded anywhere in the run
	// is reported once here; results gathered so far are still
	// persisted below (stopping ends operations, not the save).
	if g.Stopped() {
		fmt.Println("hunt stopped at confirmation gate — keeping results so far")
	}
	// Fix-all 2026-12-03 gap 2 (second merge): the abandoned
	// payloads goroutine may have appended more candidates to
	// candidates-partial.jsonl after the first merge — pick
	// them up before the final candidates.json write.
	if n := mergePartialCandidates(runDir, &cands); n > 0 {
		fmt.Printf("payloads: recovered %d late candidate(s) from candidates-partial.jsonl\n", n)
	}
	if cands == nil {
		cands = []core.Candidate{}
	}
	// Wave2-R: candidates.json carries distinct rows only
	// (module+URL+param); duplicate IDs for one bug collapse
	// here so counts, evidence dirs and validate all agree.
	if deduped, collapsed := dedupCandidates(cands); collapsed > 0 {
		fmt.Printf("hunt: %d duplicate candidate(s) collapsed -- %d distinct candidate(s) (dedup: module+URL+param)\n", collapsed, len(deduped))
		cands = deduped
	}
	if err := writeJSON(filepath.Join(runDir, "candidates.json"), cands); err != nil {
		return err
	}
	// Evidence pack per candidate (redacted proof only).
	for _, cd := range cands {
		dir := filepath.Join(runDir, "evidence", cd.ID)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
		notes := "module: " + cd.Module + "\ntitle: " + cd.Title + "\nurl: " + cd.URL +
			"\nseverity: " + cd.Severity + "\nconfidence: " + cd.Confidence +
			"\nowasp: " + cd.OWASP + "\ncwe: " + cd.CWE + "\nproof: " + cd.Proof + "\n" +
			"status: candidate — requires L8 3-pass validation, not a finding.\n"
		if err := os.WriteFile(filepath.Join(dir, "notes.md"), []byte(core.Redact(notes)), 0o644); err != nil {
			return err
		}
	}
	// Shared store (core/store, plan/45): JSON stays the export
	// format; the store is the shared source of truth. Best-effort
	// — a store error never fails a hunt that already wrote its
	// JSON + evidence.
	if st := openRunStore(runDir); st != nil {
		defer st.Close()
		failed := 0
		var firstErr error
		for _, cd := range cands {
			if err := st.RecordCandidate(s.Target, cd, currentStoreSource()); err != nil {
				failed++
				if firstErr == nil {
					firstErr = err
				}
			}
		}
		if failed > 0 {
			storeWriteWarn(fmt.Sprintf("%d/%d hunt candidate(s)", failed, len(cands)), firstErr)
		}
		recordStoreRun(st, store.Run{Kind: "hunt", Target: s.Target, Status: "done",
			Candidates: len(cands), Source: currentStoreSource()})
	}
	events.Emit(events.Phase("hunt", "", "done", fmt.Sprintf("%d candidate(s)", len(cands))))
	writeRunManifest(runDir, "hunt", opts, s)
	// Resilience Phase C C1 (section 1.6): hunt-end proxy audit
	// (Snapshot + rotation log) in the run dir. Best-effort —
	// a write failure never fails a hunt that already wrote
	// its candidates.
	if pool != nil && pool.Len() > 0 {
		_ = pool.WriteStatsFile(runDir)
	}
	// Lane A chain loop: candidates -> hop evidence -> queued next hops
	// (chains.json). Best-effort, sends no requests.
	// Wiring gap 3 (18 Dec): hunt-time surface (final inventory
	// params, candidate URLs, kiterunner/ZAP routes) merges back
	// into the canonical asset store via MergeStore BEFORE the
	// chain loop reads it; per-host hunt coverage cells ledgered.
	mergeHuntSurfaceBestEffort(runDir, s, inv, cands)
	// NEXT135 generation loop: ready next hop usi hunt me
	// reserve budget se probe (approve-gated ran 0), fir
	// final chain loop. Naye candidate candidates.json me
	// dedup ke saath wapas.
	genApproved := map[string]bool{"payloads": payloadArmed}
	for _, class := range []string{"exploit", "write", "race", "graphql"} {
		genApproved[class] = approveHas(args, class)
	}
	if genCands := runChainGenerationHunt(runDir, s.Target, c, s, inv, cands,
		liveSessions, opts, huntBudget, genApproved, payloadArmed,
		reserveHuntContext146{Hyps: huntHyps, Table: huntDeepTable, Executed: huntExecuted, PayloadsOK: huntPayloadsOK, Ckpt: ckpt}); len(genCands) > 0 {
		cands = append(cands, genCands...)
		if deduped, collapsed := dedupCandidates(cands); collapsed > 0 {
			fmt.Printf("chain generation: %d duplicate candidate(s) collapsed -- %d distinct\n", collapsed, len(deduped))
			cands = deduped
		}
		if err := writeJSON(filepath.Join(runDir, "candidates.json"), cands); err != nil {
			return err
		}
		fmt.Printf("chain generation: candidates.json dobara likha, %d distinct candidate(s)\n", len(cands))
	}
	writeSurfaceLedgerBestEffort(runDir, s.Target, inv, cands)
	// Lane C: final per-host ledger with candidate counts.
	hostQueue.CountCandidatesByHost(cands)
	for _, l := range discovery.RenderHostCoverage(hostQueue) {
		fmt.Println("hosts:", l)
	}
	if err := discovery.WriteHostQueue(runDir, hostQueue); err != nil {
		fmt.Println("hunt: host-queue write failed:", err)
	}
	if banner := writeAuthCoverage(runDir, len(liveSessions)); banner != "" {
		fmt.Println("WARNING:", banner)
	}
	fmt.Printf("hunt done: %d candidate(s) -> candidates.json + evidence/ (candidates are NOT findings) [aggression=%s]\n", len(cands), opts.Label())
	printGateSummary(g)
	// Lane J1: budget-tail second pass -- discover-deferred
	// tools execute post-hunt in a bounded window (hunt start
	// never delayed); every deferred item ends executed or
	// named-skipped in budget-tail.json + journal/registry.
	runBudgetTailDeferred(runDir, s, &inv, payloadMode, strategyEng, strategyRunID)
	core.StopCapture()
	// Lane B: hunt-end bundle is INTERIM (before validate/report).
	if _, err := maybeGenerateReportBundle(args, runDir, s.Target, "hunt"); err != nil {
		return err
	}
	return nil
}

// discoverDoneEvents keeps the discover-phase done events of a
// checkpoint log (plan/82 #4): discover/live/endpoints/fingerprint
// steps describe the inventory, which a fresh hunt reuses — so
// they survive a hunt reset while hunt/validate/report events do
// not. Running events are never kept (a previous run's "running"
// is stale the moment that run ends).
// Gap-fix (section 4.1C): an event is kept ONLY when it belongs to the
// inventory being hunted. A checkpoint event carries no inventory
// stamp (its detail is a count, its TS is its own write time),
// and the inventory's Generated is stamped at the final write —
// so "belongs to" is proven by time: the event must fall inside
// the discover run that produced this inventory, i.e. no earlier
// than 24h before Generated and no later than 1h after it (a
// discover run takes minutes; the window is generous on both
// sides). Anything older — e.g. the 24-Nov discover events the
// R6 hunt re-stamped with fresh timestamps — is dropped, never
// re-appended with a fresh timestamp. An unparseable event TS or
// inventory Generated drops the event (fail closed).
func discoverDoneEvents(evs []checkpoint.Event, inv discovery.Inventory) []checkpoint.Event {
	gen, err := time.Parse(time.RFC3339, strings.TrimSpace(inv.Generated))
	if err != nil {
		return nil
	}
	earliest := gen.Add(-24 * time.Hour)
	latest := gen.Add(1 * time.Hour)
	var out []checkpoint.Event
	for _, ev := range evs {
		if ev.Status != "done" {
			continue
		}
		switch ev.Step {
		case "discover", "live", "endpoints", "fingerprint":
		default:
			continue
		}
		ts, err := time.Parse(time.RFC3339, strings.TrimSpace(ev.TS))
		if err != nil {
			continue
		}
		if ts.Before(earliest) || ts.After(latest) {
			continue
		}
		out = append(out, ev)
	}
	return out
}

// writePayloadStats writes the live payload artifact (plan/81,
// plan/82 #3): probes actually sent, per mode, plus the mode
// itself ("on"/"off") so the live screen never calls an armed
// payload run "off" while probes are still in flight. Best
// effort: a write failure never fails a hunt that already probed.
// Gap-fix (hunt --run): the payload-stats artifact lives in
// the run dir, like every other hunt artifact.
// candidateParam extracts the param=<name> token deep/tool
// candidates carry in Proof ("" when absent).
func candidateParam(proof string) string {
	i := strings.Index(proof, "param=")
	if i < 0 {
		return ""
	}
	rest := proof[i+len("param="):]
	if j := strings.IndexAny(rest, " |&;,)]}"); j >= 0 {
		rest = rest[:j]
	}
	return strings.TrimSpace(rest)
}

// dedupCandidates collapses duplicate candidates to distinct
// module+URL+param rows, keeping the first of each. Wave2-R:
// dalfox minted 11 IDs for one /search?q= XSS and open-redirect
// deep 3 IDs for one endpoint, so raw ID counts overstated
// distinct bugs (24 IDs vs 12 module+URL in the lab). Different
// objects (IDOR /orders/1001 vs /1002) and different params stay
// distinct. Returns (distinct, collapsedCount).
// candidateFingerprint is the wave4 finding identity:
// module + CWE + normalised URL + param. Query VALUES are
// stripped (payload variants of one bug collapse; param NAMES
// stay, so /search?q= and /search?lang= stay distinct), the
// path is kept verbatim (IDOR /orders/1001 vs /1002 stay
// distinct), and CWE separates bug classes sharing an endpoint.
func candidateFingerprint(cd core.Candidate) string {
	raw := cd.URL
	if u, err := url.Parse(raw); err == nil && u.Host != "" {
		// Query dropped entirely: the insertion point is the
		// param, other query names are request context.
		// Scheme/host case and default ports normalise (the
		// same bug via HTTPS://Host:443/ is one bug); the
		// path stays verbatim (IDOR objects stay distinct).
		host := strings.ToLower(u.Hostname())
		if port := u.Port(); port != "" &&
			!(strings.EqualFold(u.Scheme, "https") && port == "443") &&
			!(strings.EqualFold(u.Scheme, "http") && port == "80") {
			host += ":" + port
		}
		raw = strings.ToLower(u.Scheme) + "://" + host + u.Path
	}
	// Param field wins over the proof token: hunters that set
	// Param (scenario context) and proof param= can disagree,
	// and two params on one URL must stay distinct either way.
	param := strings.TrimSpace(cd.Param)
	if param == "" {
		param = candidateParam(cd.Proof)
	}
	return cd.Module + "|" + cd.CWE + "|" + raw + "|" + param
}

func dedupCandidates(in []core.Candidate) ([]core.Candidate, int) {
	seen := map[string]bool{}
	out := make([]core.Candidate, 0, len(in))
	collapsed := 0
	for _, cd := range in {
		key := candidateFingerprint(cd)
		if seen[key] {
			collapsed++
			continue
		}
		seen[key] = true
		out = append(out, cd)
	}
	return out, collapsed
}

// candidateOutOfScope reports whether a candidate's URL host is
// outside scope. Wave2-R: a BC11 candidate for an out-of-scope
// localhost inventory entry confirmed as a High finding in a
// 127.0.0.1 lab. P0 2026-12-22: empty/unparseable/hostless URLs
// fail closed (treated out-of-scope, never confirmable) instead
// of skipping the guard into reconfirm branches.
func candidateOutOfScope(cd core.Candidate, s *core.Scope) bool {
	if s == nil || strings.TrimSpace(cd.URL) == "" {
		return true
	}
	u, err := url.Parse(cd.URL)
	if err != nil || u.Hostname() == "" {
		return true
	}
	return !s.HostAllowed(u.Hostname())
}

// cleanProofForReport strips internal hunter tags ([H12 ...],
// [H48 ...], [H59 ...]) appended to Proof during validate.
// The report is the triager-facing artifact; internal codes and
// "check before filing" notes are not evidence (wave2-R).
func cleanProofForReport(proof string) string {
	for {
		i := strings.Index(proof, " [H")
		if i < 0 {
			break
		}
		j := strings.Index(proof[i:], "]")
		if j < 0 {
			break
		}
		proof = proof[:i] + proof[i+j+1:]
	}
	return strings.TrimSpace(proof)
}

// reportHTMLEscape escapes finding text for report.html. A
// reflected payload in a title/proof must not execute when the
// report is opened (wave2-R).
func reportHTMLEscape(s string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&#39;")
	return r.Replace(s)
}

func writePayloadStats(dir string, modeOn bool, get, post, ws, cands int) {
	writePayloadStatsDeep(dir, modeOn, get, post, ws, cands, 0)
}

// writePayloadStatsDeep records payload probe totals including
// the deep runners. Wave2-R: payload-stats counted only the
// generic probe (75) while deep runners sent ~2,171 more, and
// candidates counted only generic-probe candidates (0 vs 7).
// probes_sent_get is the honest GET-phase total (generic+deep);
// probes_sent_deep is the deep subset breakdown.
func writePayloadStatsDeep(dir string, modeOn bool, get, post, ws, cands, deep int) {
	mode := "off"
	if modeOn {
		mode = "on"
	} else {
		// Lane H1: mode off = no payload approval this run, so
		// probe counts are zero by definition. Without this the
		// process-global payload counter from an earlier hunt /
		// test leaked into an off stats file (GET 39, mode off).
		get, post, ws, deep = 0, 0, 0, 0
	}
	// Lane D single source: the total is the events payload_sent
	// counter (incremented once per journalled payload_sent
	// event), never a second sum. Live run mismatch was stats
	// 2,799 vs 8,123 payload_sent events - two counters, two
	// truths. get/post/ws/deep stay as breakdown detail; get is
	// derived so get+post+ws == total whenever events flowed.
	payloadEvents := int(events.PayloadCount())
	if !modeOn {
		payloadEvents = 0
	}
	total := payloadEvents
	getTotal := get + deep
	breakdown := getTotal + post + ws
	if total > breakdown {
		// Journal counted payloads the module breakdown missed
		// (live run: 8,123 events vs 2,799 breakdown) - journal
		// is the single source, get absorbs the difference so
		// get+post+ws == total.
		getTotal = total - post - ws
		if getTotal < 0 {
			getTotal = 0
		}
	} else {
		// Breakdown exceeds the journal counter: the counter is
		// stale for this call (direct/lab callers, counter reset
		// boundaries) - never report fewer probes than the
		// breakdown proves were sent. payload_sent_events below
		// stays the honest journal count.
		total = breakdown
	}
	_ = writeJSON(filepath.Join(dir, "payload-stats.json"), map[string]any{
		"mode": mode,
		// Lane H1 P3: the recorded approval itself, read back
		// by the report registry classifier. armed=true only
		// when --payloads --approve payloads armed this run.
		"armed":                modeOn,
		"approval":             payloadApprovalText(modeOn),
		"probes_sent_total":    total,
		"payload_sent_events":  payloadEvents,
		"payload_count_source": "events.payload_sent counter (single source)",
		"probes_sent_get":      getTotal,
		"probes_sent_post":     post,
		"probes_sent_ws":       ws,
		"probes_sent_deep":     deep,
		"candidates":           cands,
	})
}

// bumpPayloadStats adds late-phase probes/candidates (HPP deep,
// which runs after the payload block) to payload-stats.json.
// Best-effort: a missing/off stats file is left alone.
func bumpPayloadStats(dir string, addProbes, addCands int) {
	if addProbes == 0 && addCands == 0 {
		return
	}
	data, err := os.ReadFile(filepath.Join(dir, "payload-stats.json"))
	if err != nil {
		return
	}
	var m map[string]any
	if json.Unmarshal(data, &m) != nil || m["mode"] != "on" {
		return
	}
	num := func(k string) int {
		if v, ok := m[k].(float64); ok {
			return int(v)
		}
		return 0
	}
	// Lane D: total re-derives from the single events counter;
	// addProbes only updates the deep breakdown detail.
	m["probes_sent_deep"] = num("probes_sent_deep") + addProbes
	total := int(events.PayloadCount())
	m["probes_sent_total"] = total
	m["payload_sent_events"] = total
	if get := total - num("probes_sent_post") - num("probes_sent_ws"); get >= 0 {
		m["probes_sent_get"] = get
	}
	m["candidates"] = num("candidates") + addCands
	_ = writeJSON(filepath.Join(dir, "payload-stats.json"), m)
}

// cmdResume runs `shikari resume`: hunt --resume with the same
// flags (plan/31). Modules already checkpointed as done are skipped
// and their candidates kept; missing modules run. --run is forwarded
// to cmdHunt unchanged (gap-fix: resume hunts the same run dir).
func cmdResume(args []string) error {
	nargs := append(append([]string{}, args...), "--resume")
	return cmdHunt(nargs)
}

// cmdGraph runs `shikari graph`: queries graph.json in memory
// (plan/31). No flags prints a summary; --top lists central nodes;
// --path / --paths-to / --neighbors answer attack-path questions.
func cmdGraph(args []string) error {
	dir := flagVal(args, "--dir", flagVal(args, "--run", "."))
	g, err := discovery.LoadGraph(dir)
	if err != nil {
		return fmt.Errorf("no graph.json in %s - run `shikari discover` there first (no stale fallback to another dir): %w", dir, err)
	}
	fmt.Printf("graph dir: %s\n", dir)
	st := discovery.NewStore(g)
	if from := flagVal(args, "--path", ""); from != "" {
		to := flagVal(args, "--to", "")
		if to == "" {
			return fmt.Errorf("--path needs --to <node>")
		}
		a, err := resolveGraphNode(st, from)
		if err != nil {
			return err
		}
		b, err := resolveGraphNode(st, to)
		if err != nil {
			return err
		}
		if p, ok := st.ShortestPath(a.ID, b.ID); ok {
			fmt.Printf("shortest path %s -> %s (%d hops):\n", a.ID, b.ID, len(p)-1)
			for _, id := range p {
				fmt.Printf("  %s [%s]\n", id, st.Kind(id))
			}
		} else {
			fmt.Printf("no directed path from %s to %s\n", a.ID, b.ID)
		}
		return nil
	}
	if q := flagVal(args, "--paths-to", ""); q != "" {
		t, err := resolveGraphNode(st, q)
		if err != nil {
			return err
		}
		paths := st.PathsTo(t.ID)
		if len(paths) == 0 {
			fmt.Printf("no attack path reaches %s\n", t.ID)
			return nil
		}
		fmt.Printf("attack paths to %s (%d):\n", t.ID, len(paths))
		for i, p := range paths {
			fmt.Printf("  %d. %s\n", i+1, strings.Join(p, " -> "))
		}
		return nil
	}
	if q := flagVal(args, "--neighbors", ""); q != "" {
		n, err := resolveGraphNode(st, q)
		if err != nil {
			return err
		}
		out, in := st.Neighbors(n.ID)
		fmt.Printf("neighbors of %s [%s]:\n", n.ID, n.Kind)
		for _, id := range out {
			fmt.Printf("  -> %s [%s]\n", id, st.Kind(id))
		}
		for _, id := range in {
			fmt.Printf("  <- %s [%s]\n", id, st.Kind(id))
		}
		if len(out) == 0 && len(in) == 0 {
			fmt.Println("  (isolated node)")
		}
		return nil
	}
	n := flagInt(args, "--top", 5)
	fmt.Printf("graph: %d nodes, %d edges\n", st.NodeCount(), st.EdgeCount())
	fmt.Printf("top %d nodes by degree centrality:\n", n)
	for i, sc := range st.TopCentrality(n) {
		fmt.Printf("  %d. %s [%s] degree %d\n", i+1, sc.Node, sc.Kind, sc.Degree)
	}
	return nil
}

// resolveGraphNode resolves a query to exactly one node: an exact
// ID wins; otherwise the match must be unique. Ambiguity is an
// error that lists the matches — the tool never guesses.
func resolveGraphNode(st *discovery.Store, q string) (discovery.GraphNode, error) {
	matches := st.Find(q)
	if len(matches) == 0 {
		return discovery.GraphNode{}, fmt.Errorf("no graph node matches %q", q)
	}
	if len(matches) > 1 {
		var ids []string
		for _, m := range matches {
			ids = append(ids, m.ID)
		}
		return discovery.GraphNode{}, fmt.Errorf("ambiguous %q: %d nodes match (%s) — use a fuller ID", q, len(matches), strings.Join(ids, ", "))
	}
	return matches[0], nil
}

// cmdH16 runs `shikari h16 --trace`: static source->sink taint analysis
// over JS chunks. It emits a trace report only — never findings.
// --file <path> traces one local file; --url <js-url> fetches one
// in-scope chunk (scope-guarded); no flags traces every JS chunk in
// inventory.json. Writes h16-trace.json in the working directory.
func cmdH16(args []string) error {
	// Gap-fix (hunt --run): h16 reads the inventory + writes
	// h16-trace.json in the run dir, not the CWD.
	runDir := flagVal(args, "--run", ".")
	if !hasFlag(args, "--trace") {
		return fmt.Errorf("usage: shikari h16 --trace [--url <js-url> | --file <path>]")
	}
	var traces []pack.TaintResult
	if file := flagVal(args, "--file", ""); file != "" {
		body, err := os.ReadFile(file)
		if err != nil {
			return err
		}
		traces = pack.TaintTrace(string(body), file)
	} else if u := flagVal(args, "--url", ""); u != "" {
		s, err := loadScope(args)
		if err != nil {
			return err
		}
		host := u
		if i := strings.Index(u, "://"); i >= 0 {
			host = u[i+3:]
		}
		if i := strings.IndexByte(host, '/'); i >= 0 {
			host = host[:i]
		}
		host = strings.TrimSuffix(host, ":443")
		inScope := host == s.Target
		for _, d := range s.InScope {
			if host == d {
				inScope = true
			}
		}
		if !inScope {
			return fmt.Errorf("h16 --url %q is out of scope (scope.yaml)", u)
		}
		c := huntClient(s)
		res, err := c.Get(u)
		if err != nil || res.Status != 200 {
			return fmt.Errorf("h16 --url fetch failed: %v", err)
		}
		traces = pack.TaintTrace(res.Body, u)
	} else {
		s, err := loadScope(args)
		if err != nil {
			return err
		}
		inv, err := discovery.LoadInventory(runDir)
		if err != nil {
			return fmt.Errorf("run `shikari discover` first: %w", err)
		}
		c := huntClient(s)
		chunks := pack.FetchJSChunks(c, inv, 256)
		for _, ch := range chunks {
			traces = append(traces, pack.TaintTrace(ch.Body, ch.URL)...)
		}
		if traces == nil {
			traces = []pack.TaintResult{}
		}
		fmt.Printf("h16 --trace: %d JS chunk(s) from inventory\n", len(chunks))
	}
	cands := pack.TaintCandidates(traces)
	allow, noTaint := 0, 0
	for _, r := range traces {
		switch r.Verdict {
		case pack.TaintAllowlisted:
			allow++
		case pack.TaintNoTaint:
			noTaint++
		}
	}
	if err := writeJSON(filepath.Join(runDir, "h16-trace.json"), traces); err != nil {
		return err
	}
	fmt.Printf("h16 --trace: %d sink occurrence(s): %d candidate(s), %d allowlisted, %d no-taint -> h16-trace.json\n",
		len(traces), len(cands), allow, noTaint)
	for _, r := range cands {
		fmt.Printf("  CANDIDATE %s @%d source=%s path=%s\n", r.Sink, r.Offset, r.Source, r.TaintPath)
	}
	for _, r := range traces {
		if r.Verdict != pack.TaintCandidate {
			fmt.Printf("  %s %s @%d (%s)\n", r.Verdict, r.Sink, r.Offset, r.Reason)
		}
	}
	return nil
}

// updateMatrixWithReplay fills can_call_others_object + proof_id in
// role_matrix.json from replay candidates. No matrix file -> no-op.
// Gap-fix (hunt --run): the matrix lives in the run dir.
func updateMatrixWithReplay(replayed []core.Candidate, runDir string) {
	data, err := os.ReadFile(filepath.Join(runDir, "role_matrix.json"))
	if err != nil || len(replayed) == 0 {
		return
	}
	var matrix map[string]map[string]map[string]any
	if err := json.Unmarshal(data, &matrix); err != nil {
		return
	}
	for _, cd := range replayed {
		// Match by URL path: matrix keys are "METHOD /path".
		for key, row := range matrix {
			parts := strings.SplitN(key, " ", 2)
			if len(parts) != 2 {
				continue
			}
			if strings.Contains(cd.URL, parts[1]) {
				for role, cell := range row {
					cell["can_call_others_object"] = true
					cell["proof_id"] = cd.ID
					row[role] = cell
				}
				matrix[key] = row
			}
		}
	}
	_ = writeJSON(filepath.Join(runDir, "role_matrix.json"), matrix)
}

// classifyReprobeError turns a failed validate re-GET into a
// rejected.json reason that names the rule that refused it
// (plan/29 section 1). Scope-guard refusals are labelled scope-blocked
// with the host; anything else is a plain re-probe failure —
// never silent, never a finding.
func classifyReprobeError(err error, rawURL string) string {
	msg := err.Error()
	host := rawURL
	if u, perr := url.Parse(rawURL); perr == nil && u.Hostname() != "" {
		host = u.Hostname()
	}
	switch {
	case strings.Contains(msg, "scope guard: host"):
		return fmt.Sprintf("scope-blocked: host %s is out of scope — scope guard refused the re-GET, no request was sent", host)
	case strings.Contains(msg, "scope guard: path"):
		return fmt.Sprintf("scope-blocked: path of %s is blocked by scope.yaml — no request was sent", host)
	case strings.Contains(msg, "scope guard: method"):
		return "scope-blocked: method not allowed by scope.yaml — no request was sent"
	case strings.Contains(msg, "approval gate:"):
		return "scope-blocked: approval gate refused the re-GET — no request was sent"
	default:
		return "re-probe failed: " + msg
	}
}

// reconfirmSSRF re-probes an SSRF candidate with a FRESH marker
// (plan/84 Batch B). The candidate URL carries the "[PAYLOAD]"
// placeholder in place of the marker value; it is replaced with a
// fresh marker and sent once. With a collaborator, confirmation is
// the callback for the FRESH token on the collaborator — the
// hunt-phase token is never reused. Without one, confirmation is
// the fetched-content signature ("Example Domain") reproducing. A
// redirect is never confirmation (it is an open redirect).
//
// Batch 6 (tools lane, 2026-11-27): ia is the interactsh
// session started by cmdValidate (nil when the OAST URL is not
// an interactsh server). When non-nil, the marker is the
// session's payload domain with the fresh token in the path,
// and confirmation is an interaction carrying that token in
// its raw request. The third return is the callback evidence
// ("" on a non-interactsh confirm, or on any reject — the
// reject reason carries the story there); cmdValidate appends
// it to the finding's Proof on confirm, the H13 precedent.
func reconfirmSSRF(c *core.Client, scope *core.Scope, cd core.Candidate, ia *external.InteractshSession, g *gate.Gate) (bool, string, string) {
	oastURL := scope.OASTURL
	if oastURL != "" {
		if err := oast.Valid(oastURL, scope.Target); err != nil {
			return false, fmt.Sprintf("oast_url rejected (%v) — cannot re-confirm", err), ""
		}
	}
	marker := "https://example.com/shikari7x7"
	token := ""
	if oastURL != "" {
		// Batch 7 gate: the fresh token registers a callback
		// server-side at the OAST provider (ssrf:oast-register,
		// Read/write). Deny rejects this candidate with the
		// gate reason; Deny+stop rejects it the same way and
		// the validate loop stops at its next iteration.
		card := gate.NewCard("ssrf", "oast-register", "POST", oastURL, "token", "oast", "", "registers a fresh callback token server-side at the OAST provider", true)
		card.Approve = "payloads" // wave8: validate --approve payloads confirms
		d, _ := g.Check(card, true)
		if !d.Allowed() {
			return false, gate.DeniedReason, ""
		}
		token = oast.Token()
		marker = oast.MarkerURL(oastURL, token)
	}
	// Interactsh branch (tools lane, Batch 6): when the
	// validate run started an interactsh session (ia != nil),
	// the marker is NOT oastURL + "/oast/" + token — the
	// interactsh server only records interactions for a
	// registered session's payload domain. The session's
	// domain is the marker host and the fresh SHIKARI token
	// rides in the path, so the interaction's raw request
	// attributes the callback to this candidate. When ia is
	// nil the existing paths apply (oast.Check for a
	// webhook-style collaborator, example.com fetch-evidence
	// with no collaborator at all).
	useInteractsh := ia != nil
	if useInteractsh {
		marker = ia.MarkerURL(token)
	}
	probeURL := strings.Replace(cd.URL, "[PAYLOAD]", url.QueryEscape(marker), 1)
	if probeURL == cd.URL {
		probeURL = strings.Replace(cd.URL, "%5BPAYLOAD%5D", url.QueryEscape(marker), 1)
	}
	if probeURL == cd.URL {
		return false, "candidate URL has no [PAYLOAD] placeholder — cannot re-probe", ""
	}
	// No redirect following (Wave2-N lab proof): a redirect to
	// the marker is an open redirect, not SSRF; following an
	// in-scope hop (collaborator on the in-scope host) makes
	// SHIKARI itself hit the OAST endpoint.
	res, err := c.GetNoRedirect(probeURL)
	if err != nil {
		return false, fmt.Sprintf("re-probe failed: %v", err), ""
	}
	if res == nil {
		return false, "re-probe returned no result", ""
	}
	if token != "" {
		if useInteractsh {
			matches, seen, werr := ia.WaitForToken(token, external.InteractshWaitTimeout)
			if werr != nil {
				return false, fmt.Sprintf("interactsh poll failed (%v) — callback unchecked, never confirmed", werr), ""
			}
			if len(matches) == 0 {
				return false, fmt.Sprintf("no OAST callback for the fresh token — sink did not fetch the marker (interactsh session saw %d interaction(s), none carrying the token)", seen), ""
			}
			return true, "", matches[0].Evidence()
		}
		if external.ClassifyOASTURL(oastURL, os.Getenv(external.InteractshForceEnv) == "1") == external.OASTInteractsh {
			// The URL is an interactsh server but no session is
			// running (it failed to start — see the validate
			// header line). oast.Check cannot work against an
			// interactsh server (no /oast-check/ endpoint), so
			// say so instead of reporting a confusing check
			// error.
			return false, "interactsh session unavailable — callback unchecked, never confirmed (see the interactsh skip line above)", ""
		}
		_ = oast.AppendRecord(scope.OASTHome, oast.Record{Token: token, Class: "ssrf",
			Hunter: "h07_ssrf-validate", Method: "GET", Endpoint: cd.URL, Param: proofToken(cd.Proof, "param=")})
		hit, _ := oast.WaitForHit(oastURL, token, scope.OASTLogPaths, 30*time.Second)
		if hit == nil {
			return false, "no OAST callback for the fresh token within 30s — sink did not fetch the marker (record pending for late-poll)", ""
		}
		_ = oast.MarkHit(scope.OASTHome, oast.Record{Token: token, Class: "ssrf", Hunter: "h07_ssrf-validate"}, hit, false)
		return true, "", "rung=" + oast.RungFor(hit.Protocol, "ssrf") + " | " + hit.Evidence()
	}
	if strings.Contains(res.Body, "Example Domain") {
		return true, "", ""
	}
	return false, "server did not return the marker host's fetched content on re-probe", ""
}

// h1Header builds the X-Bug-Bounty header for the scope's HackerOne
// username (plan/74); "" when the scope carries no username. Shared
// by runExternalTools and the sqlmap confirmer (tools lane,
// 2026-11-27) so the two never drift apart.
func h1Header(s *core.Scope) string {
	if s != nil && strings.TrimSpace(s.H1User) != "" {
		return "X-Bug-Bounty: HackerOne-" + strings.TrimSpace(s.H1User)
	}
	return ""
}

// runExternalTools runs the installed external scanners as a hunt
// phase (plan/84 Batch C) and returns their candidates plus skip
// reasons. The X-Bug-Bounty header identifies the run to the
// target; "" when the scope carries no username.
// buildStrategyEngine builds the Brain v2 strategy engine for a
// hunt (Phase B). It returns (nil, "", nil) when --strategy-off
// is set (engine-disabled hunt: exact old behaviour) or when the
// profiles cannot be loaded (a broken profiles file must never
// fail a hunt — the engine is advisory). The plan is loaded
// best-effort (a missing plan means target type "unknown"); the
// store is opened best-effort (a missing store means no history
// learning, the engine still selects deterministically). The
// budget defaults to 3 (max 10); an invalid --strategy-budget
// is an error (the user asked for a specific budget, so a bad
// value must fail loudly, not silently default). Approvals come
// from the --approve flag (the same values the confirmation
// gate sees); the engine only filters by them, it never grants
// a gate. The returned runID (strategy.NewRunID) seeds
// selection for this run.
func buildStrategyEngine(args []string, outDir string) (*strategy.Engine, string, error) {
	var history strategy.History
	var opened *store.Store
	if st, err := store.Open(store.DefaultPath(outDir)); err == nil {
		history = st
		opened = st
	}
	eng, runID, err := buildStrategyEngineWithHistory(args, history, outDir)
	if eng == nil && opened != nil {
		// No engine was built (--strategy-off, profiles
		// unavailable, bad budget): the caller has no engine
		// to close, so release the store opened above. Without
		// this the shikari.db handle stays open for the
		// process lifetime — on Windows the file cannot even
		// be deleted while it is open (Brain v2 Phase B
		// fixround: TestBuildStrategyEngineOff failed its
		// TempDir cleanup on the laptop for exactly this).
		_ = opened.Close()
	}
	return eng, runID, err
}

// buildStrategyEngineWithHistory is buildStrategyEngine with an
// explicit history store (flow/auto share one store across
// targets; the hunt opens its own). history may be nil (no
// history learning, deterministic selection only).
func buildStrategyEngineWithHistory(args []string, history strategy.History, outDir string) (*strategy.Engine, string, error) {
	if hasFlag(args, "--strategy-off") {
		return nil, "", nil
	}
	seed := flagVal(args, "--strategy-seed", "")
	budget := strategy.DefaultStrategyBudget
	if raw := flagVal(args, "--strategy-budget", ""); raw != "" {
		n, err := strconv.Atoi(raw)
		if err != nil {
			return nil, "", fmt.Errorf("hunt: --strategy-budget %q is not a number", raw)
		}
		budget = n
	}
	profs, err := tools.LoadStrategyProfiles()
	if err != nil {
		fmt.Printf("strategy: profiles unavailable (%v) — running without a strategy engine\n", err)
		return nil, "", nil
	}
	var plan *targettype.Plan
	if p, err := targettype.LoadPlan(outDir); err == nil {
		plan = p
	}
	approvals := map[string]bool{}
	for _, a := range strings.Split(approveList(args), ",") {
		if a = strings.TrimSpace(a); a != "" {
			approvals[a] = true
		}
	}
	if autoApproveOn(args) {
		// Auto-approve grants every gate class to the
		// strategy filter too, so gated variants are
		// selectable in an auto-approved run.
		for _, class := range autoApproveGateClasses {
			approvals[class] = true
		}
	}
	eng, err := strategy.NewEngine(profs, history, approvals, seed, budget)
	if err != nil {
		return nil, "", fmt.Errorf("hunt: %w", err)
	}
	eng.Plan = plan
	if raw := flagVal(args, "--strategy-history-age", ""); raw != "" {
		age, err := parseHistoryAge(raw)
		if err != nil {
			return nil, "", err
		}
		eng.HistoryMaxAge = age
	}
	return eng, strategy.NewRunID(), nil
}

// runNucleiWithStrategy is the nuclei step of runExternalTools
// (Brain v2 Phase B). With a nil engine it runs the fixed
// baseline (external.RunNucleiOpts, old behaviour). With an
// engine it selects a strategy (budget 3, deterministic seed),
// runs nuclei with it, and records the selection + outcome in
// strategy.json (audit, best-effort) and strategy_history
// (feedback, best-effort). A selection or recording failure
// never fails the run — the baseline argv is used instead.
// Outcome: "confirmed" when nuclei found >= 1 candidate,
// "empty" when it ran and found none, "skipped" when it did
// not run (missing binary/templates/URLs), "error" when the run
// itself failed (DESIGN.md section 6.3 worked example).
func runNucleiWithStrategy(inv discovery.Inventory, header string, opts core.RunOptions, outDir string, eng *strategy.Engine, runID string, s *core.Scope) ([]core.Candidate, string, error) {
	if eng == nil {
		return external.RunNucleiScoped(inv, header, opts, nil, s)
	}
	target := ""
	if s != nil {
		target = s.Target
	}
	targetType := "unknown"
	if eng.Plan != nil && eng.Plan.Class != "" {
		targetType = eng.Plan.Class
	}
	ctx := strategy.InvocationContext{
		Tool: "nuclei", Phase: "hunt", Target: target,
		TargetType: targetType, RunID: runID, Index: 0,
		Budget: eng.Budget,
	}
	strat, err := eng.SelectWithinBudget("nuclei", ctx)
	if err != nil || strat == nil {
		// Engine error or budget exhausted: baseline argv.
		return external.RunNucleiScoped(inv, header, opts, nil, s)
	}
	// Brain v2 Phase C (C4, section 7.1): the selection event, at
	// Select time (nuclei selects directly, not through
	// selectStrategy, so it emits here).
	emitStrategySelected(*strat, ctx)
	nc, nskip, runErr := external.RunNucleiScoped(inv, header, opts, strat, s)
	nc = tagCandidates(nc, strat)
	outcome := store.StrategyEmpty
	switch {
	case runErr != nil:
		outcome = store.StrategyError
	case len(nc) > 0:
		outcome = store.StrategyConfirmed
	case nskip != "" && !strings.Contains(nskip, "WARNING"):
		outcome = store.StrategySkipped
	}
	nucleiReason := nskip
	if runErr != nil {
		nucleiReason = runErr.Error()
	}
	// Lane G: same gate as the funnel, applied before the audit
	// write so strategy.json, store and event agree. Nuclei
	// earns "empty" only with an empty-proof marker in its skip
	// string (raw file saved + parsed + control n/a).
	outcome, nucleiReason = core.GateEmptyOutcome(outcome, core.EmptyProof{}, nucleiReason)
	if werr := strategy.WriteStrategyRecordWithReason(outDir, *strat, ctx, outcome, normalizeOutcomeReason(outcome, nucleiReason)); werr != nil {
		fmt.Printf("strategy: audit write failed (nuclei): %v\n", werr)
	}
	recordStrategyOutcomeShared(outDir, eng, *strat, ctx, outcome, nucleiReason)
	return nc, nskip, runErr
}

// recordStrategyOutcome records one selection's outcome in
// strategy_history (Phase B feedback, DESIGN.md section 6).
// Best-effort: the store is opened from outDir; an open or
// record failure is swallowed (the audit in strategy.json is
// the record of truth, the store is the learning layer).
// selectStrategy selects a strategy for one runner call
// (Brain v2 Phase C, C2, H1/H3). It returns nil (and a ctx
// carrying the call's identity) when the engine is off, the
// tool has no profile, or the budget is exhausted — the caller
// then runs its fixed baseline argv (DESIGN.md section 4.5 fallback).
// targetType may be "" — it is taken from the engine's Plan
// class when available, else "unknown". index is the tool's
// invocation index in the run (0 for the once-per-run H1
// call sites in main.go; the discovery loop passes the
// tool's position in DiscoveryTools order).
func selectStrategy(eng *strategy.Engine, runID, target, targetType, tool, phase string, index int) (*strategy.Strategy, strategy.InvocationContext) {
	if targetType == "" {
		if eng != nil && eng.Plan != nil && eng.Plan.Class != "" {
			targetType = eng.Plan.Class
		} else {
			targetType = "unknown"
		}
	}
	ctx := strategy.InvocationContext{Tool: tool, Phase: phase, Target: target, TargetType: targetType, RunID: runID, Index: index}
	if eng != nil {
		ctx.Budget = eng.Budget
	}
	if eng == nil {
		return nil, ctx
	}
	strat, err := eng.SelectWithinBudget(tool, ctx)
	if err != nil || strat == nil {
		return nil, ctx
	}
	// Brain v2 Phase C (C4, section 7.1): the selection event, at
	// Select time. Best-effort — Emit is a no-op with no
	// emitter, so CLI runs are unaffected.
	emitStrategySelected(*strat, ctx)
	return strat, ctx
}

// emitStrategySelected emits the strategy_selected event for
// one engine selection (Phase C C4, section 7.1). budgetUsed is
// ctx.Index+1; a zero ctx.Budget reads as the engine default
// (3, DefaultStrategyBudget) — the same fallback
// SelectWithinBudget applies.
func emitStrategySelected(strat strategy.Strategy, ctx strategy.InvocationContext) {
	budget := ctx.Budget
	if budget <= 0 {
		budget = strategy.DefaultStrategyBudget
	}
	events.Emit(events.StrategySelected(ctx.Tool, strat.Variants, strat.Seed, ctx.Index+1, budget, strat.HistorySource))
}

// recordRunnerOutcome records one hooked runner's outcome:
// the audit row in <outDir>/strategy.json plus the feedback
// row in strategy_history, via the engine's shared store
// when one exists (DESIGN.md section 5.5 — no per-call open/close
// churn in a long hunt). A nil strat records nothing: the
// run was the section 4.5 baseline, and the audit for a baseline
// run is the runner's own summary, not a strategy row.
// normalizeOutcomeReason (Lane A) is the single funnel rule:
// the raw runner note/skip string becomes the recorded reason
// via core.OutcomeReason -- taxonomy code for skips, redacted,
// capped, and NEVER bare "skipped" or "" for a skip.
// joinSkipReasons threads a runner's skip list into the
// strategy outcome reason (Lane C run-2: 44 strategy skips
// carried blocked:unspecified-reason because the call sites
// computed the outcome FROM these lists but never passed
// them). Distinct, order-preserving, capped by OutcomeReason.
func joinSkipReasons(skips []string) string {
	seen := map[string]bool{}
	var out []string
	for _, sk := range skips {
		sk = strings.TrimSpace(sk)
		if sk == "" || seen[sk] {
			continue
		}
		seen[sk] = true
		out = append(out, sk)
	}
	return strings.Join(out, "; ")
}

// candsSkipReason is the (candidates, skip, error) twin.
func candsSkipReason(skip string, err error) string {
	if err != nil {
		return err.Error()
	}
	return skip
}

// statsSkipReason: Stats.Skipped with an empty skip list is
// still a named reason, never unspecified.
func statsSkipReason(skips []string) string {
	if r := joinSkipReasons(skips); r != "" {
		return r
	}
	return "runner reported skipped (stats.Skipped=true) with no per-item detail"
}

func normalizeOutcomeReason(outcome string, reason ...string) string {
	raw := ""
	if len(reason) > 0 {
		raw = reason[0]
	}
	return core.OutcomeReason(outcome, raw)
}

// statusReason prefers a ToolStatus's stamped Reason, else its Note.
func statusReason(st discovery.ToolStatus) string {
	if st.Reason != "" {
		return st.Reason
	}
	return st.Note
}

// statusOutcomeReason is statusOutcome's reason twin.
func statusOutcomeReason(statuses []discovery.ToolStatus, tool string) string {
	for _, st := range statuses {
		if st.Tool == tool {
			return statusReason(st)
		}
	}
	return "tool produced no status entry (never ran)"
}

func recordRunnerOutcome(outDir string, eng *strategy.Engine, strat *strategy.Strategy, ctx strategy.InvocationContext, outcome string, reason ...string) {
	recordRunnerOutcomeWithProof(outDir, eng, strat, ctx, outcome, core.EmptyProof{}, reason...)
}

// recordRunnerOutcomeWithProof is recordRunnerOutcome with the
// runner's channel proof threaded (Lane H1 P6). The funnel
// used to gate EVERY empty with EmptyProof{}, discarding the
// proof toolStatusOutcome had just verified: katana ran OK,
// 526KB raw saved, parser ran, yet strategy recorded degraded
// empty-unproven raw-not-saved/parser-not-run -- the opposite
// of the toolrun record. Hunt runners without proof keep the
// zero proof and the gate still degrades their empty.
func recordRunnerOutcomeWithProof(outDir string, eng *strategy.Engine, strat *strategy.Strategy, ctx strategy.InvocationContext, outcome string, proof core.EmptyProof, reason ...string) {
	if strat == nil {
		return
	}
	// Lane G empty truth: hunt runners return (candidates, skip,
	// error) with no channel proof, so a default "empty" here is
	// unproven by construction. The gate records degraded
	// (learning-neutral) unless the reason carries an
	// empty-proof marker (raw saved + parser ran + control) or
	// the caller threads real proof (discovery ToolStatus).
	// Partial harvest (candidates > 0) is confirmed/productive
	// before this point and is never touched by the gate.
	rawReason := ""
	if len(reason) > 0 {
		rawReason = reason[0]
	}
	if outcome == store.StrategySkipped && strings.TrimSpace(rawReason) == "" {
		// Safety net, not a substitute for threading: a skip
		// that still arrives reasonless is named as the
		// call-site bug it is (grep-able, counted), never
		// blocked:unspecified-reason.
		rawReason = "skip-reason-missing at record site for tool " + ctx.Tool + ": runner returned skipped without a detail string"
		reason = []string{rawReason}
		fmt.Printf("strategy: WARNING skip without reason threaded for %s (call-site bug, named in journal)\n", ctx.Tool)
	}
	if gated, why := core.GateEmptyOutcome(outcome, proof, rawReason); gated != outcome {
		outcome = gated
		reason = []string{why}
	}
	if werr := strategy.WriteStrategyRecordWithReason(outDir, *strat, ctx, outcome, normalizeOutcomeReason(outcome, reason...)); werr != nil {
		fmt.Printf("strategy: audit write failed (%s): %v\n", ctx.Tool, werr)
	}
	recordStrategyOutcomeShared(outDir, eng, *strat, ctx, outcome, reason...)
}

// recordStrategyOutcomeShared records a strategy outcome via
// the engine's shared store when one exists, else a fresh
// store like recordStrategyOutcome. The shared store is NEVER
// closed here — its owner (the engine) closes it at run end.
func recordStrategyOutcomeShared(outDir string, eng *strategy.Engine, strat strategy.Strategy, ctx strategy.InvocationContext, outcome string, reason ...string) {
	why := normalizeOutcomeReason(outcome, reason...)
	if eng != nil {
		if st := eng.Store(); st != nil {
			recordStrategyOutcomeReason(outDir, strat, ctx, outcome, why, st)
			// Brain v2 Phase C (C4, section 7.1): the outcome event,
			// at record time. This is the single funnel for
			// main.go outcomes — recordRunnerOutcome and
			// runNucleiWithStrategy both record through here —
			// so one emit covers every H1/H3 runner.
			events.Emit(events.StrategyOutcomeWithReason(ctx.Tool, strat.Key(), outcome, why))
			return
		}
	}
	recordStrategyOutcomeReason(outDir, strat, ctx, outcome, why)
	events.Emit(events.StrategyOutcomeWithReason(ctx.Tool, strat.Key(), outcome, why))
}

// approveHas reports whether the --approve flag grants value.
// The engine splits --approve on commas (buildStrategyEngine
// WithHistory), so a comma list "sqli-exploit,sqlmap-deep"
// must grant sqlmap-deep — the old == checks would refuse it.
// approveHas is the one --approve parse (P0 2026-12-22):
// comma lists, repeated flags and --approve=x all count, so
// --approve payloads,graphql and --approve a --approve b mean
// the same thing at every gate. flagVal first-occurrence exact
// matching made multi-capability runs approve-blocked by
// construction.
func approveHas(args []string, value string) bool {
	if autoApproveOn(args) {
		// Per-run explicit opt-in: every capability gate is
		// approved. Scope/OOS/destructive/rate enforcement
		// stays downstream (scope-loaded target, card
		// ScopeOK, Banned ban) exactly as with an explicit
		// --approve <value>. First consultation per class is
		// audited (source=auto-approve).
		recordAutoApprovedGate(value, value, args)
		return true
	}
	for i, a := range args {
		var v string
		switch {
		case a == "--approve" && i+1 < len(args):
			v = args[i+1]
		case strings.HasPrefix(a, "--approve="):
			v = strings.TrimPrefix(a, "--approve=")
		default:
			continue
		}
		for _, part := range strings.Split(v, ",") {
			if strings.TrimSpace(part) == value {
				return true
			}
		}
	}
	return false
}

// approveList renders every --approve capability as one comma
// list for the gate's parsed approve set.
func approveList(args []string) string {
	if autoApproveOn(args) {
		return strings.Join(autoApproveGateClasses, ",")
	}
	var out []string
	for i, a := range args {
		switch {
		case a == "--approve" && i+1 < len(args):
			out = append(out, args[i+1])
		case strings.HasPrefix(a, "--approve="):
			out = append(out, strings.TrimPrefix(a, "--approve="))
		}
	}
	return strings.Join(out, ",")
}

// scopeOKForURL is the real scope result for a gate card: the
// URL host must be allowed by the run scope. An unparseable or
// hostless URL is not in scope (fail closed), never assumed.
func scopeOKForURL(s *core.Scope, rawURL string) bool {
	if s == nil {
		return false
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Hostname() == "" {
		return false
	}
	return s.HostAllowed(u.Hostname())
}

// parseHistoryAge parses --strategy-history-age (Phase C
// section 5.2): "72h", "7d", "30d", "0" (no aging). "d" means days
// (Go's time.ParseDuration has no day unit). Only called for a
// non-empty flag value; empty means the NewEngine default (30d).
func parseHistoryAge(raw string) (time.Duration, error) {
	if raw == "0" {
		return 0, nil
	}
	if strings.HasSuffix(raw, "d") {
		n, err := strconv.Atoi(strings.TrimSuffix(raw, "d"))
		if err != nil || n < 0 {
			return 0, fmt.Errorf("hunt: --strategy-history-age %q is not a duration", raw)
		}
		return time.Duration(n) * 24 * time.Hour, nil
	}
	d, err := time.ParseDuration(raw)
	if err != nil || d < 0 {
		return 0, fmt.Errorf("hunt: --strategy-history-age %q is not a duration", raw)
	}
	return d, nil
}

// candsOutcome derives the section 6.1 tool outcome for a runner
// returning (candidates, skip string, error): an error is
// "error", any candidate is "confirmed", a skip reason with
// no candidates is "skipped", a clean run with no
// candidates is "empty".
func candsOutcome(cands []core.Candidate, skip string, err error) string {
	if err != nil {
		return store.StrategyError
	}
	if len(cands) > 0 {
		return store.StrategyConfirmed
	}
	if skip != "" {
		return store.StrategySkipped
	}
	return store.StrategyEmpty
}

// mapOutcome derives the section 6.1 tool outcome for a runner
// returning (candidates, summary map, skips): candidates
// first (a partial success with candidates is confirmed),
// then a non-empty skips list with zero candidates.
func mapOutcome(cands []core.Candidate, skips []string) string {
	if len(cands) > 0 {
		return store.StrategyConfirmed
	}
	if len(skips) > 0 {
		return store.StrategySkipped
	}
	return store.StrategyEmpty
}

// toolStatusOutcome derives the section 6.1 tool outcome for a
// ToolStatus-only runner (discovery): it produces no
// candidates by design, so Ran=true records "empty" —
// literally true per the store's definition ("the tool ran
// and produced 0 candidates"); !Ran is "skipped".
// Lane A outcome truth (19 Dec 2026): productive when surface
// was produced (parsed/new items > 0 -- partial harvest on a
// failed run still counts, the failure stays in the reason);
// failed/timeout is error, never masked as empty; degraded-empty
// is degraded (learning-neutral); only a clean run with output
// on some channel and 0 parsed is empty.
func toolStatusOutcome(st discovery.ToolStatus) string {
	if !st.Ran {
		return store.StrategySkipped
	}
	if st.EffectiveParsed() > 0 || st.EffectiveNewItems() > 0 {
		return store.StrategyProductive
	}
	switch st.Status {
	case "failed", "timeout":
		return store.StrategyError
	case "degraded-empty":
		return store.StrategyDegraded
	case "skipped":
		return store.StrategySkipped
	}
	if st.ExitCode != 0 {
		return store.StrategyError
	}
	if gated, _ := core.GateEmptyOutcome(store.StrategyEmpty, emptyProofForStatus(st), st.Reason); gated != store.StrategyEmpty {
		return store.StrategyDegraded
	}
	return store.StrategyEmpty
}

// emptyProofForStatus is the ONE ToolStatus -> EmptyProof
// mapping (Lane H1 P6), shared by toolStatusOutcome and the
// record funnel so the proof that earned "empty" is the proof
// the strategy record carries -- never re-gated against zero.
func emptyProofForStatus(st discovery.ToolStatus) core.EmptyProof {
	// Lane G empty truth: "empty" needs channel proof -- raw
	// saved, parser ran, benign control where applicable, and
	// an answer on some channel. A clean status with output
	// bytes is that answer (parser refinement stamped it);
	// an unstamped zero-channel run is degraded, never empty.
	proof := core.EmptyProof{
		RawSaved:          st.RawSaved,
		RawPath:           st.RawPath,
		ParserRan:         st.ParserRan,
		Parsed:            st.EffectiveParsed(),
		ParsedKnown:       st.ParserRan,
		ControlApplicable: st.ControlApplicable,
		ControlRan:        st.ControlRan,
		ExitCode:          st.ExitCode,
		ChannelBytes:      st.StdoutBytes + st.StderrBytes + st.FileBytes,
		SummaryVerdict:    st.OutputChannel == string(core.ChannelSummary),
	}
	if proof.ChannelBytes > 0 || proof.SummaryVerdict {
		// Channel answered and parsed 0 (parsed > 0 returned
		// productive above): the answer itself is the raw
		// evidence, refinement was the parse.
		proof.RawSaved = true
		proof.ParserRan = true
		proof.ParsedKnown = true
	}
	return proof
}

// recordStatusOutcome records one discovery ToolStatus outcome
// WITH its proof threaded (P6). Every discover record site
// that derived the outcome from a ToolStatus goes through
// here (or the list twin), so a proven run can never record
// empty-unproven.
func recordStatusOutcome(outDir string, eng *strategy.Engine, strat *strategy.Strategy, ctx strategy.InvocationContext, st discovery.ToolStatus) {
	recordRunnerOutcomeWithProof(outDir, eng, strat, ctx, toolStatusOutcome(st), emptyProofForStatus(st), statusReason(st))
}

// recordStatusListOutcome is recordStatusOutcome for runners
// returning a status list (RunPorts/RunSubdomains); a missing
// entry means the tool never ran (skipped, named).
func recordStatusListOutcome(outDir string, eng *strategy.Engine, strat *strategy.Strategy, ctx strategy.InvocationContext, statuses []discovery.ToolStatus, tool string) {
	for _, st := range statuses {
		if st.Tool == tool {
			recordStatusOutcome(outDir, eng, strat, ctx, st)
			return
		}
	}
	recordRunnerOutcome(outDir, eng, strat, ctx, store.StrategySkipped, "tool produced no status entry (never ran)")
}

// stratFragments renders a selected strategy as the fragment
// slice the discovery functions take (nil = section 4.5 baseline).
// Discovery cannot take *strategy.Strategy itself (the
// strategy -> store -> discovery import cycle) — it takes
// the rendered fragments, already placeholder-substituted
// by the engine.
func stratFragments(strat *strategy.Strategy) []string {
	if strat == nil {
		return nil
	}
	return strat.Fragments
}

// statusOutcome finds one tool's status in a returned status
// list (RunPorts/RunSubdomains) and derives its section 6.1 outcome:
// a missing entry means the tool never ran ("skipped").
func statusOutcome(statuses []discovery.ToolStatus, tool string) string {
	for _, st := range statuses {
		if st.Tool == tool {
			return toolStatusOutcome(st)
		}
	}
	return store.StrategySkipped
}

// sliceOutcome derives the section 6.1 tool outcome for a runner
// returning (items, ToolStatus): any item is "confirmed".
func sliceOutcome(items []string, st discovery.ToolStatus) string {
	// Lane A: discovery items are surface, not confirmed
	// candidates -- productive (promotes like confirmed).
	// Partial items on a failed run: productive, fail in reason.
	if len(items) > 0 {
		return store.StrategyProductive
	}
	return toolStatusOutcome(st)
}

// confirmStatsOutcome derives the section 6.1 tool outcome for the
// ghauri/nosqli confirmers (Checked/Confirmed/SkippedAll):
// SkippedAll is "skipped", any confirmation is "confirmed".
func confirmStatsOutcome(confirmed int, skippedAll bool) string {
	if skippedAll {
		return store.StrategySkipped
	}
	if confirmed > 0 {
		return store.StrategyConfirmed
	}
	return store.StrategyEmpty
}

// countSQLMapConfirmed counts the candidates sqlmap
// confirmed: ConfirmSQLIWithSQLMapOpts annotates Proof with
// "sqlmap: confirmed <techniques>" per confirmed candidate.
func countSQLMapConfirmed(cands []core.Candidate) int {
	n := 0
	for _, cd := range cands {
		if strings.Contains(cd.Proof, "sqlmap: confirmed") {
			n++
		}
	}
	return n
}

// statsOutcome derives the section 6.1 tool outcome for a runner
// returning (Stats, skips) where Stats carries Skipped:
// a skipped run is "skipped", anything else that ran is
// "empty" (these runners are record-only — no candidates).
func statsOutcome(skipped bool, skips []string) string {
	if skipped || len(skips) > 0 {
		return store.StrategySkipped
	}
	return store.StrategyEmpty
}

// sqlmapExploitOutcome derives the section 6.1 tool outcome for the
// sqlmap-exploit runners (SQLMapExploitStats, skips): any
// succeeded operation is "confirmed" (the tool produced a
// result — os-cmd output, a file, a query row).
func sqlmapExploitOutcome(st external.SQLMapExploitStats, skips []string) string {
	if st.Succeeded > 0 {
		return store.StrategyConfirmed
	}
	if st.SkippedN > 0 || len(skips) > 0 {
		return store.StrategySkipped
	}
	return store.StrategyEmpty
}

// mapStatsOutcome derives the section 6.1 tool outcome for a runner
// returning (summary map, skips) — commix, sqlmap, sqlmap,
// weevely, braa: the map carries "succeeded"/"skipped" int
// counts (runCommixOp shape); any success is "confirmed".
func mapStatsOutcome(m map[string]any, skips []string) string {
	if n, ok := m["succeeded"].(int); ok && n > 0 {
		return store.StrategyConfirmed
	}
	if n, ok := m["skipped"].(int); ok && n > 0 {
		return store.StrategySkipped
	}
	if len(skips) > 0 {
		return store.StrategySkipped
	}
	return store.StrategyEmpty
}

// countOutcome derives the section 6.1 tool outcome for a runner
// returning a result count plus a ToolStatus (cut-cdn): any
// result is "confirmed".
func countOutcome(n int, st discovery.ToolStatus) string {
	if n > 0 {
		return store.StrategyProductive
	}
	return toolStatusOutcome(st)
}

// arjunOutcome derives the section 6.1 tool outcome for arjun
// (ArjunSummary, skip): any newly mined param is "confirmed".
func arjunOutcome(sum external.ArjunSummary, skip string) string {
	if skip != "" {
		return store.StrategySkipped
	}
	if sum.NewParamsTotal > 0 {
		return store.StrategyConfirmed
	}
	return store.StrategyEmpty
}

// dirsearchOutcome derives the section 6.1 tool outcome for
// dirsearch (DirsearchSummary, skip): any found path is
// "confirmed".
func dirsearchOutcome(sum external.DirsearchSummary, skip string) string {
	if skip != "" {
		return store.StrategySkipped
	}
	if sum.TotalResults > 0 {
		return store.StrategyConfirmed
	}
	if !sum.Ran {
		return store.StrategySkipped
	}
	return store.StrategyEmpty
}

// discoverToolStatus is the select+run+record wrapper for
// ToolStatus-only discover runners (cmdDiscover one-liners):
// it selects the tool's strategy, runs it with that strat,
// and records the outcome. The runner's own outDir is
// unchanged; outDir is the run root for the audit/history.
// discoverBudget is the Lane D phase budget for the running
// cmdDiscover (nil outside it). discoverToolStatus is the single
// gate every optional discover tail tool passes through.
var discoverBudget *phasebudget.Budget

func discoverToolStatus(outDir string, eng *strategy.Engine, runID, target, tool string, index int, run func(strat *strategy.Strategy) discovery.ToolStatus) discovery.ToolStatus {
	strat, ctx := selectStrategy(eng, runID, target, "", tool, "discover", index)
	if discoverBudget != nil && !discoverBudget.Allow(tool) {
		st := discovery.ToolStatus{Tool: tool, Found: true, Ran: false, Status: "skipped", ExitCode: -1,
			Note: tool + " skipped: " + discoverBudget.SkipReasonFor(tool)}
		recordStatusOutcome(outDir, eng, strat, ctx, st)
		return st
	}
	st := run(strat)
	recordStatusOutcome(outDir, eng, strat, ctx, st)
	return st
}

// recordStrategyOutcome keeps its pre-Lane-A signature (tests
// call it); the reason-carrying twin below is the funnel.
func recordStrategyOutcome(outDir string, strat strategy.Strategy, ctx strategy.InvocationContext, outcome string, shared ...*store.Store) {
	recordStrategyOutcomeReason(outDir, strat, ctx, outcome, normalizeOutcomeReason(outcome), shared...)
}

// Lane A: reason is the already-normalized outcome reason; it
// lands in the store row's Note.
func recordStrategyOutcomeReason(outDir string, strat strategy.Strategy, ctx strategy.InvocationContext, outcome string, reason string, shared ...*store.Store) {
	if outDir == "" {
		outDir = "."
	}
	// Brain v2 Phase C (C2, section 5.5): the caller may pass the
	// engine's shared store (via Engine.Store()); a nil or
	// absent shared store opens a fresh one, as before. The
	// shared store is NEVER closed here — its owner (the
	// engine) closes it at run end.
	var st *store.Store
	if len(shared) > 0 && shared[0] != nil {
		st = shared[0]
	} else {
		var err error
		st, err = store.Open(store.DefaultPath(outDir))
		if err != nil {
			return
		}
		// The store opened here must be closed: every call leaked
		// a handle (and a Windows file lock on shikari.db) before
		// this — Brain v2 Phase B fixround: the ffuf/nuclei pilot
		// tests failed their TempDir cleanup on the laptop because
		// this handle stayed open.
		defer st.Close()
	}
	_ = st.RecordStrategy(store.StrategyRecord{
		Tool: strat.Tool, TargetType: ctx.TargetType,
		Variants: strat.Variants, Outcome: outcome, Note: reason,
	})
}

// tagCandidates stamps the strategy tag (Phase C section 5.3) onto
// candidates a hooked runner just created: StrategyKey is
// strat.Key() (the strategy hash), StrategyTool the profile
// name, StrategyVariants the variant IDs. A nil strat leaves
// the candidates untagged (the section 4.5 baseline — validate
// treats them as untagged, no feedback row). The proof string
// is NOT changed: the tag is metadata, not evidence.
func tagCandidates(cands []core.Candidate, strat *strategy.Strategy) []core.Candidate {
	if strat == nil {
		return cands
	}
	key := strat.Key()
	for i := range cands {
		cands[i].StrategyKey = key
		cands[i].StrategyTool = strat.Tool
		cands[i].StrategyVariants = append([]string{}, strat.Variants...)
	}
	return cands
}

// recordValidateFeedback records one validate verdict as
// strategy feedback (Phase C section 6.1) — called from
// emitVerdict, the single place every verdict is emitted.
// Untagged candidates record nothing. A tagged candidate
// records a SECOND strategy_history row (append-only; the
// lookup's recency rule makes the newer rejected row win over
// the older tool-time confirmed row) and updates the audit
// trail's validate_outcome via UpdateStrategyOutcome.
// Best-effort: a store or audit failure never fails validate.
// TargetType comes from targettype-plan.json in the run dir
// (best-effort, "unknown" fallback — the RecordWAFBypass
// empty-targetType rule). dir is the run dir (cmdValidate
// runs in it, so "."). The store handle opened here is
// closed (validate is short-lived; per-call open/close is
// acceptable there, section 6.1).
func recordValidateFeedback(dir string, cd core.Candidate, verdict string) {
	if cd.StrategyKey == "" || cd.StrategyTool == "" {
		return
	}
	if verdict != store.StrategyConfirmed && verdict != store.StrategyRejected {
		return
	}
	if dir == "" {
		dir = "."
	}
	targetType := "unknown"
	if p, err := targettype.LoadPlan(dir); err == nil && p.Class != "" {
		targetType = p.Class
	}
	variants := cd.StrategyVariants
	if len(variants) == 0 {
		variants = []string{cd.StrategyKey}
	}
	if st, err := store.Open(store.DefaultPath(dir)); err == nil {
		_ = st.RecordStrategy(store.StrategyRecord{
			Tool: cd.StrategyTool, TargetType: targetType,
			Strategy: cd.StrategyKey, Variants: variants,
			Outcome: verdict,
		})
		_ = st.Close()
	}
	_ = strategy.UpdateStrategyOutcome(dir, cd.StrategyKey, verdict)
	// Brain v2 Phase C (C4, section 7.1): the validate-time outcome
	// event, at record time. A tool-time outcome event for the
	// same selection already fired at recordStrategyOutcome —
	// the TUI counts only the first outcome per selection, and
	// the latest outcome wins in the inspector (the validate
	// verdict is the final word on the strategy).
	events.Emit(events.StrategyOutcome(cd.StrategyTool, cd.StrategyKey, verdict))
}

// externalTailWanted decides the external-tools tail (wave8):
// --no-external always skips; --external always runs; otherwise
// an explicit single-module hunt skips (the user asked for that
// module, not a 20-minute scanner tail) and every other hunt
// runs it. Returns the honest skip reason.
func externalTailWanted(args []string, mods []string) (bool, string) {
	if hasFlag(args, "--no-external") {
		return false, "--no-external given"
	}
	if hasFlag(args, "--external") || hasFlag(args, "--all-tools") { // Lane C: --all-tools schedules the external tail too
		return true, ""
	}
	if flagVal(args, "--modules", "") != "" {
		nonEmpty := 0
		for _, m := range mods {
			if strings.TrimSpace(m) != "" {
				nonEmpty++
			}
		}
		if nonEmpty == 1 {
			return false, "single-module hunt (" + strings.TrimSpace(mods[0]) + ") - external tail not requested; pass --external to run nuclei/dalfox/nikto/wpscan"
		}
	}
	return true, ""
}

// externalTailTimeout is the external tail deadline:
// SHIKARI_EXTERNAL_TIMEOUT_MINUTES, default 15, clamped 1-60.
func externalTailTimeout() time.Duration {
	v := os.Getenv("SHIKARI_EXTERNAL_TIMEOUT_MINUTES")
	if v == "" {
		return 15 * time.Minute
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 1 || n > 60 {
		return 15 * time.Minute
	}
	return time.Duration(n) * time.Minute
}

// startExternalHeartbeat prints a stdout heartbeat every 30s
// (SHIKARI_EXTERNAL_HEARTBEAT_SECONDS overrides, for tests) so
// hunt.log is never silent during the external tail. It stops
// on the returned func or after the deadline, whichever first.
func startExternalHeartbeat(deadline time.Duration) func() {
	interval := 30 * time.Second
	if v := os.Getenv("SHIKARI_EXTERNAL_HEARTBEAT_SECONDS"); v != "" {
		if n, err := strconv.Atoi(v); err == nil && n >= 1 && n <= 300 {
			interval = time.Duration(n) * time.Second
		}
	}
	done := make(chan struct{})
	start := time.Now()
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-done:
				return
			case <-ticker.C:
				elapsed := time.Since(start).Round(time.Second)
				if elapsed > deadline {
					return
				}
				snap := events.ProgressSnapshot()
				lastAgo := "never"
				if !snap.LastProgress.IsZero() {
					lastAgo = time.Since(snap.LastProgress).Round(time.Second).String() + " ago"
				}
				// Lane C: truthful counters, not elapsed-only;
				// this print is NOT progress, never notes it.
				fmt.Printf("tools: external tail still running (%s elapsed, deadline %s, tool events %d, last measured progress %s) - candidates so far are merged in candidates.json\n", elapsed, deadline, snap.ToolEvents, lastAgo)
			}
		}
	}()
	var once sync.Once
	return func() { once.Do(func() { close(done) }) }
}

// writeCandidatesSnapshot merges candidates-so-far into
// candidates.json (deduped) at a hunt phase boundary, so a
// kill/timeout in a later phase never loses earlier candidates.
// Best-effort: the final write at hunt end is authoritative.
func writeCandidatesSnapshot(runDir string, cands []core.Candidate, phase string) {
	deduped, _ := dedupCandidates(append([]core.Candidate{}, cands...))
	if deduped == nil {
		deduped = []core.Candidate{}
	}
	if err := writeJSON(filepath.Join(runDir, "candidates.json"), deduped); err == nil {
		fmt.Printf("hunt: %s checkpoint - %d distinct candidate(s) merged to candidates.json\n", phase, len(deduped))
	}
}

// huntFamily is one hunt module family and its hunter count.
type huntFamily struct {
	name  string
	total int
}

// huntFamilies derives family hunter totals from the embedded
// brains registry (fix wave lane B, finding B4): BC hunters count
// under bugclasses, PSW under psw, H hunters under their module.
// a05 has no brain -- it is a non-hunter module and totals 0.
// Sum is the 112 hunt-runnable hunters (122 - 10 non-hunt-module;
// NEXT31 H61 share-link is hunt-runnable).
// Registry load failure falls back to the same corrected counts,
// never the old overcounted table.
func huntFamilies() []huntFamily {
	names := []string{"a01", "a05", "h02", "h05", "h06", "h08",
		"h16_clientside", "pack-live", "pack-inventory", "ai-pack",
		"share-link", "bugclasses", "psw"}
	totals := map[string]int{}
	if reg, err := hunters.LoadEmbedded(); err == nil {
		for _, b := range reg.All() {
			switch b.Family {
			case "BC":
				totals["bugclasses"]++
			case "PSW":
				totals["psw"]++
			default:
				totals[b.Module]++
			}
		}
	} else {
		totals = map[string]int{"a01": 1, "a05": 0, "h02": 1, "h05": 1,
			"h06": 1, "h08": 1, "h16_clientside": 1, "pack-live": 14,
			"pack-inventory": 23, "ai-pack": 7, "share-link": 1,
			"bugclasses": 46, "psw": 15}
	}
	out := make([]huntFamily, 0, len(names))
	for _, n := range names {
		out = append(out, huntFamily{name: n, total: totals[n]})
	}
	return out
}

// nonHuntHunterSkip is one explicit skipped record for a hunter
// owned by another command (fix wave lane B, finding B5).
type nonHuntHunterSkip struct {
	id     string
	module string
	reason string
}

// nonHuntHunterSkips lists every hunter whose module is not a
// hunt module, with its owning command. H30/H48/H55/H59 already
// got inventory skip notes when pack-inventory ran; H03/H12/H24/
// H36/H41/H60 got nothing. All 10 now journal at hunt start.
// A registry cross-check test keeps this list in sync with
// brains.json.
func nonHuntHunterSkips() []nonHuntHunterSkip {
	rows := []struct{ id, name, module, owner string }{
		{"H03", "OTPwn", "burp-otp", "burp"},
		{"H12", "TriagerLens", "validate", "validate"},
		{"H24", "Continuity Hunter", "discover", "discover"},
		{"H30", "Remediation Hunter", "report", "report"},
		{"H36", "Self-Defense Hunter", "truth", "truth"},
		{"H41", "CRA and Disclosure Hunter", "report", "report"},
		{"H48", "CWE Schema Hunter", "validate", "validate"},
		{"H55", "Payload Provenance Hunter", "truth", "truth"},
		{"H59", "Scoring Calibration Hunter", "validate", "validate"},
		{"H60", "Document Truth Hunter", "truth", "truth"},
	}
	out := make([]nonHuntHunterSkip, 0, len(rows))
	for _, r := range rows {
		out = append(out, nonHuntHunterSkip{id: r.id, module: r.module,
			reason: "other-command: " + r.id + " " + r.name + " is owned by `shikari " + r.owner + "` (module " + r.module + "), not hunt -- skipped in hunt, not covered"})
	}
	return out
}

// journalTailSkip writes the run-journal record for one external
// tail tool that did not run (fix wave lane B): gxss/airixss/
// afrog/afrog/jsleak/xsser skip strings used to reach only the
// skips slice, so accounting showed unexplained no-record while
// dalfox journaled blocked. Dedup by tool+reason in
// RecordToolRun keeps runner-level + choke-point reporting at
// exactly one record. Returns the classified journal status.
func journalTailSkip(tool, reason string) string {
	status := core.ClassifyToolSkip(reason)
	core.RecordToolSkip(tool, "tools_"+tool, status, reason)
	return status
}

func journalTailSkips(tool string, skips []string) {
	for _, sk := range skips {
		journalTailSkip(tool, sk)
	}
}

// runExternalTools runs the wired external tools (nuclei,
// gxss/airixss, dalfox, ...) against the scoped inventory.
// eng is the Brain v2 strategy engine (Phase B): nil means the
// pilot tools run their fixed argv (old behaviour); non-nil
// means nuclei gets an engine-selected strategy (budget 3,
// deterministic seed). runID is the per-run identifier that
// seeds the selection (strategy.NewRunID format). The other
// tools are unaffected by the engine in Phase B.
func runExternalTools(c *core.Client, inv discovery.Inventory, payloadMode bool, s *core.Scope, opts core.RunOptions, outDir string, eng *strategy.Engine, runID string, deadline time.Time) ([]core.Candidate, []string) {
	header := h1Header(s)
	// Scope guard (tools lane, 2026-11-27): the inventory can hold
	// out-of-scope hosts (deep-page extracts external links, e.g.
	// fonts.googleapis.com in the TUI session 20261126, which
	// dalfox then probed with XSS payloads). Nuclei/dalfox must
	// never probe them: filter the inventory to in-scope hosts
	// before any external tool runs. Hostname() strips the port
	// (127.0.0.1:3000 -> 127.0.0.1) so HostAllowed matches.
	if s != nil {
		scoped := inv
		scoped.Endpoints = nil
		for _, ep := range inv.Endpoints {
			u, err := url.Parse(ep.URL)
			if err != nil || u.Host == "" {
				continue
			}
			if s.HostAllowed(u.Hostname()) {
				scoped.Endpoints = append(scoped.Endpoints, ep)
			}
		}
		inv = scoped
	}
	var cands []core.Candidate
	var skips []string
	// fix20261221 deadline checkpoints: nuclei + dalfox run
	// first (highest yield); after that, each tool group checks
	// the deadline and remaining tools are named skips, never
	// silently dropped by a watchdog kill.
	// next20261222 scheduler shard checkpoint-resume.
	sched := external.OpenScheduler(outDir)
	// next2 scheduler coverage: every external-tail tool gets
	// a shard checkpoint (running -> done|partial), not just
	// nuclei/dalfox. Resume-skip: nuclei/dalfox/laneN4/xsser.
	shardEnd := func(tool string, partial bool) {
		if partial {
			sched.Mark(tool, "partial", "")
		} else {
			sched.Mark(tool, "done", "")
		}
	}
	expired := func(remaining ...string) bool {
		if deadline.IsZero() || time.Now().Before(deadline) {
			return false
		}
		for _, t := range remaining {
			skips = append(skips, t+": external-tail deadline reached before this tool ran (named, not clean)")
			journalTailSkip(t, "external-tail deadline reached before this tool ran")
			sched.Mark(t, "deferred", "external-tail deadline")
		}
		return true
	}
	nucleiResumeDone := sched.Done("nuclei")
	dalfoxResumeDone := sched.Done("dalfox")
	if !nucleiResumeDone {
		sched.Mark("nuclei", "running", "")
	}
	// Brain v2 Phase B (nuclei pilot): with an engine, select a
	// strategy and run nuclei with it; the selection + outcome
	// are recorded in strategy.json (audit) and strategy_history
	// (feedback). Without an engine, the fixed baseline runs
	// (old behaviour, byte-for-byte).
	core.SetCaptureLabel("tools_nuclei")
	var nc []core.Candidate
	var nskip string
	var err error
	if nucleiResumeDone {
		nskip = "scheduler resume: shard already done in this run dir, not re-run"
	} else {
		nc, nskip, err = runNucleiWithStrategy(inv, header, opts, outDir, eng, runID, s)
	}
	core.SetCaptureLabel("")
	if err != nil {
		core.RecordCoverage(core.CoverageRecord{Stage: core.StageHunt, Host: s.Target, Family: "external-tools", Hunter: "nuclei", Outcome: "degraded", Reason: "timeout", HuntersTotal: 2})
	} else if len(nc) == 0 && nskip != "" {
		core.RecordCoverage(core.CoverageRecord{Stage: core.StageHunt, Host: s.Target, Family: "external-tools", Hunter: "nuclei", Outcome: "blocked", Reason: "tool-missing", HuntersTotal: 2})
	} else {
		core.RecordCoverage(core.CoverageRecord{Stage: core.StageHunt, Host: s.Target, Family: "external-tools", Hunter: "nuclei", Outcome: "ran", HuntersTotal: 2, CandidateCount: len(nc)})
	}
	if err != nil {
		skips = append(skips, "nuclei: "+err.Error())
		sched.Mark("nuclei", "partial", "error: "+err.Error())
	} else if nskip != "" && len(nc) == 0 {
		// NEXT21: a skip is not a run. Journal it (dalfox
		// parity) so the registry folds THIS verdict, print it
		// as a skip (never "0 finding(s)"), and mark the shard
		// partial -- not done -- so the next hunt in this run
		// dir retries after install/templates land instead of
		// resume-skipping forever on a stale not-installed.
		journalTailSkip("nuclei", nskip)
		skips = append(skips, "nuclei: "+nskip)
		fmt.Printf("tools skip: nuclei: %s\n", nskip)
		sched.Mark("nuclei", "partial", nskip)
	} else {
		// phase374 reconcile: nskip may be a WARNING note returned
		// WITH candidates (1-template coverage warning); candidates
		// must never be dropped because a warning exists.
		cands = append(cands, nc...)
		if nskip != "" {
			skips = append(skips, "nuclei: "+nskip)
		}
		fmt.Printf("tools: nuclei %d finding(s)\n", len(nc))
		sched.Mark("nuclei", "done", "")
	}
	// fix20261221: dalfox second, right after nuclei (highest-yield pair first; deadline checkpoints after).
	dalfoxStrat, dalfoxCtx := selectStrategy(eng, runID, s.Target, "", "dalfox", "hunt", 0)
	core.SetCaptureLabel("tools_dalfox")
	var dc []core.Candidate
	var dskip string
	if dalfoxResumeDone {
		dskip = "scheduler resume: shard already done in this run dir, not re-run"
	} else {
		dc, dskip, err = external.RunDalfox(inv, payloadMode, header, dalfoxStrat)
	}
	core.SetCaptureLabel("")
	if err != nil {
		core.RecordCoverage(core.CoverageRecord{Stage: core.StageHunt, Host: s.Target, Family: "external-tools", Hunter: "dalfox", Outcome: "degraded", Reason: "timeout", HuntersTotal: 2})
	} else if dskip != "" {
		core.RecordCoverage(core.CoverageRecord{Stage: core.StageHunt, Host: s.Target, Family: "external-tools", Hunter: "dalfox", Outcome: "skipped", Reason: "approve-denied", HuntersTotal: 2})
	} else {
		core.RecordCoverage(core.CoverageRecord{Stage: core.StageHunt, Host: s.Target, Family: "external-tools", Hunter: "dalfox", Outcome: "ran", HuntersTotal: 2, CandidateCount: len(dc)})
	}
	recordRunnerOutcome(outDir, eng, dalfoxStrat, dalfoxCtx, candsOutcome(dc, dskip, err), candsSkipReason(dskip, err))
	if err != nil {
		skips = append(skips, "dalfox: "+err.Error())
	} else if dskip != "" {
		journalTailSkip("dalfox", dskip)
		skips = append(skips, "dalfox: "+dskip)
	} else {
		cands = append(cands, tagCandidates(dc, dalfoxStrat)...)
		fmt.Printf("tools: dalfox %d finding(s)\n", len(dc))
		sched.Mark("dalfox", "done", "")
	}
	if expired("gxss", "airixss", "trufflehog", "jsluice", "jsleak", "jsubfinder", "gitleaks", "afrog", "xsser") {
		return cands, skips
	}
	// Gxss pre-filter + airixss (wire-all Phase 2 Batch 5,
	// 2026-11-28): gxss checks benign-marker reflection over up
	// to 10 param URLs BEFORE dalfox spends its probes; airixss
	// checks confirm(1) reflection over up to 5. Both are
	// payload-gated (payloadMode) and return reflection-only
	// candidates — validate rejects them like dalfox.
	sched.Mark("gxss", "running", "")
	gxStrat, gxCtx := selectStrategy(eng, runID, s.Target, "", "gxss", "hunt", 0)
	gxCands, _, gxSkips := external.RunGxss(c, inv, s, payloadMode, outDir, gxStrat)
	recordRunnerOutcome(outDir, eng, gxStrat, gxCtx, mapOutcome(gxCands, gxSkips), joinSkipReasons(gxSkips))
	shardEnd("gxss", len(gxSkips) > 0)
	if len(gxSkips) > 0 {
		journalTailSkips("gxss", gxSkips)
		for _, sk := range gxSkips {
			skips = append(skips, "gxss: "+sk)
		}
	} else {
		cands = append(cands, tagCandidates(gxCands, gxStrat)...)
		fmt.Printf("tools: gxss %d finding(s)\n", len(gxCands))
	}
	sched.Mark("airixss", "running", "")
	axStrat, axCtx := selectStrategy(eng, runID, s.Target, "", "airixss", "hunt", 0)
	axCands, _, axSkips := external.RunAirixss(c, inv, s, payloadMode, outDir, axStrat)
	recordRunnerOutcome(outDir, eng, axStrat, axCtx, mapOutcome(axCands, axSkips), joinSkipReasons(axSkips))
	shardEnd("airixss", len(axSkips) > 0)
	if len(axSkips) > 0 {
		journalTailSkips("airixss", axSkips)
		for _, sk := range axSkips {
			skips = append(skips, "airixss: "+sk)
		}
	} else {
		cands = append(cands, tagCandidates(axCands, axStrat)...)
		fmt.Printf("tools: airixss %d finding(s)\n", len(axCands))
	}
	if expired("trufflehog", "jsluice", "jsleak", "jsubfinder", "gitleaks", "afrog", "xsser") {
		return cands, skips
	}
	// Trufflehog (tools lane, 2026-11-27): secret scan over the
	// inventory's JavaScript files, fetched through the
	// scope-guarded client. The inventory was already filtered to
	// in-scope hosts above, and RunTrufflehog filters again.
	sched.Mark("trufflehog", "running", "")
	thStrat, thCtx := selectStrategy(eng, runID, s.Target, "", "trufflehog", "hunt", 0)
	tc, tskip, err := external.RunTrufflehog(c, inv, s, thStrat)
	recordRunnerOutcome(outDir, eng, thStrat, thCtx, candsOutcome(tc, tskip, err), candsSkipReason(tskip, err))
	shardEnd("trufflehog", err != nil || tskip != "")
	if err != nil {
		skips = append(skips, "trufflehog: "+err.Error())
	} else if tskip != "" {
		journalTailSkip("trufflehog", tskip)
		skips = append(skips, "trufflehog: "+tskip)
	} else {
		cands = append(cands, tagCandidates(tc, thStrat)...)
		fmt.Printf("tools: trufflehog %d finding(s)\n", len(tc))
	}
	// JS secret scanners + gitleaks (wire-all Phase 2 Batch 3,
	// 2026-11-28): jsluice/jsleak/jsubfinder scan the inventory's
	// JavaScript files (staged through the scope-guarded client;
	// jsleak/jsubfinder fetch the pre-filtered URLs themselves),
	// gitleaks runs only behind its exposed-.git gate. All four
	// return Low/Medium CWE-798 candidates with sha256-only
	// proofs (the trufflehog contract); a missing binary, a
	// missing patterns/signatures file, or a closed gitleaks
	// gate is a skip with a reason, never a hunt failure.
	// secretz is deliberately NOT wired: lc/secretz is a Travis
	// CI org scanner, not a JS secret scanner (see REPORT.md).
	// Distinct invocation indexes (follow-up to the js-secrets
	// identity collision, 2026-12-04): the engine seeds by
	// sha256(target|tool|runID|index), so three selections with
	// the same tool ("js-secrets") and the same index 0 drew the
	// same seed and recorded three identical strategy rows (same
	// seed, same variants) — the audit trail could not tell which
	// tool ran. PlanAll's own rule is one index per tool, so the
	// three tools take 0/1/2. The tool key stays "js-secrets"
	// (the profile lookup is by tool name); only the seed changes.
	sched.Mark("jsluice", "running", "")
	jsluiceStrat, jsluiceCtx := selectStrategy(eng, runID, s.Target, "", "js-secrets", "hunt", 0)
	jc, jskip, err := external.RunJSLuice(c, inv, s, outDir, jsluiceStrat)
	recordRunnerOutcome(outDir, eng, jsluiceStrat, jsluiceCtx, candsOutcome(jc, jskip, err), candsSkipReason(jskip, err))
	shardEnd("jsluice", err != nil || jskip != "")
	if err != nil {
		skips = append(skips, "jsluice: "+err.Error())
	} else if jskip != "" {
		journalTailSkip("jsluice", jskip)
		skips = append(skips, "jsluice: "+jskip)
	} else {
		cands = append(cands, tagCandidates(jc, jsluiceStrat)...)
		fmt.Printf("tools: jsluice %d finding(s)\n", len(jc))
	}
	sched.Mark("jsleak", "running", "")
	jsleakStrat, jsleakCtx := selectStrategy(eng, runID, s.Target, "", "js-secrets", "hunt", 1)
	lc, lskip, err := external.RunJSLeak(c, inv, s, outDir, jsleakStrat)
	recordRunnerOutcome(outDir, eng, jsleakStrat, jsleakCtx, candsOutcome(lc, lskip, err), candsSkipReason(lskip, err))
	shardEnd("jsleak", err != nil || lskip != "")
	if err != nil {
		skips = append(skips, "jsleak: "+err.Error())
	} else if lskip != "" {
		journalTailSkip("jsleak", lskip)
		skips = append(skips, "jsleak: "+lskip)
	} else {
		cands = append(cands, tagCandidates(lc, jsleakStrat)...)
		fmt.Printf("tools: jsleak %d finding(s)\n", len(lc))
	}
	sched.Mark("jsubfinder", "running", "")
	jsubStrat, jsubCtx := selectStrategy(eng, runID, s.Target, "", "js-secrets", "hunt", 2)
	sc, sskip, err := external.RunJSubfinder(inv, s, outDir, jsubStrat)
	recordRunnerOutcome(outDir, eng, jsubStrat, jsubCtx, candsOutcome(sc, sskip, err), candsSkipReason(sskip, err))
	shardEnd("jsubfinder", err != nil || sskip != "")
	if err != nil {
		skips = append(skips, "jsubfinder: "+err.Error())
	} else if sskip != "" {
		journalTailSkip("jsubfinder", sskip)
		skips = append(skips, "jsubfinder: "+sskip)
	} else {
		cands = append(cands, tagCandidates(sc, jsubStrat)...)
		fmt.Printf("tools: jsubfinder %d finding(s)\n", len(sc))
	}
	sched.Mark("gitleaks", "running", "")
	glStrat, glCtx := selectStrategy(eng, runID, s.Target, "", "gitleaks", "hunt", 0)
	gc, gskip, err := external.RunGitleaks(c, inv, s, outDir, glStrat)
	recordRunnerOutcome(outDir, eng, glStrat, glCtx, candsOutcome(gc, gskip, err), candsSkipReason(gskip, err))
	shardEnd("gitleaks", err != nil || gskip != "")
	if err != nil {
		skips = append(skips, "gitleaks: "+err.Error())
	} else if gskip != "" {
		journalTailSkip("gitleaks", gskip)
		skips = append(skips, "gitleaks: "+gskip)
	} else {
		cands = append(cands, tagCandidates(gc, glStrat)...)
		fmt.Printf("tools: gitleaks %d finding(s)\n", len(gc))
	}
	// Afrog + afrog (wire-all Phase 2 Batch 5, 2026-11-28):
	// signature-only scanners, nuclei shape — every hunt, no
	// payload gate. Xsser detection is payload-gated
	// (payloadMode). All three write <tool>.json.
	sched.Mark("afrog", "running", "")
	afStrat, afCtx := selectStrategy(eng, runID, s.Target, "", "afrog", "hunt", 0)
	afCands, _, afSkips := external.RunAfrog(c, inv, s, payloadMode, outDir, afStrat)
	recordRunnerOutcome(outDir, eng, afStrat, afCtx, mapOutcome(afCands, afSkips), joinSkipReasons(afSkips))
	shardEnd("afrog", len(afSkips) > 0)
	if len(afSkips) > 0 {
		journalTailSkips("afrog", afSkips)
		for _, sk := range afSkips {
			skips = append(skips, "afrog: "+sk)
		}
	} else {
		cands = append(cands, tagCandidates(afCands, afStrat)...)
		fmt.Printf("tools: afrog %d finding(s)\n", len(afCands))
	}
	if expired(append(append([]string{}, external.LaneN4ToolNames...), "xsser")...) {
		return cands, skips
	}
	// Lane Q: JS corpus stage karo taaki retire/titus/
	// xnlinkfinder blocked:no-surface na rahein (cache se,
	// dobara fetch nahi). Count print sach, fake nahi.
	if staged := pack.StageJSChunks(c, inv, outDir); staged > 0 {
		fmt.Printf("tools: staged %d JS chunk(s) for retire/titus/xnlinkfinder\n", staged)
	}
	// Lane N4 naye tools: auto wave har hunt, approve wave
	// payloadMode gate par, smuggler twin-proof bina kabhi real.
	for _, n4tool := range external.LaneN4ToolNames {
		if sched.Done(n4tool) {
			skips = append(skips, n4tool+": scheduler resume: shard already done in this run dir, not re-run")
			continue
		}
		sched.Mark(n4tool, "running", "")
		n4Strat, n4Ctx := selectStrategy(eng, runID, s.Target, "", n4tool, "hunt", 0)
		n4Cands, _, n4Skips := external.RunLaneN4Tool(n4tool, inv, s, payloadMode, outDir, n4Strat)
		recordRunnerOutcome(outDir, eng, n4Strat, n4Ctx, mapOutcome(n4Cands, n4Skips), joinSkipReasons(n4Skips))
		shardEnd(n4tool, len(n4Skips) > 0)
		if len(n4Skips) > 0 {
			journalTailSkips(n4tool, n4Skips)
			for _, sk := range n4Skips {
				skips = append(skips, n4tool+": "+sk)
			}
		} else {
			cands = append(cands, tagCandidates(n4Cands, n4Strat)...)
			fmt.Printf("tools: %s %d finding(s)\n", n4tool, len(n4Cands))
		}
	}
	if sched.Done("xsser") {
		skips = append(skips, "xsser: scheduler resume: shard already done in this run dir, not re-run")
		return cands, skips
	}
	sched.Mark("xsser", "running", "")
	xsStrat, xsCtx := selectStrategy(eng, runID, s.Target, "", "xsser", "hunt", 0)
	xsCands, _, xsSkips := external.RunXsser(c, inv, s, payloadMode, outDir, xsStrat)
	recordRunnerOutcome(outDir, eng, xsStrat, xsCtx, mapOutcome(xsCands, xsSkips), joinSkipReasons(xsSkips))
	shardEnd("xsser", len(xsSkips) > 0)
	if len(xsSkips) > 0 {
		journalTailSkips("xsser", xsSkips)
		for _, sk := range xsSkips {
			skips = append(skips, "xsser: "+sk)
		}
	} else {
		cands = append(cands, tagCandidates(xsCands, xsStrat)...)
		fmt.Printf("tools: xsser %d finding(s)\n", len(xsCands))
	}
	return cands, skips
}

// reconfirmNuclei re-runs the nuclei template named in the
// candidate's Proof ("template: <id>") against the root recorded
// there ("root: <scheme://host>") and confirms only if the same
// template matches again.
func reconfirmNuclei(cd core.Candidate) (bool, string) {
	id := ""
	if i := strings.Index(cd.Proof, "template: "); i >= 0 {
		rest := cd.Proof[i+len("template: "):]
		if j := strings.Index(rest, " |"); j >= 0 {
			rest = rest[:j]
		}
		id = strings.TrimSpace(rest)
	}
	if id == "" {
		return false, "no template id in proof"
	}
	root := ""
	if i := strings.Index(cd.Proof, "root: "); i >= 0 {
		rest := cd.Proof[i+len("root: "):]
		if j := strings.Index(rest, " |"); j >= 0 {
			rest = rest[:j]
		}
		root = strings.TrimSpace(rest)
	}
	if root == "" {
		return false, "no root url in proof"
	}
	tdir := external.ResolveTemplatesDir()
	if tdir == "" {
		return false, "nuclei templates dir not found"
	}
	file, err := external.FindTemplate(tdir, id)
	if err != nil {
		return false, err.Error()
	}
	path, _, ok := tools.Resolve("nuclei")
	if !ok {
		return false, "nuclei not installed - cannot re-confirm"
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	argv := []string{path, "-t", file, "-u", root, "-jsonl", "-silent", "-nc",
		"-disable-update-check", "-no-interactsh", "-timeout", "10"}
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	out, err := cmd.Output()
	if err != nil {
		if ctx.Err() != nil {
			return false, "nuclei re-confirm timed out"
		}
		return false, fmt.Sprintf("nuclei re-confirm failed: %v", err)
	}
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var hit struct {
			TemplateID string `json:"template-id"`
		}
		if json.Unmarshal([]byte(line), &hit) == nil && hit.TemplateID == id {
			return true, ""
		}
	}
	return false, "template did not match again"
}

// reconfirmTrufflehog re-runs trufflehog on the file recorded in
// the candidate's Proof ("file: <url>") and confirms only if the
// same detector ("trufflehog:<detector>") still flags the same
// secret hash ("sha256:<hash>"). Pattern persistence, not liveness
// (see the tools_trufflehog branch in cmdValidate).
func reconfirmTrufflehog(c *core.Client, cd core.Candidate) (bool, string) {
	detector := ""
	if i := strings.Index(cd.Proof, "trufflehog:"); i >= 0 {
		rest := cd.Proof[i+len("trufflehog:"):]
		if j := strings.Index(rest, " "); j >= 0 {
			rest = rest[:j]
		}
		detector = strings.TrimSpace(rest)
	}
	hash := ""
	if i := strings.Index(cd.Proof, "sha256:"); i >= 0 {
		rest := cd.Proof[i+len("sha256:"):]
		if j := strings.Index(rest, " "); j >= 0 {
			rest = rest[:j]
		}
		hash = strings.TrimSpace(rest)
	}
	file := ""
	if i := strings.Index(cd.Proof, "file="); i >= 0 {
		rest := cd.Proof[i+len("file="):]
		if j := strings.Index(rest, " "); j >= 0 {
			rest = rest[:j]
		}
		file = strings.TrimSpace(rest)
	}
	if detector == "" || hash == "" || file == "" {
		return false, "no detector/hash/file in proof"
	}
	return external.ReconfirmTrufflehogFile(c, file, detector, hash)
}

// reconfirmJSSecret re-runs the JS secret tool named in the
// candidate's Proof ("tool: <tool> rule:<rule> sha256:<hash>
// file=<url>") on the same file and confirms only if the same
// rule still flags the same secret hash. Pattern persistence,
// not liveness (see the tools_jsluice branch in cmdValidate).
func reconfirmJSSecret(c *core.Client, cd core.Candidate) (bool, string) {
	tool := ""
	if i := strings.Index(cd.Proof, "tool:"); i >= 0 {
		rest := cd.Proof[i+len("tool:"):]
		if j := strings.Index(rest, " rule:"); j >= 0 {
			rest = rest[:j]
		}
		tool = strings.TrimSpace(rest)
	}
	rule := ""
	if i := strings.Index(cd.Proof, "rule:"); i >= 0 {
		rest := cd.Proof[i+len("rule:"):]
		if j := strings.Index(rest, " sha256:"); j >= 0 {
			rest = rest[:j]
		}
		rule = strings.TrimSpace(rest)
	}
	hash := ""
	if i := strings.Index(cd.Proof, "sha256:"); i >= 0 {
		rest := cd.Proof[i+len("sha256:"):]
		if j := strings.Index(rest, " "); j >= 0 {
			rest = rest[:j]
		}
		hash = strings.TrimSpace(rest)
	}
	file := ""
	if i := strings.Index(cd.Proof, "file="); i >= 0 {
		rest := cd.Proof[i+len("file="):]
		if j := strings.Index(rest, " "); j >= 0 {
			rest = rest[:j]
		}
		file = strings.TrimSpace(rest)
	}
	if tool == "" || rule == "" || hash == "" || file == "" {
		return false, "no tool/rule/hash/file in proof"
	}
	return external.ReconfirmJSSecret(c, tool, file, rule, hash)
}

// validateNeedsReviewReason reports whether a validate failure
// reason means "could not measure" (target unreachable, baseline
// fetch failed, transport error, 5xx on re-probe) rather than
// "measured and not confirmed". Those candidates are
// needs-review (wave8), never rejected-by-challenge. Scope and
// gate denials are decisions, not measurement failures, and stay
// rejected.
func validateNeedsReviewReason(reason string) bool {
	r := strings.ToLower(reason)
	if strings.Contains(r, "scope-blocked") || strings.Contains(r, "denied at confirmation gate") {
		return false
	}
	for _, pat := range []string{
		"re-probe failed:", "baseline fetch", "fetch failed",
		"target unreachable", "connection refused", "no such host",
		"i/o timeout", "context deadline exceeded", "dial tcp",
		"tls handshake", "connection reset", "server closed",
		"error status 5", "re-probe returned no result",
		"blocked=true", "status 403", "status 429", "error status 429",
		"signal not reproduced", "needs-review:",
	} {
		if strings.Contains(r, pat) {
			return true
		}
	}
	return false
}

// isHunterNoteModule reports whether a module is an H-series
// pack/inventory/offline hunter (h02_bundle, h04_nexthunt,
// h08_race, h09_session, h14_smuggling, burp-otp, ...) whose
// candidates must never confirm via the generic re-GET.
// Module-specific reconfirm branches above run first, so
// reaching the generic branch means no signal reconfirm exists.
func isHunterNoteModule(module string) bool {
	if module == "burp-otp" || module == "burp_otp" {
		return true
	}
	return len(module) > 2 && module[0] == 'h' && module[1] >= '0' && module[1] <= '9' && strings.Contains(module, "_")
}

// h12NormURL normalises a URL for duplicate matching: scheme/host
// lowercased, default port dropped, trailing slash trimmed, query
// sorted with payload-ish values blanked, numeric/uuid path
// segments templated.
func h12NormURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return strings.ToLower(raw)
	}
	scheme := strings.ToLower(u.Scheme)
	host := strings.ToLower(u.Hostname())
	port := u.Port()
	if (scheme == "https" && port == "443") || (scheme == "http" && port == "80") {
		port = ""
	}
	if port != "" {
		host += ":" + port
	}
	segs := strings.Split(u.Path, "/")
	for i, seg := range segs {
		numeric := seg != ""
		for _, r := range seg {
			if r < '0' || r > '9' {
				numeric = false
			}
		}
		if numeric || (len(seg) == 36 && strings.Count(seg, "-") == 4) {
			segs[i] = "{id}"
		}
	}
	path := strings.TrimSuffix(strings.Join(segs, "/"), "/")
	if path == "" {
		path = "/"
	}
	q := u.Query()
	var keys []string
	for k := range q {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var qp []string
	for _, k := range keys {
		qp = append(qp, k+"=")
	}
	out := scheme + "://" + host + path
	if len(qp) > 0 {
		out += "?" + strings.Join(qp, "&")
	}
	return out
}

// h12ModuleFamily collapses module variants of one hunter family.
func h12ModuleFamily(module string) string {
	m := strings.ToLower(module)
	for _, suf := range []string{"_payload", "_deep", "_probe"} {
		m = strings.TrimSuffix(m, suf)
	}
	if strings.HasPrefix(m, "h13") {
		return "h13"
	}
	if strings.HasPrefix(m, "h15") || strings.Contains(m, "oauth") {
		return "oauth"
	}
	if i := strings.Index(m, "_"); i > 0 {
		return m[:i]
	}
	return m
}

// h12DuplicateMatch returns (strength, prevID) or ("","").
func h12DuplicateMatch(cd core.Candidate, prev []core.Candidate) (string, string) {
	best, bestID := "", ""
	rank := map[string]int{"family": 1, "normalised": 2, "exact": 3}
	for _, f := range prev {
		strength := ""
		switch {
		case f.URL == cd.URL && f.Module == cd.Module:
			strength = "exact"
		case h12NormURL(f.URL) == h12NormURL(cd.URL) && f.Module == cd.Module:
			strength = "normalised"
		case h12NormURL(f.URL) == h12NormURL(cd.URL) && h12ModuleFamily(f.Module) == h12ModuleFamily(cd.Module):
			strength = "family"
		}
		if strength != "" && rank[strength] > rank[best] {
			best, bestID = strength, f.ID
		}
	}
	return best, bestID
}

// reprobeGET is the validate re-GET with one retry on a
// transport error, 429 or 5xx: a single transient failure used
// to end the candidate needs-review (unreachable/baseline)
// with no second measurement. Scope/gate refusals are
// decisions and never retry. Returns the last result/error.
func reprobeGET(c *core.Client, rawURL string) (*core.Result, error) {
	res, err := c.Get(rawURL)
	if err != nil {
		if strings.Contains(err.Error(), "scope guard:") || strings.Contains(err.Error(), "approval gate:") {
			return res, err
		}
		return c.Get(rawURL)
	}
	if res != nil && (res.Status == 429 || res.Status >= 500) {
		if res2, err2 := c.Get(rawURL); err2 == nil && res2 != nil {
			return res2, nil
		}
	}
	return res, err
}

func cmdValidate(args []string) error {
	// NEXT141 suite-fix: deadline ghadi command shuru se —
	// setup (scope/capture/gate/candidates load) bhi overall
	// deadline ke andar hai, warna 1ms jaisi chhoti deadline
	// setup ke baad arm hokar pehle candidate ko re-measure
	// kar deti thi (TestNext128 deterministic FAIL).
	validateStart := time.Now()
	s, err := loadScope(args)
	if err != nil {
		return err
	}
	// Cred-lane Batch 6: per-run aggression (depth only), same
	// rules as hunt/discover — scope file cannot enable it.
	opts := core.ParseRunOptions(args)
	if err := checkAutoApproveFlags(args); err != nil {
		return err
	}
	// Gap-fix (hunt --run): validate reads/writes the run dir.
	// Config stays CWD-relative; only run artifacts move.
	runDir := flagVal(args, "--run", ".")
	// NEXT128: validate deadline (default 30m; --validate-timeout
	// 0/none disables). Deadline leftovers land needs-review
	// named; partial verdicts are saved incrementally, so a
	// timeout/Ctrl-C never loses the whole run again.
	validateTimeout, err := parseValidateTimeout(args)
	if err != nil {
		return err
	}
	fmt.Println(opts.HeaderLine("validate", s.Target))
	if validateTimeout > 0 {
		fmt.Printf("validate: deadline %s armed (--validate-timeout/SHIKARI_VALIDATE_TIMEOUT_SEC) - on expiry remaining candidates land needs-review named, partial verdicts already saved\n", validateTimeout)
	} else {
		fmt.Println("validate: deadline disabled (--validate-timeout 0/none) - progress + heartbeat + incremental save still on")
	}
	printAutoApproveBanner("validate", s.Target, args)
	if opts.AutoApprove {
		setAutoApproveAuditDir(runDir)
	}
	// Next-wave A: validate exchanges + verdict accounting join
	// the same capture/ledger hunt started. Best-effort.
	if cerr := core.StartCapture(runDir); cerr != nil {
		fmt.Println("validate: capture unavailable:", core.Redact(cerr.Error()))
	} else {
		core.SetCaptureIdentity("", s.Target)
		defer core.StopCapture()
	}
	// Cred-lane Batch 7: one confirmation gate for the run
	// (same rules as hunt — fresh run id, empty allow table,
	// non-interactive denies by default).
	vgate := newConfirmationGate(args, approveList(args), opts)
	defer vgate.Close() // audit log: release the file handle at run end (family4)
	// phase374: gated hunter Reconfirms (PSW/BC payload-class)
	// need the same explicit --approve payloads decision.
	spec.SetPayloadsApproved(approveHas(args, "payloads"))
	if len(s.Accounts) > 0 {
		spec.SetKnownAccount(s.Accounts[0])
	} else {
		spec.SetKnownAccount("")
	}
	data, err := os.ReadFile(filepath.Join(runDir, "candidates.json"))
	if err != nil {
		return fmt.Errorf("run `shikari hunt` first: %w", err)
	}
	var cands []core.Candidate
	if err := json.Unmarshal(data, &cands); err != nil {
		return err
	}
	// Wave2-R: validate distinct candidates only; duplicate IDs
	// for one bug (dalfox x11, redirect x3 in the lab) must not
	// confirm as multiple findings.
	if deduped, collapsed := dedupCandidates(cands); collapsed > 0 {
		fmt.Printf("validate: %d duplicate candidate(s) collapsed -- %d distinct candidate(s) (dedup: module+URL+param)\n", collapsed, len(deduped))
		cands = deduped
	}
	// NEXT128 request-budget guard: name the shape of the run
	// up front (share candidates re-measure angle-targeted
	// since NEXT128, never a whole-hunter sweep per candidate).
	shareCands := 0
	for _, cd := range cands {
		if cd.Module == "share_link" {
			shareCands++
		}
	}
	fmt.Printf("validate: %d candidate(s) to re-measure (%d share_link, angle-targeted reconfirm + memoized per run); per-candidate progress + 30s heartbeat + incremental save on\n", len(cands), shareCands)
	vprog := &validateProgress{total: len(cands), start: validateStart}
	candIdx := 0
	candStart := validateStart
	reqAtCandStart := 0
	// Plan/82 #4: validate checkpoints — the live screen's
	// validate phase (running, then done with counts) comes from
	// these. Best-effort: a checkpoint failure never fails a
	// validate that already writes its JSON.
	ckpt, ckptErr := checkpoint.Open(runDir)
	if ckptErr != nil {
		fmt.Println("validate: checkpoint log unavailable:", core.Redact(ckptErr.Error()))
		ckpt = nil
	}
	emitCkpt := func(status, detail string) {
		if ckpt == nil {
			return
		}
		_ = ckpt.Append("validate", "candidates", status, detail)
	}
	emitCkpt("running", fmt.Sprintf("%d candidate(s)", len(cands)))
	// Plan/83: the event log mirrors the checkpoint reset — a
	// validate keeps the discover + hunt events and drops
	// validate/report ones from a previous run.
	evLog, evErr := events.Open(runDir)
	if evErr != nil {
		fmt.Println("validate: event log unavailable:", core.Redact(evErr.Error()))
	} else {
		_ = evLog.Reset("discover", "live", "endpoints", "fingerprint", "hunt")
		events.SetCurrent(evLog)
		events.SetStep("validate")
		defer func() { _ = evLog.Close(); events.SetCurrent(nil) }()
	}
	// emitVerdict records one candidate's verdict (confirmed /
	// rejected + reason) in the event stream.
	emitVerdict := func(cd core.Candidate, verdict, reason string) {
		// Wave8: target-unreachable / baseline-fetch failure is
		// needs-review, never a rejection. The partition below
		// moves those rows to needs-review.json.
		if verdict == "rejected" && validateNeedsReviewReason(reason) {
			verdict = "needs-review"
			reason = needsReviewReasonWrap(reason)
		}
		events.Emit(events.Verdict("validate", cd.ID, verdict, reason))
		// NEXT128 per-candidate progress: verdict, elapsed,
		// captured-request delta. A candidate burning >1000
		// requests is named loudly (the NEXT122 share sweep
		// sent 16k per candidate in silence).
		vprog.verdict()
		reqDelta := core.CaptureExchangeCount() - reqAtCandStart
		fmt.Printf("validate: [%d/%d] %s %s verdict=%s elapsed=%s requests=+%d total=%s\n",
			candIdx+1, len(cands), cd.ID, cd.Module, verdict,
			time.Since(candStart).Round(time.Millisecond), reqDelta,
			time.Since(validateStart).Round(time.Second))
		if reqDelta > 1000 {
			fmt.Printf("validate: WARNING candidate %s (%s) sent %d captured requests - request budget guard tripped, named not silent\n", cd.ID, cd.Module, reqDelta)
		}
		emitCkpt("running", fmt.Sprintf("[%d/%d] %s %s", candIdx+1, len(cands), cd.ID, verdict))
		// Phase C section 6.1: the validate-time feedback hook —
		// a tagged candidate's verdict is recorded in
		// strategy_history (and the audit's validate_outcome).
		recordValidateFeedback(runDir, cd, verdict)
	}
	// H12 TriagerLens (Wave 5 + Remaining-B): previous run's
	// confirmed findings, loaded BEFORE this run overwrites
	// findings.json. Duplicate key is normalised (scheme/host
	// lower, default port, trailing slash, sorted query minus
	// payload values, path-template ids) + module family, with
	// match strength exact|normalised|family and prev ID named.
	// Advisory only: never changes a verdict.
	prevFindings := []core.Candidate{}
	prevLoaded := false
	if pdata, err := os.ReadFile(filepath.Join(runDir, "findings.json")); err == nil {
		if json.Unmarshal(pdata, &prevFindings) == nil {
			prevLoaded = true
		} else {
			fmt.Println("validate: H12 previous findings.json unparseable - duplicate check skipped loudly")
		}
	}
	fmt.Printf("validate: H12 duplicate check: prev findings loaded=%v count=%d\n", prevLoaded, len(prevFindings))
	c := huntClient(s)
	// Resilience Phase C C1 (section 1.7): validate gets the pool
	// too (rotation R1/R3/R5 only — no WAF Session on this
	// path, so no R2). A malformed proxy config fails
	// validate loudly, like hunt. No startup health check
	// here (that is a hunt-start step).
	if pool, err := loadProxyPool(); err != nil {
		return err
	} else {
		c.Pool = pool
	}
	// Replay re-runs are memoised per URL: several candidates could
	// share one replayed URL, and the replay re-probes every id
	// endpoint each time it runs.
	replayMemo := map[string]bool{}
	replayReason := map[string]string{}
	checkReplay := func(url string) (bool, string) {
		if v, ok := replayMemo[url]; ok {
			return v, replayReason[url]
		}
		// NEXT35: validate --approve idor-write/idor-body
		// plumbs into the replay so effect candidates can
		// truly reconfirm (validate_effect_next35.go).
		ok, reason := replayReproduces(c, url, runDir, idorApproveOpts(args))
		replayMemo[url] = ok
		replayReason[url] = reason
		return ok, reason
	}
	// Interactsh OAST session (tools lane, Batch 6, 2026-11-27):
	// when the configured collaborator is an interactsh server,
	// one client session is started for the whole validate run
	// and shared by every h07_ssrf re-confirmation — the
	// session owns the payload domain, and each candidate gets
	// a FRESH token in the marker path, so one registration
	// covers all candidates and the per-candidate attribution
	// is the token in the interaction's raw request. A
	// webhook-style collaborator (Burp/webhook.site) is NOT
	// an interactsh server: no session is started and the
	// existing oast.Check path applies. No OAST URL at all
	// means no session either (example.com re-probe, as
	// before). The session is started ONLY when at least one
	// h07_ssrf candidate exists — otherwise the registration
	// would be a wasted network call.
	// Cred-lane Batch 2: credential pre-flight (DESIGN section 3.4) —
	// before the interactsh session starts. Only when an
	// h07_ssrf candidate exists does validate need a PDCP key;
	// otherwise the table is empty and nothing is validated.
	if _, err := runValidatePreflight(args, cands); err != nil {
		return err
	}
	var iaSess *external.InteractshSession
	hasSSRF := false
	for _, cd := range cands {
		if cd.Module == "h07_ssrf" {
			hasSSRF = true
			break
		}
	}
	if hasSSRF {
		switch {
		case oast.IsInteractshPayloadURL(s.OASTURL):
			fmt.Println("tools: managed interactsh payload collaborator - callbacks observed via the managed client log (no new session)")
		case external.ClassifyOASTURL(s.OASTURL, os.Getenv(external.InteractshForceEnv) == "1") == external.OASTInteractsh:
			// Batch 7 gate: starting an interactsh session
			// registers a callback session server-side at
			// the OAST provider (ssrf:oast-register,
			// Read/write). Deny skips the session and the
			// run falls back to the oast.Check path; Deny+stop
			// is honoured by the gate (later consults stop
			// without re-prompting).
			iaCard := gate.NewCard("ssrf", "oast-register", "POST", s.OASTURL, "token", "oast", "", "registers a callback session server-side at the OAST provider", true)
			iaCard.Approve = "payloads"
			iaGate, _ := vgate.Check(iaCard, true)
			if !iaGate.Allowed() {
				fmt.Println("tools skip (interactsh):", gate.DeniedReason)
				break
			}
			sess, serr := external.StartInteractshSession(s.OASTURL, external.InteractshStartTimeout)
			if serr != nil {
				fmt.Println("tools skip (interactsh):", serr)
			} else {
				iaSess = sess
				defer iaSess.Close()
				fmt.Printf("tools: interactsh session on %s (payload %s)\n", iaSess.Server(), iaSess.PayloadURL())
			}
		default:
			fmt.Printf("tools skip (interactsh): oast_url %s is not an interactsh server (webhook-style collaborator) — the existing oast-check path applies\n", s.OASTURL)
		}
	}
	var findings []core.Candidate
	type rejected struct {
		ID     string `json:"id"`
		Reason string `json:"reason"`
	}
	var rejects []rejected
	// Lane H1 P4: info-advisory demotions are counted so the
	// validate checkpoint/printf partition matches the report
	// partition (rejected total = hard rejected.json rows +
	// info-advisory demoted). rejected.json itself is unchanged.
	infoAdvisoryDemoted := 0
	spaHealed := false // selfheal #14 diagnosis prints once per run
	// Wiring gap 1 (2026-12-18): two-signal registry gate for
	// the bc_/psw_/payload/inj reconfirm branches + a05. A
	// reproduced reconfirm signal must also satisfy
	// detect.EvaluateRegistry (two distinct signals, benign
	// control, baseline calibration, policy gate) or the
	// candidate lands needs-review with the registry reason.
	// See validate_registry_wire.go.
	regGate := newRegistryGate(c)
	gateReconfirm := func(cd core.Candidate, branch, reconfirmReason string) (bool, string) {
		return regGate.evaluateReconfirm(cd, branch, reconfirmReason)
	}
	// NEXT128 incremental save: findings/rejected/needs-review
	// are written atomically (writeJSON temp+rename) as
	// verdicts land -- at the top of each candidate iteration
	// (previous verdicts on disk before the next probe) and
	// once at the end. Timeout/Ctrl-C keeps every verdict
	// already decided, named partial, never a lost run.
	needsReview := []rejected{}
	saveValidateResults := func() error {
		// Partition is cumulative: needs-review rows moved out
		// of rejects by an earlier incremental save stay in
		// needsReview; only newly appended rejects partition
		// here. (First lab run lost every needs-review row
		// decided before the last save -- caught by comparing
		// progress verdicts against needs-review.json.)
		nr := append([]rejected{}, needsReview...)
		kept := []rejected{}
		for _, r := range rejects {
			if validateNeedsReviewReason(r.Reason) {
				r.Reason = needsReviewReasonWrap(r.Reason)
				nr = append(nr, r)
			} else {
				kept = append(kept, r)
			}
		}
		needsReview = nr
		rejects = kept
		f := findings
		if f == nil {
			f = []core.Candidate{}
		}
		if err := writeJSON(filepath.Join(runDir, "findings.json"), f); err != nil {
			return err
		}
		if err := writeJSON(filepath.Join(runDir, "rejected.json"), rejects); err != nil {
			return err
		}
		return writeJSON(filepath.Join(runDir, "needs-review.json"), needsReview)
	}
	// NEXT128 share reconfirm memo: one cache + one inventory
	// load + one live-session check for the whole validate
	// run (was: whole hunter + inventory + session check per
	// share candidate).
	shareCache := share_link.NewReconfirmCache()
	var shareInv *discovery.Inventory
	var shareInvErr error
	shareInvLoaded := false
	var shareSessions []core.Session
	stopHeartbeat := startValidateHeartbeat(vprog, validateTimeout, core.CaptureExchangeCount)
	defer stopHeartbeat()
	for idx, cd := range cands {
		candIdx = idx // outer var: emitVerdict progress reads it
		candStart = time.Now()
		reqAtCandStart = core.CaptureExchangeCount()
		vprog.begin(candIdx+1, len(cands), cd.ID, cd.Module)
		if candIdx > 0 {
			if serr := saveValidateResults(); serr != nil {
				fmt.Println("validate: incremental save failed (named, run continues):", core.Redact(serr.Error()))
			}
		}
		// NEXT128 deadline, enforced between candidates (an
		// in-flight probe stays bounded by its HTTP timeouts):
		// everything not yet re-measured lands needs-review
		// with the deadline named, then partial results save.
		if validateTimeout > 0 && time.Since(validateStart) > validateTimeout {
			fmt.Printf("validate: deadline %s reached at candidate [%d/%d] - remaining %d candidate(s) needs-review named, partial verdicts saved\n",
				validateTimeout, candIdx+1, len(cands), len(cands)-candIdx)
			for j := candIdx; j < len(cands); j++ {
				candIdx = j
				candStart = time.Now()
				reqAtCandStart = core.CaptureExchangeCount()
				reason := fmt.Sprintf("needs-review: validate deadline %s reached before this candidate was re-measured - not rejected, not confirmed; re-run validate (partial verdicts from this run are saved)", validateTimeout)
				emitVerdict(cands[j], "rejected", reason)
				rejects = append(rejects, rejected{ID: cands[j].ID, Reason: reason})
			}
			break
		}
		// Batch 7 gate: a Deny+stop decision recorded while
		// re-confirming an earlier candidate stops the validate
		// loop here — the remaining candidates stay unvalidated
		// (findings/rejected gathered so far are still written
		// below).
		if vgate.Stopped() {
			fmt.Println("validate stopped at confirmation gate — keeping results so far")
			break
		}
		// specificConfirmed tracks whether a module-specific
		// re-confirmation already proved this candidate (a01
		// replay, effect-based payload re-send, psw/bc_
		// Reconfirm). The plan/81 labelled-candidate guard at
		// the end applies ONLY to candidates that reached here
		// via the generic re-GET — a replay/reconfirm proof is
		// not overridden by the "(candidate)" label.
		specificConfirmed := false
		// Advisory Info candidates never become findings (Wave 5).
		// Ship-data audit 2026-12-03: they must still leave a
		// verdict in the event stream. r8 had 110 rows but only
		// 99 verdict events — the 11 Info rows hit this
		// `continue` and vanished silently, so the TUI validate
		// view could never account for them. Emit the verdict
		// here, but do NOT append to `rejects`:
		// TestValidateScopeBlockedRecorded pins rejected.json
		// to non-Info rows only, and findings/rejected counts
		// must not change — only the event stream gains the
		// missing rows.
		if cd.Severity == "Info" {
			emitVerdict(cd, "rejected", "info-advisory: never a finding")
			infoAdvisoryDemoted++
			continue
		}
		// FP lane 2026-12-17: AI drafts are advisory only ("never
		// findings", core/ai Draft) but carry Severity Low, so the
		// generic re-GET below used to confirm one on a plain 200.
		// Luna/AI never confirms: reject here, whatever the URL does.
		if cd.Module == "ai_draft" {
			emitVerdict(cd, "rejected", "ai-draft advisory: AI never confirms a finding - run the named hunter")
			rejects = append(rejects, rejected{ID: cd.ID,
				Reason: "ai-draft advisory: AI never confirms a finding - run the named hunter"})
			continue
		}
		// Wave2-R scope guard: a candidate about an out-of-scope
		// host can never confirm, whatever its module reconfirm
		// says. Recorded in rejected.json, never silent.
		if candidateOutOfScope(cd, s) {
			host := cd.URL
			if u, err := url.Parse(cd.URL); err == nil && u.Hostname() != "" {
				host = u.Hostname()
			}
			reason := fmt.Sprintf("scope-blocked: host %s is outside scope.yaml -- not an authorised asset, no request was sent", host)
			emitVerdict(cd, "rejected", reason)
			rejects = append(rejects, rejected{ID: cd.ID, Reason: reason})
			continue
		}
		// phase374 H03 O1: never re-GET a URL carrying a live
		// OTP/token/code value - replaying it can burn the
		// user's own one-time code or lock the account. Offline
		// candidates need offline reconfirm / manual review.
		if spec.URLHasSensitiveAuthParam(cd.URL) {
			reason := "needs-review: signal not reproduced - candidate URL carries an OTP/token/code value; validate never replays it (would burn the code); manual/offline review only"
			emitVerdict(cd, "rejected", reason)
			rejects = append(rejects, rejected{ID: cd.ID, Reason: reason})
			continue
		}
		// H16 wording fix (plan/20): an h16 candidate whose taint source
		// is unproven is never "confirmed" by a re-GET of the chunk — it
		// needs a live DOM trace. Reject it instead of letting the
		// generic 200-confirm below pass it (that is how Wave 6 printed
		// "4/9 confirmed" for regex-only candidates).
		if cd.Module == "h16_clientside" && strings.Contains(cd.Proof, "taint:unproven") {
			emitVerdict(cd, "rejected", "h16: taint source unproven — needs live DOM trace, not a finding")
			rejects = append(rejects, rejected{ID: cd.ID,
				Reason: "h16: taint source unproven — needs live DOM trace, not a finding"})
			continue
		}
		// a01 guest-200 candidates (plan/50): a re-GET of the same
		// URL can NEVER confirm "auth-gated path returns 200 to
		// guest" — on a Next.js SPA the guest 200 is the public
		// JS shell ("Escrower — Secure Escrow Platform Loading...",
		// no private data, no login form), and the generic re-GET
		// below confirmed exactly that shell as a Medium finding
		// in the 2026-11-22 real-user re-run (EV-A01-001 on
		// /dashboard). Same trap class as H16 (plan/20) and the
		// bc_ re-confirm rule (plan/38): the observation
		// reproducing is not the vulnerability. These stay
		// candidates until L8 validation / cross-account replay
		// with sessions proves private content reaches a guest.
		if cd.Module == "a01_access" && strings.Contains(cd.Title, "Auth-gated path returns 200") {
			// Self-heal (plan/63 section 4.5, #14): the SPA-shell reason
			// is the diagnosis — printed once per run, not per
			// candidate.
			if !spaHealed {
				spaHealed = true
				if out, ok := (&selfheal.Engine{}).HealText("guest 200 on SPA shell — auth-gated path returns 200 to unauthenticated", selfheal.HealContext{ProbeStatus: 200}); ok {
					fmt.Printf("selfheal [%s]: %s\n", out.Mode, out.Detail)
				}
			}
			emitVerdict(cd, "rejected", "a01: guest 200 alone cannot confirm — SPA shells return 200 by design; needs L8 validation / cross-account replay with sessions")
			rejects = append(rejects, rejected{ID: cd.ID,
				Reason: "a01: guest 200 alone cannot confirm — SPA shells return 200 by design; needs L8 validation / cross-account replay with sessions"})
			continue
		}
		// Replay candidates (plan/33): a guest re-GET can never
		// re-confirm a cross-account leak — the guest gets 401 on
		// an object route, so the generic re-GET below would reject
		// every true replay finding. Re-run the exact same safe
		// replay with the user-supplied sessions instead, and
		// confirm only if the same URL leaks again.
		if cd.Module == "a01_access" && strings.Contains(cd.Title, "Cross-account replay") {
			// NEXT35: effect re-read candidates fail closed
			// to needs-review, never rejected-not-reproduced
			// (validate_effect_next35.go). Bina approve the
			// replay does not even run for them: write ran 0.
			if isEffectCandidate(cd) {
				opts := idorApproveOpts(args)
				if !opts.ApproveWrite && !opts.ApproveBodyID {
					reason := effectNeedsReviewReason(false, "")
					emitVerdict(cd, "rejected", reason)
					rejects = append(rejects, rejected{ID: cd.ID, Reason: reason})
					continue
				}
				if ok, reason := checkReplay(cd.URL); !ok {
					nr := effectNeedsReviewReason(true, reason)
					emitVerdict(cd, "rejected", nr)
					rejects = append(rejects, rejected{ID: cd.ID, Reason: nr})
					continue
				}
			} else if ok, reason := checkReplay(cd.URL); !ok {
				emitVerdict(cd, "rejected", "replay: "+reason)
				rejects = append(rejects, rejected{ID: cd.ID, Reason: "replay: " + reason})
				continue
			}
			// Confirmed by replay — fall through to the finding
			// append below (the Pass-3 challenge still applies).
			// The replay IS the proof: the "(candidate)" label
			// means "pending replay confirmation", which just
			// happened — the plan/81 guard must not override it.
			specificConfirmed = true
		} else if cd.Module == "h07_ssrf" {
			// SSRF (plan/84 Batch B): re-confirm with a FRESH
			// token — the hunt-phase callback proves the sink
			// once; validate proves it again with a new token so
			// a stale callback can never confirm. Without a
			// collaborator, re-send the example.com marker and
			// confirm only if the server fetches it again.
			ok, reason, evidence := reconfirmSSRF(c, s, cd, iaSess, vgate)
			if !ok {
				emitVerdict(cd, "rejected", "ssrf: "+reason)
				rejects = append(rejects, rejected{ID: cd.ID, Reason: "ssrf: " + reason})
				continue
			}
			// Confirmed — fall through to the finding append below.
			// The interactsh evidence (when the callback came via
			// the interactsh session) is recorded on the finding
			// so the triager sees HOW it was confirmed — the H13
			// second-role precedent.
			if evidence != "" {
				cd.Proof += " [interactsh: " + evidence + "]"
			}
			if gateOK, gateReason := gateReconfirm(cd, "h07_ssrf", reason+" "+evidence); !gateOK {
				emitVerdict(cd, "rejected", gateReason)
				rejects = append(rejects, rejected{ID: cd.ID, Reason: gateReason})
				continue
			} else {
				cd.Proof += " [registry: " + gateReason + "]"
			}
			specificConfirmed = true
		} else if cd.Module == "inj_hpp" {
			// HPP (plan/84 Batch D): re-confirm by re-sending both
			// single-value baselines and the duplicated probe — the
			// hunt-phase diff proves the sink once; validate proves
			// it again so a transient diff can never confirm.
			ok, reason := pack.ReconfirmHPP(c, cd)
			if !ok {
				emitVerdict(cd, "rejected", "hpp: "+reason)
				rejects = append(rejects, rejected{ID: cd.ID, Reason: "hpp: " + reason})
				continue
			}
			// Confirmed — fall through to the finding append below.
			// Registry gate (wiring gap 1): reconfirm reproduced
			// its signal; the two-signal registry verdict decides.
			if gateOK, gateReason := gateReconfirm(cd, "inj_hpp", reason); !gateOK {
				emitVerdict(cd, "rejected", gateReason)
				rejects = append(rejects, rejected{ID: cd.ID, Reason: gateReason})
				continue
			} else {
				cd.Proof += " [registry: " + gateReason + "]"
			}
			specificConfirmed = true
		} else if cd.Module == "h13_cache" {
			// H13 (cache deception): a plain re-GET can never confirm
			// this — the hunt observation is one response carrying
			// Cache-Control: public AND Set-Cookie. Confirm only if a
			// second anonymous role receives the same session-bearing
			// response AND a cache-busted fetch mints a fresh value
			// (proving the shared value came from the cache, not from
			// a deterministic server). Otherwise the candidate stays a
			// candidate — rejected here with the reason, never silently
			// dropped.
			ok, reason := pack.ReconfirmH13(c, cd)
			if !ok {
				emitVerdict(cd, "rejected", "h13: "+reason)
				rejects = append(rejects, rejected{ID: cd.ID, Reason: "h13: " + reason})
				continue
			}
			// Confirmed — fall through to the finding append below.
			// The second-role proof is the evidence: record it on the
			// finding so the triager sees HOW it was confirmed.
			cd.Proof += " [H13 second-role confirmation: " + reason + "]"
			if gateOK, gateReason := gateReconfirm(cd, "h13_cache", reason); !gateOK {
				emitVerdict(cd, "rejected", gateReason)
				rejects = append(rejects, rejected{ID: cd.ID, Reason: gateReason})
				continue
			} else {
				cd.Proof += " [registry: " + gateReason + "]"
			}
			specificConfirmed = true
		} else if cd.Module == "inj_sqli" {
			// SQLi (plan/89): re-confirm by replaying the exact
			// scenario from the proof tokens — the deep runner's
			// proofs carry hand-built values, not magic payloads,
			// so the generic magic-hash reconfirm cannot load
			// them ("magic payload unloadable").
			// Batch 7 gate: a "login-bypass" scenario replay
			// submits the auth form with an injection payload
			// again (sqli:login-bypass, Read/write). Deny
			// rejects this candidate with the gate reason;
			// other SQLi scenarios replay Read-only and are
			// not gated here. The card's sha256 comes from
			// the proof itself.
			if strings.Contains(cd.Proof, "scenario=login-bypass") {
				bypassCard := gate.NewCard("sqli", "login-bypass", "POST", cd.URL, proofToken(cd.Proof, "param="), "magic:sqli", "", "submits the login form with an injection payload", scopeOKForURL(s, cd.URL))
				bypassCard.PayloadSHA256 = proofToken(cd.Proof, "sha256:")
				bypassCard.Approve = "payloads"
				if d, _ := vgate.Consult(bypassCard); !d.Allowed() {
					emitVerdict(cd, "rejected", "sqli: "+gate.DeniedReason)
					rejects = append(rejects, rejected{ID: cd.ID, Reason: "sqli: " + gate.DeniedReason})
					continue
				}
			}
			ok, reason := pack.ReconfirmSQLIDeep(c, cd)
			if !ok {
				emitVerdict(cd, "rejected", "sqli: "+reason)
				rejects = append(rejects, rejected{ID: cd.ID, Reason: "sqli: " + reason})
				continue
			}
			// Confirmed — fall through to the finding append below.
			// Registry gate (wiring gap 1): reconfirm reproduced
			// its signal; the two-signal registry verdict decides.
			if gateOK, gateReason := gateReconfirm(cd, "inj_sqli", reason); !gateOK {
				emitVerdict(cd, "rejected", gateReason)
				rejects = append(rejects, rejected{ID: cd.ID, Reason: gateReason})
				continue
			} else {
				cd.Proof += " [registry: " + gateReason + "]"
			}
			specificConfirmed = true
		} else if cd.Module == "inj_ldap" {
			// LDAP (plan/89): same token-replay reconfirm as SQLi
			// — the deep runner's proofs carry hand-built values
			// (`*`, `z`, unbalanced parens), not magic payloads.
			ok, reason := pack.ReconfirmLDAPDeep(c, cd)
			if !ok {
				emitVerdict(cd, "rejected", "ldap: "+reason)
				rejects = append(rejects, rejected{ID: cd.ID, Reason: "ldap: " + reason})
				continue
			}
			// Confirmed — fall through to the finding append below.
			// Registry gate (wiring gap 1): reconfirm reproduced
			// its signal; the two-signal registry verdict decides.
			if gateOK, gateReason := gateReconfirm(cd, "inj_ldap", reason); !gateOK {
				emitVerdict(cd, "rejected", gateReason)
				rejects = append(rejects, rejected{ID: cd.ID, Reason: gateReason})
				continue
			} else {
				cd.Proof += " [registry: " + gateReason + "]"
			}
			specificConfirmed = true
		} else if cd.Module == "inj_nosql" {
			// NoSQL (plan/89): same token-replay reconfirm as SQLi
			// — the deep runner's proofs carry hand-built operator
			// values, not magic payloads.
			ok, reason := pack.ReconfirmNoSQLDeep(c, cd)
			if !ok {
				emitVerdict(cd, "rejected", "nosql: "+reason)
				rejects = append(rejects, rejected{ID: cd.ID, Reason: "nosql: " + reason})
				continue
			}
			// Confirmed — fall through to the finding append below.
			// Registry gate (wiring gap 1): reconfirm reproduced
			// its signal; the two-signal registry verdict decides.
			if gateOK, gateReason := gateReconfirm(cd, "inj_nosql", reason); !gateOK {
				emitVerdict(cd, "rejected", gateReason)
				rejects = append(rejects, rejected{ID: cd.ID, Reason: gateReason})
				continue
			} else {
				cd.Proof += " [registry: " + gateReason + "]"
			}
			specificConfirmed = true
		} else if cd.Module == "inj_ssti" {
			// SSTI deep (fix (d), 2026-12-03): re-confirm by
			// replaying the runner's own probes from the proof's
			// engine/mode tokens — the deep runner's templates
			// are hand-built, not generated magic payloads, so
			// the generic magic-hash reconfirm cannot load them
			// ("magic payload unloadable": r8 lost 20 of 22 SSTI
			// candidates to exactly that).
			ok, reason := pack.ReconfirmSSTIDeep(c, cd)
			if !ok {
				emitVerdict(cd, "rejected", "ssti: "+reason)
				rejects = append(rejects, rejected{ID: cd.ID, Reason: "ssti: " + reason})
				continue
			}
			// Confirmed — fall through to the finding append below.
			// Registry gate (wiring gap 1): reconfirm reproduced
			// its signal; the two-signal registry verdict decides.
			if gateOK, gateReason := gateReconfirm(cd, "inj_ssti", reason); !gateOK {
				emitVerdict(cd, "rejected", gateReason)
				rejects = append(rejects, rejected{ID: cd.ID, Reason: gateReason})
				continue
			} else {
				cd.Proof += " [registry: " + gateReason + "]"
			}
			specificConfirmed = true
		} else if cd.Module == "h16_payload" && strings.Contains(cd.Proof, "scenario=") {
			// XSS deep (plan/89 v2): re-confirm by replaying the
			// exact scenario from the proof tokens — the deep
			// runner's proofs carry hand-built payloads (a fixed
			// inert marker in a per-context payload), not magic
			// payloads, so the generic magic-hash reconfirm
			// cannot load them. A re-confirmed payload landing
			// in an executable context IS exploitation (not mere
			// reflection), so this sets specificConfirmed and
			// skips the Wave 6 reflection guard below.
			// GATED on the v2 proof marker: every v2 proof carries
			// scenario=<reflected|stored|blind|dom>. A proof
			// without it (v1 reflection, or a foreign h16_payload
			// candidate) falls through to the generic payload
			// branch below, where the Wave 6 guard rejects it as
			// a labelled candidate — reflection is not
			// exploitation (TestValidateH16ReflectionStillRejected-
			// DespiteReconfirm).
			// Batch 7 gate: a "stored" scenario re-submit
			// persists a payload on the target again
			// (xss:stored-probe, Read/write). Deny rejects
			// this candidate with the gate reason; other
			// scenarios (reflected/dom) replay Read-only and
			// are not gated here. The card's sha256 comes
			// from the proof itself — it is the payload that
			// will be re-sent.
			if strings.Contains(cd.Proof, "scenario=stored") || strings.Contains(cd.Proof, "scenario=blind") { // deepwave: blind re-submit also POSTs a stored payload; it had NO gate card
				storedCard := gate.NewCard("xss", "stored-probe", "POST", cd.URL, proofToken(cd.Proof, "param="), "magic:xss", "", "this will store a payload on the target", scopeOKForURL(s, cd.URL))
				storedCard.PayloadSHA256 = proofToken(cd.Proof, "sha256:")
				storedCard.Approve = "payloads"
				if d, _ := vgate.Consult(storedCard); !d.Allowed() {
					emitVerdict(cd, "rejected", "xss: "+gate.DeniedReason)
					rejects = append(rejects, rejected{ID: cd.ID, Reason: "xss: " + gate.DeniedReason})
					continue
				}
			}
			ok, reason := pack.ReconfirmXSSDeep(c, cd)
			if !ok {
				emitVerdict(cd, "rejected", "xss: "+reason)
				rejects = append(rejects, rejected{ID: cd.ID, Reason: "xss: " + reason})
				continue
			}
			// Confirmed — fall through to the finding append below.
			// Registry gate (wiring gap 1): reconfirm reproduced
			// its signal; the two-signal registry verdict decides.
			if gateOK, gateReason := gateReconfirm(cd, "xss_deep", reason); !gateOK {
				emitVerdict(cd, "rejected", gateReason)
				rejects = append(rejects, rejected{ID: cd.ID, Reason: gateReason})
				continue
			} else {
				cd.Proof += " [registry: " + gateReason + "]"
			}
			specificConfirmed = true
		} else if cd.Module == "tools_nuclei" {
			// Nuclei (plan/84 Batch C): re-confirm by re-running
			// the same template against the same root — a fresh
			// nuclei match is the proof, not a plain re-GET.
			ok, reason := reconfirmNuclei(cd)
			if !ok {
				emitVerdict(cd, "rejected", "nuclei: "+reason)
				rejects = append(rejects, rejected{ID: cd.ID, Reason: "nuclei: " + reason})
				continue
			}
			// Confirmed — fall through to the finding append below.
			if gateOK, gateReason := gateReconfirm(cd, "tools_nuclei", "template re-matched live"); !gateOK {
				emitVerdict(cd, "rejected", gateReason)
				rejects = append(rejects, rejected{ID: cd.ID, Reason: gateReason})
				continue
			} else {
				cd.Proof += " [registry: " + gateReason + "]"
			}
			specificConfirmed = true
		} else if cd.Module == "tools_s3scanner" || cd.Module == "tools_tlsx" || cd.Module == "tools_dnsx_cname" {
			// Wave9 graveyard candidates: re-read the discover
			// summary/assets and confirm only if the signal is
			// still recorded for this exact URL/host. (Live
			// re-probe of a third-party bucket/cert is the
			// hunter's manual step; validate never confirms on
			// a stale file alone without the recorded signal.)
			tool := strings.TrimPrefix(cd.Module, "tools_")
			confirmed := false
			if tool == "dnsx_cname" {
				if store, _, aerr := discovery.LoadAssetStore(runDir); aerr == nil {
					{
						for _, dc := range discovery.DanglingCNAMECandidates(store.Hosts, 0) {
							if dc.URL == cd.URL {
								confirmed = true
							}
						}
					}
				}
			} else if gc, gerr := external.LoadGraveyardCandidates(runDir, tool, s, 0); gerr == nil {
				for _, g := range gc {
					if g.URL == cd.URL {
						confirmed = true
					}
				}
			}
			if !confirmed {
				emitVerdict(cd, "rejected", cd.Module+": signal no longer recorded in discovery summary - stale candidate")
				rejects = append(rejects, rejected{ID: cd.ID, Reason: cd.Module + ": stale signal"})
				continue
			}
			// FP lane 2026-12-17 (two-signal): re-reading the same
			// recorded summary that produced the candidate is the
			// SAME signal counted twice, and it can be stale. That
			// is signal 1/2 at best - needs-review until a live
			// re-probe (manual step) supplies the second signal.
			// Never confirmed on file persistence alone.
			reason := "needs-review: signal not reproduced live - " + cd.Module + " signal is still recorded in the discovery summary (1/2 signals, recorded only); live re-probe required before this can confirm"
			emitVerdict(cd, "rejected", reason)
			rejects = append(rejects, rejected{ID: cd.ID, Reason: reason})
			continue
		} else if cd.Module == "tools_dalfox" {
			// Wave9: dalfox confirms with corroboration —
			// dalfox verified (headless) or h16 scenario proof
			// on same host+path+param. Reflection alone still
			// rejects (Wave 6 guard preserved).
			if external.DalfoxCrossConfirmed(cd, cands) {
				if gateOK, gateReason := gateReconfirm(cd, "tools_dalfox", "dalfox corroborated"); !gateOK {
					emitVerdict(cd, "rejected", gateReason)
					rejects = append(rejects, rejected{ID: cd.ID, Reason: gateReason})
					continue
				} else {
					cd.Proof += " [registry: " + gateReason + "]"
				}
				specificConfirmed = true
			} else {
				emitVerdict(cd, "rejected", "dalfox: reflection only - needs a live DOM trace or h16 cross-confirm (reflection is not exploitation)")
				rejects = append(rejects, rejected{ID: cd.ID, Reason: "dalfox: reflection only - no cross-confirm"})
				continue
			}
		} else if cd.Module == "tools_gxss" || cd.Module == "tools_airixss" {
			// Gxss / airixss (wire-all Phase 2 Batch 5): benign-
			// marker reflection (gxss) / confirm(1) reflection
			// (airixss) — reflection is not exploitation (same
			// guard as dalfox and h16_payload). A candidate
			// needs a live DOM trace before it can confirm.
			emitVerdict(cd, "rejected", cd.Module+": reflection only - needs a live DOM trace (reflection is not exploitation)")
			rejects = append(rejects, rejected{ID: cd.ID, Reason: cd.Module + ": reflection only - needs a live DOM trace"})
			continue
		} else if cd.Module == "tools_bxss" {
			// BXSS (wire-all Phase 2 Batch 5): re-confirm by
			// re-injecting with a fresh OAST token and waiting
			// for the callback again.
			ok, reason := external.ReconfirmBXSS(s, cd)
			if !ok {
				emitVerdict(cd, "rejected", "bxss: "+reason)
				rejects = append(rejects, rejected{ID: cd.ID, Reason: "bxss: " + reason})
				continue
			}
			// Confirmed — fall through to the finding append below.
			specificConfirmed = true
		} else if cd.Module == "tools_john" || cd.Module == "tools_hashcat" || cd.Module == "tools_hydra" {
			// Credential tools (wire-all Phase 2 Batch 7): the
			// tool's own output IS the proof — john --show /
			// hashcat -o / hydra's valid login. Validate
			// confirms these directly: the password value was
			// never recorded, so no re-attempt is possible, and
			// re-running a 300 s crack or a login burst would
			// only repeat the proof. A candidate whose URL is
			// file:// or <svc>:// would fail the generic
			// re-GET below, so this branch must come first.
			// FP lane 2026-12-17: "tool output is the proof" only
			// holds when the proof actually carries the tool's
			// evidence marker (crack: sha256 of the staged hash;
			// brute: valid-login line). A bare/stale/hand-edited
			// candidates.json row with no evidence marker must not
			// confirm on module name alone.
			if !strings.Contains(cd.Proof, "sha256:") && !strings.Contains(cd.Proof, "valid login") {
				reason := "needs-review: signal not reproduced - " + cd.Module + " candidate carries no tool evidence marker (sha256:/valid login) in its proof; module name alone never confirms"
				emitVerdict(cd, "rejected", reason)
				rejects = append(rejects, rejected{ID: cd.ID, Reason: reason})
				continue
			}
			specificConfirmed = true
		} else if cd.Module == "tools_swaks" {
			// Swaks (wire-all Phase 2 Batch 8): re-run the EHLO
			// probe (no-starttls) or the relay probe (relay —
			// needs the same --swaks-to as the hunt; the
			// candidate stores only its sha256).
			ok, reason := external.ReconfirmSwaks(s, cd, flagVal(args, "--swaks-to", ""))
			if !ok {
				emitVerdict(cd, "rejected", "swaks: "+reason)
				rejects = append(rejects, rejected{ID: cd.ID, Reason: "swaks: " + reason})
				continue
			}
			// Confirmed — fall through to the finding append below.
			specificConfirmed = true
		} else if cd.Module == "tools_msf" {
			// Metasploit (tools lane, Batch 9): re-confirm by
			// re-running the same module (check for
			// exploit/session candidates, version scan for
			// scanner candidates) and requiring the same
			// signal (sha256-compared). A session is never
			// re-proven by re-exploiting — the check is the
			// re-proof. Auth candidates need the same
			// --msf-user + SHIKARI_MSF_PASSWORD env again (the password
			// is never stored in the proof).
			ok, reason := external.ReconfirmMSF(s, cd)
			if !ok {
				emitVerdict(cd, "rejected", "msf: "+reason)
				rejects = append(rejects, rejected{ID: cd.ID, Reason: "msf: " + reason})
				continue
			}
			// Confirmed — fall through to the finding append below.
			specificConfirmed = true
		} else if cd.Module == "tools_openssl" {
			// TLS expiry (tools lane, Batch 7): re-confirm by
			// re-running s_client against the same host and
			// requiring the freshly fetched leaf to still
			// expire within 30 days. A renewed cert rejects
			// with the new date — a stale expiry never
			// confirms.
			ok, reason := external.ReconfirmOpenSSLExpiry(cd)
			if !ok {
				emitVerdict(cd, "rejected", "openssl: "+reason)
				rejects = append(rejects, rejected{ID: cd.ID, Reason: "openssl: " + reason})
				continue
			}
			// Confirmed — fall through to the finding append below.
			specificConfirmed = true
		} else if cd.Module == "tools_trufflehog" {
			// Trufflehog (tools lane, 2026-11-27): re-confirm by
			// re-running the scan on the same file and requiring
			// the same detector to flag the same secret hash.
			// This is PATTERN PERSISTENCE, not liveness - the
			// scan runs with --no-verification by design
			// (verifying a found credential would authenticate
			// to a third-party service with a credential that
			// may be real and is not ours), so a re-confirmed
			// candidate stays Low with a rotate-manually note.
			ok, reason := reconfirmTrufflehog(c, cd)
			if !ok {
				emitVerdict(cd, "rejected", "trufflehog: "+reason)
				rejects = append(rejects, rejected{ID: cd.ID, Reason: "trufflehog: " + reason})
				continue
			}
			// Confirmed - fall through to the finding append below.
			if gateOK, gateReason := gateReconfirm(cd, "tools_secret", reason); !gateOK {
				emitVerdict(cd, "rejected", gateReason)
				rejects = append(rejects, rejected{ID: cd.ID, Reason: gateReason})
				continue
			} else {
				cd.Proof += " [registry: " + gateReason + "]"
			}
			specificConfirmed = true
		} else if cd.Module == "tools_jsluice" || cd.Module == "tools_jsleak" || cd.Module == "tools_jsubfinder" || cd.Module == "tools_gitleaks" {
			// JS secret scanners + gitleaks (wire-all Phase 2
			// Batch 3): re-confirm by re-running the same tool
			// on the same file and requiring the same rule to
			// flag the same secret hash. PATTERN PERSISTENCE,
			// not liveness - no verification step exists, so a
			// re-confirmed candidate stays Low with a
			// rotate-manually note (the trufflehog contract).
			ok, reason := reconfirmJSSecret(c, cd)
			if !ok {
				emitVerdict(cd, "rejected", "jssecret: "+reason)
				rejects = append(rejects, rejected{ID: cd.ID, Reason: "jssecret: " + reason})
				continue
			}
			// Confirmed - fall through to the finding append below.
			if gateOK, gateReason := gateReconfirm(cd, "tools_secret", reason); !gateOK {
				emitVerdict(cd, "rejected", gateReason)
				rejects = append(rejects, rejected{ID: cd.ID, Reason: gateReason})
				continue
			} else {
				cd.Proof += " [registry: " + gateReason + "]"
			}
			specificConfirmed = true
		} else if isPayloadModule(cd.Module) {
			// Payload candidates (plan/24): re-confirmation re-sends
			// the exact payload by file:line ref and re-runs the
			// detector. They skip the generic re-GET below — their
			// URL carries the "[PAYLOAD]" placeholder, not a probe
			// value.
			ok, reason := pack.ReconfirmPayloadCandidate(c, cd, resolvedVendorRoot())
			if !ok {
				emitVerdict(cd, "rejected", "payload: "+reason)
				rejects = append(rejects, rejected{ID: cd.ID, Reason: "payload: " + reason})
				continue
			}
			// Confirmed — fall through to the finding append below.
			// EXCEPT h16_payload (and its post_/ws_ variants): its
			// re-confirmation is reflection reproducing, and
			// reflection is not exploitation (Wave 6 withdrawal).
			// Those stay guard-eligible below. Every other payload
			// module re-confirms an EFFECT (directive evaluated,
			// error signature, cache flip, redirect), which is
			// real proof.
			if cd.Module != "h16_payload" && cd.Module != "post_h16_payload" && cd.Module != "ws_h16_payload" {
				// Registry gate (wiring gap 1): effect reproduced;
				// the two-signal registry verdict decides. h16
				// reflection variants keep the Wave 6 guard path.
				if gateOK, gateReason := gateReconfirm(cd, "payload", reason); !gateOK {
					emitVerdict(cd, "rejected", gateReason)
					rejects = append(rejects, rejected{ID: cd.ID, Reason: gateReason})
					continue
				} else {
					cd.Proof += " [registry: " + gateReason + "]"
				}
				specificConfirmed = true
			}
		} else if strings.HasPrefix(cd.Module, "psw_") {
			// PortSwigger candidates (plan/58): re-confirmation
			// re-runs the hunter's exact safe probe via its
			// Reconfirm — the generic re-GET below must NOT pass
			// them (same trap as bc_, plan/38). Identify-only
			// candidates are Info and never reach here.
			ok, reason := psw.Reconfirm(c, cd)
			if !ok {
				emitVerdict(cd, "rejected", "psw: "+reason)
				rejects = append(rejects, rejected{ID: cd.ID, Reason: "psw: " + reason})
				continue
			}
			// Confirmed — fall through to the finding append below.
			// Registry gate (wiring gap 1): reconfirm reproduced
			// its signal; the two-signal registry verdict decides.
			if gateOK, gateReason := gateReconfirm(cd, "psw", reason); !gateOK {
				emitVerdict(cd, "rejected", gateReason)
				rejects = append(rejects, rejected{ID: cd.ID, Reason: gateReason})
				continue
			} else {
				cd.Proof += " [registry: " + gateReason + "]"
			}
			specificConfirmed = true
		} else if strings.HasPrefix(cd.Module, "bc_") {
			// Bug-class candidates (plan/38): re-confirmation re-runs
			// the hunter's exact safe probe via its Reconfirm — the
			// generic re-GET below must NOT pass them (a header/probe
			// candidate re-fetched plain would "confirm" without the
			// signal reproducing — the same trap as H16, plan/20).
			// Identify-only candidates are Info and never reach here.
			ok, reason := bugclasses.Reconfirm(c, cd)
			if !ok {
				emitVerdict(cd, "rejected", "bugclass: "+reason)
				rejects = append(rejects, rejected{ID: cd.ID, Reason: "bugclass: " + reason})
				continue
			}
			// Confirmed — fall through to the finding append below.
			// Registry gate (wiring gap 1): reconfirm reproduced
			// its signal; the two-signal registry verdict decides.
			if gateOK, gateReason := gateReconfirm(cd, "bc", reason); !gateOK {
				emitVerdict(cd, "rejected", gateReason)
				rejects = append(rejects, rejected{ID: cd.ID, Reason: gateReason})
				continue
			} else {
				cd.Proof += " [registry: " + gateReason + "]"
			}
			specificConfirmed = true
		} else if cd.Module == "share_link" {
			// NEXT30 share-link scope-creep: a generic re-GET
			// can never confirm (the candidate URL is token-
			// masked by design). Re-run the hunter against the
			// run inventory: the same angle must reproduce on
			// the same own link with its clean control passing,
			// then the share-scope registry gate decides.
			// NEXT128: inventory + live sessions load ONCE per
			// validate run, reconfirm is angle-targeted through
			// the shared cache (guest reads + verdicts memoized).
			if !shareInvLoaded {
				shareInvLoaded = true
				inv, verr := discovery.LoadInventory(runDir)
				if verr != nil {
					shareInvErr = verr
				} else {
					shareInv = &inv
					// NEXT35: creation/API-write angles reconfirm
					// only behind --approve share-write, with live
					// own sessions for the owner-creation arm;
					// bina approve share_link returns needs-review
					// named, write ran 0.
					if stored, serr := loadStoredSessions("config/sessions.json"); serr == nil && len(stored) > 0 {
						shareSessions, _, _ = liveCheckSessions(c, probeBaseFromInv(inv, s), stored, false)
					}
				}
			}
			if shareInvErr != nil {
				reason := "needs-review: share-link reconfirm needs run inventory.json (" + shareInvErr.Error() + ")"
				emitVerdict(cd, "rejected", reason)
				rejects = append(rejects, rejected{ID: cd.ID, Reason: reason})
				continue
			}
			ok, reason := shareCache.Reconfirm(c, *shareInv, s, cd, shareSessions,
				share_link.Options{ApproveWrite: approveWithConsent(args, ".", "share-write")})
			if !ok {
				emitVerdict(cd, "rejected", reason)
				rejects = append(rejects, rejected{ID: cd.ID, Reason: reason})
				continue
			}
			if gateOK, gateReason := gateReconfirm(cd, "share_link", reason); !gateOK {
				emitVerdict(cd, "rejected", gateReason)
				rejects = append(rejects, rejected{ID: cd.ID, Reason: gateReason})
				continue
			} else {
				cd.Proof += " [registry: " + gateReason + "]"
			}
			specificConfirmed = true
		} else if isHunterNoteModule(cd.Module) {
			// phase374 validate flaw: H02-H60 pack/inventory/
			// offline hunters have no module reconfirm, and a
			// generic re-GET 200 does NOT reproduce their signal
			// (presence/status/substring notes, OTP state model,
			// race/JWT/version/cache/smuggling observations).
			// Confirming on 200 minted findings from homepage
			// answers. These stay needs-review until a real
			// signal-reproducing reconfirm exists. A re-GET
			// still runs so a vanished surface (404/blocked)
			// is honestly rejected; a 200 only proves the
			// URL answers, so it lands needs-review, never
			// confirmed.
			res, err := reprobeGET(c, cd.URL)
			if err != nil {
				emitVerdict(cd, "rejected", classifyReprobeError(err, cd.URL))
				rejects = append(rejects, rejected{ID: cd.ID, Reason: classifyReprobeError(err, cd.URL)})
				continue
			}
			if res == nil || res.Status != 200 || core.IsBlocked(res) {
				status := 0
				if res != nil {
					status = res.Status
				}
				reason := fmt.Sprintf("not confirmed on re-probe (status %d)", status)
				emitVerdict(cd, "rejected", reason)
				rejects = append(rejects, rejected{ID: cd.ID, Reason: reason})
				continue
			}
			reason := detect.NeedsReviewReason(cd.Module) // lane C registry: names class, missing signal-2, control
			emitVerdict(cd, "rejected", reason)
			rejects = append(rejects, rejected{ID: cd.ID, Reason: reason})
			continue
		} else {
			// Pass 2 (Confirm): repeat the same safe probe once.
			// Plan/29 section 1: a failed re-probe is NEVER silently
			// dropped. A scope-blocked confirm attempt is recorded
			// in rejected.json with the host + rule, so no
			// candidate disappears without a trace (that is how
			// the 3 Medium H32/H43 candidates vanished in
			// plan/26 section 5 — validate printed 0/9 with an empty
			// rejected.json).
			res, err := reprobeGET(c, cd.URL)
			if err != nil {
				emitVerdict(cd, "rejected", classifyReprobeError(err, cd.URL))
				rejects = append(rejects, rejected{ID: cd.ID,
					Reason: classifyReprobeError(err, cd.URL)})
				continue
			}
			if res == nil {
				emitVerdict(cd, "rejected", "re-probe returned no result")
				rejects = append(rejects, rejected{ID: cd.ID,
					Reason: "re-probe returned no result"})
				continue
			}
			// Self-heal (plan/63 section 4.5, #12): a 5xx / connection
			// failure on re-probe is a recorded skip, never a
			// confirm and never a plain "not confirmed" — an
			// error status is not a diff.
			if selfheal.IsErrorStatus(res.Status) {
				emitVerdict(cd, "rejected", fmt.Sprintf("error status %d on re-probe — recorded skip, never a confirm (selfheal: error status is not a diff)", res.Status))
				rejects = append(rejects, rejected{ID: cd.ID,
					Reason: fmt.Sprintf("error status %d on re-probe — recorded skip, never a confirm (selfheal: error status is not a diff)", res.Status)})
				continue
			}
			// FP lane 2026-12-17 (two-signal, fail-closed): the old
			// generic branch confirmed ANY module without a specific
			// reconfirm on a plain re-GET 200 - tools_nikto,
			// tools_wpscan (Medium), tools_testssl/afrog/afrog/
			// xsser/subjack, the a01 one-account variation (High,
			// ownership unconfirmed), and any future/unknown module.
			// A 200 reproduces none of those signals; it is not a
			// second signal and never confirms. Only a05_config
			// confirms here, because its recheck re-measures the
			// actual signal (a named security header still absent
			// on a non-blocked response). Everything else lands
			// needs-review, same as hunter-note modules above.
			if cd.Module != "a05_config" {
				if res.Status != 200 || core.IsBlocked(res) {
					reason := fmt.Sprintf("not confirmed on re-probe (status %d, blocked=%v)", res.Status, core.IsBlocked(res))
					emitVerdict(cd, "rejected", reason)
					rejects = append(rejects, rejected{ID: cd.ID, Reason: reason})
					continue
				}
				reason := detect.NeedsReviewReason(cd.Module) // lane C registry: names class, missing signal-2, control
				emitVerdict(cd, "rejected", reason)
				rejects = append(rejects, rejected{ID: cd.ID, Reason: reason})
				continue
			}
			// Wiring gap 1 a05 fix: the old branch confirmed when
			// HSTS *or* CSP was absent. Now every header the
			// candidate named must still be absent on this
			// non-blocked recheck (a05StillMissing), and the
			// config-header registry verdict must confirm
			// (header-absence + live-reprobe, control pass).
			// fix20261221: headers confirm only on 200 text/html.
			confirmed := !core.IsBlocked(res) && res.Status == 200 &&
				strings.Contains(strings.ToLower(res.Headers.Get("Content-Type")), "text/html") &&
				a05StillMissing(cd.Proof, res.Headers.Get)
			if confirmed {
				if gateOK, gateReason := gateReconfirm(cd, "a05", "named security header(s) still absent on text/html 200 recheck"); !gateOK {
					emitVerdict(cd, "rejected", gateReason)
					rejects = append(rejects, rejected{ID: cd.ID, Reason: gateReason})
					continue
				} else {
					cd.Proof += " [registry: " + gateReason + "]"
				}
				// The header-absence signal itself reproduced: this
				// is a module-specific reconfirm, so the plan/81
				// labelled-candidate guard below must not kill it
				// (a05 titles carry "(candidate)" by design).
				specificConfirmed = true
			}
			if !confirmed {
				emitVerdict(cd, "rejected", fmt.Sprintf("not confirmed on re-probe (status %d, blocked=%v)", res.Status, core.IsBlocked(res)))
				rejects = append(rejects, rejected{ID: cd.ID,
					Reason: fmt.Sprintf("not confirmed on re-probe (status %d, blocked=%v)",
						res.Status, core.IsBlocked(res))})
				continue
			}
		}
		// H12 TriagerLens: possible duplicate of a previous finding.
		if strength, prevID := h12DuplicateMatch(cd, prevFindings); strength != "" {
			cd.Proof += fmt.Sprintf(" [H12 TriagerLens advisory: possible duplicate (%s match) of previous finding %s - check before filing; advisory only, verdict unchanged.]", strength, prevID)
		}
		// H48 CWE Schema: CWE must look like CWE-<digits>.
		if cd.CWE != "" {
			ok := false
			if len(cd.CWE) > 4 && cd.CWE[:4] == "CWE-" {
				ok = true
				for _, ch := range cd.CWE[4:] {
					if ch < '0' || ch > '9' {
						ok = false
					}
				}
			}
			if !ok {
				cd.Proof += " [H48 CWE Schema: CWE value does not match CWE-<digits> — fix before filing.]"
			}
		}
		// H59 Scoring Calibration: severity/confidence must be in the
		// canonical sets (plan/04-TEST-ENGINE.md section 3).
		validSev := map[string]bool{"Info": true, "Low": true, "Medium": true, "High": true, "Critical": true}
		validConf := map[string]bool{"Low": true, "Medium": true, "High": true}
		if !validSev[cd.Severity] || !validConf[cd.Confidence] {
			cd.Proof += " [H59 Scoring Calibration: severity/confidence outside the canonical sets.]"
		}
		// Pass 3 (Challenge) guessed-id probe DELETED (P0-1):
		// validate never requests a guessed 999999999 id;
		// only harvested own-object URLs are re-probed.
		// Plan/81 guard (last line of defence, after every
		// module-specific rejection above so those keep their
		// specific reasons): a candidate that labels itself
		// "(candidate)" and reached here via the GENERIC re-GET
		// only — no module-specific re-confirmation proved it —
		// can NEVER become a finding. The 14 EV-H16
		// reflected-input echoes were withdrawn as false
		// positives in Wave 6 (verbatim echo is NOT XSS proof;
		// a live DOM trace is required), and an older validate
		// had written them into findings.json as "confirmed".
		// They stay candidates. But a candidate a module DID
		// re-confirm (a01 replay, effect-based payload re-send,
		// psw/bc_ Reconfirm) is not overridden by the label:
		// the blanket version of this guard wrongly rejected
		// the twin's two seeded BOLA leaks (EV-A01-R001/R002),
		// the SSI/NoSQL effect candidates and BC41 on the
		// laptop twin run — all re-confirmed, all killed by
		// the label alone.
		if core.IsLabelledCandidate(cd) && !specificConfirmed {
			emitVerdict(cd, "rejected", "labelled candidate — verbatim reflection is not proof, needs live DOM trace (Wave 6 withdrawal, plan/81)")
			rejects = append(rejects, rejected{ID: cd.ID,
				Reason: "labelled candidate — verbatim reflection is not proof, needs live DOM trace (Wave 6 withdrawal, plan/81)"})
			continue
		}
		// Plan/82c: a finding validate confirms must not carry
		// the "(candidate)" label — the TUI/store safety net
		// demotes any labelled row, so a confirmed finding that
		// keeps it is undercounted (twin: 29 shown vs 39).
		// NEXT141 suite-fix: deadline candidate ke beech me
		// guzar gaya to confirm nahi — verdict deadline ke
		// baad aaya, needs-review named (loop-start check
		// akela 1ms deadline par pehle candidate ko confirm
		// kar deta tha, TestNext128 deterministic FAIL).
		if validateTimeout > 0 && time.Since(validateStart) > validateTimeout {
			reason := fmt.Sprintf("needs-review: validate deadline %s reached before this candidate was re-measured - not rejected, not confirmed; re-run validate (partial verdicts from this run are saved)", validateTimeout)
			emitVerdict(cd, "rejected", reason)
			rejects = append(rejects, rejected{ID: cd.ID, Reason: reason})
			continue
		}
		cd = core.StripCandidateLabel(cd)
		// Wave2-R scoring honesty: a Low-confidence candidate a
		// module-specific reconfirmation just proved (IDOR replay
		// + challenge, SQLi error signature) is no longer Low.
		// Tool pattern-persistence rows (trufflehog/js-secret)
		// stay Low by design.
		if specificConfirmed && cd.Confidence == "Low" && !strings.HasPrefix(cd.Module, "tools_") {
			cd.Confidence = "Medium"
		}
		findings = append(findings, cd)
		emitVerdict(cd, "confirmed", "")
	}
	if findings == nil {
		findings = []core.Candidate{}
	}
	// Wave8 partition + NEXT128 final incremental save (same
	// partition logic as every mid-run save): unreachable /
	// baseline-failure / deadline rows are needs-review, not
	// rejected (distinct counts stay honest).
	if err := saveValidateResults(); err != nil {
		return err
	}
	// Shared store (core/store, plan/45): findings carry their
	// redacted proof summary (evidence/<id>/notes.md) as Diff;
	// raw request/response do not exist yet, so Request/Response
	// stay empty. Best-effort — never fails a validate that
	// already wrote its JSON.
	if st := openRunStore(runDir); st != nil {
		defer st.Close()
		for _, fd := range findings {
			ev := store.Evidence{}
			if notes, err := os.ReadFile(filepath.Join(runDir, "evidence", fd.ID, "notes.md")); err == nil {
				ev.Diff = string(notes)
			}
			storeWriteWarn("validate finding "+fd.ID, st.RecordFinding(s.Target, fd, ev, currentStoreSource()))
		}
		recordStoreRun(st, store.Run{Kind: "validate", Target: s.Target, Status: "done",
			Candidates: len(cands), Confirmed: len(findings), Rejected: len(rejects), Source: currentStoreSource()})
	}
	{
		needsIDs := map[string]bool{}
		for _, r := range needsReview {
			needsIDs[r.ID] = true
		}
		appendCoverageBestEffort("validate", runDir,
			validateCoverageRecords(s.Target, cands, findings, needsIDs, vgate.Stopped()))
	}
	validateDetail := fmt.Sprintf("%s, %d rejected (%d hard + %d info-advisory demoted), %d needs-review", confirmedHeadlineForCandidates(findings), len(rejects)+infoAdvisoryDemoted, len(rejects), infoAdvisoryDemoted, len(needsReview))
	emitCkpt("done", validateDetail)
	events.Emit(events.Phase("validate", "", "done", validateDetail))
	writeRunManifest(runDir, "validate", opts, s)
	// Lane A chain loop: confirmed findings confirm hops, rejected /
	// needs-review candidates evidence nothing (chains.json).
	chainExcluded := []string{}
	chainRefuted := []string{}
	for _, r := range rejects {
		chainExcluded = append(chainExcluded, r.ID)
		chainRefuted = append(chainRefuted, r.ID)
	}
	for _, r := range needsReview {
		chainExcluded = append(chainExcluded, r.ID)
	}
	runChainLoopBestEffort(chainLoopInput{RunDir: runDir, Target: s.Target, Phase: "validate",
		Candidates: cands, Findings: findings, ExcludedIDs: chainExcluded, RefutedIDs: chainRefuted,
		Inventory: chainLoopInventory(runDir), Sessions: chainLoopSessions()})
	// NEXT143 Seam C: validate-confirmed findings par
	// BuildChains combined-impact sawaal (severity 0).
	writeCombinedImpact(runDir, findings, s.OASTURL != "")
	nrReasons := make([]string, 0, len(needsReview))
	for _, r := range needsReview {
		nrReasons = append(nrReasons, r.Reason)
	}
	core.RecordHunterRan("H12", "validate", "validate command ran inline in pipeline: triager-lens verdict accounting over candidates")
	core.RecordHunterRan("H48", "validate", "validate command ran inline in pipeline: CWE schema on confirmed/needs-review rows")
	core.RecordHunterRan("H59", "validate", "validate command ran inline in pipeline: scoring calibration on verdict partition")
	fmt.Printf("validate done: %s (of %d candidate(s)), %d rejected (%d hard + %d info-advisory demoted), %d needs-review (%s - not rejected) -> findings.json, rejected.json, needs-review.json [aggression=%s]\n",
		confirmedHeadlineForCandidates(findings), len(cands), len(rejects)+infoAdvisoryDemoted, len(rejects), infoAdvisoryDemoted, len(needsReview), needsReviewBucketSummary(nrReasons), opts.Label())
	printGateSummary(vgate)
	return nil
}

// refreshCoverage recomputes coverage.json's tested/roles numbers
// from role_matrix.json (plan/50). A matrix row counts as tested
// when any role got a real HTTP response (status > 0); a role
// counts as measured when it got a response on any endpoint.
// Status -1 is "not measured" (no session) and 0 is "fetch failed"
// — neither counts. Best-effort: a missing or unparsable matrix
// leaves coverage.json untouched.
// Gap-fix (hunt --run): coverage + matrix live in the run dir.
func refreshCoverage(inv discovery.Inventory, runDir string) {
	data, err := os.ReadFile(filepath.Join(runDir, "coverage.json"))
	if err != nil {
		return
	}
	var cov discovery.Coverage
	if err := json.Unmarshal(data, &cov); err != nil {
		return
	}
	mdata, err := os.ReadFile(filepath.Join(runDir, "role_matrix.json"))
	if err != nil {
		return
	}
	var matrix map[string]map[string]struct {
		Status int `json:"status"`
	}
	if err := json.Unmarshal(mdata, &matrix); err != nil {
		return
	}
	// Only matrix rows for inventory endpoints count — the matrix
	// is keyed "METHOD path" and is built from the inventory, so
	// every row qualifies unless the inventory was rebuilt since
	// the matrix ran.
	invPaths := map[string]bool{}
	for _, ep := range inv.Endpoints {
		invPaths[ep.Method+" "+ep.Path] = true
	}
	tested := 0
	measuredRoles := map[string]bool{}
	for key, row := range matrix {
		if !invPaths[key] {
			continue
		}
		rowTested := false
		for role, cell := range row {
			if cell.Status > 0 {
				rowTested = true
				measuredRoles[role] = true
			}
		}
		if rowTested {
			tested++
		}
	}
	cov.EndpointsTested = tested
	cov.RolesMeasured = len(measuredRoles)
	_ = discovery.WriteJSON(runDir, "coverage.json", cov)
}

// hostCoverageReportLines reads the per-host ledger hunt /
// discover wrote (host-coverage.md). Missing ledger = no
// section, never invented per-host claims.
func hostCoverageReportLines(runDir string) []string {
	data, err := os.ReadFile(filepath.Join(runDir, "host-coverage.md"))
	if err != nil {
		return nil
	}
	var out []string
	for _, l := range strings.Split(string(data), "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "# ") {
			continue
		}
		out = append(out, l)
	}
	return out
}

// reportMDText makes target-derived text safe for the legacy
// markdown report (P0 2026-12-22, one report truth): secrets
// redacted with the same redactor the bundle uses, and
// newlines flattened so a title cannot forge report structure
// (markdown injection). The bundle remains the primary report;
// reports/report.md must never be the unredacted second truth.
func reportMDText(s string) string {
	s = core.Redact(s)
	s = strings.ReplaceAll(s, "\r", " ")
	s = strings.ReplaceAll(s, "\n", " ")
	return s
}

func cmdReport(args []string) error {
	// Gap-fix (hunt --run): report reads/writes the run dir.
	// Config stays CWD-relative; only run artifacts move.
	runDir := flagVal(args, "--run", "")
	if runDir == "" {
		runDir = flagVal(args, "--dir", ".")
	}
	// Band-verify fix (NEXT139 C-A11/D6): source ek taiyaar
	// report bundle hai to woh READ-ONLY hai -- regen naya
	// bundle alag jagah banayega, source me reports/*,
	// checkpoint/event/coverage/capture journal, store ya
	// run-manifest stamp kuch nahi ghusega (warna manifest
	// entries = files-2 toot jata hai). Legacy format render
	// + section assertion phir bhi chalega, file source me
	// nahi likhi jayegi; asal output naya bundle hai.
	fromBundle := isReportBundleDir(runDir)
	if fromBundle {
		fmt.Printf("report: source %s ek report bundle hai -- read-only regen, source bundle mutate nahi hoga; naya bundle alag jagah banega\n", runDir)
	}
	// Deepwave: a corrupt artifact must never render as a
	// clean empty report (jhootha empty). Missing file =
	// phase not run yet (named by coverage); present but
	// unparseable = loud error, no report written.
	inv, invErr := discovery.LoadInventory(runDir)
	if invErr != nil {
		if _, serr := os.Stat(filepath.Join(runDir, "inventory.json")); serr == nil {
			return fmt.Errorf("report: inventory.json present but unreadable: %w", invErr)
		}
	}
	findings := []core.Candidate{}
	cands := []core.Candidate{}
	if bf := loadBundleFindingsFilePtr(runDir); bf != nil {
		// NEXT139 bundle regen: findings.json object roop.
		findings = candidatesFromBundleFindings(bf.Findings)
		cands = candidatesFromBundleFindings(bf.Candidates)
	} else {
		if data, err := os.ReadFile(filepath.Join(runDir, "findings.json")); err == nil {
			if uerr := json.Unmarshal(data, &findings); uerr != nil {
				return fmt.Errorf("report: findings.json present but corrupt (%v) - refusing to render a clean empty report", uerr)
			}
		}
		if data, err := os.ReadFile(filepath.Join(runDir, "candidates.json")); err == nil {
			if uerr := json.Unmarshal(data, &cands); uerr != nil {
				return fmt.Errorf("report: candidates.json present but corrupt (%v) - refusing to render a clean empty report", uerr)
			}
		}
	}
	// Wave2-R: report distinct rows only (module+URL+param).
	// Raw row counts are kept for the coverage line so the
	// collapse is stated, never silent.
	rawCands, rawFindings := len(cands), len(findings)
	cands, _ = dedupCandidates(cands)
	findings, _ = dedupCandidates(findings)
	// Lane B: pattern-level confirmed headline + needs-review
	// counted separately in every report headline.
	reportHeadline := confirmedHeadlineForCandidates(findings)
	needsReviewCount := 0
	if data, err := os.ReadFile(filepath.Join(runDir, "needs-review.json")); err == nil {
		var nr []json.RawMessage
		if json.Unmarshal(data, &nr) == nil {
			needsReviewCount = len(nr)
		}
	}
	formats := strings.Split(flagVal(args, "--format", "md,html,sarif"), ",")
	// Validate every format before writing any: an unknown
	// format after md left a partial report + error before.
	for _, f := range formats {
		switch strings.TrimSpace(f) {
		case "md", "html", "sarif":
		default:
			return fmt.Errorf("unknown format %q (use md,html,sarif)", strings.TrimSpace(f))
		}
	}
	if !fromBundle {
		if err := os.MkdirAll(filepath.Join(runDir, "reports"), 0o755); err != nil {
			return err
		}
	}
	// Plan/82 #4: report checkpoints — the live screen's report
	// phase comes from these. Best-effort, like validate.
	// Bundle-source regen par checkpoint log source me nahi
	// khulega (read-only niyam upar).
	var ckpt *checkpoint.Log
	if !fromBundle {
		var ckptErr error
		ckpt, ckptErr = checkpoint.Open(runDir)
		if ckptErr != nil {
			fmt.Println("report: checkpoint log unavailable:", core.Redact(ckptErr.Error()))
			ckpt = nil
		}
	}
	emitCkpt := func(status, detail string) {
		if ckpt == nil {
			return
		}
		_ = ckpt.Append("report", "formats", status, detail)
	}
	emitCkpt("running", strings.Join(formats, ","))
	// Plan/83: the event log keeps the discover + hunt +
	// validate events and drops previous report ones.
	var evLog *events.Emitter
	var evErr error
	if !fromBundle {
		evLog, evErr = events.Open(runDir)
	}
	if evErr != nil {
		fmt.Println("report: event log unavailable:", core.Redact(evErr.Error()))
	} else if evLog != nil {
		_ = evLog.Reset("discover", "live", "endpoints", "fingerprint", "hunt", "validate")
		events.SetCurrent(evLog)
		events.SetStep("report")
		defer func() { _ = evLog.Close(); events.SetCurrent(nil) }()
	}
	// Coverage refresh (plan/50): coverage.json is written at
	// discover time with endpoints_tested 0 and roles_measured 1
	// (guest baseline). By report time the matrix has actually
	// measured every endpoint as guest (and more, with sessions),
	// so refresh both numbers from role_matrix.json before the
	// report prints them. No matrix file -> keep discover-time
	// coverage unchanged.
	if !fromBundle {
		refreshCoverage(inv, runDir)
	}
	// Ek snapshot (0.162.9): report-owned hunters record FIRST,
	// then the bundle model loads ONCE. Coverage line, session
	// sections (md+html) and the Downloads bundle all render
	// from that one model. Before, cmdReport loaded the model
	// four times and journal records landing between loads
	// (H30/H41 ran rows) made report-cmd registry ran 76/
	// skipped 41 while the bundle said ran 78/skipped 39 --
	// user ko do hisaab. H30/H41 recording before the snapshot
	// is truthful: this command is writing the remediation /
	// disclosure report right now.
	// Bundle-source regen par capture bhi band: H30/H41 record
	// source bundle ke toolruns/exchanges me ghusta tha.
	// Regen gin-ti journal/ copy se aati hai, isliye counts
	// isse badalte nahi.
	if !fromBundle {
		if cerr := core.StartCapture(runDir); cerr == nil {
			core.RecordHunterRan("H30", "report", "report command ran inline in pipeline: remediation report written")
			core.RecordHunterRan("H41", "report", "report command ran inline in pipeline: CRA/disclosure report written")
			core.StopCapture()
		}
	}
	// Integration: ONE coverage line. The console/md/html line is
	// the bundle model's coverage (candidate universe distinct +
	// partitions + journal + registry + surface/chains), built by
	// the same code that writes findings.json -- the old console
	// line double-counted confirmed rows and disagreed with the
	// bundle. Fallback keeps the old shape only if the model
	// cannot load (named, never silent).
	nonStatic, _, _ := inv.EndpointCounts()
	coverage := fmt.Sprintf("endpoints found: %d | candidates: %d distinct (%d rows) | confirmed: %s (%d rows) | needs-review: %d | dedup: module+URL+param; patterns: module+CWE+normalised-title+host (bundle model unavailable)",
		nonStatic, len(cands), rawCands, reportHeadline, rawFindings, needsReviewCount)
	var snapshot *bundleModel
	{
		enabled, _ := aiConfigState()
		aiModel := strings.TrimSpace(os.Getenv("SHIKARI_AI_MODEL"))
		if aiModel == "" && enabled {
			aiModel = strings.TrimSpace(os.Getenv("SHIKARI_AI_PROVIDER"))
		}
		if bm, berr := loadBundleModel(bundleOptions{RunDir: runDir, Target: inv.Target, Phase: "report", AIEnabled: enabled, AIModel: aiModel}); berr == nil {
			snapshot = bm
			coverage = bm.Coverage
		}
	}
	// Session sections rendered once from the snapshot (md and
	// html share the exact text); nil snapshot falls back to
	// the named-failure loader, never silent absence.
	sectionsMD := ""
	if snapshot != nil {
		sectionsMD = sessionReportSectionsMDFromModel(snapshot, "")
	} else {
		sectionsMD = sessionReportSectionsMD(runDir, inv.Target)
	}
	_ = rawCands
	_ = rawFindings
	for _, f := range formats {
		switch strings.TrimSpace(f) {
		case "md":
			var b strings.Builder
			b.WriteString("# SHIKARI Report\n\n")
			b.WriteString("Coverage: " + coverage + "\n\n")
			b.WriteString("## Coverage ledger (recon/crawl/hunt/validate; report stage records after formats write)\n\n")
			for _, l := range coverageReportLines(runDir) {
				b.WriteString("- " + l + "\n")
			}
			b.WriteString("\n")
			if lines := hostCoverageReportLines(runDir); len(lines) > 0 {
				b.WriteString("## Per-host hunt coverage (every live in-scope subdomain)\n\n")
				for _, l := range lines {
					b.WriteString(l + "\n")
				}
				b.WriteString("\n")
			}
			b.WriteString("Target: " + reportMDText(inv.Target) + " (authorised scope only, scope.yaml)\n\n")
			if len(findings) > 0 {
				sev := map[string]int{}
				for _, fd := range findings {
					sev[fd.Severity]++
				}
				fmt.Fprintf(&b, "Summary: %s -- Critical %d, High %d, Medium %d, Low %d, Info %d. Needs-review: %d (separate from confirmed). Candidates are not findings; only validate-confirmed rows are listed.\n\n",
					reportHeadline, sev["Critical"], sev["High"], sev["Medium"], sev["Low"], sev["Info"], needsReviewCount)
			}
			if len(findings) == 0 {
				b.WriteString("No confirmed findings.\n")
			}
			for _, fd := range findings {
				fmt.Fprintf(&b, "## %s -- %s\n\n- Module: %s | %s | %s\n- URL: %s\n- Severity: %s | Confidence: %s\n- Evidence: evidence/%s/notes.md\n- Proof: %s\n- Steps to reproduce: send the request described in Proof to the URL above with your own test accounts; the confirmed effect is the one named in Proof. Re-run `shikari validate` to re-confirm before filing.\n\n",
					reportMDText(fd.ID), reportMDText(fd.Title), reportMDText(fd.Module), reportMDText(fd.OWASP), reportMDText(fd.CWE), reportMDText(fd.URL), reportMDText(fd.Severity), reportMDText(fd.Confidence), reportMDText(fd.ID), reportMDText(cleanProofForReport(fd.Proof)))
			}
			// H30 Remediation (Wave 5): retest checklist per finding.
			if len(findings) > 0 {
				b.WriteString("## Retest checklist\n\n")
				for _, fd := range findings {
					fmt.Fprintf(&b, "- [ ] %s (%s) -- after the fix, re-run `shikari hunt --safe --payloads --approve payloads && shikari validate` and confirm this finding no longer confirms\n", fd.ID, fd.Module)
				}
				// H41 CRA and Disclosure (Wave 5): fields a CRA-style
				// disclosure needs per finding (no disclosure is sent
				// by SHIKARI — this is the record for the human).
				b.WriteString("\n## Disclosure record\n\n")
				for _, fd := range findings {
					fmt.Fprintf(&b, "- %s | %s | %s | severity %s | status: open, fix owed, retest owed\n",
						reportMDText(fd.ID), reportMDText(fd.Title), reportMDText(fd.CWE), reportMDText(fd.Severity))
				}
			}
			// Report P0 (24 Dec 2026): the five sections
			// (Multiflow/Auto-approve/AI/Manual/Payable) live
			// in the session report too, same renderer as
			// the bundle -- bundle failure can no longer
			// make them gayab everywhere.
			b.WriteString("\n" + sectionsMD)
			if err := assertReportSections("reports/report.md", b.String()); err != nil {
				return err
			}
			if !fromBundle {
				if err := os.WriteFile(filepath.Join(runDir, "reports", "report.md"), []byte(b.String()), 0o644); err != nil {
					return err
				}
			}
		case "html":
			var b strings.Builder
			b.WriteString("<!DOCTYPE html><html><head><meta charset=\"utf-8\"><title>SHIKARI Report</title></head><body>\n")
			b.WriteString("<h1>SHIKARI Report</h1>\n<p>Coverage: " + reportHTMLEscape(coverage) + "</p>\n")
			b.WriteString("<h2>Coverage ledger (recon/crawl/hunt/validate; report stage records after formats write)</h2><ul>\n")
			for _, l := range coverageReportLines(runDir) {
				b.WriteString("<li>" + reportHTMLEscape(l) + "</li>\n")
			}
			b.WriteString("</ul>\n")
			if lines := hostCoverageReportLines(runDir); len(lines) > 0 {
				b.WriteString("<h2>Per-host hunt coverage (every live in-scope subdomain)</h2><ul>\n")
				for _, l := range lines {
					b.WriteString("<li>" + reportHTMLEscape(l) + "</li>\n")
				}
				b.WriteString("</ul>\n")
			}
			b.WriteString("<p>Target: " + reportHTMLEscape(inv.Target) + "</p>\n")
			if len(findings) == 0 {
				b.WriteString("<p>No confirmed findings.</p>\n")
			}
			for _, fd := range findings {
				fmt.Fprintf(&b, "<h2>%s -- %s</h2><p>%s | %s | %s</p><p>URL: %s</p><p>Severity: %s | Confidence: %s</p><p>Evidence: evidence/%s/notes.md</p><p>Proof: %s</p>\n",
					reportHTMLEscape(fd.ID), reportHTMLEscape(fd.Title), reportHTMLEscape(fd.Module), reportHTMLEscape(fd.OWASP), reportHTMLEscape(fd.CWE),
					reportHTMLEscape(core.Redact(fd.URL)), reportHTMLEscape(fd.Severity), reportHTMLEscape(fd.Confidence), reportHTMLEscape(fd.ID), reportHTMLEscape(core.Redact(cleanProofForReport(fd.Proof))))
			}
			b.WriteString(mdHTML(sectionsMD))
			b.WriteString("</body></html>\n")
			if err := assertReportSections("reports/report.html", b.String()); err != nil {
				return err
			}
			if !fromBundle {
				if err := os.WriteFile(filepath.Join(runDir, "reports", "report.html"), []byte(b.String()), 0o644); err != nil {
					return err
				}
			}
		case "sarif":
			sarif := map[string]any{
				"version": "2.1.0",
				"$schema": "https://json.schemastore.org/sarif-2.1.0.json",
				"runs": []any{map[string]any{
					"tool": map[string]any{"driver": map[string]any{
						"name": "SHIKARI", "version": version,
						"rules": sarifRules(findings),
					}},
					"results": sarifResults(findings),
				}},
			}
			if !fromBundle {
				if err := writeJSON(filepath.Join(runDir, "reports", "report.sarif"), sarif); err != nil {
					return err
				}
			}
		default:
			return fmt.Errorf("unknown format %q (use md,html,sarif)", strings.TrimSpace(f))
		}
	}
	// Shared store (core/store, plan/45): one run row; the report
	// files themselves stay files and are not stored in the DB.
	// Skipped when no inventory target is known (report runs
	// without discover); best-effort otherwise.
	if inv.Target != "" && !fromBundle {
		if st := openRunStore(runDir); st != nil {
			defer st.Close()
			recordStoreRun(st, store.Run{Kind: "report", Target: inv.Target, Status: "done",
				Endpoints: len(inv.Endpoints), Candidates: len(cands),
				Confirmed: len(findings), Source: currentStoreSource()})
		}
	}
	{
		target := inv.Target
		if target == "" {
			target = "unknown-target"
		}
		if !fromBundle {
			appendCoverageBestEffort("report", runDir,
				reportCoverageRecords(target, formats, len(findings)))
		}
	}
	reportDetail := fmt.Sprintf("%s, %d needs-review", reportHeadline, needsReviewCount)
	emitCkpt("done", reportDetail)
	if !fromBundle {
		events.Emit(events.Phase("report", "", "done", reportDetail))
	}
	// No second load here: coverage is the snapshot's line,
	// the same one session report + bundle carry. Journal
	// records written above (coverage ledger, checkpoints)
	// belong to the NEXT report's snapshot, never half of
	// this one.
	fmt.Printf("report done: %s, %d needs-review, coverage: %s\n", reportHeadline, needsReviewCount, coverage)
	// Lane B: report-phase bundle is FINAL (freshness-asserted,
	// supersedes and removes the hunt-end interim bundle).
	// Report P0 (24 Dec 2026): the bundle outcome is persisted
	// in the session (reports/bundle.json proof or
	// reports/bundle-error.txt wajah) and stamped into the
	// manifest -- a failed bundle is named on disk, never
	// lost in TUI stdout while the screen says ready.
	bundleDir, bundleErr := maybeGenerateReportBundleSnapshot(args, runDir, inv.Target, "report", snapshot)
	if !fromBundle {
		stampManifestReportEnd(runDir, bundleDir, bundleErr)
	}
	if bundleErr != nil {
		emitCkpt("failed", "report bundle: "+bundleErr.Error())
		return bundleErr
	}
	return nil
}

// cmdBurp handshakes the local Burp MCP server. Absent Burp is not an
// error for the hunt — it means HAR fallback (see plan/05-BURP-MCP.md).
func cmdBurp(args []string) error {
	if !hasFlag(args, "--ping") {
		return fmt.Errorf("usage: shikari burp --ping [--burp-mcp http://127.0.0.1:9876/mcp]")
	}
	endpoint := flagVal(args, "--burp-mcp", "")
	c := burp.NewMCPClient(endpoint)
	v, err := c.Ping()
	if err != nil {
		fmt.Println("Burp MCP unavailable:", core.Redact(err.Error()))
		fmt.Println("HAR fallback active — hunts continue without Burp.")
		return nil
	}
	fmt.Println("Burp MCP available:", v)
	return nil
}

// cmdTruth runs H60 Document Truth, H36 Self-Defense and H55
// Payload Provenance (Wave 5).
// cmdTwin runs `shikari twin setup|serve` (plan/33). The twin is a
// localhost-only seeded test target: `setup` writes a self-contained
// run dir, `serve` starts the server in the foreground on
// 127.0.0.1:PORT until Ctrl-C.
func cmdTwin(args []string) error {
	if len(args) == 0 {
		printCommandHelp("twin")
		return nil
	}
	port, err := flagIntErr(args, "--port", twin.DefaultPort)
	if err != nil {
		return err
	}
	if port <= 0 || port > 65535 {
		return fmt.Errorf("twin: --port must be 1..65535, got %d", port)
	}
	switch args[0] {
	case "setup":
		dir := flagVal(args, "--dir", "twin-run")
		if err := twin.Setup(dir, port); err != nil {
			return err
		}
		fmt.Printf("twin setup: wrote %s (scope.yaml, sessions.json 0600, inventory.json, README.md) — port %d\n", dir, port)
		fmt.Printf("twin setup: start the server with `shikari twin serve --port %d`, then hunt inside %s\n", port, dir)
		return nil
	case "serve":
		srv := twin.New(port)
		addr, stop, err := srv.Start()
		if err != nil {
			return fmt.Errorf("twin serve: %w", err)
		}
		defer stop()
		fmt.Printf("twin serving on http://%s (localhost only, seeded data, no real data)\n", addr)
		// NEXT125: HTTPS/TLS surface beside HTTP. Bind failure is
		// named and HTTP keeps serving -- a missing TLS surface
		// must be visible, never silently half.
		if surf, stopTLS, terr := srv.StartTLSSurface(twin.DefaultTLSPorts()); terr != nil {
			fmt.Printf("twin tls surface NOT started: %v (TLS tools will stay starved, named)\n", terr)
		} else {
			defer stopTLS()
			fmt.Printf("twin tls modern https://%s weak https://%s sni https://%s clientcert https://%s starttls smtp://%s (seeded self-signed)\n",
				surf.Modern, surf.Weak, surf.SNI, surf.ClientCert, surf.StartTLS)
		}
		// NEXT126: CMS surface beside HTTP/TLS. Bind failure
		// named, HTTP keeps serving (same rule as TLS).
		if cms, stopCMS, cerr := srv.StartCMSSurface(twin.DefaultCMSPorts()); cerr != nil {
			fmt.Printf("twin cms surface NOT started: %v (wpscan/wpprobe/joomscan will stay starved, named)\n", cerr)
		} else {
			defer stopCMS()
			fmt.Printf("twin cms wordpress http://%s joomla http://%s (seeded fingerprint twin, not real CMS)\n",
				cms.WordPress, cms.Joomla)
		}
		// NEXT137: Next.js + IIS surface beside HTTP/TLS/CMS.
		// Bind failure named, HTTP keeps serving (same rule).
		if ni, stopNI, nerr := srv.StartNextIISSurface(twin.DefaultNextIISPorts()); nerr != nil {
			fmt.Printf("twin next/iis surface NOT started: %v (nextr4y/shortscan will stay starved, named)\n", nerr)
		} else {
			defer stopNI()
			fmt.Printf("twin nextjs http://%s iis http://%s (seeded fingerprint twin, not real Next.js/IIS)\n",
				ni.NextJS, ni.IIS)
		}
		// NEXT129: local-DNS surface beside HTTP/TLS/CMS.
		// Primary unprivileged port (scope dns_resolvers
		// carries it) plus an opportunistic :53 bind for
		// port-53-only tools (dnsrecon); either failure is
		// named, HTTP keeps serving (same rule as TLS/CMS).
		dnsPort, derr := flagIntErr(args, "--dns-port", twin.DefaultDNSPort)
		if derr != nil || dnsPort < 0 || dnsPort > 65535 {
			fmt.Printf("twin dns surface NOT started: --dns-port must be 0..65535 (dns tools will stay starved, named)\n")
		} else if dnsPort == 0 {
			fmt.Println("twin dns surface off (--dns-port 0, dns tools will stay starved, named)")
		} else if dnsSurf, stopDNS, dnsErr := srv.StartDNSSurfaceFull(dnsPort, true); dnsErr != nil {
			fmt.Printf("twin dns surface NOT started: %v (dns tools will stay starved, named)\n", dnsErr)
		} else {
			defer stopDNS()
			if dnsSurf.Port53 != "" {
				fmt.Printf("twin dns %s + %s zones twin.lab,localhost (seeded authoritative, outside-zone REFUSED)\n", dnsSurf.Addr, dnsSurf.Port53)
			} else {
				fmt.Printf("twin dns %s zones twin.lab,localhost (seeded authoritative, outside-zone REFUSED); :53 bind unavailable: %s (dnsrecon port-53-only will degrade, named)\n", dnsSurf.Addr, dnsSurf.Port53E)
			}
		}
		// NEXT138: twin whois surface (org-terms producer).
		// Bind failure named, HTTP keeps serving (same rule).
		if whoisAddr, stopWhois, werr := srv.StartWhoisSurface(twin.DefaultWhoisPort); werr != nil {
			fmt.Printf("twin whois surface NOT started: %v (whois/org-terms will stay starved, named)\n", werr)
		} else {
			defer stopWhois()
			fmt.Printf("twin whois %s seeded twin.lab record (scope whois_server, public registry 0)\n", whoisAddr)
		}
		fmt.Println("twin serving: Ctrl-C stops it")
		quit := make(chan os.Signal, 1)
		signal.Notify(quit, syscall.SIGINT, syscall.SIGTERM)
		<-quit
		fmt.Println("twin stopped")
		return nil
	default:
		return fmt.Errorf("usage: shikari twin setup [--dir <dir>] [--port 12777] | shikari twin serve [--port 12777]")
	}
}

// replayReproduces re-runs the a01 cross-account replay over the
// current inventory and reports whether url still leaks to the
// second session. Used by validate for replay candidates (plan/33):
// a guest re-GET can never re-confirm a cross-account leak — the
// guest gets 401 on an object route — so the replay itself is the
// re-confirmation, with the same sessions and the same safe probes
// the hunt already ran.
// Gap-fix (hunt --run): the replay inventory lives in the run dir.
func replayReproduces(c *core.Client, url string, runDir string, opts a01.DeepReplayOpts) (bool, string) {
	sessions, err := loadStoredSessions("config/sessions.json")
	if err != nil {
		return false, "replay re-run failed: " + core.Redact(err.Error())
	}
	if len(sessions) < 2 {
		return false, "replay cannot re-run: <2 sessions in config/sessions.json"
	}
	inv, err := discovery.LoadInventory(runDir)
	if err != nil {
		return false, "replay re-run failed: inventory unreadable"
	}
	// Live check (plan/56): re-confirm with live cookies only —
	// an expired session must not re-confirm (or silently fail)
	// a finding. Quiet here: validate records the reason.
	live, _, sel := liveCheckSessions(c, probeBaseFromInv(inv, nil), sessions, false)
	if len(live) < 2 {
		return false, "replay cannot re-run: <2 live sessions after live-check"
	}
	replayed, _ := a01.DeepReplayWithOpts(c, inv, live, sel, opts)
	for _, rc := range replayed {
		if rc.URL == url {
			return true, ""
		}
	}
	return false, "replay no longer reproduces the same-URL leak on re-run"
}

// cmdTruth prints the H60/H36/H55 verdicts and returns an error
// (nonzero exit) when any of them fails: plan missing, hunters
// missing, H36 secret-looking assignments, or H55 references
// found. Before wave-2 Worker L it returned nil in every case,
// so `update`'s self-verify gate on the truth exit code could
// never fail on H55.
func cmdTruth(args []string) error {
	res, err := h60_truth.Check("plan/04-TEST-ENGINE.md", ".")
	if err != nil {
		fmt.Println("H60 truth:", err)
		fmt.Println("truth done: plan not found in this directory — run from the repo root.")
		return fmt.Errorf("truth: plan not found in this directory — run from the repo root")
	}
	fmt.Printf("H60 truth: %d/%d hunters implemented; missing: %v\n", res.Covered, res.Total, res.Missing)
	hits, files, err := h60_truth.SelfScan(".")
	if err != nil {
		return err
	}
	fmt.Printf("H36 self-scan: %d secret-looking assignment(s) in .go files: %v\n", hits, files)
	refs, err := h60_truth.PayloadProvenance(".")
	if err != nil {
		return err
	}
	if len(refs) == 0 {
		fmt.Println("H55 payload provenance: clean except the single recorded exception — vendored payloads at " + h60_truth.VendoredPayloadRoot + " (loader only, plan/24, user-approved 2026-11-22).")
	} else {
		fmt.Println("H55 payload provenance: REFERENCES FOUND:", refs)
	}
	var fails []string
	if len(res.Missing) > 0 {
		fails = append(fails, fmt.Sprintf("H60 missing %v", res.Missing))
	}
	if hits > 0 {
		fails = append(fails, fmt.Sprintf("H36 %d secret-looking assignment(s)", hits))
	}
	if len(refs) > 0 {
		fails = append(fails, fmt.Sprintf("H55 %d payload-provenance reference(s)", len(refs)))
	}
	if len(fails) > 0 {
		return fmt.Errorf("truth FAILED: %s", strings.Join(fails, "; "))
	}
	return nil
}

// isPayloadModule reports whether a candidate module is a payload
// module (plan/24 GET, plan/25 POST/WS). Payload candidates are
// re-confirmed by file:line ref, never by the generic re-GET.
func isPayloadModule(module string) bool {
	switch module {
	case "h13_payload", "h14_payload", "h15_payload", "h16_payload", "inj_sqli", "inj_ssti",
		"inj_ldap", "inj_nosql", "inj_ssi", "inj_xpath",
		"post_h16_payload", "post_h15_payload", "post_h14_payload", "post_inj_sqli", "post_inj_ssti",
		"post_inj_ldap", "post_inj_nosql", "post_inj_ssi", "post_inj_xpath",
		"ws_h16_payload", "ws_inj_sqli":
		return true
	}
	return false
}

// cmdAI runs the AI layer. OFF by default; --plan requires
// config/ai.yaml enabled: true. The DAG is a deterministic,
// offline, advisory rule engine — it never sends requests and
// never sets severity (see plan/06-AI-LAYER.md).
// aiConfigState reports config/ai.yaml's enabled state honestly
// (wave-2 audit defect 6: `ai --off` printed "enabled: false"
// whenever the file merely existed, even with enabled: true).
// state is a human phrase naming the file and the real value.
func aiConfigState() (enabled bool, state string) {
	return aiConfigStateAt("config/ai.yaml")
}

// aiConfigStateAt is aiConfigState for an explicit path (doctor
// inspects the resolved home without chdir assumptions).
func aiConfigStateAt(path string) (enabled bool, state string) {
	data, err := os.ReadFile(path)
	if err != nil {
		return false, "config/ai.yaml not found - AI defaults OFF"
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "#") || !strings.HasPrefix(line, "enabled:") {
			continue
		}
		v := strings.TrimSpace(strings.TrimPrefix(line, "enabled:"))
		if i := strings.Index(v, "#"); i >= 0 {
			v = strings.TrimSpace(v[:i])
		}
		v = strings.Trim(v, "\"'")
		if v == "true" {
			return true, "config/ai.yaml enabled: true"
		}
		return false, "config/ai.yaml enabled: false"
	}
	return false, "config/ai.yaml has no enabled: key - AI defaults OFF"
}

// aiOffLine is the `ai --off` report: it never rewrites the config
// and never claims enabled: false when the file says true.
func aiOffLine() string {
	enabled, state := aiConfigState()
	if enabled {
		return "AI: --off for this invocation only; " + state +
			" (config unchanged - edit config/ai.yaml to disable AI). Core runs 100% without AI."
	}
	return "AI is OFF (" + state + "). Core runs 100% without AI."
}

func cmdAI(args []string) error {
	if len(args) == 0 {
		printCommandHelp("ai")
		return nil
	}
	if len(args) > 0 && args[0] == "correlate" {
		return cmdAICorrelate(args[1:])
	}
	if len(args) > 0 && args[0] == "status" {
		// Plan/81: one honest line — ON only when a real model
		// call succeeds, else OFF with the measured reason.
		// Never prints the key; the probe costs one tiny call.
		fmt.Println(ai.Probe().Line())
		return nil
	}
	if hasFlag(args, "--off") {
		fmt.Println(aiOffLine())
		return nil
	}
	if !hasFlag(args, "--plan") {
		return fmt.Errorf("usage: shikari ai status | shikari ai --off | shikari ai --plan | shikari ai correlate --dir <target-dir>")
	}
	_, _, err := runAIPlan()
	return err
}

// runAIPlan runs the AI --plan phase and reports whether a model
// call actually succeeded. modelUsed is true ONLY when a model call
// succeeded; a missing key, a gateway failure, or a bad reply all
// mean the deterministic rule engine ran, and modelUsed is false
// (plan/45: the auto summary used to say "model" whenever a key was
// set, even when the model call failed with HTTP 403 and the rule
// engine ran instead). modelName is the provider model on success,
// else "rule-engine". The AI draft + run row are recorded in the
// shared store (best-effort) via recordAIStore.
func runAIPlan() (modelUsed bool, modelName string, err error) {
	enabled, aiState := aiConfigState()
	if !enabled {
		return false, "rule-engine", fmt.Errorf("AI is OFF (%s) - set enabled: true in config/ai.yaml to run --plan", aiState)
	}
	// Real model (plan/27, plan/52): key comes from the environment
	// only. No key -> deterministic rule engine, stated plainly,
	// never faked. SHIKARI_AI_PROVIDER selects the backend:
	// "xingchi" (default, gpt-6.1-sol) or "agentrouter"
	// (deepseek-v4-flash, glm-5.3 fallback).
	prov, present, err := ai.NewProviderFromEnv()
	if err != nil {
		return false, "rule-engine", err
	}
	if present {
		msg, used, err := ai.RunWithProviderDetailed(".", prov)
		if err != nil {
			return false, "rule-engine", err
		}
		fmt.Println(msg)
		if !used {
			// Self-heal (plan/63 section 4.7, #4): a gateway 401/403 in
			// the model-assist skip line means the rule engine
			// ran instead — one line, exactly one attempt, never
			// retried or spoofed. The msg already carries the
			// skip reason; this names the fallback.
			if out, ok := (&selfheal.Engine{}).HealText(msg, selfheal.HealContext{}); ok {
				fmt.Printf("selfheal [%s]: %s\n", out.Mode, out.Detail)
			}
			fmt.Println("ai: model call did not succeed — deterministic rule engine used (see message above)")
			recordAIStore("rule-engine")
			return false, "rule-engine", nil
		}
		recordAIStore(prov.Name())
		return true, prov.Name(), nil
	}
	msg, err := ai.Run(".")
	if err != nil {
		return false, "rule-engine", err
	}
	fmt.Println(msg + " (no API key configured — SHIKARI_AI_API_KEY is unset; deterministic rule engine used)")
	recordAIStore("rule-engine")
	return false, "rule-engine", nil
}

// recordAIStore writes the ai-draft + run row to the shared store
// (core/store, plan/45). Best-effort: never fails an AI phase that
// already wrote ai-draft.md; skipped entirely when no scope is
// loaded (standalone ai --plan without a target).
func recordAIStore(model string) {
	s, err := loadScope(nil)
	if err != nil || s.Target == "" {
		return
	}
	draft, err := os.ReadFile("ai-draft.md")
	if err != nil {
		return
	}
	st := openRunStore(".")
	if st == nil {
		return
	}
	defer st.Close()
	_ = st.RecordAIDraft(store.AIDraft{Target: s.Target, Model: model, Content: string(draft), Source: currentStoreSource()})
	recordStoreRun(st, store.Run{Kind: "ai", Target: s.Target, Status: "done", Note: "model: " + model, Source: currentStoreSource()})
}

// sarifLevel maps SHIKARI severity to a SARIF 2.1.0 level. The only
// valid levels are none/note/warning/error; writing the raw severity
// ("high", "medium") produced results importers drop or mis-map.
// Same mapping as bundleSARIF (report_bundle.go).
func sarifLevel(severity string) string {
	switch strings.ToLower(severity) {
	case "critical", "high":
		return "error"
	case "medium":
		return "warning"
	default:
		return "note"
	}
}

// sarifFingerprint is the run-to-run identity of a finding, identical
// to the bundle fingerprint (report_bundle.go toBundleFinding) so the
// CLI report.sarif and the bundle findings.sarif name the same finding
// the same way and importers deduplicate across runs.
func sarifFingerprint(fd core.Candidate) string {
	fp := sha256.Sum256([]byte(strings.ToLower(fd.Module + "|" + fd.URL + "|" + fd.Title)))
	return hex.EncodeToString(fp[:8])
}

// sarifRules lists one rule per distinct module, as bundleSARIF does;
// a result ruleId with no matching rule is orphaned for importers.
func sarifRules(findings []core.Candidate) []any {
	seen := map[string]bool{}
	rules := []any{}
	for _, fd := range findings {
		if seen[fd.Module] {
			continue
		}
		seen[fd.Module] = true
		rules = append(rules, map[string]any{
			"id": fd.Module, "name": fd.Module,
			"shortDescription": map[string]any{"text": "SHIKARI hunter " + fd.Module},
			"properties":       map[string]any{"cwe": fd.CWE, "owasp": fd.OWASP},
		})
	}
	return rules
}

func sarifResults(findings []core.Candidate) []any {
	out := []any{}
	for _, fd := range findings {
		out = append(out, map[string]any{
			"ruleId":  fd.Module,
			"level":   sarifLevel(fd.Severity),
			"message": map[string]any{"text": fd.Title + " - " + core.Redact(fd.URL)},
			"partialFingerprints": map[string]any{
				"shikari/v1": sarifFingerprint(fd),
			},
			"locations": []any{map[string]any{
				"physicalLocation": map[string]any{
					"artifactLocation": map[string]any{"uri": core.Redact(fd.URL)},
				},
			}},
			"properties": map[string]any{
				"id": fd.ID, "severity": fd.Severity,
				"confidence": fd.Confidence, "cwe": fd.CWE, "owasp": fd.OWASP,
			},
		})
	}
	return out
}
