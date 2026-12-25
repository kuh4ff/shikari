// flowrunlab: SHIKARI flow-run lab harness (localhost only).
//
// Denominator: SeedFlowRegistry() — 152 catalog tools / 443 seeded
// flows. Every flow lands in exactly one bucket:
//
//	ran        argv built + process executed against the lab twin
//	blocked    named reason (gated approve:<class>, binary not
//	           installed on this VM, external-egress audit fail,
//	           missing-input / other argv gap)
//	manual     gate=manual or manual.taskCard builder (named reason)
//	no-builder argv gap kind=no-builder (named detail)
//
// Two passes, deliberately separate:
//  1. Build-proof pass: BuildFlowArgv with every approve class in
//     the registry granted, lab inputs only. Building argv is
//     inert; gated argv is recorded as proof but NEVER executed.
//  2. Run pass: only gate=auto flows whose argv[0] binary is
//     installed on this VM and whose argv passes the localhost-only
//     egress audit are executed, against the twin on 127.0.0.1
//     (HTTP) plus a self-signed TLS twin on 127.0.0.1:443 for the
//     openssl s_client argv shape (host:443 is builder-fixed).
//
// No real target is ever contacted: scope is exactly 127.0.0.1,
// proxy env vars are stripped, HOME/GNUPGHOME point at the lab dir,
// and implicit-egress shapes (dig default resolver, nuclei without
// -disable-update-check, any non-loopback IP/URL token) are blocked
// with a named reason instead of run.
//
// Usage (from src/):
//
//	go run ./cmd/flowrunlab -out ../all-tools-flowrun.json
package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"flag"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strings"
	"time"

	"shikari/tools"
	"shikari/twin"
)

// implicitEgressTools query an external service (passive/API/DNS/
// WHOIS/cloud) even when the target argument is loopback. Recorded
// on every flow of these tools; if such a binary were installed it
// would still be blocked by the audit, never run.
var implicitEgressTools = map[string]string{
	"subfinder": "passive-source APIs", "assetfinder": "passive-source APIs",
	"amass": "passive-source APIs/DNS", "chaos": "ProjectDiscovery API",
	"findomain": "passive-source APIs", "github-subdomains": "GitHub API",
	"gitlab-subdomains": "GitLab API", "subEX": "passive-source APIs",
	"sigsubs": "passive-source APIs", "nextr4y": "passive-source APIs",
	"jsubfinder": "passive-source APIs", "gau": "archive APIs (wayback/otx/cc)",
	"waybackurls": "web.archive.org API", "urlfinder": "passive-source APIs",
	"censys": "Censys API", "shodan": "Shodan API", "uncover": "search-engine APIs",
	"asnmap": "ASN API/DNS", "cdncheck": "CDN range API/DNS",
	"favirecon": "Shodan API", "theharvester": "OSINT source APIs",
	"whois": "WHOIS servers", "dig": "DNS resolver",
	"dnsx": "DNS resolvers", "puredns": "DNS resolvers",
	"shuffledns": "DNS resolvers", "massdns": "DNS resolvers",
	"hakrevdns": "DNS resolvers", "hakip2host": "DNS resolvers",
	"sdlookup": "DNS resolvers", "cloudlist": "cloud provider APIs",
	"cloud_enum": "cloud storage endpoints", "s3enum": "AWS S3 endpoints",
	"s3scanner": "AWS S3 endpoints", "interactsh-client": "OAST server",
	"interactsh-server": "OAST server", "urlcrazy": "DNS/WHOIS",
	"dnstracer": "DNS resolvers", "dnswalk": "DNS resolvers",
	"dnsrecon": "DNS resolvers", "cvemap": "CVE API",
	"trufflehog": "may verify secrets against provider APIs",
	// Catalog tool name is "cloud-enum" (binary cloud_enum); the
	// underscore key alone never matched set.Tool, so its flows
	// audited clean and would have queried cloud endpoints.
	"cloud-enum":  "cloud storage endpoints",
	"paramspider": "web-archive APIs (wayback/commoncrawl)",
	// Pipeline lane: secretz -t <org> fetches Travis CI API
	// even for a loopback org string (lab audit 25 Dec 2026
	// caught the egress attempt); credential-channel manual.
	"secretz": "Travis CI API (credential-channel manual only)",
	"subjack":     "DNS resolver (CNAME lookups)",
	"gowitness":   "headless Chrome download (argv pins no --chrome-path)",
}

type RunProof struct {
	Executed      bool   `json:"executed"`
	ExitCode      int    `json:"exit_code"`
	Timeout       bool   `json:"timeout"`
	DurationMS    int64  `json:"duration_ms"`
	StdoutBytes   int    `json:"stdout_bytes"`
	StderrBytes   int    `json:"stderr_bytes"`
	StdoutSHA256  string `json:"stdout_sha256"`
	StdoutExcerpt string `json:"stdout_excerpt"`
	StderrExcerpt string `json:"stderr_excerpt"`
	OutputFile    string `json:"output_file,omitempty"`
	OutputBytes   int64  `json:"output_bytes,omitempty"`
	Workdir       string `json:"workdir"`
}

type FlowResult struct {
	FlowID         string            `json:"flow_id"`
	Title          string            `json:"title"`
	Phase          string            `json:"phase"`
	Gate           string            `json:"gate"`
	ArgvBuilder    string            `json:"argv_builder"`
	Parser         string            `json:"parser"`
	Bucket         string            `json:"bucket"` // ran|blocked|manual|no-builder
	Reason         string            `json:"reason"`
	ArgvBuilt      bool              `json:"argv_built"`
	Argv           []string          `json:"argv,omitempty"`
	ArgvSource     string            `json:"argv_source,omitempty"`
	FlagsVerified  bool              `json:"flags_verified,omitempty"`
	StdinKind      string            `json:"stdin_kind,omitempty"`
	TailoredInputs map[string]string `json:"tailored_inputs,omitempty"`
	ImplicitEgress string            `json:"implicit_egress_risk,omitempty"`
	EgressAudit    string            `json:"egress_audit,omitempty"` // clean | named fail, recorded even when bucket reason is gated/not-installed
	Run            *RunProof         `json:"run,omitempty"`
}

type ToolResult struct {
	Tool          string       `json:"tool"`
	Binary        string       `json:"binary"`
	InstalledPath string       `json:"installed_path,omitempty"`
	Flows         []FlowResult `json:"flows"`
}

func excerpt(b []byte, n int) string {
	s := strings.TrimSpace(string(b))
	if len(s) > n {
		s = s[:n] + "...[truncated]"
	}
	return s
}

var (
	ipv4Re = regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	urlRe  = regexp.MustCompile(`https?://([^/\s:"']+)`)
)

// egressAudit returns "" if argv may run against the lab, else the
// named block reason. Loopback-only, fail-closed.
func egressAudit(tool string, argv []string) string {
	for _, tok := range argv[1:] {
		for _, ip := range ipv4Re.FindAllString(tok, -1) {
			if ip != "127.0.0.1" {
				return "external-egress: non-loopback IP token " + ip + " in argv"
			}
		}
		for _, m := range urlRe.FindAllStringSubmatch(tok, -1) {
			if m[1] != "127.0.0.1" && m[1] != "localhost" {
				return "external-egress: non-loopback URL host " + m[1] + " in argv"
			}
		}
		if strings.HasPrefix(tok, "@") && tok != "@127.0.0.1" {
			return "external-egress: resolver/server token " + tok + " in argv"
		}
	}
	switch tool {
	case "dig":
		// No @127.0.0.1 in argv => system default resolver = egress.
		return "external-egress: dig argv pins no @127.0.0.1 resolver; default resolver is external"
	case "nuclei":
		joined := strings.Join(argv, " ")
		if !strings.Contains(joined, "-disable-update-check") {
			return "external-egress: nuclei argv lacks -disable-update-check (update check would egress)"
		}
		if !strings.Contains(joined, "-no-interactsh") {
			return "external-egress: nuclei argv lacks -no-interactsh (OAST would egress)"
		}
	}
	if why, ok := implicitEgressTools[tool]; ok {
		return "external-egress: implicit external service (" + why + ") even for loopback target"
	}
	return ""
}

func lookPath(binary string, extraDirs []string) string {
	if binary == "" || strings.Contains(binary, "/") {
		return ""
	}
	if p, err := exec.LookPath(binary); err == nil {
		return p
	}
	for _, d := range extraDirs {
		p := filepath.Join(d, binary)
		if st, err := os.Stat(p); err == nil && !st.IsDir() && st.Mode()&0o111 != 0 {
			return p
		}
	}
	return ""
}

func fileExists(path string) bool {
	st, err := os.Stat(path)
	return err == nil && !st.IsDir() && st.Size() > 0
}

func writeFile(path, content string) {
	_ = os.MkdirAll(filepath.Dir(path), 0o755)
	_ = os.WriteFile(path, []byte(content), 0o644)
}

const nucleiTemplate = `id: shikari-lab-twin-tech
info:
  name: SHIKARI lab twin tech check
  author: flowrunlab
  severity: info
  description: Benign lab-only template matching the twin root page.
http:
  - method: GET
    path:
      - "{{BaseURL}}/"
    matchers:
      - type: word
        words:
          - "SHIKARI Twin"
`

// stageFlow creates the per-flow lab workdir with staged artifacts.
// Tool-specific shapes: git staged/input.txt is a repo DIRECTORY
// (clone source / -C target), gpg f1 is a clearsigned file, jq
// input is a JSON object. Everything else gets generic lab lists.
func stageFlow(labDir, flowID, tool, twinURL, gnupgHome string, env []string) string {
	dir := filepath.Join(labDir, "flows", flowID)
	_ = os.MkdirAll(filepath.Join(dir, "staged"), 0o755)
	_ = os.MkdirAll(filepath.Join(dir, "templates"), 0o755)
	writeFile(filepath.Join(dir, "templates", "tech.yaml"), nucleiTemplate)
	writeFile(filepath.Join(dir, "staged", "words.txt"), "admin\nlogin\napi\nhealth\nsearch\n")
	writeFile(filepath.Join(dir, "staged", "users.txt"), "lab-user\n")
	writeFile(filepath.Join(dir, "staged", "pass.txt"), "lab-pass\n")
	// md5("lab")-shaped staged hash line; lab data only.
	writeFile(filepath.Join(dir, "staged", "hash.txt"), "5d41402abc4b2a76b9719d911017c592\n")
	switch tool {
	case "git":
		repo := filepath.Join(dir, "staged", "input.txt")
		_ = os.MkdirAll(repo, 0o755)
		run := func(args ...string) {
			cmd := exec.Command("git", args...)
			cmd.Dir = repo
			cmd.Env = env
			_ = cmd.Run()
		}
		run("init", "-q")
		writeFile(filepath.Join(repo, "lab.txt"), "shikari lab repo\n")
		run("add", "lab.txt")
		run("-c", "user.email=lab@127.0.0.1", "-c", "user.name=flowrunlab",
			"commit", "-q", "-m", "lab seed commit")
	case "gpg":
		if strings.HasPrefix(flowID, "gpg.f1") {
			plain := filepath.Join(dir, "staged", "plain.txt")
			writeFile(plain, "shikari lab signed bundle\n")
			cmd := exec.Command("gpg", "--batch", "--yes", "--pinentry-mode", "loopback",
				"--clearsign", "-o", filepath.Join(dir, "staged", "input.txt"), plain)
			cmd.Env = env
			_ = cmd.Run()
		} else {
			writeFile(filepath.Join(dir, "staged", "input.txt"), "shikari lab evidence bundle\n")
		}
	case "jq":
		writeFile(filepath.Join(dir, "staged", "input.txt"),
			fmt.Sprintf("{\"host\":\"127.0.0.1\",\"url\":%q,\"status\":200}\n", twinURL+"/"))
	default:
		writeFile(filepath.Join(dir, "staged", "input.txt"),
			twinURL+"/\n127.0.0.1\n"+twinURL+"/api/search?q=lab\n")
	}
	_ = gnupgHome
	return dir
}

func stdinFor(kind, twinURL string) string {
	switch kind {
	case "hosts", "ips", "target":
		return "127.0.0.1\n"
	case "urls":
		return twinURL + "/\n" + twinURL + "/api/search?q=lab\n"
	case "bundle":
		return "shikari lab bundle\n"
	default:
		return ""
	}
}

// startTLSTwin serves the twin handler over TLS on 127.0.0.1:443
// with an ephemeral self-signed cert (openssl argv is host:443).
func startTLSTwin(handler http.Handler) (string, func()) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "keygen failed: " + err.Error(), func() {}
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(24 * time.Hour),
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		DNSNames:     []string{"localhost"},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return "cert failed: " + err.Error(), func() {}
	}
	keyDER, _ := x509.MarshalECPrivateKey(key)
	cert, err := tls.X509KeyPair(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER}))
	if err != nil {
		return "keypair failed: " + err.Error(), func() {}
	}
	ln, err := tls.Listen("tcp", "127.0.0.1:443", &tls.Config{Certificates: []tls.Certificate{cert}})
	if err != nil {
		return "bind 127.0.0.1:443 failed: " + err.Error(), func() {}
	}
	srv := &http.Server{Handler: handler}
	go func() { _ = srv.Serve(ln) }()
	return "listening 127.0.0.1:443 self-signed lab cert", func() { _ = srv.Close() }
}

func main() {
	outPath := flag.String("out", "../all-tools-flowrun.json", "results JSON path")
	labDir := flag.String("labdir", "", "lab workdir (default: <out dir>/flowrun-lab)")
	catalogPath := flag.String("catalog", "tools/catalog.json", "catalog.json path")
	port := flag.Int("port", 18080, "twin HTTP port on 127.0.0.1")
	timeout := flag.Duration("timeout", 25*time.Second, "per-flow run timeout")
	flag.Parse()

	absOut, _ := filepath.Abs(*outPath)
	lab := *labDir
	if lab == "" {
		lab = filepath.Join(filepath.Dir(absOut), "flowrun-lab")
	}
	home := filepath.Join(lab, "home")
	gnupgHome := filepath.Join(lab, "gnupg")
	_ = os.MkdirAll(home, 0o755)
	_ = os.MkdirAll(gnupgHome, 0o700)
	_ = os.Chmod(gnupgHome, 0o700)

	extraDirs := []string{}
	if h, err := os.UserHomeDir(); err == nil {
		extraDirs = append(extraDirs, filepath.Join(h, "go", "bin"),
			filepath.Join(h, ".local", "bin"))
	}
	pathEnv := os.Getenv("PATH") + ":" + strings.Join(extraDirs, ":")
	// Sanitized env: no proxy vars (egress), lab HOME/GNUPGHOME.
	env := []string{
		"PATH=" + pathEnv,
		"HOME=" + home,
		"GNUPGHOME=" + gnupgHome,
		"GIT_CONFIG_NOSYSTEM=1",
		"GIT_TERMINAL_PROMPT=0",
		"NO_COLOR=1",
		"TERM=dumb",
		"LANG=C.UTF-8",
	}

	_ = os.RemoveAll(filepath.Join(lab, "flows"))
	// Lab GPG key (fingerprint tailors gpg.f2 Query; clearsign f1).
	// Reuse the lab keyring key if present, else generate (default
	// algo: ed25519 cannot carry encr usage).
	gpgFingerprint := ""
	if gpgPath := lookPath("gpg", extraDirs); gpgPath != "" {
		listFpr := func() string {
			list := exec.Command(gpgPath, "--batch", "--with-colons", "--list-keys")
			list.Env = env
			b, err := list.Output()
			if err != nil {
				return ""
			}
			for _, line := range strings.Split(string(b), "\n") {
				f := strings.Split(line, ":")
				if len(f) > 9 && f[0] == "fpr" {
					return f[9]
				}
			}
			return ""
		}
		gpgFingerprint = listFpr()
		if gpgFingerprint == "" {
			gen := exec.Command(gpgPath, "--batch", "--pinentry-mode", "loopback",
				"--passphrase", "", "--quick-generate-key",
				"flowrunlab <lab@127.0.0.1>", "default", "default", "never")
			gen.Env = env
			_ = gen.Run()
			gpgFingerprint = listFpr()
		}
	}

	// Twin (HTTP) + TLS twin on 443.
	twinSrv := twin.New(*port)
	addr, stopTwin, err := twinSrv.Start()
	if err != nil {
		fmt.Fprintln(os.Stderr, "twin start:", err)
		os.Exit(1)
	}
	defer stopTwin()
	twinURL := "http://" + addr
	tlsStatus, stopTLS := startTLSTwin(twinSrv.Handler())
	defer stopTLS()
	health := "unreachable"
	if resp, err := http.Get(twinURL + "/api/health"); err == nil {
		body, _ := io.ReadAll(resp.Body)
		_ = resp.Body.Close()
		health = fmt.Sprintf("%d %s", resp.StatusCode, strings.TrimSpace(string(body)))
	}

	catalog, err := tools.LoadCatalog(*catalogPath)
	if err != nil {
		fmt.Fprintln(os.Stderr, "catalog:", err)
		os.Exit(1)
	}
	reg := tools.SeedFlowRegistry()
	seededTools, seededFlows, _ := tools.FlowCoverage(reg, len(catalog.Tools))

	// Build-proof approvals: every approve class in the registry.
	approvals := map[string]bool{}
	for _, set := range reg.Sets {
		for _, f := range set.Flows {
			if strings.HasPrefix(f.Gate, "approve:") {
				approvals[strings.TrimPrefix(f.Gate, "approve:")] = true
			}
		}
	}

	// webanalyze {apps_file}: the provisioned technologies.json
	// beside the installed binary (lane FLOW-ARGV). Absent file
	// keeps a staged path so argv still builds and the run fails
	// named, never silently 0 tech.
	appsFile := "staged/technologies.json"
	if wp := lookPath("webanalyze", extraDirs); wp != "" {
		if cand := filepath.Join(filepath.Dir(wp), "technologies.json"); fileExists(cand) {
			appsFile = cand
		}
	}
	baseInput := func() tools.FlowArgvInput {
		return tools.FlowArgvInput{
			Target: "127.0.0.1", BaseURL: twinURL,
			URL: twinURL + "/api/search?q=lab", Host: "127.0.0.1",
			Domain: "127.0.0.1", InputFile: "staged/input.txt",
			OutputFile: "staged/out.json", OutputBase: "staged/out",
			Wordlist: "staged/words.txt", Template: "templates/tech.yaml",
			Query: "lab", Keyword: "lab",
			Ports: fmt.Sprintf("%d,443", *port), Service: "ssh",
			UserList: "staged/users.txt", PassList: "staged/pass.txt",
			HashFile: "staged/hash.txt", HashMode: "0", AppsFile: appsFile,
			ScopeHosts: []string{"127.0.0.1"}, HostCapRate: 5,
			Targets: 1, UnitsPerTarget: 10, Approvals: approvals,
		}
	}

	flowCounts := map[string]int{"ran": 0, "blocked": 0, "manual": 0, "no-builder": 0}
	blockedReasons := map[string]int{}
	manualReasons := map[string]int{}
	toolBuckets := map[string]map[string]bool{} // bucket -> tool set
	argvBuiltFlows, argvBuiltTools := 0, map[string]bool{}
	ranOK, ranNonzero, ranTimeout := 0, 0, 0
	var installedList []map[string]string
	var toolResults []ToolResult
	seenFlow := map[string]bool{}

	for _, set := range reg.Sets {
		binary := set.Tool
		if ct := catalog.ByName(set.Tool); ct != nil && ct.Binary != "" {
			binary = ct.Binary
		}
		installedPath := lookPath(binary, extraDirs)
		if installedPath != "" {
			installedList = append(installedList, map[string]string{
				"tool": set.Tool, "binary": binary, "path": installedPath})
		}
		tr := ToolResult{Tool: set.Tool, Binary: binary, InstalledPath: installedPath}

		for _, f := range set.Flows {
			if seenFlow[f.ID] {
				fmt.Fprintln(os.Stderr, "duplicate flow id:", f.ID)
				os.Exit(1)
			}
			seenFlow[f.ID] = true
			fr := FlowResult{
				FlowID: f.ID, Title: f.Title, Phase: f.Phase, Gate: f.Gate,
				ArgvBuilder: f.ArgvBuilder, Parser: f.Parser,
				ImplicitEgress: implicitEgressTools[set.Tool],
			}
			in := baseInput()
			// Legitimate lab-input tailoring, recorded per flow.
			switch f.ID {
			case "jq.f1-pipeline-glue-for-json":
				in.Query = "hosts"
				fr.TailoredInputs = map[string]string{"query": "hosts (jq allowlist query-id)"}
			case "jq.f2-hunter-query-over-session":
				in.Query = "urls"
				fr.TailoredInputs = map[string]string{"query": "urls (jq allowlist query-id)"}
			case "gpg.f2-encrypt-evidence-bundle-for":
				if gpgFingerprint != "" {
					in.Query = gpgFingerprint
					fr.TailoredInputs = map[string]string{"query": "lab gpg recipient fingerprint"}
				}
			}

			res, buildErr := tools.BuildFlowArgv(set.Tool, f, in)
			gapKind, gapDetail := "", ""
			if buildErr != nil {
				if g, ok := buildErr.(*tools.FlowArgvGap); ok {
					gapKind, gapDetail = g.Kind, g.Detail
				} else {
					gapKind, gapDetail = "other", buildErr.Error()
				}
			} else {
				fr.ArgvBuilt = true
				fr.Argv = res.Argv
				fr.ArgvSource = res.Source
				fr.FlagsVerified = res.FlagsVerified
				fr.StdinKind = res.StdinKind
				argvBuiltFlows++
				argvBuiltTools[set.Tool] = true
				if why := egressAudit(set.Tool, res.Argv); why != "" {
					fr.EgressAudit = why
				} else {
					fr.EgressAudit = "clean"
				}
			}

			switch {
			case f.Gate == tools.FlowGateManual || f.ArgvBuilder == "manual.taskCard":
				fr.Bucket = "manual"
				fr.Reason = "manual: " + f.ManualReason
				if f.ManualReason == "" {
					fr.Reason = "manual: " + gapDetail
				}
				manualReasons[fr.Reason]++
			case gapKind == "no-builder":
				fr.Bucket = "no-builder"
				fr.Reason = "no-builder: " + gapDetail
				if strings.HasPrefix(f.Gate, "approve:") {
					fr.Reason += " (also gated " + f.Gate + ")"
				}
			case buildErr != nil:
				fr.Bucket = "blocked"
				fr.Reason = "blocked:" + gapKind + ": " + gapDetail
				blockedReasons["blocked:"+gapKind]++
			case strings.HasPrefix(f.Gate, "approve:"):
				fr.Bucket = "blocked"
				fr.Reason = "blocked:gated " + f.Gate +
					" (argv built in build-proof pass, never executed in lab harness)"
				blockedReasons["blocked:gated:"+strings.TrimPrefix(f.Gate, "approve:")]++
			default:
				argv0Path := lookPath(res.Argv[0], extraDirs)
				if argv0Path == "" {
					fr.Bucket = "blocked"
					fr.Reason = "blocked:binary-not-installed: argv[0]=" + res.Argv[0] +
						" not on this VM (PATH + ~/go/bin + ~/.local/bin)"
					blockedReasons["blocked:binary-not-installed"]++
					break
				}
				if why := egressAudit(set.Tool, res.Argv); why != "" {
					fr.Bucket = "blocked"
					fr.Reason = "blocked:" + why
					blockedReasons["blocked:external-egress"]++
					break
				}
				// Run pass: auto + installed + localhost-audit-clean.
				workdir := stageFlow(lab, f.ID, set.Tool, twinURL, gnupgHome, env)
				ctx, cancel := context.WithTimeout(context.Background(), *timeout)
				cmd := exec.CommandContext(ctx, argv0Path, res.Argv[1:]...)
				cmd.Dir = workdir
				cmd.Env = env
				cmd.Stdin = strings.NewReader(stdinFor(res.StdinKind, twinURL))
				var outBuf, errBuf bytes.Buffer
				cmd.Stdout = &outBuf
				cmd.Stderr = &errBuf
				start := time.Now()
				runErr := cmd.Run()
				dur := time.Since(start)
				out := outBuf.Bytes()
				stderr := errBuf.Bytes()
				exitCode := 0
				if ee, ok := runErr.(*exec.ExitError); ok {
					exitCode = ee.ExitCode()
				} else if runErr != nil {
					exitCode = -1
					stderr = append(stderr, []byte(runErr.Error())...)
				}
				timedOut := ctx.Err() == context.DeadlineExceeded
				cancel()
				sum := sha256.Sum256(out)
				rp := &RunProof{
					Executed: true, ExitCode: exitCode, Timeout: timedOut,
					DurationMS:  dur.Milliseconds(),
					StdoutBytes: len(out), StderrBytes: len(stderr),
					StdoutSHA256:  hex.EncodeToString(sum[:]),
					StdoutExcerpt: excerpt(out, 2000),
					StderrExcerpt: excerpt(stderr, 2000),
					Workdir:       workdir,
				}
				if st, err := os.Stat(filepath.Join(workdir, "staged", "out.json")); err == nil {
					rp.OutputFile = "staged/out.json"
					rp.OutputBytes = st.Size()
				}
				fr.Run = rp
				fr.Bucket = "ran"
				switch {
				case timedOut:
					ranTimeout++
					fr.Reason = "ran against lab twin; killed at harness timeout"
				case exitCode == 0:
					ranOK++
					fr.Reason = "ran against lab twin; exit 0"
				default:
					ranNonzero++
					first := strings.TrimSpace(strings.SplitN(string(stderr), "\n", 2)[0])
					fr.Reason = fmt.Sprintf("ran against lab twin; exit %d (process executed, argv reached binary): %s", exitCode, first)
				}
			}

			flowCounts[fr.Bucket]++
			if toolBuckets[fr.Bucket] == nil {
				toolBuckets[fr.Bucket] = map[string]bool{}
			}
			toolBuckets[fr.Bucket][set.Tool] = true
			tr.Flows = append(tr.Flows, fr)
		}
		toolResults = append(toolResults, tr)
	}
	sort.Slice(toolResults, func(i, j int) bool { return toolResults[i].Tool < toolResults[j].Tool })
	sort.Slice(installedList, func(i, j int) bool { return installedList[i]["tool"] < installedList[j]["tool"] })

	toolCounts := map[string]int{}
	for b, set := range toolBuckets {
		toolCounts[b] = len(set)
	}
	toolsRan := []string{}
	for t := range toolBuckets["ran"] {
		toolsRan = append(toolsRan, t)
	}
	sort.Strings(toolsRan)
	noArgvTools := []string{}
	for _, tr := range toolResults {
		if !argvBuiltTools[tr.Tool] {
			noArgvTools = append(noArgvTools, tr.Tool)
		}
	}
	total := flowCounts["ran"] + flowCounts["blocked"] + flowCounts["manual"] + flowCounts["no-builder"]

	doc := map[string]any{
		"generated_at": time.Now().Format(time.RFC3339),
		"harness": map[string]any{
			"script":                "src/cmd/flowrunlab/main.go",
			"command":               "go run ./cmd/flowrunlab -out ../all-tools-flowrun.json",
			"go":                    runtime.Version(),
			"lab_dir":               lab,
			"real_target_contacted": false,
			"lab": map[string]any{
				"twin_url": twinURL, "twin_health": health,
				"tls_twin": tlsStatus, "scope_hosts": []string{"127.0.0.1"},
				"notes": "twin.New() loopback-only; TLS twin self-signed on 127.0.0.1:443 for openssl host:443 argv; proxy env stripped; HOME/GNUPGHOME = lab dir",
			},
			"method":            "build-proof pass grants every approve class (argv recorded, gated never executed); run pass executes only gate=auto + argv[0] installed on VM + localhost egress audit clean",
			"bucket_precedence": "manual > no-builder > other argv gap (blocked) > gated approve (blocked) > binary-not-installed (blocked) > external-egress (blocked) > ran",
		},
		"denominator": map[string]any{
			"catalog_tools":             len(catalog.Tools),
			"seeded_tools":              seededTools,
			"seeded_flows":              seededFlows,
			"distinct_flow_ids_checked": len(seenFlow),
		},
		"counts": map[string]any{
			"flows": map[string]any{
				"ran": flowCounts["ran"], "blocked": flowCounts["blocked"],
				"manual": flowCounts["manual"], "no_builder": flowCounts["no-builder"],
				"total": total, "sum_matches_seeded": total == seededFlows,
				"ran_exit_0": ranOK, "ran_nonzero": ranNonzero, "ran_timeout": ranTimeout,
			},
			"tools_distinct_per_bucket_overlap_allowed": toolCounts,
			"tools_with_at_least_one_ran":               toolsRan,
			"argv_built_flows":                          argvBuiltFlows,
			"argv_built_tools_distinct":                 len(argvBuiltTools),
			"tools_with_no_argv_built_flow":             noArgvTools,
			"installed_tools_distinct":                  len(installedList),
			"installed_tools_with_at_least_one_ran":     len(toolsRan),
			"blocked_reasons":                           blockedReasons,
			"manual_reasons":                            manualReasons,
		},
		"installed_catalog_binaries_on_vm": installedList,
		"tools":                            toolResults,
	}

	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	if err := os.WriteFile(absOut, append(data, '\n'), 0o644); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
	fmt.Printf("flows total=%d ran=%d (ok=%d nonzero=%d timeout=%d) blocked=%d manual=%d no-builder=%d\n",
		total, flowCounts["ran"], ranOK, ranNonzero, ranTimeout,
		flowCounts["blocked"], flowCounts["manual"], flowCounts["no-builder"])
	fmt.Printf("tools distinct/bucket=%v argv-built flows=%d tools=%d installed=%d\n",
		toolCounts, argvBuiltFlows, len(argvBuiltTools), len(installedList))
	fmt.Println("wrote", absOut)
}
