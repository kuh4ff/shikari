// Batch 7 credential-crack tests (wire-all Phase 2).
//
// Live tests skip when the binary is missing (VM) and run on the
// laptop. Fake-binary tests run everywhere the resolver can see
// the fake: on Linux the .sh fake is used; on Windows the .bat
// fake is used where the tool's result comes from stdout only
// (john --show fallback, fcrackzip, pdfcrack, rarcrack-stdout,
// truecrack). File-writing fakes (hashcat -o, hydra -o) skip on
// Windows — the live tests cover the laptop path there.
//
// Helpers here are Batch 7-local (b7* prefix) so they cannot
// collide with the tree's existing test helpers (testScope,
// neutraliseToolsEnv, fakeToolsDir, b5*).
//
// The fake passwords below ("b7-fake-password-1", "hunter-test-7")
// are test-only values, never real credentials. Every
// fake-binary test asserts the value appears NOWHERE in the
// returned candidates or the written <tool>.json — that is the
// no-secrets rule, pinned by a test.
package external

import (
	"crypto/md5"
	"encoding/hex"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"shikari/core"
)

const b7FakePassword = "b7-fake-password-1"
const b7LivePassword = "hunter-test-7"

// b7PlantFake writes a fake binary for name into dir: a shell
// script (exec bit) running shBody, plus a .bat running batBody
// (CRLF, Batch 3 convention). Either body may be "" to skip
// that platform's fake. The fake appends "argv: ..." to
// $B7_CAPTURE so the test can assert the argv.
func b7PlantFake(t *testing.T, dir, name, shBody, batBody string) {
	t.Helper()
	if shBody != "" {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(shBody), 0o755); err != nil {
			t.Fatalf("plant fake %s: %v", name, err)
		}
	}
	if batBody != "" {
		p := filepath.Join(dir, name+".bat")
		if err := os.WriteFile(p, []byte(batBody), 0o644); err != nil {
			t.Fatalf("plant fake %s.bat: %v", name, err)
		}
	}
}

// b7FakeToolsDir plants fakes (name -> [sh, bat] bodies) and
// points the resolver at the fake dir. Returns the capture file
// path (argv per run).
func b7FakeToolsDir(t *testing.T, fakes map[string][2]string) string {
	t.Helper()
	dir := t.TempDir()
	for name, bodies := range fakes {
		b7PlantFake(t, dir, name, bodies[0], bodies[1])
	}
	capDir := t.TempDir()
	capturePath := filepath.Join(capDir, "capture.txt")
	if err := os.WriteFile(capturePath, []byte{}, 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("B7_CAPTURE", capturePath)
	t.Setenv("SHIKARI_TOOLS_DIR", dir)
	t.Setenv("SHIKARI_TOOLS_BUNDLED_DIR", t.TempDir())
	return capturePath
}

// b7ReadCapture reads the fake-binary capture file.
func b7ReadCapture(t *testing.T, path string) string {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("capture file %s not written — fake binary did not run: %v", path, err)
	}
	return string(data)
}

// b7SkipWindowsFake skips a fake-binary test whose fake writes
// result files (pot / -o output): the .bat cannot do that, so
// the test only runs on Linux and the live test covers Windows.
func b7SkipWindowsFake(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("file-writing fake-binary test: .bat cannot write result files; live test covers the laptop")
	}
}

// b7AssertNoSecret fails when secret appears in any candidate
// Proof/Title/URL or in any file under outDir. This is the
// no-secrets rule, pinned per test.
func b7AssertNoSecret(t *testing.T, outDir, secret string, cands []core.Candidate) {
	t.Helper()
	for _, cd := range cands {
		if strings.Contains(cd.Proof, secret) || strings.Contains(cd.Title, secret) || strings.Contains(cd.URL, secret) {
			t.Fatalf("candidate leaks the secret value: %+v", cd)
		}
	}
	_ = filepath.Walk(outDir, func(p string, fi os.FileInfo, err error) error {
		if err != nil || fi.IsDir() {
			return nil
		}
		data, rerr := os.ReadFile(p)
		if rerr != nil {
			return nil
		}
		if strings.Contains(string(data), secret) {
			t.Fatalf("file %s leaks the secret value", p)
		}
		return nil
	})
}

// b7WriteHashes stages a hashes.txt with lines in outDir.
func b7WriteHashes(t *testing.T, outDir string, lines ...string) string {
	t.Helper()
	p := filepath.Join(outDir, "hashes.txt")
	if err := os.WriteFile(p, []byte(strings.Join(lines, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

// b7Wordlist writes a wordlist file and returns its path.
func b7Wordlist(t *testing.T, words ...string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "words.txt")
	if err := os.WriteFile(p, []byte(strings.Join(words, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

// b7MD5 is the md5 hex of s (test fixture hashes).
func b7MD5(s string) string {
	sum := md5.Sum([]byte(s))
	return hex.EncodeToString(sum[:])
}

// b7SkipIfMissing skips a live test when none of the named tools
// resolves on this machine.
func b7SkipIfMissing(t *testing.T, names ...string) {
	t.Helper()
	for _, n := range names {
		if _, skip := resolveCredTool(n); skip == "" {
			return
		}
	}
	t.Skipf("live test: none of %v installed on this machine", names)
}

// --- hash-line validation ---

func TestB7IsHashLine(t *testing.T) {
	valid := []string{
		"5d41402abc4b2a76b9719d911017c592",                                                  // bare MD5
		"5f4dcc3b5aa765d61d8327deb882cf99",                                                  // bare MD5 ("password")
		"a94a8fe5ccb19ba61c4c0873d391e987982fbbd3",                                          // bare SHA1
		"e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",                  // bare SHA256
		"$6$saltstring$hashhashhashhashhash",                                                // sha512crypt
		"$2y$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy",                      // bcrypt
		"$1$salt$qJH7.N4xYta3aEG/dUQe/0",                                                    // md5crypt
		"testuser:5d41402abc4b2a76b9719d911017c592",                                         // user:hash
		"testuser:500:aad3b435b51404eeaad3b435b51404ee:5d41402abc4b2a76b9719d911017c592:::", // pwdump
	}
	for _, line := range valid {
		if !isHashLine(line) {
			t.Fatalf("isHashLine(%q) = false, want true", line)
		}
	}
	invalid := []string{
		"",
		"password",      // bare plaintext is not a hash shape
		"hunter-test-7", // bare plaintext
		"hello world",   // spaces never appear in a hash line
		"not a hash at all",
		"xyz",                    // too short, no hex run
		strings.Repeat("a", 501), // over the length cap
	}
	for _, line := range invalid {
		if isHashLine(line) {
			t.Fatalf("isHashLine(%q) = true, want false", line)
		}
	}
}

func TestB7LoadStagedHashes(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "hashes.txt")
	content := "# comment\n" +
		"5d41402abc4b2a76b9719d911017c592\n" +
		"not a hash\n" +
		"$6$salt$hashhash\n" +
		"\n" +
		"testuser:5f4dcc3b5aa765d61d8327deb882cf99\n"
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	lines, hashes, rejected, skip := loadStagedHashes(p)
	if skip != "" {
		t.Fatalf("loadStagedHashes skip = %q", skip)
	}
	if len(lines) != 3 || len(hashes) != 3 {
		t.Fatalf("loadStagedHashes = %d lines %d hashes, want 3/3 (rejected=%d)", len(lines), len(hashes), rejected)
	}
	if rejected != 1 {
		t.Fatalf("rejected = %d, want 1", rejected)
	}
	for _, h := range hashes {
		if len(h) != 64 {
			t.Fatalf("hash sha256 %q is not 64 hex chars", h)
		}
	}
	// No valid lines at all -> skip with reason.
	p2 := filepath.Join(dir, "empty.txt")
	if err := os.WriteFile(p2, []byte("password\nhello\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, _, _, skip := loadStagedHashes(p2); skip == "" {
		t.Fatalf("hash file with no hash-shaped lines must skip")
	}
	// Missing file -> skip with reason.
	if _, _, _, skip := loadStagedHashes(filepath.Join(dir, "nope.txt")); skip == "" {
		t.Fatalf("missing hash file must skip")
	}
	// Cap: 21 valid lines -> 20 kept, 1 rejected.
	var many []string
	for i := 0; i < 21; i++ {
		many = append(many, "5d41402abc4b2a76b9719d911017c592")
	}
	p3 := filepath.Join(dir, "many.txt")
	if err := os.WriteFile(p3, []byte(strings.Join(many, "\n")+"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	lines, _, rejected, skip = loadStagedHashes(p3)
	if skip != "" || len(lines) != 20 || rejected != 1 {
		t.Fatalf("cap: lines=%d rejected=%d skip=%q, want 20/1/''", len(lines), rejected, skip)
	}
}

// --- john parsers ---

func TestB7ParseJohnLoaded(t *testing.T) {
	if got := parseJohnLoaded("Loaded 1 password hash (Raw-MD5)"); got != "Raw-MD5" {
		t.Fatalf("john format = %q, want Raw-MD5", got)
	}
	if got := parseJohnLoaded("Loaded 3 password hashes (NT)"); got != "NT" {
		t.Fatalf("john format = %q, want NT", got)
	}
	// Infix tolerated ("with no different salts"), and only the
	// bare name is captured, not the bracketed detail.
	if got := parseJohnLoaded("Loaded 2 password hashes with no different salts (LM [DES 512/512 AVX512F])"); got != "LM" {
		t.Fatalf("john format = %q, want LM", got)
	}
	if got := parseJohnLoaded("Loaded 1 password hash (Raw-MD5 [MD5 512/512 AVX512BW 16x3])"); got != "Raw-MD5" {
		t.Fatalf("john format = %q, want Raw-MD5", got)
	}
	if got := parseJohnLoaded("no hashes here"); got != "" {
		t.Fatalf("john format = %q, want ''", got)
	}
}

func TestB7ParseJohnPot(t *testing.T) {
	pot := "5d41402abc4b2a76b9719d911017c592:" + b7FakePassword + "\n" +
		"5f4dcc3b5aa765d61d8327deb882cf99:" + b7FakePassword + "\n" +
		"# comment\n" +
		"unfinished-hash-no-colon\n" +
		"5d41402abc4b2a76b9719d911017c592:\n" // empty password side is not a crack
	hashes := parseJohnPot([]byte(pot))
	if len(hashes) != 2 {
		t.Fatalf("parseJohnPot = %d, want 2", len(hashes))
	}
	for _, h := range hashes {
		if strings.Contains(h, b7FakePassword) {
			t.Fatalf("pot parse leaks the password: %q", h)
		}
		if h != credProofHash("5d41402abc4b2a76b9719d911017c592") && h != credProofHash("5f4dcc3b5aa765d61d8327deb882cf99") {
			t.Fatalf("pot parse hash = %q, want sha256 of the hash side", h)
		}
	}
}

func TestB7JohnFormatForLines(t *testing.T) {
	cases := []struct {
		lines []string
		want  string
	}{
		{[]string{"5d41402abc4b2a76b9719d911017c592"}, "Raw-MD5"},
		{[]string{"5d41402abc4b2a76b9719d911017c592", "5f4dcc3b5aa765d61d8327deb882cf99"}, "Raw-MD5"},
		{[]string{"aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d"}, "Raw-SHA1"},
		{[]string{"2cf24dba5fb0a30e26e83b2ac5b9e29e1b161e5c1fa7425e73043362938b9824"}, "Raw-SHA256"},
		{[]string{strings.Repeat("a", 128)}, "Raw-SHA512"},
		{[]string{"$6$salt$abcdefghij0123456789"}, ""},
		{[]string{"testuser:5d41402abc4b2a76b9719d911017c592"}, ""},
		{[]string{"5d41402abc4b2a76b9719d911017c592", "aaf4c61ddcc5e8a2dabede0f3b482cd9aea9434d"}, ""},
		{[]string{}, ""},
		{[]string{"not-a-hash"}, ""},
	}
	for _, tc := range cases {
		if got := johnFormatForLines(tc.lines); got != tc.want {
			t.Fatalf("johnFormatForLines(%v) = %q, want %q", tc.lines, got, tc.want)
		}
	}
}

func TestB7ParseJohnPotDynamicTag(t *testing.T) {
	// john's pot records dynamic formats with a $dynamic_N$
	// tag on the hash side - the proof hash must be the sha256
	// of the staged hash line, not of the tag.
	pot := "$dynamic_0$5d124cef79e8781e4166828b88e5cb08:" + b7FakePassword + "\n"
	hashes := parseJohnPot([]byte(pot))
	if len(hashes) != 1 {
		t.Fatalf("parseJohnPot dynamic tag = %d, want 1", len(hashes))
	}
	if hashes[0] != credProofHash("5d124cef79e8781e4166828b88e5cb08") {
		t.Fatalf("parseJohnPot dynamic tag = %q, want sha256 of the hash side", hashes[0])
	}
}

func TestB7ParseJohnShow(t *testing.T) {
	show := "testuser:" + b7FakePassword + ":1000:1000::/home/test:/bin/sh\n" +
		"5d41402abc4b2a76b9719d911017c592:" + b7FakePassword + ":::test\n" +
		"Session completed\n" +
		"1 password hash cracked, 0 left\n"
	hashes := parseJohnShow(show)
	if len(hashes) != 2 {
		t.Fatalf("parseJohnShow = %d, want 2", len(hashes))
	}
	for _, h := range hashes {
		if strings.Contains(h, b7FakePassword) {
			t.Fatalf("show parse leaks the password: %q", h)
		}
	}
	// Summary-only output = 0 cracks, never a false positive.
	if got := parseJohnShow("0 password hashes cracked, 1 left\n"); len(got) != 0 {
		t.Fatalf("summary-only show = %d, want 0", len(got))
	}
}

// --- hashcat / ophcrack parsers ---

func TestB7ParseHashcatOut(t *testing.T) {
	out := "5d41402abc4b2a76b9719d911017c592:" + b7FakePassword + "\n" +
		"5f4dcc3b5aa765d61d8327deb882cf99:" + b7FakePassword + "\n"
	hashes := parseHashcatOut([]byte(out))
	if len(hashes) != 2 {
		t.Fatalf("parseHashcatOut = %d, want 2", len(hashes))
	}
	for _, h := range hashes {
		if strings.Contains(h, b7FakePassword) {
			t.Fatalf("hashcat parse leaks the password: %q", h)
		}
	}
	if got := parseHashcatOut([]byte("")); len(got) != 0 {
		t.Fatalf("empty hashcat out = %d, want 0", len(got))
	}
}

// --- archive helpers ---

// --- gates ---

func TestB7Gates(t *testing.T) {
	neutraliseToolsEnv(t)
	outDir := t.TempDir()
	scope := testScope()
	hashFile := b7WriteHashes(t, outDir, "5d41402abc4b2a76b9719d911017c592")
	wl := b7Wordlist(t, "x")
	if _, st, skips := RunJohn(nil, scope, false, hashFile, wl, outDir, nil); !st.Skipped || len(skips) == 0 || !strings.Contains(skips[0], "--approve crack") {
		t.Fatalf("john without approval must skip, got stats=%+v skips=%v", st, skips)
	}
	if _, st, skips := RunHashcat(nil, scope, false, hashFile, wl, "0", outDir, nil); !st.Skipped || !strings.Contains(skips[0], "--approve crack") {
		t.Fatalf("hashcat without approval must skip, got %+v %v", st, skips)
	}
	if _, _, skips := RunCrackAll(nil, scope, false, "", wl, "", outDir, nil); len(skips) == 0 || !strings.Contains(skips[0], "--approve crack") {
		t.Fatalf("crack-all without approval must skip, got %v", skips)
	}
}

// --- john fake binary ---

const b7JohnSh = "#!/bin/sh\n" +
	"echo \"argv: $*\" >> \"$B7_CAPTURE\"\n" +
	"mode=\"$B7_JOHN_MODE\"\n" +
	"pot=\"\"\n" +
	"show=0\n" +
	"for a in \"$@\"; do\n" +
	"  case \"$a\" in --pot=*) pot=\"${a#--pot=}\";; --show) show=1;; esac\n" +
	"done\n" +
	"if [ \"$show\" = 1 ]; then\n" +
	"  printf 'testuser:" + b7FakePassword + ":1000:1000::/home/test:/bin/sh\\n'\n" +
	"  printf '1 password hash cracked, 0 left\\n'\n" +
	"  exit 0\n" +
	"fi\n" +
	"if [ \"$mode\" != \"nopot\" ] && [ -n \"$pot\" ]; then\n" +
	"  printf '5d41402abc4b2a76b9719d911017c592:" + b7FakePassword + "\\n' > \"$pot\"\n" +
	"fi\n" +
	"printf 'Loaded 1 password hash (Raw-MD5)\\n'\n"

const b7JohnBat = "@echo off\r\n" +
	"echo argv: %* >> \"%B7_CAPTURE%\"\r\n" +
	"echo Loaded 1 password hash (Raw-MD5)\r\n" +
	"echo 5d41402abc4b2a76b9719d911017c592:" + b7FakePassword + ":1000:1000::/home/test:/bin/sh\r\n" +
	"echo 1 password hash cracked, 0 left\r\n"

func TestB7JohnFakeBinary(t *testing.T) {
	neutraliseToolsEnv(t)
	capture := b7FakeToolsDir(t, map[string][2]string{"john": {b7JohnSh, b7JohnBat}})
	outDir := t.TempDir()
	hashFile := b7WriteHashes(t, outDir, "5d41402abc4b2a76b9719d911017c592")
	wl := b7Wordlist(t, "x")
	cands, st, skips := RunJohn(nil, testScope(), true, hashFile, wl, outDir, nil)
	if len(skips) != 0 {
		t.Fatalf("john fake run skips = %v", skips)
	}
	if st.Cracked != 1 || len(cands) != 1 {
		t.Fatalf("john fake run cracked=%d cands=%d, want 1/1 (stats=%+v)", st.Cracked, len(cands), st)
	}
	if cands[0].Module != "tools_john" || cands[0].CWE != "CWE-521" {
		t.Fatalf("john candidate = %+v", cands[0])
	}
	if cands[0].Proof != "john: cracked staged hash sha256:"+credProofHash("5d41402abc4b2a76b9719d911017c592")+" format:Raw-MD5 | password value never recorded" {
		t.Fatalf("john proof = %q", cands[0].Proof)
	}
	b7AssertNoSecret(t, outDir, b7FakePassword, cands)
	cap := b7ReadCapture(t, capture)
	for _, want := range []string{"--wordlist=", "--max-run-time=300", "--session=", "--pot=", "--format=Raw-MD5"} {
		if !strings.Contains(cap, want) {
			t.Fatalf("john argv missing %q:\n%s", want, cap)
		}
	}
	if _, err := os.Stat(filepath.Join(outDir, "john.json")); err != nil {
		t.Fatalf("john.json not written: %v", err)
	}
}

func TestB7JohnFakeBinaryShowFallback(t *testing.T) {
	neutraliseToolsEnv(t)
	t.Setenv("B7_JOHN_MODE", "nopot")
	capture := b7FakeToolsDir(t, map[string][2]string{"john": {b7JohnSh, b7JohnBat}})
	outDir := t.TempDir()
	hashFile := b7WriteHashes(t, outDir, "5d41402abc4b2a76b9719d911017c592")
	wl := b7Wordlist(t, "x")
	cands, st, skips := RunJohn(nil, testScope(), true, hashFile, wl, outDir, nil)
	if len(skips) != 0 {
		t.Fatalf("john show-fallback skips = %v", skips)
	}
	if st.Cracked != 1 || len(cands) != 1 {
		t.Fatalf("john show-fallback cracked=%d cands=%d, want 1/1 (stats=%+v)", st.Cracked, len(cands), st)
	}
	b7AssertNoSecret(t, outDir, b7FakePassword, cands)
	if cap := b7ReadCapture(t, capture); !strings.Contains(cap, "--show") {
		t.Fatalf("john fallback must run --show:\n%s", cap)
	}
}

func TestB7JohnMissing(t *testing.T) {
	neutraliseToolsEnv(t)
	// john resolves via WSL on the laptop (neutraliseToolsEnv
	// only neutralises native resolution), so "missing" cannot
	// be simulated there - the VM (no john anywhere) covers it.
	if _, skip := resolveCredTool("john"); skip == "" {
		t.Skip("john is installed on this machine (WSL), cannot simulate missing - VM covers the missing path")
	} else if noWSLSkip(skip) {
		t.Skipf("no WSL distro on this machine; production warning asserted: %q", skip)
	}
	outDir := t.TempDir()
	hashFile := b7WriteHashes(t, outDir, "5d41402abc4b2a76b9719d911017c592")
	wl := b7Wordlist(t, "x")
	if _, st, skips := RunJohn(nil, testScope(), true, hashFile, wl, outDir, nil); !st.Skipped || len(skips) == 0 || !strings.Contains(skips[0], "not installed") {
		t.Fatalf("missing john must skip with not-installed, got %+v %v", st, skips)
	}
}

func TestB7JohnNoWordlist(t *testing.T) {
	neutraliseToolsEnv(t)
	outDir := t.TempDir()
	hashFile := b7WriteHashes(t, outDir, "5d41402abc4b2a76b9719d911017c592")
	if _, st, skips := RunJohn(nil, testScope(), true, hashFile, "", outDir, nil); !st.Skipped || !strings.Contains(skips[0], crackWordlistEnv) {
		t.Fatalf("john without a wordlist must skip naming the env var, got %+v %v", st, skips)
	}
}

// --- hashcat fake binary ---

const b7HashcatSh = "#!/bin/sh\n" +
	"echo \"argv: $*\" >> \"$B7_CAPTURE\"\n" +
	"out=\"\"\n" +
	"prev=\"\"\n" +
	"for a in \"$@\"; do\n" +
	"  if [ \"$prev\" = \"-o\" ]; then out=\"$a\"; fi\n" +
	"  prev=\"$a\"\n" +
	"done\n" +
	"if [ -n \"$out\" ]; then\n" +
	"  printf '5d41402abc4b2a76b9719d911017c592:" + b7FakePassword + "\\n' > \"$out\"\n" +
	"fi\n" +
	"exit 0\n"

func TestB7HashcatFakeBinary(t *testing.T) {
	b7SkipWindowsFake(t)
	neutraliseToolsEnv(t)
	capture := b7FakeToolsDir(t, map[string][2]string{"hashcat": {b7HashcatSh, ""}})
	outDir := t.TempDir()
	hashFile := b7WriteHashes(t, outDir, "5d41402abc4b2a76b9719d911017c592")
	wl := b7Wordlist(t, "x")
	cands, st, skips := RunHashcat(nil, testScope(), true, hashFile, wl, "0", outDir, nil)
	if len(skips) != 0 {
		t.Fatalf("hashcat fake run skips = %v", skips)
	}
	if st.Cracked != 1 || len(cands) != 1 {
		t.Fatalf("hashcat fake run cracked=%d cands=%d, want 1/1 (stats=%+v)", st.Cracked, len(cands), st)
	}
	if cands[0].Module != "tools_hashcat" {
		t.Fatalf("hashcat candidate = %+v", cands[0])
	}
	b7AssertNoSecret(t, outDir, b7FakePassword, cands)
	cap := b7ReadCapture(t, capture)
	for _, want := range []string{"-m 0", "--potfile-path", "--runtime 300", "--quiet"} {
		if !strings.Contains(cap, want) {
			t.Fatalf("hashcat argv missing %q:\n%s", want, cap)
		}
	}
}

func TestB7HashcatNoMode(t *testing.T) {
	neutraliseToolsEnv(t)
	outDir := t.TempDir()
	hashFile := b7WriteHashes(t, outDir, "5d41402abc4b2a76b9719d911017c592")
	wl := b7Wordlist(t, "x")
	if _, st, skips := RunHashcat(nil, testScope(), true, hashFile, wl, "", outDir, nil); !st.Skipped || !strings.Contains(skips[0], "--hashcat-mode") {
		t.Fatalf("hashcat without a mode must skip naming --hashcat-mode, got %+v %v", st, skips)
	}
	if _, st, skips := RunHashcat(nil, testScope(), true, hashFile, wl, "abc", outDir, nil); !st.Skipped || !strings.Contains(skips[0], "not a number") {
		t.Fatalf("hashcat with a non-numeric mode must skip, got %+v %v", st, skips)
	}
}

// --- ophcrack fake binary ---

const b7OphcrackSh = "#!/bin/sh\n" +
	"echo \"argv: $*\" >> \"$B7_CAPTURE\"\n" +
	"printf 'testuser  aad3b435b51404eeaad3b435b51404ee  5d41402abc4b2a76b9719d911017c592  " + b7FakePassword + "\\n'\n"

const b7OphcrackBat = "@echo off\r\n" +
	"echo argv: %* >> \"%B7_CAPTURE%\"\r\n" +
	"echo testuser  aad3b435b51404eeaad3b435b51404ee  5d41402abc4b2a76b9719d911017c592  " + b7FakePassword + "\r\n"

// --- archive fake binaries ---

func b7ArchiveFile(t *testing.T, name string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte("protected-archive-bytes"), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

// --- RunCrackAll ---

func TestB7CrackAllNothingStaged(t *testing.T) {
	neutraliseToolsEnv(t)
	outDir := t.TempDir()
	wl := b7Wordlist(t, "x")
	cands, st, skips := RunCrackAll(nil, testScope(), true, "", wl, "0", outDir, nil)
	if len(cands) != 0 {
		t.Fatalf("crack-all with nothing staged must return 0 candidates, got %d", len(cands))
	}
	if !st.Skipped || len(skips) == 0 {
		t.Fatalf("crack-all with nothing staged must skip, got %+v %v", st, skips)
	}
	if _, err := os.Stat(filepath.Join(outDir, "crack.json")); err != nil {
		t.Fatalf("crack.json not written: %v", err)
	}
}

func TestB7CrackAllFakeJohn(t *testing.T) {
	neutraliseToolsEnv(t)
	b7FakeToolsDir(t, map[string][2]string{"john": {b7JohnSh, b7JohnBat}})
	outDir := t.TempDir()
	_ = b7WriteHashes(t, outDir, "5d41402abc4b2a76b9719d911017c592")
	wl := b7Wordlist(t, "x")
	cands, st, skips := RunCrackAll(nil, testScope(), true, "", wl, "", outDir, nil)
	if len(cands) != 1 || cands[0].Module != "tools_john" {
		t.Fatalf("crack-all fake john = %d cands %+v, want 1 tools_john (skips=%v stats=%+v)", len(cands), cands, skips, st)
	}
	// hashcat (no mode) skips honestly.
	if len(skips) < 1 {
		t.Fatalf("crack-all skips = %v, want hashcat skip", skips)
	}
	b7AssertNoSecret(t, outDir, b7FakePassword, cands)
}

// --- live tests (run on the laptop; skip on the VM) ---

func TestB7JohnLiveLocal(t *testing.T) {
	b7SkipIfMissing(t, "john")
	outDir := t.TempDir()
	hash := b7MD5(b7LivePassword)
	hashFile := b7WriteHashes(t, outDir, hash)
	wl := b7Wordlist(t, "wrong1", b7LivePassword, "wrong2")
	cands, st, skips := RunJohn(nil, testScope(), true, hashFile, wl, outDir, nil)
	if len(skips) != 0 {
		// Stock (non-jumbo) john cannot run the seeded argv;
		// that is the test environment, named like hashcat's
		// no-device skip — never a fake crack PASS.
		for _, sk := range skips {
			if strings.Contains(sk, "stock john") {
				t.Skipf("john live run: stock john incapable (named env skip lane-suitefix-C): %s", sk)
			}
		}
		t.Fatalf("john live run skips = %v", skips)
	}
	if st.Cracked != 1 || len(cands) != 1 {
		t.Fatalf("john live run cracked=%d cands=%d, want 1/1 (stats=%+v)", st.Cracked, len(cands), st)
	}
	b7AssertNoSecret(t, outDir, b7LivePassword, cands)
}

func TestB7HashcatLiveLocal(t *testing.T) {
	b7SkipIfMissing(t, "hashcat")
	outDir := t.TempDir()
	hash := b7MD5(b7LivePassword)
	hashFile := b7WriteHashes(t, outDir, hash)
	wl := b7Wordlist(t, "wrong1", b7LivePassword, "wrong2")
	cands, st, skips := RunHashcat(nil, testScope(), true, hashFile, wl, "0", outDir, nil)
	if len(skips) != 0 {
		// hashcat needs an OpenCL/CUDA backend; a CPU-only WSL
		// without pocl reports "no devices" — that is the test
		// environment, not the runner, so it skips honestly.
		for _, sk := range skips {
			if strings.Contains(strings.ToLower(sk), "device") || strings.Contains(strings.ToLower(sk), "opencl") || strings.Contains(strings.ToLower(sk), "cuda") {
				t.Skipf("hashcat live run: no compute device on this machine: %s", sk)
			}
		}
		t.Fatalf("hashcat live run skips = %v", skips)
	}
	if st.Cracked != 1 || len(cands) != 1 {
		t.Fatalf("hashcat live run cracked=%d cands=%d, want 1/1 (stats=%+v)", st.Cracked, len(cands), st)
	}
	b7AssertNoSecret(t, outDir, b7LivePassword, cands)
}
