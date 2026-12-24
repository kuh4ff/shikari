package discovery

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"

	"shikari/core/events"
)

// Fix 2 (DIAGNOSIS.md §6a): one katana run wrote 887,519,710 bytes
// / 164,109 lines to discovery/raw/katana.out because the raw-output
// path had no cap, and its exit-1 reason was unrecorded anywhere
// because the tool_done event carried only the exit code.

// TestStreamWriterRawCapTruncatesWithMarker proves the cap at the
// real constant: output past MaxRawOutputBytes is dropped from the
// raw file, the file ends with the visible truncation marker, and
// the in-memory buffer (what the parsers see) still holds every
// byte — the cap touches the raw file only, never the runner's
// return value.
func TestStreamWriterRawCapTruncatesWithMarker(t *testing.T) {
	outDir := t.TempDir()
	raw := openRawStream(outDir, "katana")
	if raw == nil {
		t.Fatal("openRawStream returned nil")
	}
	defer raw.Close()
	var mu sync.Mutex
	var buf bytes.Buffer
	capState := &rawCapState{}
	w := &streamWriter{mu: &mu, buf: &buf, raw: raw, capState: capState}

	// 64 KiB lines; 820 lines = 53,739,520 bytes > 50 MiB cap.
	line := strings.Repeat("x", 65535) + "\n"
	const lines = 820
	for i := 0; i < lines; i++ {
		if _, err := w.Write([]byte(line)); err != nil {
			t.Fatalf("Write: %v", err)
		}
	}
	w.flush()
	w.appendTruncationMarker()

	// The in-memory buffer is uncapped: parsers still see it all.
	if buf.Len() != lines*len(line) {
		t.Fatalf("in-memory buffer holds %d bytes, want %d (cap must not touch the return value)",
			buf.Len(), lines*len(line))
	}
	data, err := os.ReadFile(filepath.Join(outDir, "raw", "katana.out"))
	if err != nil {
		t.Fatal(err)
	}
	marker := "… truncated at 52428800 bytes (raw output cap; further output discarded)\n"
	if !strings.HasSuffix(string(data), marker) {
		t.Fatalf("raw file does not end with the truncation marker; tail %q", lastBytes(string(data), 120))
	}
	// Whole lines only, up to the cap: 800 lines * 65536 bytes is
	// exactly MaxRawOutputBytes, so the file is cap + marker.
	if want := MaxRawOutputBytes + len(marker); len(data) != want {
		t.Fatalf("raw file is %d bytes, want %d (cap %d + marker %d)",
			len(data), want, MaxRawOutputBytes, len(marker))
	}
	if !capState.truncated || !capState.marked {
		t.Fatalf("want truncated+marked state, got %+v", capState)
	}
}

// TestStreamWriterRawUnderCapNoMarker proves an ordinary small run
// is byte-identical to before: no marker, no dropped lines.
func TestStreamWriterRawUnderCapNoMarker(t *testing.T) {
	outDir := t.TempDir()
	raw := openRawStream(outDir, "naabu")
	if raw == nil {
		t.Fatal("openRawStream returned nil")
	}
	defer raw.Close()
	var mu sync.Mutex
	var buf bytes.Buffer
	capState := &rawCapState{}
	w := &streamWriter{mu: &mu, buf: &buf, raw: raw, capState: capState}

	input := "line one\nline two\nlast line without newline"
	if _, err := w.Write([]byte(input)); err != nil {
		t.Fatalf("Write: %v", err)
	}
	w.flush()
	w.appendTruncationMarker()

	data, err := os.ReadFile(filepath.Join(outDir, "raw", "naabu.out"))
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != input+"\n" {
		t.Fatalf("raw file = %q, want %q", string(data), input+"\n")
	}
	if capState.truncated || capState.marked {
		t.Fatalf("want no truncation under the cap, got %+v", capState)
	}
}

// TestStreamWriterStderrTail proves the tail kept for the tool_done
// event: the last MaxStderrTailBytes bytes, starting at a line
// boundary, and the short case verbatim.
func TestStreamWriterStderrTail(t *testing.T) {
	var mu sync.Mutex
	w := &streamWriter{mu: &mu, keepTail: true}
	var all strings.Builder
	for i := 0; i < 300; i++ {
		fmt.Fprintf(&all, "line-%03d\n", i)
	}
	if _, err := w.Write([]byte(all.String())); err != nil {
		t.Fatalf("Write: %v", err)
	}
	tail := w.tailString()
	if len(tail) > MaxStderrTailBytes {
		t.Fatalf("tail is %d bytes, want at most %d", len(tail), MaxStderrTailBytes)
	}
	if !strings.HasPrefix(tail, "line-") {
		t.Fatalf("tail does not start at a line boundary: %q", firstBytes(tail, 40))
	}
	if !strings.HasSuffix(tail, "line-299") {
		t.Fatalf("tail does not end at the last line: %q", lastBytes(tail, 40))
	}
	if strings.Contains(tail, "line-000") {
		t.Fatal("tail still contains the oldest lines it should have dropped")
	}

	short := &streamWriter{mu: &mu, keepTail: true}
	if _, err := short.Write([]byte("oops: bad thing\n")); err != nil {
		t.Fatalf("Write: %v", err)
	}
	if got := short.tailString(); got != "oops: bad thing" {
		t.Fatalf("short tail = %q, want %q", got, "oops: bad thing")
	}
}

// lastBytes / firstBytes keep failure messages short when the
// value under test is megabytes long.
func lastBytes(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[len(s)-n:]
}

func firstBytes(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

// writeFakeTool drops an executable script called name into dir
// and neutralises every other tool-resolution path, so runTool
// resolves exactly this script via PATH (same pattern as
// TestRunKatanaWritesSummaryWhenMissing). The caller passes both
// spellings: shScript runs on Linux, batScript on Windows — an
// extensionless #!/bin/sh script cannot execute on Windows, so
// the Windows fake is a name.bat twin (tools.Resolve finds
// name.bat for the bare name; Go exec runs it — Batch 9 Family 1,
// proven live on the laptop). The .bat is normalised to CRLF on
// write (cmd.exe reads the file).
func writeFakeTool(t *testing.T, dir, name, shScript, batScript string) {
	t.Helper()
	script, fname := shScript, name
	if runtime.GOOS == "windows" {
		script = strings.ReplaceAll(batScript, "\n", "\r\n")
		fname = name + ".bat"
	}
	if err := os.WriteFile(filepath.Join(dir, fname), []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", dir)
	t.Setenv("HOME", t.TempDir())
	t.Setenv("SHIKARI_TOOLS_DIR", t.TempDir())
	t.Setenv("SHIKARI_TOOLS_BUNDLED_DIR", t.TempDir())
}

// TestRunToolStderrTailInToolDoneEvent is the end-to-end proof for
// Fix 2 part 2: a tool that exits 1 with a stderr reason leaves
// that reason in the tool_done event's Detail — while
// ToolStatus.Note (the runner's return) is unchanged, so no
// caller-visible behaviour moves.
func TestRunToolStderrTailInToolDoneEvent(t *testing.T) {
	binDir := t.TempDir()
	writeFakeTool(t, binDir, "katana", "#!/bin/sh\n"+
		"echo '{\"url\":\"http://example.com/\"}'\n"+
		"echo 'katana: rate limited by cloudflare (429) on http://example.com/' >&2\n"+
		"exit 1\n",
		"@echo off\n"+
			"echo {\"url\":\"http://example.com/\"}\n"+
			"echo katana: rate limited by cloudflare (429) on http://example.com/ 1>&2\n"+
			"exit /b 1\n")
	outDir := t.TempDir()
	eventDir := t.TempDir()
	e, err := events.Open(eventDir)
	if err != nil {
		t.Fatal(err)
	}
	events.SetCurrent(e)
	defer func() { _ = e.Close(); events.SetCurrent(nil) }()

	out, st := runTool(outDir, "katana", 30, "-u", "http://example.com/", "-jsonl", "-silent", "-d", "3")
	if !st.Found || !st.Ran {
		t.Fatalf("want tool found+ran, got %+v", st)
	}
	if !strings.Contains(st.Note, "exit status 1") {
		t.Fatalf("ToolStatus.Note = %q, want it to carry the exit error", st.Note)
	}
	if strings.Contains(st.Note, "rate limited") {
		t.Fatalf("ToolStatus.Note must NOT gain the stderr tail (runner return unchanged), got %q", st.Note)
	}
	if !strings.Contains(string(out), "http://example.com/") {
		t.Fatalf("stdout not returned to the caller: %q", string(out))
	}
	raw, err := os.ReadFile(filepath.Join(outDir, "raw", "katana.out"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(raw), "rate limited by cloudflare") {
		t.Fatalf("stderr missing from the raw file: %q", string(raw))
	}

	evs, err := events.ReadAll(eventDir)
	if err != nil {
		t.Fatal(err)
	}
	var done *events.Event
	for i := range evs {
		if evs[i].Type == events.TypeToolDone && evs[i].Item == "katana" {
			done = &evs[i]
		}
	}
	if done == nil {
		t.Fatalf("no tool_done event for katana in %+v", evs)
	}
	if done.Exit == nil || *done.Exit != 1 {
		t.Fatalf("tool_done exit = %v, want 1", done.Exit)
	}
	if !strings.Contains(done.Detail, "rate limited by cloudflare (429)") {
		t.Fatalf("tool_done Detail = %q, want it to carry the stderr tail", done.Detail)
	}
	if !strings.Contains(done.Detail, "stderr:") {
		t.Fatalf("tool_done Detail = %q, want the stderr tail labelled", done.Detail)
	}
}

// TestRunToolExitZeroEventHasNoStderrTail pins the failures-only
// rule: a tool that exits 0 keeps its (noisy but harmless) stderr
// out of the event stream; the full stderr is still in the raw
// file for anyone who wants it.
func TestRunToolExitZeroEventHasNoStderrTail(t *testing.T) {
	binDir := t.TempDir()
	writeFakeTool(t, binDir, "katana", "#!/bin/sh\n"+
		"echo '{\"url\":\"http://example.com/\"}'\n"+
		"echo 'katana: warning: some harmless noise' >&2\n"+
		"exit 0\n",
		"@echo off\n"+
			"echo {\"url\":\"http://example.com/\"}\n"+
			"echo katana: warning: some harmless noise 1>&2\n"+
			"exit /b 0\n")
	outDir := t.TempDir()
	eventDir := t.TempDir()
	e, err := events.Open(eventDir)
	if err != nil {
		t.Fatal(err)
	}
	events.SetCurrent(e)
	defer func() { _ = e.Close(); events.SetCurrent(nil) }()

	_, st := runTool(outDir, "katana", 30, "-u", "http://example.com/", "-jsonl", "-silent", "-d", "3")
	if !st.Found || !st.Ran {
		t.Fatalf("want tool found+ran, got %+v", st)
	}
	evs, err := events.ReadAll(eventDir)
	if err != nil {
		t.Fatal(err)
	}
	for _, ev := range evs {
		if ev.Type == events.TypeToolDone && ev.Item == "katana" {
			if strings.Contains(ev.Detail, "harmless noise") {
				t.Fatalf("exit-0 tool_done Detail must not carry stderr, got %q", ev.Detail)
			}
		}
	}
}
