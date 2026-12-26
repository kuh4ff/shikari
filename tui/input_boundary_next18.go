package tui

// NEXT18 human lane: first-key program-start swallow root fix
// (restart boundary, not one merged program).
//
// Every dispatch runs a NEW Bubble Tea program (shell, huh
// form, live, keys, auto-approve, setup). The ultraviolet
// TerminalReader reads stdin in chunks and parses every event
// in the chunk into its internal buffer; when the quit key and
// the user's next key land in one chunk (fast typing, or a
// loaded machine stalling the reader), the program quits on
// the first event and the buffered next key is discarded with
// the reader — the first key of the next screen is swallowed
// (NEXT16B/NEXT17 live: q / first-key-2 / quit swallow,
// load-dependent). Linux termios MakeRaw/Restore is TCSETS
// (no flush), so bytes still in the kernel queue survive the
// boundary; only bytes already read into a dying program's
// parser buffer are lost.
//
// boundaryInput caps every Read at one byte AND pauses after
// a boundary-risk byte (enter, q, ctrl+c — the keys that quit
// or dispatch out of a program). One byte alone was not
// enough (NEXT18 probe: enter+enter in one write, the shell
// reader still read the second enter before quit processed,
// 0/10). After a boundary byte the next Read waits
// boundaryPause before touching stdin; if a newer program has
// claimed input meanwhile (generation bump in ProgramInput),
// the stale reader returns EOF without consuming the byte, so
// the next program reads it from the kernel queue. If no new
// program claimed input, the byte is read normally — the only
// cost is a short delay for a byte already queued behind
// enter/q/ctrl+c (fast typing, paste with newlines).
// Escape is deliberately not a boundary byte: pausing after
// ESC would break arrow/alt parsing (50ms EscTimeout), so
// Esc+key typed within the timeout still parses as alt+key
// in the dying form — named, not hidden. Confirm y/n/s
// typed-ahead is likewise named baki.
// Escape sequences, mouse SGR and bracketed paste still
// parse — the TerminalReader is incremental across reads.
// Fd/Name delegate to stdin so Bubble Tea still sees a
// terminal File (raw mode, VT input on Windows) and the
// cancel reader still epolls the real fd. Close is a no-op:
// stdin outlives every program.
//
// Windows named limit: the cancelreader there opens CONIN$
// itself and flushes the console input buffer on program
// start, bypassing this wrapper — typed-ahead can still be
// flushed on Windows (fresh-machine proof still baki).

import (
	"io"
	"os"
	"reflect"
	"sync/atomic"
	"time"

	tea "charm.land/bubbletea/v2"
)

// boundaryPause is how long a reader waits after a
// boundary-risk byte before reading the next byte, giving a
// quitting program + host dispatch time to hand input to the
// next program (which bumps the generation).
const boundaryPause = 200 * time.Millisecond

// inputGeneration bumps every time a program claims stdin via
// ProgramInput; stale readers from a previous program must
// not consume bytes after that.
var inputGeneration atomic.Int64

type boundaryInput struct {
	f     *os.File
	gen   int64
	pause bool // last byte was boundary-risk: wait before next read
	// noPause readers (huh forms) never pause: a form has no
	// quit-cmd hook to bump the generation before its program
	// shutdown waits on the reader, so pausing there would
	// delay Run() return and still lose the byte. Forms keep
	// the 1-byte cap only; typed-ahead past a form submit is
	// named baki.
	noPause bool
}

// Read returns at most one byte (see file comment).
func (b *boundaryInput) Read(p []byte) (int, error) {
	if b.pause {
		b.pause = false
		// Poll for a newer program claiming stdin: the
		// host gap (quit + dispatch + next program) was
		// ~82ms live shell->form, so a fixed short sleep
		// raced it. Claim seen = EOF at once; no claim
		// within the pause = this program stayed alive,
		// read normally.
		deadline := time.Now().Add(boundaryPause)
		for inputGeneration.Load() == b.gen && time.Now().Before(deadline) {
			time.Sleep(5 * time.Millisecond)
		}
		if inputGeneration.Load() != b.gen {
			// A newer program owns stdin now; do not
			// consume its first key. EOF is the clean
			// stream end the parser already handles.
			return 0, io.EOF
		}
	}
	if len(p) > 1 {
		p = p[:1]
	}
	n, err := b.f.Read(p)
	if n == 1 && !b.noPause {
		switch p[0] {
		case '\r', '\n', 'q', 0x03: // enter, q, ctrl+c
			b.pause = true
		}
	}
	return n, err
}

// Write delegates to stdin (never expected; keeps term.File).
func (b *boundaryInput) Write(p []byte) (int, error) { return b.f.Write(p) }

// Close never closes stdin: the next program still needs it.
func (b *boundaryInput) Close() error { return nil }

// Fd is stdin's fd (raw-mode + cancel-reader epoll target).
func (b *boundaryInput) Fd() uintptr { return b.f.Fd() }

// Name is stdin's name (cancelreader File interface).
func (b *boundaryInput) Name() string { return b.f.Name() }

// stdinIsCharDevice mirrors IsTTY for stdin.
func stdinIsCharDevice() bool {
	fi, err := os.Stdin.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

// ProgramInput is the boundary-safe stdin for a tea program,
// or nil when stdin is not a terminal — then the caller must
// omit WithInput so Bubble Tea keeps its own /dev/tty
// fallback for piped stdin.
func ProgramInput() io.Reader {
	if !stdinIsCharDevice() {
		return nil
	}
	return &boundaryInput{f: os.Stdin, gen: inputGeneration.Add(1)}
}

// formInput is ProgramInput without the boundary pause (see
// boundaryInput.noPause). It still bumps the generation so a
// stale shell/live reader pausing after its quit key EOFs
// instead of consuming the form's first key.
func formInput() io.Reader {
	if !stdinIsCharDevice() {
		return nil
	}
	return &boundaryInput{f: os.Stdin, gen: inputGeneration.Add(1), noPause: true}
}

// noteProgramQuit bumps the input generation when a wrapped
// model returns tea.Quit directly: the program is definitely
// ending, so its pausing reader must EOF at once instead of
// consuming the next screen's first key — and instead of
// delaying program shutdown (waitForReadLoop) until the
// pause expires, which was the NEXT18 probe failure mode.
// Batched quit cmds are not detected; those boundaries keep
// the pause+claim path.
func noteProgramQuit(cmd tea.Cmd) {
	if cmd != nil && reflect.ValueOf(cmd).Pointer() == reflect.ValueOf(tea.Quit).Pointer() {
		inputGeneration.Add(1)
	}
}

// ProgramOptions carries ProgramInput as a tea option (empty
// when stdin is piped). Every tea.NewProgram in the shell
// dispatch loop uses it so no program can read past its quit
// key into the next screen's first key.
func ProgramOptions() []tea.ProgramOption {
	if in := ProgramInput(); in != nil {
		return []tea.ProgramOption{tea.WithInput(in)}
	}
	return nil
}
