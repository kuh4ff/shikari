package pack

// NEXT165: smuggling adaptive ladder — safe-order hard
// invariant, rung journal, single-delay lead != clean,
// TE.TE family-feedback ordering. Lab double hi hai, asal
// desync saboot kabhi daava nahi.

import (
	"fmt"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"shikari/core"
)

// next165Server delays per mode:
//   - "lead-cl-te": sirf pehla CL.TE shape delay, reconfirm tez
//   - "te-te-ws-suffix": "chunked\t" spelling delay (dono baar)
//   - "clean": kabhi delay nahi
func next165Server(t *testing.T, mode string, delay time.Duration) (string, *[]string) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	var seen []string
	var clTECount atomic.Int32
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer func() { _ = conn.Close() }()
				_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
				var sb strings.Builder
				buf := make([]byte, 4096)
				for {
					n, err := conn.Read(buf)
					if n > 0 {
						sb.Write(buf[:n])
					}
					if err != nil || strings.Contains(sb.String(), "\r\n\r\n") {
						break
					}
				}
				req := sb.String()
				seen = append(seen, req)
				slow := false
				switch mode {
				case "lead-cl-te":
					if strings.Contains(req, "Content-Length: 4") &&
						strings.Contains(req, "Transfer-Encoding: chunked\r\n") {
						slow = clTECount.Add(1) == 1
					}
				case "te-te-ws-suffix":
					slow = strings.Contains(req, "Transfer-Encoding: chunked\t")
				}
				if slow {
					time.Sleep(delay)
				}
				_, _ = fmt.Fprintf(conn, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
			}(conn)
		}
	}()
	return "http://" + ln.Addr().String() + "/path?token=secret123", &seen
}

func TestNext165SmugglingLadderJournalAndSafeOrder(t *testing.T) {
	url, seen := next165Server(t, "clean", 900*time.Millisecond)
	opts := smugglingLabOpts()
	opts.TEObfuscations = true
	res := DetectSmuggling(url, opts)
	if res.Verdict != "none" || len(res.Leads) != 0 {
		t.Fatalf("verdict=%q leads=%v reason=%s", res.Verdict, res.Leads, res.Reason)
	}
	// 2 plain + 7 TE.TE = 9 rung, cap se zyada kabhi nahi.
	if len(res.Rungs) != 9 {
		t.Fatalf("rungs=%d, want 9", len(res.Rungs))
	}
	for i, r := range res.Rungs {
		if r.Rung != i+1 || r.Class != "smuggling" || r.Runner != "smuggling-deep" {
			t.Fatalf("rung %d galat: %+v", i, r)
		}
		if ok, why := core.ValidLadderRecord(r); !ok {
			t.Fatalf("rung %d invalid: %s (%+v)", i, why, r)
		}
		if strings.Contains(r.Endpoint, "secret123") || strings.Contains(r.Endpoint, "?") {
			t.Fatalf("endpoint me query/token ghusa: %s", r.Endpoint)
		}
		if r.Outcome != "clean" {
			t.Fatalf("clean server par outcome=%q", r.Outcome)
		}
	}
	// Safe order: pehla rung CL.TE, dusra TE.CL, baki TE.TE.
	if !strings.Contains(res.Rungs[0].Reason, "phase 1") ||
		!strings.Contains(res.Rungs[1].Reason, "phase 2") {
		t.Fatalf("phase kram galat: %q / %q", res.Rungs[0].Reason, res.Rungs[1].Reason)
	}
	for _, r := range res.Rungs[2:] {
		if !strings.Contains(r.Reason, "phase 3") {
			t.Fatalf("TE.TE rung phase 3 nahi: %q", r.Reason)
		}
	}
	// Wire par bhi: pehla CL6 (TE.CL) pehle CL4 ke baad hi.
	firstCL4, firstCL6 := -1, -1
	for i, req := range *seen {
		if strings.Contains(req, "Content-Length: 4") && firstCL4 < 0 {
			firstCL4 = i
		}
		if strings.Contains(req, "Content-Length: 6") && firstCL6 < 0 {
			firstCL6 = i
		}
	}
	if firstCL4 < 0 || firstCL6 < 0 || firstCL6 < firstCL4 {
		t.Fatalf("wire safe-order toota: CL4@%d CL6@%d", firstCL4, firstCL6)
	}
}

func TestNext165SmugglingSingleDelayLeadNotClean(t *testing.T) {
	url, _ := next165Server(t, "lead-cl-te", 900*time.Millisecond)
	res := DetectSmuggling(url, smugglingLabOpts())
	if res.Verdict != "none" {
		t.Fatalf("verdict=%q, want none (lead candidate nahi)", res.Verdict)
	}
	if len(res.Leads) != 1 || !strings.Contains(res.Reason, "proven-clean nahi") {
		t.Fatalf("leads=%v reason=%s", res.Leads, res.Reason)
	}
	if len(res.Rungs) != 2 || res.Rungs[0].Outcome != "signal" {
		t.Fatalf("rungs=%+v, want pehla signal", res.Rungs)
	}
	// Cell: lead par degraded, proven-clean kabhi nahi.
	var cells []core.CellRecord
	var rungs []core.LadderRecord
	emitSmugglingCell(core.RunOptions{
		OnCell:   func(c core.CellRecord) { cells = append(cells, c) },
		OnLadder: func(r core.LadderRecord) { rungs = append(rungs, r) },
	}, url, res)
	if len(cells) != 1 || cells[0].Verdict != core.CellDegraded {
		t.Fatalf("cell=%+v, want degraded", cells)
	}
	if len(rungs) != 2 {
		t.Fatalf("journal rungs file=%d, want 2", len(rungs))
	}
	if strings.Contains(cells[0].Endpoint, "secret123") {
		t.Fatalf("cell endpoint me token: %s", cells[0].Endpoint)
	}
}

func TestNext165SmugglingTETEProbableViaLadder(t *testing.T) {
	url, _ := next165Server(t, "te-te-ws-suffix", 900*time.Millisecond)
	opts := smugglingLabOpts()
	opts.TEObfuscations = true
	res := DetectSmuggling(url, opts)
	if res.Verdict != "probable-te-te" {
		t.Fatalf("verdict=%q reason=%s", res.Verdict, res.Reason)
	}
	last := res.Rungs[len(res.Rungs)-1]
	if last.Outcome != "candidate" || last.Family != "te-ws-suffix" {
		t.Fatalf("aakhri rung=%+v, want candidate te-ws-suffix", last)
	}
	if len(res.Rungs) > 9 {
		t.Fatalf("rungs=%d cap 9 se zyada", len(res.Rungs))
	}
}

func TestNext165SmugglingRefusedZeroRungs(t *testing.T) {
	res := DetectSmuggling("http://127.0.0.1:1/", SmugglingOptions{})
	if res.Verdict != "refused" || len(res.Rungs) != 0 || res.Probes != 0 {
		t.Fatalf("refused par rung/probe ghusa: %+v", res)
	}
}
