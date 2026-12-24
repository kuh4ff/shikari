package h08_race

import (
	"bufio"
	"fmt"
	"net"
	"sync/atomic"
	"testing"
	"time"
)

// startStub serves a fixed 200 response and counts connections.
//
// The stub reads the request with ONE read loop that stops at the end
// of the HTTP headers ("\r\n\r\n"), with a read deadline — it never
// does two sequential blocking Reads. The old stub did exactly that:
// when the request head and the race client's final byte arrived in
// one packet, the second Read blocked until the client gave up, so
// TestLastByteSync failed ~1 run in 4 with status 0. See
// plan/23-FULL-TEST-REPORT.md §1 and plan/26-POLISH.md §1.
func startStub(t *testing.T) (string, *atomic.Int32) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	count := &atomic.Int32{}
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			count.Add(1)
			go func(c net.Conn) {
				defer c.Close()
				// Deadline so a half-sent request can never hang the stub.
				_ = c.SetReadDeadline(time.Now().Add(5 * time.Second))
				br := bufio.NewReader(c)
				for {
					line, err := br.ReadString('\n')
					if err != nil {
						return
					}
					if line == "\r\n" {
						break // end of headers: full request received
					}
				}
				body := "stub-ok"
				_, _ = fmt.Fprintf(c, "HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n%s", len(body), body)
			}(c)
		}
	}()
	t.Cleanup(func() { ln.Close() })
	return "http://" + ln.Addr().String() + "/test", count
}

func TestLastByteSync(t *testing.T) {
	u, count := startStub(t)
	res, err := Send(u, 5)
	if err != nil {
		t.Fatal(err)
	}
	if res.Count < 1 {
		t.Fatalf("want >=1 connection, got %+v", res)
	}
	for _, s := range res.Statuses {
		if s != 200 {
			t.Fatalf("want all 200, got %v", res.Statuses)
		}
	}
	if res.BodiesDiffer {
		t.Fatal("identical stub bodies must not differ")
	}
	if count.Load() < 1 {
		t.Fatal("stub saw no connections")
	}
}

func TestHTTPSONlyError(t *testing.T) {
	if _, err := Send("https://example.com/", 2); err == nil {
		t.Fatal("want error for https in Wave 4")
	}
}
