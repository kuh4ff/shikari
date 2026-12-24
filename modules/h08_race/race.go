// Package h08_race implements H08 Race Lab, Phase 1 (Wave 4).
// Last-byte sync over plain HTTP/1.1: open N TCP connections, write
// each request except the last byte, then send the final byte on all
// connections at once. GET only in Wave 4. HTTPS needs Burp Turbo
// Intruder (Wave 5). Runs only with --approve race and only for URLs
// listed in config/race-targets.json. A differing response across
// the batch is a candidate (race window observed), never a finding
// without a Twin confirmation. See plan/15-WAVE4-PLAN.md.
package h08_race

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/url"
	"regexp"
	"strings"
	"sync"
	"time"
)

// Result is the outcome of one last-byte-sync batch.
type Result struct {
	URL          string        `json:"url"`
	Count        int           `json:"count"`
	Statuses     []int         `json:"statuses"`
	SendSpread   time.Duration `json:"send_spread"`
	BodiesDiffer bool          `json:"bodies_differ"`
	// Inconclusive is true when any response was an error status
	// or unreadable: variance then proves nothing (Remaining-B).
	Inconclusive bool `json:"inconclusive"`
	// NormalisedDiffer compares bodies with volatile numbers/ids
	// stripped; raw BodiesDiffer alone is timing theatre.
	NormalisedDiffer bool `json:"normalised_differ"`
}

var volatileRe = regexp.MustCompile(`[0-9]{4,}|[0-9a-fA-F]{8}-[0-9a-fA-F-]{27,}`)

func normaliseRaceBody(body string) string {
	return strings.Join(strings.Fields(volatileRe.ReplaceAllString(body, "<n>")), " ")
}

// Send runs one last-byte-sync batch against an http:// URL.
func Send(rawURL string, count int) (*Result, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, err
	}
	if u.Scheme != "http" {
		return nil, fmt.Errorf("race: Wave 4 supports http:// only; https needs Burp Turbo Intruder (Wave 5)")
	}
	host := u.Host
	if !strings.Contains(host, ":") {
		host += ":80"
	}
	path := u.RequestURI()
	if path == "" {
		path = "/"
	}
	req := "GET " + path + " HTTP/1.1\r\nHost: " + u.Host + "\r\nConnection: close\r\n\r\n"
	// Hold back the final byte; send it on all connections at once.
	head, tail := req[:len(req)-1], req[len(req)-1:]

	conns := make([]net.Conn, 0, count)
	for i := 0; i < count; i++ {
		c, err := net.DialTimeout("tcp", host, 5*time.Second)
		if err != nil {
			for _, cc := range conns {
				cc.Close()
			}
			return nil, fmt.Errorf("race dial %d: %w", i, err)
		}
		if _, err := c.Write([]byte(head)); err != nil {
			c.Close()
			continue
		}
		conns = append(conns, c)
	}
	if len(conns) == 0 {
		return nil, fmt.Errorf("race: no connections opened")
	}
	defer func() {
		for _, c := range conns {
			c.Close()
		}
	}()

	// Fire the last byte on all connections, recording send times.
	sentAt := make([]time.Time, len(conns))
	var wg sync.WaitGroup
	for i, c := range conns {
		wg.Add(1)
		go func(i int, c net.Conn) {
			defer wg.Done()
			_, _ = c.Write([]byte(tail))
			sentAt[i] = time.Now()
		}(i, c)
	}
	wg.Wait()

	spread := time.Duration(0)
	for i := 1; i < len(sentAt); i++ {
		d := sentAt[i].Sub(sentAt[0])
		if d < 0 {
			d = -d
		}
		if d > spread {
			spread = d
		}
	}

	// Read status lines + bodies (bounded: 64KiB per response).
	res := &Result{URL: rawURL, Count: len(conns), SendSpread: spread}
	var firstBody, firstNorm string
	for _, c := range conns {
		_ = c.SetReadDeadline(time.Now().Add(10 * time.Second))
		br := bufio.NewReader(c)
		line, err := br.ReadString('\n')
		if err != nil {
			res.Statuses = append(res.Statuses, 0)
			res.Inconclusive = true
			continue
		}
		status := 0
		_, _ = fmt.Sscanf(line, "HTTP/1.1 %d", &status)
		// Drain headers, then read the body to EOF.
		var body strings.Builder
		for {
			h, err := br.ReadString('\n')
			if err != nil || h == "\r\n" {
				break
			}
		}
		limited, _ := io.ReadAll(io.LimitReader(br, 64<<10))
		body.Write(limited)
		res.Statuses = append(res.Statuses, status)
		if status == 0 || status >= 400 {
			res.Inconclusive = true
		}
		norm := normaliseRaceBody(body.String())
		if firstBody == "" && firstNorm == "" {
			firstBody = body.String()
			firstNorm = norm
		} else {
			if body.String() != firstBody {
				res.BodiesDiffer = true
			}
			if norm != firstNorm {
				res.NormalisedDiffer = true
			}
		}
	}
	return res, nil
}
