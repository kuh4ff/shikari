package tools

// NEXT20 install Yes-All: transient retry classification,
// download retry, consent-loop retry pass. Disk-full and
// deterministic failures must never retry.

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"sync/atomic"
	"testing"
	"time"
)

func TestInstallRetryClassificationNext20(t *testing.T) {
	transient := []string{
		"download https://x/y.zip failed: read tcp: connection reset by peer",
		"download https://x/y.zip: HTTP 503 (partial kept)",
		"download https://x/y.zip: HTTP 429 (partial kept)",
		"install x: go install failed: dial tcp: i/o timeout",
		"download https://x/y.zip incomplete: 4 MB of 8 MB (partial kept)",
	}
	for _, s := range transient {
		if !IsTransientInstallError(errors.New(s)) {
			t.Errorf("want transient: %q", s)
		}
	}
	never := []string{
		"write /home/u/.downloads/x.part: disk quota exceeded",
		"extract: no space left on device",
		"install x: SHA-256 mismatch for x.zip — refusing install",
		"download https://x/y.zip: HTTP 404 (partial kept)",
		"install x: installed but verification failed",
		"install x: unknown method \"bogus\"",
	}
	for _, s := range never {
		if IsTransientInstallError(errors.New(s)) {
			t.Errorf("want NOT transient: %q", s)
		}
	}
	if !IsDiskFullError(errors.New("write x.part: disk quota exceeded")) {
		t.Error("quota must classify disk-full")
	}
	if IsDiskFullError(errors.New("connection reset")) {
		t.Error("network must not classify disk-full")
	}
}

func TestDownloadTransientRetryNext20(t *testing.T) {
	t.Setenv(BundledDirEnv, t.TempDir())
	old := installRetryBackoff
	installRetryBackoff = []time.Duration{time.Millisecond, time.Millisecond}
	defer func() { installRetryBackoff = old }()

	var hits atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if hits.Add(1) < 3 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		_, _ = w.Write([]byte("payload-bytes"))
	}))
	defer srv.Close()
	got, err := downloadResumable(context.Background(), srv.URL+"/x.zip", "x.zip")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(got)
	data, _ := os.ReadFile(got)
	if string(data) != "payload-bytes" || hits.Load() != 3 {
		t.Fatalf("retry download data=%q hits=%d, want payload-bytes/3", data, hits.Load())
	}

	// 404 is deterministic: exactly one attempt.
	var hits404 atomic.Int32
	srv404 := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits404.Add(1)
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv404.Close()
	if _, err := downloadResumable(context.Background(), srv404.URL+"/y.zip", "y.zip"); err == nil {
		t.Fatal("404 must fail")
	}
	if hits404.Load() != 1 {
		t.Fatalf("404 attempts=%d, want 1 (no retry)", hits404.Load())
	}
}

func TestInstallMissingTransientRetryPassNext20(t *testing.T) {
	attempts := map[string]int{}
	installOne := func(name string) error {
		attempts[name]++
		switch name {
		case "flaky":
			if attempts[name] == 1 {
				return fmt.Errorf("download failed: connection reset by peer")
			}
			return nil
		case "quota":
			return fmt.Errorf("write x.part: disk quota exceeded")
		default:
			return fmt.Errorf("SHA-256 mismatch — refusing install")
		}
	}
	var events []string
	res := InstallMissingProgress(context.Background(),
		MissingPlan{Windows: []string{"flaky", "quota", "badsum"}},
		installOne, nil,
		func(name, status, detail string) { events = append(events, name+":"+status) })
	if len(res.Installed) != 1 || res.Installed[0] != "flaky" {
		t.Fatalf("installed=%v, want [flaky]", res.Installed)
	}
	if attempts["flaky"] != 2 || attempts["quota"] != 1 || attempts["badsum"] != 1 {
		t.Fatalf("attempts=%v, want flaky=2 quota=1 badsum=1", attempts)
	}
	if len(res.Failed) != 2 {
		t.Fatalf("failed=%v, want quota+badsum named", res.Failed)
	}
	found := false
	for _, e := range events {
		if e == "flaky:retry" {
			found = true
		}
	}
	if !found {
		t.Fatalf("retry event missing: %v", events)
	}
}

func TestInstallMissingDiskFullAbortNext20(t *testing.T) {
	attempts := map[string]int{}
	installOne := func(name string) error {
		attempts[name]++
		return fmt.Errorf("write %s.part: disk quota exceeded", name)
	}
	res := InstallMissingProgress(context.Background(),
		MissingPlan{Windows: []string{"a", "b", "c", "d", "e"}},
		installOne, nil, nil)
	// Only the first 3 are attempted; d/e abort named, unattempted.
	if attempts["a"] != 1 || attempts["b"] != 1 || attempts["c"] != 1 ||
		attempts["d"] != 0 || attempts["e"] != 0 {
		t.Fatalf("attempts=%v, want a/b/c=1 d/e=0", attempts)
	}
	if len(res.Failed) != 5 || len(res.Installed) != 0 {
		t.Fatalf("failed=%d installed=%d, want 5/0", len(res.Failed), len(res.Installed))
	}
	for _, n := range []string{"d", "e"} {
		if got := res.Failed[n]; len(got) < 24 || got[:24] != "install-aborted-disk-ful" {
			t.Fatalf("%s reason=%q, want install-aborted-disk-full named", n, got)
		}
	}
}
