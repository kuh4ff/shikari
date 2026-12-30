package keys

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const next150UUID = "01234567-89ab-cdef-0123-456789abcdef"

func TestValidatePDCPToolCallOKInvalidUnknown(t *testing.T) {
	var gotArgv []string
	var gotEnv []string
	mk := func(out, errOut string, exit int, err error) *Client {
		return &Client{ToolRunner: func(ctx context.Context, argv, env []string) (string, string, int, error) {
			gotArgv, gotEnv = argv, env
			return out, errOut, exit, err
		}}
	}
	r := mk("example.com AS123\n", "", 0, nil).Validate(context.Background(), "pdcp", Entry{Value: next150UUID})
	if r.Status != StatusOK || !strings.Contains(r.Detail, "asnmap accepted key") {
		t.Fatalf("ok verdict: %+v", r)
	}
	if strings.Contains(strings.Join(gotArgv, " "), next150UUID) {
		t.Fatalf("key argv me gaya: %v", gotArgv)
	}
	if len(gotEnv) != 1 || !strings.HasPrefix(gotEnv[0], "PDCP_API_KEY=") {
		t.Fatalf("key env se nahi: %v", gotEnv)
	}
	if strings.Contains(r.Detail, next150UUID) {
		t.Fatalf("detail me secret: %+v", r)
	}
	r = mk("", "401 invalid api key", 1, errors.New("exit 1")).Validate(context.Background(), "pdcp", Entry{Value: next150UUID})
	if r.Status != StatusInvalid {
		t.Fatalf("invalid verdict: %+v", r)
	}
	r = mk("", "", -1, errors.New("exec: \"asnmap\": executable file not found in $PATH")).Validate(context.Background(), "pdcp", Entry{Value: next150UUID})
	if r.Status != StatusUnknown || !r.NeedsTool {
		t.Fatalf("binary absent unknown+NeedsTool: %+v", r)
	}
	calls := 0
	c := &Client{ToolRunner: func(ctx context.Context, argv, env []string) (string, string, int, error) {
		calls++
		return "", "", -1, context.DeadlineExceeded
	}}
	r = c.Validate(context.Background(), "pdcp", Entry{Value: next150UUID})
	if r.Status != StatusUnknown || !r.NetworkError || calls != 2 {
		t.Fatalf("timeout unknown+NetworkError, ek retry transport: %+v calls=%d", r, calls)
	}
	r = mk("", "429 quota exceeded", 1, errors.New("exit 1")).Validate(context.Background(), "pdcp", Entry{Value: next150UUID})
	if r.Status != StatusQuotaExhausted {
		t.Fatalf("429 quota, invalid nahi: %+v", r)
	}
}

func TestValidateCloudToolCallOwnAccountOnly(t *testing.T) {
	called := false
	c := &Client{CloudConfigPath: filepath.Join(t.TempDir(), "absent.yaml"),
		ToolRunner: func(ctx context.Context, argv, env []string) (string, string, int, error) {
			called = true
			return "x", "", 0, nil
		}}
	r := c.Validate(context.Background(), "cloud", Entry{Value: "own-account-material"})
	if r.Status != StatusUnknown || !strings.Contains(r.Detail, "no cloud provider configured") || called {
		t.Fatalf("config absent unknown named, call 0: %+v called=%v", r, called)
	}
	cfg := filepath.Join(t.TempDir(), "provider-config.yaml")
	if err := os.WriteFile(cfg, []byte("provider: lab\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	c2 := &Client{CloudConfigPath: cfg,
		ToolRunner: func(ctx context.Context, argv, env []string) (string, string, int, error) {
			if strings.Contains(strings.Join(argv, " "), "own-account-material") {
				t.Errorf("material argv me: %v", argv)
			}
			return "asset1\nasset2\nasset3\n", "", 0, nil
		}}
	r = c2.Validate(context.Background(), "cloud", Entry{Value: "own-account-material"})
	if r.Status != StatusOK || strings.Contains(r.Detail, "3") || !strings.Contains(r.Detail, "own-account") {
		t.Fatalf("cloud ok, count detail me 0: %+v", r)
	}
	c3 := &Client{CloudConfigPath: cfg,
		ToolRunner: func(ctx context.Context, argv, env []string) (string, string, int, error) {
			return "", "invalid credentials", 1, errors.New("exit 1")
		}}
	if r = c3.Validate(context.Background(), "cloud", Entry{Value: "own-account-material"}); r.Status != StatusInvalid {
		t.Fatalf("cloud invalid: %+v", r)
	}
}

func TestValidateNetlasUnknownNeverInvalid(t *testing.T) {
	r := DefaultClient().Validate(context.Background(), "netlas", Entry{Value: "0123456789abcdef0123456789abcdef"})
	if r.Status != StatusUnknown || !strings.Contains(r.Detail, "not yet verified") {
		t.Fatalf("netlas unknown named, guess 0: %+v", r)
	}
}
