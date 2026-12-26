package main

import (
	"strings"
	"testing"
)

// NEXT20: validation order - attestation/role/URL errors must
// surface before any Chrome error, with the exact next step.
func TestNext20AuthCaptureValidationOrder(t *testing.T) {
	t.Chdir(t.TempDir()) // no scope.yaml: target must come from flags
	cases := []struct {
		args []string
		want string
	}{
		{[]string{"--role", "test-a", "--target", "127.0.0.1"}, "--own-account attestation required"},
		{[]string{"--role", "admin", "--target", "127.0.0.1", "--own-account"}, "--role must be test-a"},
		{[]string{"--role", "test-a", "--own-account"}, "usage: shikari auth capture"},
		{[]string{"--role", "test-a", "--target", "127.0.0.1", "--login-url", "ftp://x/login", "--own-account"}, "not a valid http(s) URL"},
		{[]string{"--role", "test-a", "--target", "127.0.0.1", "--login-url", "https://example.com/login", "--own-account"}, "does not match --target"},
	}
	for _, c := range cases {
		err := cmdAuthCapture(c.args)
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("args %v: err=%v want substring %q", c.args, err, c.want)
		}
		if err != nil && strings.Contains(err.Error(), "no Chrome") {
			t.Errorf("args %v: Chrome error leaked before validation: %v", c.args, err)
		}
	}
}
