package main

// NEXT25 unit pins: capture login URL keeps scheme+port.

import "testing"

func TestNext25CaptureLoginURLKeepsPort(t *testing.T) {
	cases := []struct {
		name, explicit, targetRaw, scopeOrigin, target, want string
	}{
		{"port target", "", "http://127.0.0.1:12925", "", "127.0.0.1", "http://127.0.0.1:12925/login"},
		{"bare host port", "", "127.0.0.1:12925", "", "127.0.0.1", "http://127.0.0.1:12925/login"},
		{"scope seed origin", "", "127.0.0.1", "http://127.0.0.1:12925", "127.0.0.1", "http://127.0.0.1:12925/login"},
		{"explicit wins", "http://127.0.0.1:12925/lab-login", "http://127.0.0.1:12925", "", "127.0.0.1", "http://127.0.0.1:12925/lab-login"},
		{"bare host default", "", "example.com", "", "example.com", "https://example.com/login"},
		{"origin host mismatch ignored", "", "127.0.0.1", "http://10.0.0.9:8080", "127.0.0.1", "https://127.0.0.1/login"},
	}
	for _, tc := range cases {
		if got := captureLoginURL(tc.explicit, tc.targetRaw, tc.scopeOrigin, tc.target); got != tc.want {
			t.Errorf("%s: captureLoginURL=%q want %q", tc.name, got, tc.want)
		}
	}
}
