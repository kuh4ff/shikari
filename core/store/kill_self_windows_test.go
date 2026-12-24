//go:build windows

package store

// killSelf aborts the process mid-flight without closing the store.
// Windows has no POSIX signals, so an abrupt os.Exit without Close
// is the equivalent crash (see kill_self_unix_test.go).

import "os"

func killSelf() {
	os.Exit(137)
}
