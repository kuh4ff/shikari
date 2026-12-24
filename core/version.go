package core

// Version is the single source for the SHIKARI version string in
// every User-Agent and version display outside package main
// (wave-2 Worker L). The default is the unstamped dev identity;
// main overwrites it at startup from its own `version` var, which
// ship builds stamp with -ldflags "-X main.version=0.117.0 ...".
// Before this, "0.1.0-phase0" was a literal repeated in six
// places and no build could change any of them.
var Version = "0.1.0-phase0"

// UserAgent is the one User-Agent string SHIKARI sends, derived
// from Version so a stamped build identifies itself honestly.
func UserAgent() string {
	return "SHIKARI/" + Version + " (own-site testing)"
}
