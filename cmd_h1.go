// `shikari h1` — show the X-Bug-Bounty header the client sends
// when a HackerOne username is configured.
//
//	shikari h1 [--scope <path>] [--dry-run]
//
// HackerOne's program requires `X-Bug-Bounty: HackerOne-<username>`
// on ALL testing traffic. The header is set in the HTTP client
// layer (core.Client.doLimit, plan/74 §1), so every request the
// tool makes carries it — this command only shows what will be
// sent. The username is a public handle, not a secret: printing
// it is safe by design. `--dry-run` dumps the exact headers
// without sending any request.
package main

import (
	"fmt"

	"shikari/core"
)

const h1Usage = `Usage: shikari h1 [--scope <path>] [--dry-run]

Shows the X-Bug-Bounty header SHIKARI requests carry when a
HackerOne username is configured (HackerOne program requirement,
plan/74 §1). No request is sent by this command, with or without
--dry-run.
  --scope <path>  scope.yaml to read h1_user from (default
                  config/scope.yaml; a missing/unreadable file
                  falls back to env/unset, never fails)
  --dry-run       also dump the exact request headers the client
                  will send (User-Agent + X-Bug-Bounty)

Username precedence: $SHIKARI_H1_USER > scope.yaml h1_user >
unset. There is no default handle: set your own with
h1_user: <your-hackerone-username> in config/scope.yaml or
$SHIKARI_H1_USER, otherwise no X-Bug-Bounty header is sent.
`

// h1UnsetWarning is printed when no HackerOne username is
// configured: traffic then carries no X-Bug-Bounty header, which
// HackerOne programs require for attribution.
const h1UnsetWarning = `WARNING: no HackerOne username configured — requests carry no X-Bug-Bounty header. Set h1_user: <your-hackerone-username> in config/scope.yaml or $SHIKARI_H1_USER before any live HackerOne run.`

func cmdH1(args []string) error {
	if hasFlag(args, "--help") || hasFlag(args, "-h") {
		fmt.Print(h1Usage)
		return nil
	}
	scopePath := flagVal(args, "--scope", "config/scope.yaml")
	scopeVal := ""
	scopeNote := ""
	if s, err := core.LoadScope(scopePath); err == nil {
		scopeVal = s.H1User
	} else {
		scopeNote = fmt.Sprintf(" (scope.yaml not loaded: %s)", core.Redact(err.Error()))
	}
	user, source := core.ResolveH1User(scopeVal)
	if user == "" {
		fmt.Println("X-Bug-Bounty: (not configured — header omitted)")
		fmt.Printf("source: unset (neither $SHIKARI_H1_USER nor h1_user in %s set)%s\n", scopePath, scopeNote)
		fmt.Println(h1UnsetWarning)
	} else {
		fmt.Printf("X-Bug-Bounty: %s\n", core.H1HeaderValue(user))
		switch source {
		case "env":
			fmt.Println("source: $SHIKARI_H1_USER")
		case "scope":
			fmt.Printf("source: h1_user in %s\n", scopePath)
		}
	}
	if hasFlag(args, "--dry-run") {
		fmt.Println("dry-run: no request was sent. Every request the client sends carries:")
		fmt.Println("  User-Agent: " + core.UserAgent())
		if user != "" {
			fmt.Printf("  X-Bug-Bounty: %s\n", core.H1HeaderValue(user))
		}
		fmt.Println("  (Cookie / Content-Type are added only where the call needs them;")
		fmt.Println("   the X-Bug-Bounty header is set last and cannot be overridden.)")
	}
	return nil
}
