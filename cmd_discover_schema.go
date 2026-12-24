package main

// cmd_discover_schema.go -- deep-discover schema wiring
// (wiring gap 2, 18 Dec 2026). The deep path used to call
// discovery.RunOpenAPI anonymous with GraphQL never approved,
// so the schema-first OpenAPI/GraphQL surface (lane B) stayed
// dark in the main hunt flow. Now:
//
//   shikari discover --deep [--approve graphql]
//                    [--auth-role test-a --own-account]
//
// --approve graphql (comma lists honoured, same approveHas as
// h06; --approve-graphql accepted as the browse spelling)
// gates GraphQL introspection. Without it the GraphQL arm
// records skipped, never silently probes.
//
// Auth schema is own-account only and fail-closed: --auth-role
// needs the explicit --own-account attestation, a stored
// session for that role bound to this target (unbound legacy
// sessions need --allow-unbound-session, same as browse), and
// a live (non-expired) session. Any failure is an error --
// the run never falls back to an anonymous schema pass and
// calls it authenticated surface. Header values are never
// printed; only the role tag lands in the inventory.

import (
	"fmt"

	"shikari/core"
	"shikari/core/sessions"
	"shikari/discovery"
)

// discoverSchemaApproved reports whether this discover run
// approved GraphQL introspection: --approve graphql (the h06
// spelling, comma lists included) or --approve-graphql (the
// browse spelling). No other --approve value grants it.
func discoverSchemaApproved(args []string) bool {
	return approveWithConsent(args, ".", "graphql") || hasFlag(args, "--approve-graphql") // auto-approve covers via approveWithConsent->approveHas // fix20261221: saved one-time consent counts here too
}

// discoverDeep reports whether the schema pass will run at
// all: it lives in the --deep block, and --aggressive forces
// deep (core.ParseRunOptions ForceDeep).
func discoverDeep(args []string) bool {
	return hasFlag(args, "--deep") || hasFlag(args, "--aggressive")
}

// loadDiscoverSchemaSession resolves --auth-role/--own-account
// to the operator's own stored session, or (nil, nil) when no
// authenticated schema pass was requested. Every requested-
// but-unusable case is an error (fail-closed).
func loadDiscoverSchemaSession(args []string, s *core.Scope) (*sessions.Session, error) {
	role := flagVal(args, "--auth-role", "")
	if role == "" {
		if hasFlag(args, "--own-account") {
			return nil, fmt.Errorf("discover: --own-account needs --auth-role <test-a|test-b> (which own account?)")
		}
		return nil, nil
	}
	if !hasFlag(args, "--own-account") {
		return nil, fmt.Errorf("discover: --auth-role %s needs --own-account (explicit attestation this is your own test account)", role)
	}
	if !discoverDeep(args) {
		return nil, fmt.Errorf("discover: --auth-role %s schema pass runs in --deep only; re-run with --deep (refusing to silently skip the authenticated schema pass)", role)
	}
	storePath := sessionStorePath(args)
	list, err := sessions.NewStore(storePath).Load()
	if err != nil {
		return nil, fmt.Errorf("discover: session store %s: %w", storePath, err)
	}
	sess, ok := pickSessionForTarget(list, role, s.Target)
	if !ok {
		return nil, fmt.Errorf("discover: no stored session for role %s target %s (%d session(s) stored) - capture test-a/test-b first, then re-run; not falling back to anonymous schema discovery", role, s.Target, len(list))
	}
	if sess.Target == "" && !hasFlag(args, "--allow-unbound-session") {
		return nil, fmt.Errorf("discover: session %s has no target binding; re-capture it for %s or pass --allow-unbound-session explicitly", role, s.Target)
	}
	if sess.Expired() {
		return nil, fmt.Errorf("discover: session %s is expired; re-capture it before an authenticated schema pass", role)
	}
	return &sess, nil
}

// validateDiscoverSchemaAuth fails fast at discover start, so
// a bad auth request dies before the long recon block instead
// of after it. The options are re-resolved at the schema call
// site, where the crawl bases are final.
func validateDiscoverSchemaAuth(args []string, s *core.Scope) error {
	if _, err := loadDiscoverSchemaSession(args, s); err != nil {
		return err
	}
	if discoverSchemaApproved(args) && !discoverDeep(args) {
		fmt.Println("discover: --approve graphql given but schema discovery runs in --deep only; GraphQL introspection skipped this run")
	}
	return nil
}

// discoverSchemaOptions builds the schema-pass options for
// the deep call site: anonymous by default, own-account when
// --auth-role/--own-account resolved, GraphQL only when
// approved. A session that yields no auth material for any
// crawl base (binding/domain mismatch) is an error, never a
// silent anonymous pass.
func discoverSchemaOptions(args []string, s *core.Scope) (discovery.SchemaOptions, error) {
	approved := discoverSchemaApproved(args)
	sess, err := loadDiscoverSchemaSession(args, s)
	if err != nil {
		return discovery.SchemaOptions{}, err
	}
	if sess == nil {
		return discovery.SchemaOptions{Approved: approved}, nil
	}
	opts, ok := discovery.SchemaOptionsForSession(*sess, s, approved)
	if !ok {
		return discovery.SchemaOptions{}, fmt.Errorf("discover: session %s carries no auth material usable on the crawl bases for %s (target binding or cookie domain mismatch); refusing anonymous fallback", sess.Role, s.Target)
	}
	return opts, nil
}

// discoverSchemaBanner renders the schema-pass posture for
// the run log: role + GraphQL gate only, never header values.
func discoverSchemaBanner(opts discovery.SchemaOptions) string {
	role := opts.Role
	if role == "" {
		role = "anon"
	}
	gql := "graphql introspection skipped (needs --approve graphql)"
	if opts.Approved {
		gql = "graphql introspection approved (--approve graphql)"
	}
	return fmt.Sprintf("discover: schema pass (role=%s): %s", role, gql)
}
