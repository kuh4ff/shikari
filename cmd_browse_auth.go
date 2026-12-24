package main

// cmd_browse_auth.go — authenticated browse wiring (lane B).
// `shikari browse --auth-role test-a --own-account` injects
// the operator's OWN captured test-a session (cookies +
// Bearer) into a fresh-profile crawl, role-tagged. Without
// --own-account the flag is refused; with no stored session
// the error says so honestly (sessions=0 is a capture step,
// not a crawl to fake). --profile (whole personal profile)
// and --auth-role are mutually exclusive: one auth source,
// named in the banner.

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"shikari/core"
	"shikari/core/browser"
	"shikari/core/schema"
	"shikari/core/sessions"
	"shikari/discovery"
)

// browseAuthPlan resolves --auth-role/--own-account into a
// validated plan, or nil for a plain unauthenticated crawl.
func browseAuthPlan(args []string, s *core.Scope, bases []string, profileDir string) (*browser.AuthPlan, error) {
	role := flagVal(args, "--auth-role", "")
	if role == "" {
		if hasFlag(args, "--own-account") {
			return nil, fmt.Errorf("browse: --own-account needs --auth-role <test-a|test-b> (which own account?)")
		}
		return nil, nil
	}
	if profileDir != "" {
		return nil, fmt.Errorf("browse: --auth-role and --profile are mutually exclusive (one named auth source per run)")
	}
	if !hasFlag(args, "--own-account") {
		return nil, fmt.Errorf("browse: --auth-role %s needs --own-account (explicit attestation this is your own test account)", role)
	}
	storePath := sessionStorePath(args)
	list, err := sessions.NewStore(storePath).Load()
	if err != nil {
		return nil, fmt.Errorf("browse: session store %s: %w", storePath, err)
	}
	sess, ok := pickSessionForTarget(list, role, s.Target)
	if !ok {
		return nil, fmt.Errorf("browse: no stored session for role %s target %s (%d session(s) stored) - capture test-a/test-b first, then re-run", role, s.Target, len(list))
	}
	return browser.NewAuthPlan(sess, s, bases, true, hasFlag(args, "--allow-unbound-session"))
}

// pickSessionForTarget prefers an exact target binding, then a
// parent-domain binding, then an unbound legacy session.
func pickSessionForTarget(list []sessions.Session, role, target string) (sessions.Session, bool) {
	var parent, unbound *sessions.Session
	for i := range list {
		sess := &list[i]
		if sess.Role != role {
			continue
		}
		switch {
		case strings.EqualFold(sess.Target, target):
			return *sess, true
		case sess.Target != "" && strings.HasSuffix(strings.ToLower(target), "."+strings.ToLower(sess.Target)):
			parent = sess
		case sess.Target == "":
			unbound = sess
		}
	}
	if parent != nil {
		return *parent, true
	}
	if unbound != nil {
		return *unbound, true
	}
	return sessions.Session{}, false
}

// browseSchemaPass runs the schema-first discovery pass when
// --schema is given: OpenAPI operations + (with
// --approve-graphql) GraphQL introspection, authenticated as
// the --auth-role own account when one is set, anonymous
// otherwise. Results land in <out>/schema-hunt.json (routed
// params, distinct counts, no auth values) and the inventory
// merge is reported, not hidden. The deep-discover main path
// wires the same pass via cmd_discover_schema.go
// (--auth-role/--own-account + --approve graphql).
func browseSchemaPass(args []string, s *core.Scope, plan *browser.AuthPlan, out string) error {
	if !hasFlag(args, "--schema") {
		return nil
	}
	opts := discovery.SchemaOptions{Approved: hasFlag(args, "--approve-graphql") || approveWithConsent(args, ".", "graphql")} // fix20261221: saved consent
	if plan != nil {
		opts.Role = plan.Role
		opts.Headers = map[string]string{}
		var cookies []string
		for _, c := range plan.Cookies {
			cookies = append(cookies, c.Name+"="+c.Value)
		}
		if len(cookies) > 0 {
			opts.Headers["Cookie"] = strings.Join(cookies, "; ")
		}
		for k, v := range plan.Headers {
			opts.Headers[k] = v
		}
	}
	inv := discovery.Inventory{Target: s.Target}
	res := discovery.RunSchemaDiscovery(core.NewClient(s), s, nil, &inv, opts)
	fmt.Printf("browse: schema pass (role=%s): %d spec(s), %d graphql, %d distinct operation(s), %d distinct routed param(s), %d endpoint(s) added\n",
		roleOrAnonBrowse(opts.Role), res.SpecsFound, res.GraphQLFound,
		res.Operations, res.DistinctParams, res.EndpointsAdded)
	for _, note := range res.Notes {
		fmt.Printf("browse: schema note: %s\n", note)
	}
	payload := map[string]any{
		"result":    res,
		"hunt":      schema.HuntList(res.Ops),
		"endpoints": inv.Endpoints,
	}
	raw, err := json.MarshalIndent(payload, "", "  ")
	if err != nil {
		return err
	}
	if core.LooksLikeSecret(string(raw)) {
		return fmt.Errorf("browse: schema output contains a secret pattern; refusing to write schema-hunt.json")
	}
	return os.WriteFile(filepath.Join(out, "schema-hunt.json"), raw, 0o644)
}

func roleOrAnonBrowse(role string) string {
	if role == "" {
		return "anon"
	}
	return role
}
