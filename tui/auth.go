package tui

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"charm.land/huh/v2"

	"shikari/core"
	"shikari/core/sessions"
)

// RunAuthForm runs the Huh cookie-editor form (plan/56): a paste
// field for the Cookie header / JSON, a file-pick field for a
// .json upload, and the role. It needs a TTY; on a non-TTY it
// returns an error instead of hanging. The pasted value is never
// printed — only the masked save confirmation is. The session is
// stored 0600 via the shared store.
// scopeTargetFor reads the target host from dir's scope.yaml
// ("" when unreadable). Sessions bind to it (wave8-B).
func scopeTargetFor(dir string) string {
	if scope, err := core.LoadScope(filepath.Join(dir, "config", "scope.yaml")); err == nil {
		return sessions.NormalizeTarget(scope.Target)
	}
	return ""
}

// ConfirmCaptureRole asks the guided-capture decision for one
// role (wave8-B): existing -> keep vs re-capture; missing ->
// capture vs skip with the consequence in the title. Returns
// "keep", "edit", "capture" or "skip".
func ConfirmCaptureRole(role, host string, existing, required bool, consequence string) (string, error) {
	if !IsTTY() {
		return "skip", nil
	}
	var ok bool
	var title, affirmative, negative string
	if existing {
		title = role + " already captured for " + host + " - keep it? (No = re-capture / edit)"
		affirmative, negative = "Yes, keep "+role, "No, re-capture "+role
		ok = true
	} else if required {
		title = "Capture " + role + " for " + host + " now? IDOR needs test-a + test-b distinct. Skip: " + consequence
		affirmative, negative = "Yes, capture "+role, "No, skip "+role
		ok = true
	} else {
		title = "Capture optional " + role + " for " + host + "? Skip: " + consequence
		affirmative, negative = "Yes, capture "+role, "No, skip "+role
	}
	err := runObservedForm("sessions.capture-role-confirm", huh.NewForm(huh.NewGroup(
		huh.NewConfirm().Title(title).Affirmative(affirmative).Negative(negative).Value(&ok),
	)))
	if err != nil {
		return "", err
	}
	switch {
	case existing && ok:
		return "keep", nil
	case existing:
		return "edit", nil
	case ok:
		return "capture", nil
	default:
		return "skip", nil
	}
}

// RunAuthFormFor captures ONE named role for one target
// (wave8-B): the guided loop calls it for test-a, then test-b,
// then test-c/test-admin, so test-b is always asked by name.
// Identical cookies to another account FAIL and store nothing.
func RunAuthFormFor(dir, role, target string) error {
	return runAuthForm(dir, role, sessions.NormalizeTarget(target), true)
}

func RunAuthForm(dir string) error {
	if !IsTTY() {
		return fmt.Errorf("cookie editor needs a terminal (stdout is not a TTY) — use `shikari auth add --role <role> --paste` instead")
	}
	target := scopeTargetFor(dir)
	role := ""
	if st, err := sessions.NewStore(sessions.DefaultPath(dir)).Load(); err == nil {
		role = sessions.NextMissingRole(st, target, nil)
		if role == "" {
			role = NextFreeRole(st)
		}
	}
	return runAuthForm(dir, role, target, false)
}

func runAuthForm(dir, presetRole, target string, lockRole bool) error {
	if !IsTTY() {
		return fmt.Errorf("cookie editor needs a terminal (stdout is not a TTY)")
	}
	var paste, file string
	role := presetRole
	form := huh.NewForm(
		huh.NewGroup(
			huh.NewInput().Title(authRoleTitle(role, target, lockRole)).Value(&role).
				Placeholder("test-a").
				Validate(func(s string) error {
					if strings.TrimSpace(s) == "" {
						return fmt.Errorf("role is required (e.g. test-a)")
					}
					return nil
				}),
			// Masked single-line paste (P0-6): huh Text echoes
			// the credential on screen. Input+EchoModePassword
			// masks it; multi-line JSON goes through the file
			// field below.
			huh.NewInput().Title("Paste cookie (Cookie header, Set-Cookie, or one-line JSON)").
				Placeholder("session=abc123; other=xyz").
				EchoMode(huh.EchoModePassword).
				CharLimit(65536).
				Value(&paste),
			huh.NewInput().Title("...or JSON file path (optional, overrides the paste above when set)").
				Placeholder("cookies.json").Value(&file),
		),
	)
	if err := runObservedForm("auth.cookie", form); err != nil {
		return err
	}
	role = strings.TrimSpace(role)
	if lockRole && role != presetRole {
		return fmt.Errorf("role is locked to %s for this capture — re-run and paste %s cookies (nothing stored)", presetRole, presetRole)
	}
	var data []byte
	if strings.TrimSpace(file) != "" {
		b, err := os.ReadFile(strings.TrimSpace(file))
		if err != nil {
			return fmt.Errorf("cannot read %s: %w", strings.TrimSpace(file), err)
		}
		data = b
	} else {
		data = []byte(paste)
	}
	sess, warnings, err := sessions.ParseSessionInputWithWarnings(data, role)
	if err != nil {
		return fmt.Errorf("cookie rejected: %v", err)
	}
	for _, w := range warnings {
		fmt.Printf("auth: warning — %s\n", w)
	}
	st := sessions.NewStore(sessions.DefaultPath(dir))
	existing, _ := st.Load()
	if err := sessions.ValidateCapture(sess, target, existing); err != nil {
		return err
	}
	if sess.Target == "" {
		sess.Target = target
	}
	if err := st.Add(sess); err != nil {
		return err
	}
	view := sess.View()
	fmt.Printf("auth: added session %s for target %s (%d cookie(s), stored 0600 — value never shown):\n", role, target, len(view.Cookies))
	for _, cv := range view.Cookies {
		fmt.Printf("  %s (hash %s)\n", cv.Name, cv.Hash)
	}
	return nil
}

// authRoleTitle names the exact account being captured so the
// operator can never mistake the test-b prompt for test-a again
// (wave8-B bug 2).
func authRoleTitle(role, target string, locked bool) string {
	if role == "" {
		return "Role (test account)"
	}
	kind := "optional"
	if sessions.RequiredRole(role) {
		kind = "required for IDOR"
	}
	if target != "" {
		return "Role: " + role + " for " + target + " (" + kind + ")"
	}
	return "Role: " + role + " (" + kind + ")"
}
