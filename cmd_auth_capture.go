package main

// shikari auth capture --role test-a --target host --login-url URL --own-account
// Browser-login capture: user sirf login + Enter, tool CDP se
// HttpOnly cookie + token khud padhta hai. Value kabhi print nahi.

import (
	"fmt"
	"os"
	"path/filepath"

	"shikari/core/browser"
	"shikari/core/sessions"
)

func cmdAuthCapture(args []string) error {
	role := flagVal(args, "--role", "test-a")
	target := sessions.NormalizeTarget(flagVal(args, "--target", ""))
	if target == "" {
		if sc, err := loadScope(args); err == nil {
			target = sessions.NormalizeTarget(sc.Target)
		}
	}
	loginURL := flagVal(args, "--login-url", "")
	if loginURL == "" && target != "" {
		loginURL = "https://" + target + "/login"
	}
	if target == "" {
		return fmt.Errorf("usage: shikari auth capture --role test-a --target <host> [--login-url <url>] --own-account")
	}
	chromePath, err := browser.ResolveChromePath(flagVal(args, "--chrome", ""))
	if err != nil {
		return fmt.Errorf("auth capture: %w (ya `shikari auth add --role %s --paste` use karo)", err, role)
	}
	profile, err := os.MkdirTemp("", "shikari-auth-"+role+"-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(profile)
	drv := browser.NewCDPLoginDriver(chromePath, filepath.Join(profile, "p"))
	defer drv.Close()
	res, err := sessions.CaptureViaBrowserLogin(drv, sessions.CaptureRequest{
		Role: role, Target: target, LoginURL: loginURL, OwnAccount: hasFlag(args, "--own-account"),
	})
	if err != nil {
		return err
	}
	st := sessions.NewStore(sessionStorePath(args))
	existing, _ := st.Load()
	if err := sessions.ValidateCapture(res.Session, target, existing); err != nil {
		return fmt.Errorf("auth capture: %v (nothing stored)", err)
	}
	if err := st.Add(res.Session); err != nil {
		return err
	}
	fmt.Printf("auth capture: %s for %s stored (%d cookie(s), %d token(s), value never shown)\n", role, target, res.CookieCount, res.TokenCount)
	return nil
}
