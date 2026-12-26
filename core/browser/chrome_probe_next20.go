package browser

// NEXT20: setup/doctor Chrome probe via CDP, not --dump-dom.
// Live sach (VM, Chrome for Testing 153): `--headless=new
// --dump-dom data:...` hang ho gaya (45s timeout, signal
// killed) jabki wahi Chrome CDP se bilkul sahi chala (auth
// capture E2E PASS). Dump-dom probe user ko "Chrome kharab"
// bol raha tha jab Chrome theek tha. CDP probe wohi rasta
// test karta hai jo browse/auth-capture asal me use karte
// hain: launch + navigate + JS evaluate, local data page,
// koi network nahi, throwaway profile.

import (
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/chromedp/chromedp"
)

// ProbeChrome launches chromePath headless with a throwaway
// profile under home, renders a local marker page via CDP and
// verifies the marker. Error text is classify-ready.
func ProbeChrome(home, chromePath string) error {
	profile, err := os.MkdirTemp(home, ".setup-chrome-")
	if err != nil {
		return err
	}
	defer os.RemoveAll(profile)
	opts := append(chromedp.DefaultExecAllocatorOptions[:],
		chromedp.ExecPath(chromePath),
		chromedp.UserDataDir(profile),
		chromedp.Flag("headless", true),
		chromedp.Flag("no-first-run", true),
		chromedp.Flag("disable-dev-shm-usage", true),
		chromedp.Flag("disable-gpu", true),
		chromedp.Flag("disable-component-update", true),
		chromedp.Flag("disable-background-networking", true),
		chromedp.Flag("no-proxy-server", true),
	)
	if os.Geteuid() == 0 {
		opts = append(opts, chromedp.Flag("no-sandbox", true))
	}
	allocCtx, allocCancel := chromedp.NewExecAllocator(context.Background(), opts...)
	defer allocCancel()
	ctx, cancel := chromedp.NewContext(allocCtx)
	defer cancel()
	ctx, timeoutCancel := context.WithTimeout(ctx, 45*time.Second)
	defer timeoutCancel()
	if _, err := chromedp.Run(ctx, chromedp.Navigate("data:text/html,<title>shikari-setup-ok</title><body>shikari-setup-ok</body>")); err != nil {
		return fmt.Errorf("headless CDP browse failed: %v", err)
	}
	body, err := chromedp.Run(ctx, chromedp.Evaluate[string](`document.body ? document.body.innerText : ""`))
	if err != nil {
		return fmt.Errorf("headless CDP browse failed: %v", err)
	}
	if !strings.Contains(body, "shikari-setup-ok") {
		return fmt.Errorf("headless CDP browse rendered no marker (body: %q)", body)
	}
	return nil
}
