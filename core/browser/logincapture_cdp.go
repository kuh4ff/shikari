package browser

// CDP login-capture driver: fresh isolated profile, headed
// browser, user logs in (own account), presses Enter, cookies
// incl. HttpOnly read via Network.getCookies + storage tokens.

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"runtime"
	"strings"
	"time"

	"github.com/chromedp/cdproto/cdp"
	"github.com/chromedp/cdproto/network"
	"github.com/chromedp/chromedp"

	"shikari/core/sessions"
)

type CDPLoginDriver struct {
	chromePath string
	profileDir string
	ctx        context.Context
	cancel     context.CancelFunc
	alloc      context.CancelFunc
	navCancel  context.CancelFunc
	WaitEnter  func() error // test seam; default stdin Enter
}

func NewCDPLoginDriver(chromePath, profileDir string) *CDPLoginDriver {
	return &CDPLoginDriver{chromePath: chromePath, profileDir: profileDir}
}

func (d *CDPLoginDriver) OpenLogin(url string) error {
	if d.chromePath == "" {
		return fmt.Errorf("chrome not found - %s; or use the paste fallback `shikari auth add --role test-a --paste`", ChromeInstallGuidance(runtime.GOOS))
	}
	headless := os.Getenv("SHIKARI_AUTH_HEADLESS") == "1" // lab/CI seam; user flow headed
	if !headless {
		// NEXT20: fail fast with the exact step instead of a
		// headed launch dying/hanging on a display-less box.
		if problem := HeadedDisplayProblem(runtime.GOOS, os.Getenv); problem != "" {
			return fmt.Errorf("%s", problem)
		}
	}
	if problem := ProfileLockProblem(d.profileDir); problem != "" {
		return fmt.Errorf("%s", problem)
	}
	opts := append(chromedp.DefaultExecAllocatorOptions[:],
		chromedp.ExecPath(d.chromePath),
		chromedp.UserDataDir(d.profileDir),
		chromedp.Flag("headless", headless),
		chromedp.Flag("no-first-run", true),
		chromedp.Flag("disable-dev-shm-usage", true),
		chromedp.Flag("disable-gpu", true),
		chromedp.Flag("proxy-bypass-list", "<-loopback>"),
	)
	if os.Geteuid() == 0 {
		opts = append(opts, chromedp.Flag("no-sandbox", true))
	}
	allocCtx, allocCancel := chromedp.NewExecAllocator(context.Background(), opts...)
	d.alloc = allocCancel
	d.ctx, d.cancel = chromedp.NewContext(allocCtx)
	// NEXT20: bounded navigate. Before, a locked profile / dead
	// CDP port hung capture forever with no message. The cancel
	// must NOT fire when OpenLogin returns: chromedp ties the
	// target to the run context, so an early cancel kills the
	// page and Cookies() then fails "context canceled" (lab
	// E2E caught exactly this). Cancel lives until Close.
	navCtx, navCancel := context.WithTimeout(d.ctx, 90*time.Second)
	d.navCancel = navCancel
	if err := chromedp.Do(navCtx, chromedp.Navigate(url)); err != nil {
		return fmt.Errorf("chrome could not open the login page (%v) - next step: %s", err, ClassifyChromeLaunchError(err.Error()))
	}
	fmt.Println("auth capture: browser khula hai - apne test account se login karo, phir yaha Enter dabao")
	if d.WaitEnter != nil {
		return d.WaitEnter()
	}
	_, err := bufio.NewReader(os.Stdin).ReadString('\n')
	return err
}

// EvalJS runs JS in the login page. Lab/test seam only (the
// user flow is human typing); never used to inject credentials
// for a real target.
func (d *CDPLoginDriver) EvalJS(js string) error {
	if d.ctx == nil {
		return fmt.Errorf("browser not open")
	}
	ctx, cancel := context.WithTimeout(d.ctx, 30*time.Second)
	defer cancel()
	_, err := chromedp.Run(ctx, chromedp.Evaluate[any](js))
	return err
}

// TypeKeysLab types text into the element matching selector
// through real CDP Input.dispatchKeyEvent keystrokes
// (keydown/keypress/input/keyup per character) -- the same
// event path physical typing produces in the page, unlike a
// JS .value assignment which fires no key events. Lab/test
// seam only, exactly like EvalJS: the user flow is human
// typing in the headed window; this exists so the headed
// capture chain can be proven end-to-end on a box with no
// xdotool/physical keyboard. Never used to inject credentials
// for a real target.
func (d *CDPLoginDriver) TypeKeysLab(selector, text string) error {
	if d.ctx == nil {
		return fmt.Errorf("browser not open")
	}
	ctx, cancel := context.WithTimeout(d.ctx, 30*time.Second)
	defer cancel()
	return chromedp.Do(ctx, chromedp.SendKeys(selector, text))
}

// PressKeyLab sends one named key (e.g. "\r" for Enter)
// through CDP Input.dispatchKeyEvent. Lab/test seam only
// (see TypeKeysLab); proves the Enter-submit path a human
// login uses.
func (d *CDPLoginDriver) PressKeyLab(key string) error {
	if d.ctx == nil {
		return fmt.Errorf("browser not open")
	}
	ctx, cancel := context.WithTimeout(d.ctx, 30*time.Second)
	defer cancel()
	return chromedp.Do(ctx, chromedp.KeyEvent(key))
}

func (d *CDPLoginDriver) Cookies(host string) ([]sessions.Cookie, error) {
	if d.ctx == nil {
		return nil, fmt.Errorf("browser not open")
	}
	var raw []*network.Cookie
	err := chromedp.Do(d.ctx, chromedp.Func(func(ctx context.Context, t *chromedp.Target) error {
		res, e := cdp.Call(ctx, t, network.GetCookies, network.GetCookiesParams{})
		if e == nil {
			raw = res.Cookies
		}
		return e
	}))
	if err != nil {
		return nil, err
	}
	var out []sessions.Cookie
	for _, c := range raw {
		ck := sessions.Cookie{Name: c.Name, Value: c.Value, Domain: c.Domain, Path: c.Path, Secure: c.Secure, HTTPOnly: c.HTTPOnly}
		if c.Expires > 0 {
			t := time.Unix(int64(c.Expires), 0)
			ck.Expires = &t
		}
		out = append(out, ck)
	}
	return out, nil
}

func (d *CDPLoginDriver) StorageTokens() (map[string]string, error) {
	if d.ctx == nil {
		return nil, fmt.Errorf("browser not open")
	}
	js := `(()=>{let o={};for(let s of [localStorage,sessionStorage]){for(let i=0;i<s.length;i++){let k=s.key(i);o[k]=s.getItem(k)}}return o})()`
	res, err := chromedp.Run(d.ctx, chromedp.Evaluate[map[string]string](js))
	if err != nil {
		return nil, err
	}
	for k := range res {
		if len(res[k]) > 8192 {
			delete(res, k)
		}
		_ = strings.TrimSpace(k)
	}
	return res, nil
}

func (d *CDPLoginDriver) Close() error {
	if d.navCancel != nil {
		d.navCancel()
	}
	if d.cancel != nil {
		d.cancel()
	}
	if d.alloc != nil {
		d.alloc()
	}
	return nil
}

var _ sessions.LoginDriver = (*CDPLoginDriver)(nil)
