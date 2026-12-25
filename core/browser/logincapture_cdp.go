package browser

// CDP login-capture driver: fresh isolated profile, headed
// browser, user logs in (own account), presses Enter, cookies
// incl. HttpOnly read via Network.getCookies + storage tokens.

import (
	"bufio"
	"context"
	"fmt"
	"os"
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
	WaitEnter  func() error // test seam; default stdin Enter
}

func NewCDPLoginDriver(chromePath, profileDir string) *CDPLoginDriver {
	return &CDPLoginDriver{chromePath: chromePath, profileDir: profileDir}
}

func (d *CDPLoginDriver) OpenLogin(url string) error {
	if d.chromePath == "" {
		return fmt.Errorf("chrome not found - install Chrome/Chromium or use auth add --paste")
	}
	opts := append(chromedp.DefaultExecAllocatorOptions[:],
		chromedp.ExecPath(d.chromePath),
		chromedp.UserDataDir(d.profileDir),
		chromedp.Flag("headless", os.Getenv("SHIKARI_AUTH_HEADLESS") == "1"), // lab/CI seam; user flow headed
		chromedp.Flag("no-first-run", true),
	)
	allocCtx, allocCancel := chromedp.NewExecAllocator(context.Background(), opts...)
	d.alloc = allocCancel
	d.ctx, d.cancel = chromedp.NewContext(allocCtx)
	if err := chromedp.Do(d.ctx, chromedp.Navigate(url)); err != nil {
		return err
	}
	fmt.Println("auth capture: browser khula hai - apne test account se login karo, phir yaha Enter dabao")
	if d.WaitEnter != nil {
		return d.WaitEnter()
	}
	_, err := bufio.NewReader(os.Stdin).ReadString('\n')
	return err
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
	if d.cancel != nil {
		d.cancel()
	}
	if d.alloc != nil {
		d.alloc()
	}
	return nil
}

var _ sessions.LoginDriver = (*CDPLoginDriver)(nil)
