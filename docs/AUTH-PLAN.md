# Auth plan — user kam mehnat (25 Dec 2026)

## Problem sach
Auth coverage 0 ki wajah tool ki capability nahi, capture ki mehnat hai:
paste-cookie/DevTools wala raasta user ko atkata hai. Hunters capable
hain (lab 93 ran, seeded pattern pakde), par asal target par session
hi nahi milta to IDOR/authz surface khulta hi nahi.

## Plan: browser-login capture (user sirf login kare)
1. Hunt start par tool puche: "test-a login karna hai?" Ha par fresh
   isolated browser profile me target ka login page khule.
2. User sirf apne test account se login kare (OTP/SSO jo bhi ho,
   browser me hi), Enter dabaye. Bas — user ka kaam khatam.
3. Tool khud CDP se cookies padhe (HttpOnly bhi, jo copy-paste me
   aksar miss hota hai) + localStorage token. Foreign-domain cookie
   filter, target-bound store (0600), value kabhi print nahi.
4. Identity probe (/me) se fingerprint; phir test-b ke liye wahi
   ek step. Dono SAME account nikle to fail-closed named wajah —
   IDOR swap jhootha nahi chalega.
5. Hunt se pehle live-check; session mare to pehle silent
   refresh-token try, na ho to ek-step re-login prompt (wahi
   browser flow), hunt beech me named pause, data loss nahi.
6. Authenticated crawl test-a se, swap matrix test-b se — jo
   engine pehle se bana hai, ab use session milega.

## Safety (own account only)
- --own-account attestation bina capture refuse (code me hai).
- Fresh profile per role, user ka personal profile kabhi nahi.
- Cookie sirf in-scope host ko, store 0600, report me hash-only.
- Dusre ka account/session kabhi nahi; guessed session kabhi nahi.

## Implement + lab proof (is lane me)
- `core/sessions/logincapture_lane.go`: LoginDriver interface
  (CDP driver wiring agla step), CaptureViaBrowserLogin,
  DecideRefresh (none/silent-refresh/relogin), PairReady gate.
- Lab test PASS: twin login -> HttpOnly cookie capture, foreign
  cookie filter, token capture, identity distinct alice/bob,
  same-account fail-closed, attestation refuse, refresh teeno
  raaste. `go test ./core/sessions/ -run TestBrowserLoginCaptureLab`
- Baki wiring: chromedp driver (OpenLogin/Cookies/StorageTokens),
  TUI/CLI `auth capture --role test-a --own-account`, hunt-start
  prompt, refresh endpoint probe. Engine (swap/identity/livecheck)
  pehle se hai.

## User mehnat hisaab
Pehle: DevTools kholo, cookie dhundo, copy, paste, galti par dobara.
Ab: login karo, Enter. Dusra account: login karo, Enter. Kul 2 step.
