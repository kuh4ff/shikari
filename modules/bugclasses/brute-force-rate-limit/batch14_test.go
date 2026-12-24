package bruteforce

import "testing"

func TestBatch14IsProtectedCaptchaWidget(t *testing.T) {
	// A CAPTCHA widget merely present on the login page is not
	// protection; a challenge phrase is.
	if isProtected(401, `<div class="captcha-widget"></div> invalid password`) {
		t.Fatal("captcha widget presence must not count as protection")
	}
	if !isProtected(403, "please complete the captcha to continue") {
		t.Fatal("captcha challenge must count as protection")
	}
	if !inconclusiveStatus(403) || !inconclusiveStatus(302) || !inconclusiveStatus(503) {
		t.Fatal("WAF/redirect/5xx must be inconclusive")
	}
}
