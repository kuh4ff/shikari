package burp

import (
	"encoding/json"
	"net/url"
	"os"
	"sort"
	"strings"
)

// OTPState is one observed step of an OTP flow, modelled from a
// user-provided HAR file. No guessing, no lockout probing - state
// modelling only (see plan/14-WAVE3-PLAN.md 2.5). Endpoint is
// scheme://host/path with query/fragment stripped: an OTP code
// or token in a HAR query string must never reach evidence.
type OTPState struct {
	Endpoint string `json:"endpoint"`
	State    string `json:"state"` // requested | sent | verified | failed | locked
	Status   int    `json:"status"`
}

func pathSegments(path string) []string {
	return strings.FieldsFunc(strings.ToLower(path), func(r rune) bool {
		return r == '/' || r == '-' || r == '_' || r == '.'
	})
}

func hasSeg(segs []string, wants ...string) bool {
	for _, s := range segs {
		for _, w := range wants {
			if s == w {
				return true
			}
		}
	}
	return false
}

// ExtractOTPFlow reads a HAR file and models OTP flow states.
// Batch14: matching is by path SEGMENT (an "otp" substring in
// /otpsettings or a ?next=/otp value no longer models a flow),
// entries are ordered by startedDateTime when present, a send
// that answered non-2xx is "requested" not "sent", a 429 on the
// SEND step is send-rate-limiting not account lockout, and a
// verify answering 200 with a failure body is "failed". Live OTP
// verification with a user-supplied code stays manual.
func ExtractOTPFlow(harPath string) ([]OTPState, error) {
	data, err := os.ReadFile(harPath)
	if err != nil {
		return nil, err
	}
	var h struct {
		Log struct {
			Entries []struct {
				StartedDateTime string `json:"startedDateTime"`
				Request         struct {
					Method string `json:"method"`
					URL    string `json:"url"`
				} `json:"request"`
				Response struct {
					Status  int `json:"status"`
					Content struct {
						Text string `json:"text"`
					} `json:"content"`
				} `json:"response"`
			} `json:"entries"`
		} `json:"log"`
	}
	if err := json.Unmarshal(data, &h); err != nil {
		return nil, err
	}
	entries := h.Log.Entries
	sort.SliceStable(entries, func(i, j int) bool {
		return entries[i].StartedDateTime < entries[j].StartedDateTime
	})
	var out []OTPState
	for _, e := range entries {
		u, err := url.Parse(e.Request.URL)
		if err != nil {
			continue
		}
		segs := pathSegments(u.Path)
		isOTP := hasSeg(segs, "otp", "totp", "mfa", "2fa") ||
			(hasSeg(segs, "verify", "verification") && hasSeg(segs, "code", "otp", "mfa"))
		if !isOTP {
			continue
		}
		endpoint := u.Scheme + "://" + u.Host + u.Path
		status := e.Response.Status
		body := strings.ToLower(e.Response.Content.Text)
		bodyFailed := strings.Contains(body, `"success":false`) ||
			strings.Contains(body, `"success": false`) ||
			strings.Contains(body, `"verified":false`) ||
			strings.Contains(body, `"verified": false`)
		state := "requested"
		switch {
		case hasSeg(segs, "verify", "validate", "confirm", "check"):
			switch {
			case status == 429:
				state = "locked"
			case status >= 200 && status < 300 && !bodyFailed:
				state = "verified"
			default:
				state = "failed"
			}
		case hasSeg(segs, "send", "generate", "request", "resend", "issue"):
			if status >= 200 && status < 300 && !bodyFailed {
				state = "sent"
			} else {
				state = "requested"
			}
		}
		out = append(out, OTPState{Endpoint: endpoint, State: state, Status: status})
	}
	if out == nil {
		out = []OTPState{}
	}
	return out, nil
}
