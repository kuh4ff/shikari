package tui

// NEXT189 TUI audit: frame 22 (capture) ka 1 static plain row
// "capture via masked cookie/header paste or Chrome; saved
// per target, hashes only on screen" aadha sach tha. Button
// a/sessions.capture host me cmdTUINewSession kholta hai —
// poora new-hunt flow, "capture next role" nahi; ye screen
// khud kuch capture nahi karti. Guided capture proxy login
// (dusra terminal) ya hidden paste hai; Chrome capture alag
// CLI hai (auth capture --own-account). Rows names+count
// dikhati hain, hash nahi. laneARole target match dekhta hi
// nahi tha — dusre target ka role yahan captured dikh sakta
// tha, aur captured row hamesha DEGRADED thi chahe live ho
// ya expired. Guided test-admin role frame par gayab tha.

import (
	"strings"
	"testing"
)

func next189Data(target string, rows []sessionRow, same bool) Lane2Data {
	return Lane2Data{Target: target, Sessions: rows, SameAccount: same}
}

func TestNext189CapturePlainRowBoundToState(t *testing.T) {
	for _, c := range []struct {
		name string
		data Lane2Data
	}{
		{"no target no roles", next189Data("", nil, false)},
		{"target no roles", next189Data("example.com", nil, false)},
		{"pair live", next189Data("example.com", []sessionRow{
			{Role: "test-a", Target: "example.com", Cookies: 2, Names: "sid", Live: "live"},
			{Role: "test-b", Target: "example.com", Cookies: 1, Names: "sid", Live: "live"},
		}, false)},
		{"same account", next189Data("example.com", []sessionRow{
			{Role: "test-a", Target: "example.com", Cookies: 1, Names: "sid", Live: "—"},
			{Role: "test-b", Target: "example.com", Cookies: 1, Names: "sid", Live: "—"},
		}, true)},
	} {
		st := LaneAState(c.data, 22, 0, 0, "")
		joined := strings.Join(st.Rows, "\n")
		for _, fake := range []string{
			"capture via masked cookie/header paste or Chrome",
			"hashes only on screen",
		} {
			if strings.Contains(joined, fake) {
				t.Errorf("%s: purana daava %q bacha hai: %q", c.name, fake, st.Rows)
			}
		}
		for _, row := range st.Rows {
			if !strings.HasPrefix(row, "[") {
				t.Errorf("%s: bina-label plain row bacha hai: %q", c.name, row)
			}
			if len([]rune(row)) > 180 {
				t.Errorf("%s: row 180-char cap se lamba: %q", c.name, row)
			}
		}
		for _, want := range []string{
			"new-hunt flow",
			"proxy login",
			"hidden paste",
			"auth capture --own-account",
			"names/count only",
			"test-admin",
		} {
			if !strings.Contains(joined, want) {
				t.Errorf("%s: sach hissa %q gayab hai: %q", c.name, want, st.Rows)
			}
		}
		btnOK := false
		for _, b := range st.Buttons {
			if b.Key == "a" && b.Action == "sessions.capture" && b.Enabled &&
				strings.Contains(b.Label, "new hunt") {
				btnOK = true
			}
			if strings.Contains(b.Label, "capture next role") {
				t.Errorf("%s: jhootha button label bacha hai: %+v", c.name, b)
			}
		}
		if !btnOK {
			t.Errorf("%s: a button new-hunt label ke saath enabled nahi: %+v", c.name, st.Buttons)
		}
	}
}

func TestNext189CaptureRoleRowsTargetAndLiveBound(t *testing.T) {
	// Dusre target ka stored role yahan captured nahi ginna.
	st := LaneAState(next189Data("example.com", []sessionRow{
		{Role: "test-a", Target: "other.example", Cookies: 2, Names: "sid", Live: "live"},
	}, false), 22, 0, 0, "")
	joined := strings.Join(st.Rows, "\n")
	if !strings.Contains(joined, "[BLOCKED] test-a") ||
		!strings.Contains(joined, "other.example") ||
		!strings.Contains(joined, "not captured for example.com") {
		t.Errorf("dusre target ka role BLOCKED named nahi: %q", st.Rows)
	}
	// Live + target match = OK, expired = BLOCKED, untested
	// = DEGRADED (frame 23 jaisa).
	st = LaneAState(next189Data("example.com", []sessionRow{
		{Role: "test-a", Target: "example.com", Cookies: 2, Names: "sid", Live: "live"},
		{Role: "test-b", Target: "example.com", Cookies: 1, Names: "sid", Live: "expired"},
		{Role: "test-c", Target: "", Cookies: 1, Names: "sid", Live: "—"},
	}, false), 22, 0, 0, "")
	joined = strings.Join(st.Rows, "\n")
	for _, want := range []string{
		"[OK] test-a",
		"[BLOCKED] test-b",
		"expired",
		"[DEGRADED] test-c",
		"target unbound",
	} {
		if !strings.Contains(joined, want) {
			t.Errorf("role row sach %q gayab hai: %q", want, st.Rows)
		}
	}
}

func TestNext189CaptureDefGuidanceInspectorHonest(t *testing.T) {
	def, ok := LaneADef(22)
	if !ok {
		t.Fatal("frame 22 def gayab hai")
	}
	for _, fake := range []string{
		"names/hashes only",
		"choose a target, then capture test-a then test-b (different own accounts)",
	} {
		if strings.Contains(def.Feed+def.Next+def.MD, fake) {
			t.Errorf("def me purana daava %q bacha hai: %+v", fake, def)
		}
	}
	if !strings.Contains(def.Next, "new hunt") ||
		!strings.Contains(def.Next, "auth capture") {
		t.Errorf("def Next sach nahi: %q", def.Next)
	}
	if !strings.Contains(def.MD, "prove nothing") ||
		!strings.Contains(def.MD, "captures nothing itself") ||
		!strings.Contains(def.MD, "another target") {
		t.Errorf("def MD sach nahi: %q", def.MD)
	}
	if !strings.Contains(def.Feed, "names/count only") {
		t.Errorf("def Feed sach nahi: %q", def.Feed)
	}
	st := LaneAState(next189Data("example.com", nil, false), 22, 1, 0, "")
	joined := strings.Join(st.Rows, "\n") + "\n" + st.InspectorMD
	if strings.Contains(joined, "hashes only on screen") {
		t.Errorf("guidance/inspector me purana daava bacha hai")
	}
	if !strings.Contains(joined, "prove nothing") {
		t.Errorf("guidance/inspector me prove-nothing note gayab hai")
	}
}
