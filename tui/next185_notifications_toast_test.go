package tui

// NEXT185 TUI audit: frame 59 (notifications) main-tab ka
// ekmatra static plain row "toast preview: max 3, never
// steals focus, [open] [setup] [view] actions" aadha sach
// tha. Max-3 live-hunt ToastQueue ka sach hai, par is screen
// par koi toast preview render hi nahi hota (rows snapshot-
// derived hain) aur [open]/[setup]/[view] fixed action trio
// kahin wired nahi — toast action ek optional label/id hai
// (khaali = koi action nahi), click dismiss ya wahi ek
// action chalata hai. Wahi daava def Next/MD me bhi tha
// (guidance tab + inspector). Row ab DEGRADED labelled hai,
// wording asal wired state se bandhi hai.

import (
	"strings"
	"testing"
)

// Toast queue sach machine-prove: max 3 visible + overflow,
// action ek optional label hai, fixed trio nahi.
func TestNext185ToastQueueTruth(t *testing.T) {
	q := NewToastQueue()
	for i := 0; i < 5; i++ {
		q.PushInfo("note")
	}
	visible, overflow := q.Visible()
	if len(visible) != 3 || overflow != 2 {
		t.Errorf("toast queue max 3 visible + overflow 2 hona chahiye, mila %d+%d", len(visible), overflow)
	}
	q2 := NewToastQueue()
	q2.PushWarning("bad key", "Open keys", "open-keys")
	out, _ := q2.Render(120, 40)
	if !strings.Contains(out, "[Open keys]") {
		t.Errorf("toast action apna ek optional label dikhaye: %q", out)
	}
	for _, fake := range []string{"[open]", "[setup]", "[view]"} {
		if strings.Contains(out, fake) {
			t.Errorf("fixed action trio %s wired nahi hai, render me nahi hona chahiye: %q", fake, out)
		}
	}
	// Bina action wala toast: koi action button nahi.
	q3 := NewToastQueue()
	q3.PushInfo("plain note")
	if q3.All()[0].ActionLabel != "" || q3.All()[0].ActionID != "" {
		t.Errorf("bina-action toast ka action khaali hona chahiye: %+v", q3.All()[0])
	}
}

func TestNext185NotificationsRowBoundToState(t *testing.T) {
	st := LaneAState(Lane2Data{}, 59, 0, 0, "")
	if len(st.Rows) == 0 {
		t.Fatal("frame 59 rows missing")
	}
	joined := strings.Join(st.Rows, "\n")
	if strings.Contains(joined, "[open] [setup] [view]") {
		t.Errorf("purana fixed action trio daava bacha hai: %q", st.Rows[0])
	}
	if strings.Contains(joined, "never steals focus") {
		t.Errorf("bina-shart never-steals-focus daava bacha hai: %q", st.Rows[0])
	}
	if !strings.HasPrefix(st.Rows[0], "[DEGRADED]") {
		t.Errorf("toast-preview row DEGRADED labelled hona chahiye (preview yahan nahi, derived rows sach): %q", st.Rows[0])
	}
	for _, want := range []string{"no toast preview on this screen", "derived", "max 3", "optional action"} {
		if !strings.Contains(st.Rows[0], want) {
			t.Errorf("row me %q named nahi: %q", want, st.Rows[0])
		}
	}
	if len([]rune(st.Rows[0])) > 180 {
		t.Errorf("row 180-char cap se lamba: %q", st.Rows[0])
	}
	// Buttons sach: enter = setup dashboard, open/view nahi.
	foundSetup := false
	for _, b := range st.Buttons {
		if b.Action == "lanea:3" && b.Key == "enter" {
			foundSetup = true
		}
		if b.Label == "open" || b.Label == "view" {
			t.Errorf("frame 59 par %q button wired nahi hai: %+v", b.Label, b)
		}
	}
	if !foundSetup {
		t.Errorf("enter setup-dashboard button missing: %+v", st.Buttons)
	}
	// Guidance tab + inspector me wahi jhootha daava na bache.
	g := LaneAState(Lane2Data{}, 59, 1, 0, "")
	gjoined := strings.Join(g.Rows, "\n")
	if strings.Contains(gjoined, "never steal") || strings.Contains(gjoined, "open/setup/view") {
		t.Errorf("guidance tab par purana toast daava bacha hai: %q", g.Rows)
	}
	if strings.Contains(st.InspectorMD, "open/setup/view") || strings.Contains(st.InspectorMD, "never steals focus") {
		t.Errorf("inspector MD me purana toast daava bacha hai: %q", st.InspectorMD)
	}
	if !strings.Contains(st.InspectorMD, "no toast preview") {
		t.Errorf("inspector MD preview-absent sach named nahi: %q", st.InspectorMD)
	}
}
