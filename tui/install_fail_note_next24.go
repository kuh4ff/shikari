package tui

// Install-fail live surface (NEXT24, gap 2).
//
// NEXT23 human lane: install subset Yes failed on the disk
// guard -- journal/checkpoints me named tha, par live screen
// par toast/note nahi, flash miss ho gaya. Root: every install
// checkpoint carried status "running" and the only surface was
// the last-10 log tail, which hunt checkpoints flood within
// seconds.
//
// Fix: the writer now marks failure checkpoints status
// "failed" with wajah + exact next step in the detail
// (install_consent_next5.go), and the live model turns the
// latest such checkpoint into its OWN persistent footer
// segment + one warning toast, once per distinct detail.
// NEXT24 live journey proved a lastAction note is NOT
// persistent: the validate FAILED note overwrote it minutes
// later. A dedicated segment cannot be overwritten by other
// feedback and cannot scroll away.

import "strings"

// installFailNote returns the footer note for the latest
// install-consent failure checkpoint, "" when none. Old runs
// (pre-NEXT24 checkpoints, status "running" with a FAIL detail)
// are recognised too, so resuming an old session still surfaces
// the wajah instead of silence.
func installFailNote(evs []CheckpointEvent) string {
	note := ""
	for _, ev := range evs {
		if ev.Step != "install-consent" {
			continue
		}
		if ev.Status == "failed" || strings.HasPrefix(ev.Detail, "FAIL ") {
			note = "install FAILED — " + ev.Detail
		}
	}
	return note
}

// maybeSurfaceInstallFail posts the install-fail note + toast
// once per distinct failure detail. Called on every poll after
// the summary reload; a later, different failure re-posts.
func (m *LiveModel) maybeSurfaceInstallFail() {
	note := installFailNote(m.sum.Checkpoints)
	if note == "" || note == m.installNoteShown {
		return
	}
	m.installNoteShown = note
	m.installNote = note
	m.toasts.PushWarning(note, "", "")
}
