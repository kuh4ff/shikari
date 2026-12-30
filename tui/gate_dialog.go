// Gate card dialog (cred-lane Batch 7, DESIGN.md §4.3 + §7.7,
// P4 permission flow on the Batch 4 dialog stack): the
// confirmation gate as a real dialog — tool, operation in plain
// words, method + URL + parameter, payload class + sha256,
// expected effect, scope check, and the current allow table —
// with three real buttons (Allow once / Allow always for this
// run / Deny) and `q` = deny + stop.
//
// The dialog is NOT dismissible: Dismissible() is false and
// CloseOnClickOutside() is false, so a click outside never
// closes it and esc/ctrl+c are never a silent dismiss —
// NEXT151 gate fix: esc is itself the DecisionDeny decision
// (hunt keeps running, only this operation is skipped) and
// ctrl+c is DecisionDenyStop. Only a decision clears it (the
// stack consults Dismissible before its modal esc layer and
// delivers the key to this dialog, which decides). Default
// focus is Deny (stage-1: No), so a bare enter denies; Allow
// once/always need deliberate navigation or 1/2/y. Picking
// "Allow always" opens the always-confirmation step inside the
// dialog ("allow all <tool>/<effect> for this run? [y/N]") with
// Yes/No buttons; answering No returns to the four decisions
// instead of silently downgrading.
//
// The dialog answers through onDecide (a Decision value), the
// same protocol the CLI prompt returns. The LiveModel pushes
// this dialog when a run pauses and clears the paused banner in
// onDecide; the gate itself is answered synchronously by the CLI
// prompt when the hunt runs in the foreground.
package tui

import (
	tea "charm.land/bubbletea/v2"

	"shikari/core/gate"
)

// GateCardDialog is one paused confirmation on the dialog stack.
type GateCardDialog struct {
	card         gate.Card
	allowSummary string
	stage        int // 0 = decide, 1 = always-confirmation
	footer       DialogFooter
	confirm      DialogFooter
	decided      *gate.Decision
	onDecide     func(gate.Decision)
	note         string // named note for a wrong key / outside click (NEXT151 P6)
	geom         DialogLayoutGeometry
}

// NewGateCardDialog builds the gate card dialog for one paused
// operation. allowSummary is the run's allow-table line
// ("allowed this run: …") shown on the card. onDecide is called
// exactly once, with the user's decision, when the dialog
// closes itself.
func NewGateCardDialog(card gate.Card, allowSummary string, onDecide func(gate.Decision)) *GateCardDialog {
	once := NewButton("Allow once", "once")
	once.Hint = "1"
	always := NewButton("Allow always for this run", "always")
	always.Hint = "2"
	deny := NewButton("Deny", "deny")
	deny.Hint = "3"
	yes := NewButton("Yes, allow all", "yes")
	yes.Hint = "y"
	no := NewButton("No, back", "no")
	no.Hint = "n"
	d := &GateCardDialog{
		card: card, allowSummary: allowSummary, onDecide: onDecide,
		footer: DialogFooter{
			Primary:   NewButtonRow(once, always),
			Secondary: NewButtonRow(deny),
		},
		confirm: DialogFooter{
			Primary: NewButtonRow(yes, no),
		},
	}
	// NEXT151 safe defaults: stage-0 focus Deny, stage-1
	// focus No. A bare enter can never approve.
	d.footer.FocusAction("deny")
	d.confirm.FocusAction("no")
	return d
}

// Title is the paused-banner title.
func (d *GateCardDialog) Title() string {
	return "PAUSED — confirmation needed: " + d.card.Summary()
}

// Size is the large (88-column) dialog: the card needs room for
// a full method + URL + parameter line.
func (d *GateCardDialog) Size() DialogSize { return DialogLarge }

// Dismissible reports false: esc/ctrl+c must NOT dismiss a gate
// — a gate must be decided, not dismissed (§7.7). NEXT151:
// esc decides Deny and ctrl+c decides DenyStop in Update;
// neither is a dismiss.
func (d *GateCardDialog) Dismissible() bool { return false }

// CloseOnClickOutside reports false: only a decision clears it.
func (d *GateCardDialog) CloseOnClickOutside() bool { return false }

// Decision returns the decision the user made, once the dialog
// has closed itself with one. The host (LiveModel) reads it
// from the closed dialog — the decision must be observed on the
// model Update returns, never applied to a captured pointer
// (Bubble Tea Update works on a copy; mutating the old model
// through a closure is lost).
func (d *GateCardDialog) Decision() (gate.Decision, bool) {
	if d.decided == nil {
		return gate.DecisionDeny, false
	}
	return *d.decided, true
}

// decide records the decision, calls onDecide once, and closes
// the dialog (nil return). onDecide is an external hook only
// (it delivers the decision to whoever is waiting); it must NOT
// mutate LiveModel state — the host observes the closed dialog
// via Decision() and clears the pause on the model Update
// returns (see Decision).
func (d *GateCardDialog) decide(decision gate.Decision) (Dialog, tea.Cmd) {
	if d.decided == nil {
		d.decided = &decision
		if d.onDecide != nil {
			d.onDecide(decision)
		}
	}
	return nil, nil
}

// enterStage1 opens the always-confirmation with focus reset
// to No (NEXT151 P4: stage-1 default is never Yes).
func (d *GateCardDialog) enterStage1() {
	d.stage = 1
	d.note = ""
	d.confirm.FocusAction("no")
}

// backToStage0 returns from always-confirmation with focus
// reset to Deny (the safe stage-0 default).
func (d *GateCardDialog) backToStage0() {
	d.stage = 0
	d.note = ""
	d.footer.FocusAction("deny")
}

// Update handles keys and button activation. NEXT151 gate fix:
// esc stage-0 = DecisionDeny, ctrl+c = DecisionDenyStop,
// stage-1 esc = back to stage-0, default focus Deny/No so a
// bare enter denies/backs out, footer enter activates only
// the focused row, and a wrong key shows a named note in the
// View instead of returning silently. `q` is deny+stop;
// `1`/`2`/`3` are the three decisions; in stage 1 `y`
// confirms the always and `n` goes back.
func (d *GateCardDialog) Update(msg tea.Msg) (Dialog, tea.Cmd) {
	switch m := msg.(type) {
	case tea.KeyPressMsg:
		key := m.String()
		if d.stage == 1 {
			switch key {
			case "y", "Y":
				return d.decide(gate.DecisionAllowAlways)
			case "n", "N", "esc":
				d.backToStage0()
				return d, nil
			case "ctrl+c":
				return d.decide(gate.DecisionDenyStop)
			case "left", "right", "tab", "shift+tab", "enter", " ", "space":
				before, _ := d.confirm.FocusedButton()
				footer, activated, cmd := d.confirm.Update(m)
				d.confirm = footer
				if activated == "" && key != "enter" && key != " " && key != "space" {
					if after, _ := d.confirm.FocusedButton(); after.Action == before.Action {
						d.note = key + ": focus already at " + before.Label + " — left/right moves, enter chooses"
					} else {
						d.note = ""
					}
				}
				switch activated {
				case "yes":
					return d.decide(gate.DecisionAllowAlways)
				case "no":
					d.backToStage0()
					return d, nil
				}
				return d, cmd
			}
			d.note = key + ": not a gate decision — y yes / n back / esc back / ctrl+c deny+stop"
			return d, nil
		}
		switch key {
		case "esc":
			// Decision, not dismiss: deny this operation,
			// the hunt keeps running.
			return d.decide(gate.DecisionDeny)
		case "ctrl+c":
			return d.decide(gate.DecisionDenyStop)
		case "1":
			return d.decide(gate.DecisionAllowOnce)
		case "2":
			d.enterStage1()
			return d, nil
		case "3":
			return d.decide(gate.DecisionDeny)
		case "q", "Q":
			return d.decide(gate.DecisionDenyStop)
		case "left", "right", "tab", "shift+tab", "enter", " ", "space":
			before, _ := d.footer.FocusedButton()
			footer, activated, cmd := d.footer.Update(m)
			d.footer = footer
			if activated == "" && key != "enter" && key != " " && key != "space" {
				if after, _ := d.footer.FocusedButton(); after.Action == before.Action {
					d.note = key + ": focus already at " + before.Label + " — left/right moves, enter chooses"
				} else {
					d.note = ""
				}
			}
			switch activated {
			case "once":
				return d.decide(gate.DecisionAllowOnce)
			case "always":
				d.enterStage1()
				return d, nil
			case "deny":
				return d.decide(gate.DecisionDeny)
			}
			return d, cmd
		}
		d.note = key + ": not a gate decision — 1 once / 2 always / 3 deny / esc deny / q deny+stop"
		return d, nil
	}
	// Spinner ticks and anything else: forward to the active
	// footer so a loading button would animate.
	if d.stage == 1 {
		footer, activated, cmd := d.confirm.Update(msg)
		d.confirm = footer
		if activated == "yes" {
			return d.decide(gate.DecisionAllowAlways)
		}
		if activated == "no" {
			d.backToStage0()
			return d, nil
		}
		return d, cmd
	}
	footer, activated, cmd := d.footer.Update(msg)
	d.footer = footer
	switch activated {
	case "once":
		return d.decide(gate.DecisionAllowOnce)
	case "always":
		d.enterStage1()
		return d, nil
	case "deny":
		return d.decide(gate.DecisionDeny)
	}
	return d, cmd
}

// View renders the gate card: the card lines, the allow-table
// line, the `q` = deny+stop note, and the footer buttons (or
// the always-confirmation step in stage 1).
func (d *GateCardDialog) View(width, height int) string {
	// Lane B: gate card as markdown (fields bold), allow
	// summary + deny note as quote; buttons unchanged.
	raw := append(append([]string{}, d.card.Lines()...), d.allowSummary)
	body := PlainDialogLines(raw, width)
	body = append(body, MarkdownDialogLines(
		"> esc = deny this operation (hunt keeps running) · q = deny and stop the run", width)...)
	if d.note != "" {
		body = append(body, MarkdownDialogLines("> "+d.note, width)...)
	}
	footer := d.footer
	if d.stage == 1 {
		body = append(body, "", d.card.AlwaysConfirmText()+"(y = yes, n = back)")
		footer = d.confirm
	}
	layout := DialogLayout{Title: d.Title(), Body: body, Footer: footer}
	box, geom := layout.Render(width, height)
	d.geom = geom
	return box
}

// HandleClick activates a footer button when the click lands on
// it (dialog-local coordinates). Any other click inside the
// dialog is a no-op (handled, so the stack does not treat it as
// an outside click) — and a click outside never closes this
// dialog anyway (CloseOnClickOutside is false).
func (d *GateCardDialog) HandleClick(x, y int) (Dialog, tea.Cmd, bool) {
	if d.geom.FooterRow < 0 || y != d.geom.FooterRow {
		// Click outside the footer buttons: never closes,
		// never approves — named note (NEXT151 ancillary).
		d.note = "click: not a gate decision — 1 once / 2 always / 3 deny / esc deny / q deny+stop"
		return d, nil, true
	}
	// Geometry rects are box-local and ordered primary-then-
	// secondary, matching the combined button order.
	buttons := append(append([]Button{}, d.footer.Primary.Buttons...), d.footer.Secondary.Buttons...)
	if d.stage == 1 {
		buttons = d.confirm.Primary.Buttons
	}
	for i, rc := range d.geom.Buttons {
		if i >= len(buttons) {
			break
		}
		if rc.Contains(x, y) {
			switch buttons[i].Action {
			case "once":
				nd, cmd := d.decide(gate.DecisionAllowOnce)
				return nd, cmd, true
			case "always":
				d.enterStage1()
				return d, nil, true
			case "deny":
				nd, cmd := d.decide(gate.DecisionDeny)
				return nd, cmd, true
			case "yes":
				nd, cmd := d.decide(gate.DecisionAllowAlways)
				return nd, cmd, true
			case "no":
				d.backToStage0()
				return d, nil, true
			}
		}
	}
	d.note = "click: not a gate decision — 1 once / 2 always / 3 deny / esc deny / q deny+stop"
	return d, nil, true
}

// HandleMotion updates the footer buttons' hover state when the
// pointer is over the footer line.
func (d *GateCardDialog) HandleMotion(x, y int) (Dialog, tea.Cmd) {
	if d.stage == 1 {
		if d.geom.FooterRow >= 0 && y == d.geom.FooterRow {
			d.confirm.Primary.HandleMotion(x - 2)
		} else {
			d.confirm.Primary.HandleMotion(-1)
		}
		return d, nil
	}
	if d.geom.FooterRow >= 0 && y == d.geom.FooterRow {
		d.footer.Primary.HandleMotion(x - 2)
		d.footer.Secondary.HandleMotion(x - 2)
	} else {
		d.footer.Primary.HandleMotion(-1)
		d.footer.Secondary.HandleMotion(-1)
	}
	return d, nil
}

// OnClose runs when the gate dialog leaves the stack; the
// decision was already delivered in decide.
func (d *GateCardDialog) OnClose() tea.Cmd { return nil }
