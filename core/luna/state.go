// Package luna is the advisory-only AI hook layer.
//
// Pakka rule: Luna is advisory only. The deterministic engine is the brain.
// Nothing in this package may set severity, mark a finding CONFIRMED,
// approve exploitation, widen scope, break rate limits, or write numbers
// into a report. Every Luna output carries a provenance label and is
// schema-validated before it can reach a screen; invalid output is
// discarded and logged, never rendered raw.
//
// Build order (luna-future-hooks-20261217.md): redaction gate first,
// then state machine, client, hooks, ai-queue compiler. All network
// traffic goes gate -> client; no hook may call the network directly.
package luna

import (
	"strings"
	"sync"
	"time"
)

// State is the honest Luna availability state. AI panels stay visible in
// every state with this label; a hidden panel or a fabricated suggestion
// is a false-positive screen.
type State string

const (
	// StateUnconfigured: endpoint/key/model empty.
	StateUnconfigured State = "UNCONFIGURED"
	// StateOff: user turned Luna off.
	StateOff State = "OFF"
	// StateUnreachable: configured but the last real test failed
	// (e.g. dead relay DNS). Hunt continues deterministically.
	StateUnreachable State = "UNREACHABLE"
	// StateReady: a real test-connection request passed. Config
	// presence alone never yields READY.
	StateReady State = "READY"
)

// Config is the Luna connection config. Key is entered only on the
// laptop (wizard/CLI), is never rendered back, and never appears in
// logs, reports, or outbound payloads (the gate deny-lists it by type:
// hook input structs have no field that could carry it).
type Config struct {
	Endpoint string // OpenAI-compatible base URL
	Key      string
	Model    string
	Enabled  bool // false = user turned Luna OFF
}

// Configured reports whether endpoint, key and model are all present.
func (c Config) Configured() bool {
	return strings.TrimSpace(c.Endpoint) != "" &&
		strings.TrimSpace(c.Key) != "" &&
		strings.TrimSpace(c.Model) != ""
}

// Machine is the Luna state machine. It is safe for concurrent use.
// Transitions:
//
//	UNCONFIGURED --(config saved, enabled)--> UNREACHABLE (untested)
//	UNREACHABLE  --(test PASS)--> READY
//	READY        --(test/call fail)--> UNREACHABLE
//	any          --(user OFF)--> OFF
//	OFF          --(user ON, configured)--> UNREACHABLE (needs fresh test)
//	any          --(config cleared)--> UNCONFIGURED
//
// There is no auto-retry loop: retest is a manual user action.
type Machine struct {
	mu        sync.Mutex
	cfg       Config
	state     State
	lastTest  time.Time
	lastError string // error class only, never a secret-bearing message
}

// NewMachine derives the initial state from config. A configured but
// untested Luna starts UNREACHABLE, never READY.
func NewMachine(cfg Config) *Machine {
	m := &Machine{cfg: cfg}
	m.state = m.deriveLocked()
	return m
}

func (m *Machine) deriveLocked() State {
	if !m.cfg.Configured() {
		return StateUnconfigured
	}
	if !m.cfg.Enabled {
		return StateOff
	}
	return StateUnreachable
}

// State returns the current state.
func (m *Machine) State() State {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.state
}

// Config returns a copy of the config with the key redacted, safe for
// display/logging. Use rawConfig only inside this package.
func (m *Machine) Config() Config {
	m.mu.Lock()
	defer m.mu.Unlock()
	c := m.cfg
	if c.Key != "" {
		c.Key = "[redacted]"
	}
	return c
}

func (m *Machine) rawConfig() Config {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.cfg
}

// SetConfig saves new config. Any change drops READY back to
// UNREACHABLE (or UNCONFIGURED/OFF): the new endpoint must pass a real
// test before panels go live.
func (m *Machine) SetConfig(cfg Config) State {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.cfg = cfg
	m.state = m.deriveLocked()
	m.lastError = ""
	return m.state
}

// TurnOff is the user's OFF switch. Panels show the honest OFF line.
func (m *Machine) TurnOff() State {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.cfg.Enabled = false
	m.state = m.deriveLocked()
	if m.state == StateUnconfigured {
		// OFF with no config is still UNCONFIGURED on screen: setup
		// fields are the honest next step.
		return m.state
	}
	m.state = StateOff
	return m.state
}

// TurnOn re-enables Luna. It lands in UNREACHABLE until a fresh test
// passes; turning on never fabricates READY.
func (m *Machine) TurnOn() State {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.cfg.Enabled = true
	m.state = m.deriveLocked()
	return m.state
}

// RecordTest records the outcome of a real test-connection request.
// pass=true is the only road to READY. errClass is a short class label
// ("dns", "timeout", "http-429", "auth", "schema", ...), never a raw
// error string that could carry the endpoint key or payload.
func (m *Machine) RecordTest(pass bool, errClass string, at time.Time) State {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.lastTest = at
	if !m.cfg.Configured() {
		m.state = StateUnconfigured
		return m.state
	}
	if !m.cfg.Enabled {
		m.state = StateOff
		return m.state
	}
	if pass {
		m.state = StateReady
		m.lastError = ""
	} else {
		m.state = StateUnreachable
		m.lastError = errClass
	}
	return m.state
}

// RecordCallFailure demotes READY to UNREACHABLE after a failed live
// call. The hunt is never blocked; it continues deterministically.
func (m *Machine) RecordCallFailure(errClass string, at time.Time) State {
	return m.RecordTest(false, errClass, at)
}

// LastTest returns when the last real test ran and its error class.
func (m *Machine) LastTest() (time.Time, string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	return m.lastTest, m.lastError
}

// OffLine is the single Luna OFF string source (NEXT150
// pin): TUI/doctor/report sab yahi lete hain, alag copy nahi.
const OffLine = "Luna OFF - deterministic mode"

// PanelLine is the honest one-liner every AI panel shows for the state.
// In READY it is empty (panels show labelled suggestions instead).
func (m *Machine) PanelLine() string {
	m.mu.Lock()
	defer m.mu.Unlock()
	switch m.state {
	case StateUnconfigured:
		return "Luna not set up - deterministic mode"
	case StateOff:
		return OffLine
	case StateUnreachable:
		if m.lastTest.IsZero() {
			return "Luna configured, not tested yet - deterministic mode"
		}
		return "Luna unreachable - last test " +
			m.lastTest.Format("2006-01-02 15:04") +
			", " + m.lastError + " - deterministic mode"
	default:
		return ""
	}
}

// DoctorLine is the doctor check line. It always reflects the real test
// result; config presence alone is never a PASS.
func (m *Machine) DoctorLine() (status, detail string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	switch m.state {
	case StateReady:
		return "PASS", "Luna READY - test connection passed " +
			m.lastTest.Format("2006-01-02 15:04")
	case StateUnconfigured:
		return "WARN", "Luna not set up - deterministic mode (advisory only)"
	case StateOff:
		return "WARN", OffLine
	default: // UNREACHABLE
		if m.lastTest.IsZero() {
			return "WARN", "Luna configured but never tested - run Test connection"
		}
		return "FAIL", "Luna unreachable - last test " +
			m.lastTest.Format("2006-01-02 15:04") + ", " + m.lastError
	}
}
