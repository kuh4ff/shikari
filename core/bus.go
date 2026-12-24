package core

import (
	"sync"
	"time"
)

// Event is one entry on the SHIKARI event bus. Scan state is
// event-sourced: a killed scan resumes from the last event.
type Event struct {
	TraceID string
	Kind    string // e.g. scope.decision, discovery.asset, test.candidate
	Summary string
	At      time.Time
}

// Bus is a lightweight in-process event bus. Layers publish; listeners
// (including AI agents in later phases) only subscribe — they never
// drive the bus.
type Bus struct {
	mu     sync.Mutex
	events []Event
	subs   []chan Event
}

// NewBus returns an empty bus.
func NewBus() *Bus { return &Bus{} }

// Publish records an event and notifies subscribers (non-blocking).
func (b *Bus) Publish(e Event) {
	if e.At.IsZero() {
		e.At = time.Now()
	}
	b.mu.Lock()
	b.events = append(b.events, e)
	subs := append([]chan Event(nil), b.subs...)
	b.mu.Unlock()
	for _, ch := range subs {
		select {
		case ch <- e:
		default:
		}
	}
}

// Subscribe returns a channel receiving future events.
func (b *Bus) Subscribe() <-chan Event {
	ch := make(chan Event, 64)
	b.mu.Lock()
	b.subs = append(b.subs, ch)
	b.mu.Unlock()
	return ch
}

// Events returns a copy of all recorded events.
func (b *Bus) Events() []Event {
	b.mu.Lock()
	defer b.mu.Unlock()
	out := make([]Event, len(b.events))
	copy(out, b.events)
	return out
}

// Count returns the number of recorded events.
func (b *Bus) Count() int {
	b.mu.Lock()
	defer b.mu.Unlock()
	return len(b.events)
}
