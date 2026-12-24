package tui

// Verbose stream filter chips (frame 17 / kept-60 frame 32,
// 17 Dec 2026): [all] [hunter] [tool] [errors] [429] above the
// LIVE tail, clickable and on the [f] key (keymap registry:
// verbose.filter). The filter narrows WHICH events the stream
// shows; the V0-V3 level still decides HOW each shown event
// renders. Filtering never invents or relabels an event: a
// candidate stays a candidate, an empty filter says so.

import (
	"strings"

	"shikari/core/events"
)

// VerboseFilter is one filter chip.
type VerboseFilter string

const (
	VerboseFilterAll    VerboseFilter = "all"
	VerboseFilterHunter VerboseFilter = "hunter"
	VerboseFilterTool   VerboseFilter = "tool"
	VerboseFilterErrors VerboseFilter = "errors"
	VerboseFilter429    VerboseFilter = "429"
)

// VerboseFilters is the chip order (design frame 17).
var VerboseFilters = []VerboseFilter{
	VerboseFilterAll, VerboseFilterHunter, VerboseFilterTool,
	VerboseFilterErrors, VerboseFilter429,
}

// Cycle advances all -> hunter -> tool -> errors -> 429 -> all.
func (f VerboseFilter) Cycle() VerboseFilter {
	for i, v := range VerboseFilters {
		if v == f {
			return VerboseFilters[(i+1)%len(VerboseFilters)]
		}
	}
	return VerboseFilterAll
}

// Matches reports whether one event passes the filter.
//   - hunter: hunter_start / hunter_done only
//   - tool: tool_start / tool_done + strategy selection/outcome
//     (the tool-choice events belong to the tool stream)
//   - errors: HTTP status >= 400, a tool exit != 0, or a
//     rejected/failed/error verdict
//   - 429: HTTP 429 only (rate-limit sightings, nothing else)
func (f VerboseFilter) Matches(ev events.Event) bool {
	switch f {
	case VerboseFilterHunter:
		return ev.Type == events.TypeHunterStart || ev.Type == events.TypeHunterDone
	case VerboseFilterTool:
		switch ev.Type {
		case events.TypeToolStart, events.TypeToolDone,
			events.TypeStrategySelected, events.TypeStrategyOutcome:
			return true
		}
		return false
	case VerboseFilterErrors:
		if ev.Status >= 400 {
			return true
		}
		if ev.Exit != nil && *ev.Exit != 0 {
			return true
		}
		switch strings.ToLower(strings.TrimSpace(ev.Verdict)) {
		case "rejected", "failed", "error":
			return true
		}
		return false
	case VerboseFilter429:
		return ev.Status == 429
	default: // all (and any unknown value renders as all)
		return true
	}
}

// FilterEvents returns the events passing the filter, order kept.
func FilterEvents(evs []events.Event, f VerboseFilter) []events.Event {
	if f == VerboseFilterAll || f == "" {
		return evs
	}
	out := make([]events.Event, 0, len(evs))
	for _, ev := range evs {
		if f.Matches(ev) {
			out = append(out, ev)
		}
	}
	return out
}

// verboseFilterChips renders the chip row and the x-span of
// each chip inside it (content coordinates: x=0 is the first
// content column, the panel border sits one column left).
// The active chip carries a * marker, never colour alone.
func verboseFilterChips(active VerboseFilter) (string, map[VerboseFilter][2]int) {
	if active == "" {
		active = VerboseFilterAll
	}
	spans := map[VerboseFilter][2]int{}
	var b strings.Builder
	b.WriteString("filter: ")
	x := len("filter: ")
	for i, f := range VerboseFilters {
		if i > 0 {
			b.WriteString(" ")
			x++
		}
		label := "[" + string(f) + "]"
		if f == active {
			label = "[*" + string(f) + "]"
		}
		spans[f] = [2]int{x, x + len(label)}
		b.WriteString(label)
		x += len(label)
	}
	b.WriteString("  [f] cycles")
	return b.String(), spans
}
