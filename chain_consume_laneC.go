package main

// chain_consume_laneC.go — chain feedback consumption
// (root-cause lane C, 2026-12-18).
//
// Before this file the chain loop wrote chains.json at hunt and
// validate end and NOTHING read it: next hops were queued into a
// file, the TUI chain screen rendered PlanChains predicates, and
// the next hunt started from the same fixed module order as if
// no candidate had ever evidenced a hop. Tool output did not
// change next-step decisions — the feedback loop was open, which
// is why the 0.126 bundle contains zero chain mentions despite a
// chaining engine existing.
//
// Consumption here is deliberately conservative: queued
// (hypothesised) next hops reorder the modules the user already
// selected so the hunter that can take the next hop runs first,
// and queued hops whose hunter family is not in this run are
// named with the exact --modules addition that would run them.
// Nothing is auto-added, no approve gate is bypassed, and
// blocked hops are reported with their missing preconditions
// instead of being silently dropped.

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// loadChainLoopReport reads a previous run's chains.json.
// Missing/corrupt file is (nil, false): no queued hops is a
// normal state, never an error that fails a hunt.
func loadChainLoopReport(runDir string) (*chainLoopReport, bool) {
	data, err := os.ReadFile(filepath.Join(runDir, "chains.json"))
	if err != nil {
		return nil, false
	}
	var rep chainLoopReport
	if err := json.Unmarshal(data, &rep); err != nil {
		return nil, false
	}
	return &rep, true
}

// queuedNextHops flattens a chain report's next-hop queue into
// distinct hypothesised (ready) and blocked hops.
func queuedNextHops(rep *chainLoopReport) (ready, blocked []chainNextHop) {
	seen := map[string]bool{}
	for _, h := range rep.Hosts {
		for _, nh := range h.NextHops {
			key := h.Host + "|" + nh.ChainID + "/" + nh.StepID
			if seen[key] {
				continue
			}
			seen[key] = true
			if nh.State == "blocked" {
				blocked = append(blocked, nh)
			} else {
				ready = append(ready, nh)
			}
		}
	}
	sort.Slice(ready, func(i, j int) bool {
		return ready[i].ChainID+"/"+ready[i].StepID < ready[j].ChainID+"/"+ready[j].StepID
	})
	sort.Slice(blocked, func(i, j int) bool {
		return blocked[i].ChainID+"/"+blocked[i].StepID < blocked[j].ChainID+"/"+blocked[j].StepID
	})
	return ready, blocked
}

// chainHunterModule maps a chain step's hunter ID (H##/BC##/
// PSW##) to the hunt module group that runs it. "" = no hunt
// module runs this hunter (validate/report/truth family).
func chainHunterModule(hunter string) string {
	h := strings.ToUpper(strings.TrimSpace(hunter))
	switch {
	case strings.HasPrefix(h, "BC"):
		return "bugclasses"
	case strings.HasPrefix(h, "PSW"):
		return "psw"
	case h == "H01":
		return "a01"
	case h == "H02":
		return "h02"
	case h == "H05":
		return "h05"
	case h == "H06":
		return "h06"
	case h == "H08":
		return "h08"
	case h == "H16":
		return "h16_clientside"
	case strings.HasPrefix(h, "H"):
		// Pack hunters run under pack-live / pack-inventory;
		// either group counts as selected for ordering.
		return "pack-live"
	}
	return ""
}

// consumeChainNextHops reads the previous chains.json in runDir,
// prints what the chain loop queued, and returns mods reordered
// so modules carrying a ready next hop run first (stable within
// each band). Modules are never added or removed.
func consumeChainNextHops(runDir string, mods []string) []string {
	rep, ok := loadChainLoopReport(runDir)
	if !ok {
		return mods
	}
	ready, blocked := queuedNextHops(rep)
	if len(ready) == 0 && len(blocked) == 0 {
		return mods
	}
	selected := map[string]bool{}
	for _, m := range mods {
		selected[strings.TrimSpace(m)] = true
	}
	// pack-live and pack-inventory are interchangeable carriers
	// for pack H-hunters.
	packSelected := selected["pack-live"] || selected["pack-inventory"]
	priority := map[string]bool{}
	var notSelected []string
	for _, nh := range ready {
		mod := chainHunterModule(nh.Hunter)
		if mod == "" {
			continue
		}
		if selected[mod] || (mod == "pack-live" && packSelected) {
			priority[mod] = true
			if mod == "pack-live" {
				priority["pack-inventory"] = true
			}
		} else {
			notSelected = append(notSelected,
				fmt.Sprintf("%s/%s needs hunter %s (module %s not in this run; add --modules %s)",
					nh.ChainID, nh.StepID, nh.Hunter, mod, mod))
		}
	}
	fmt.Printf("chain feedback: %d ready next hop(s), %d blocked hop(s) queued from previous chains.json\n",
		len(ready), len(blocked))
	for _, nh := range ready {
		fmt.Printf("  chain ready: %s/%s hunter %s\n", nh.ChainID, nh.StepID, nh.Hunter)
	}
	for _, line := range notSelected {
		fmt.Printf("  chain queued-not-run: %s\n", line)
	}
	for _, nh := range blocked {
		fmt.Printf("  chain blocked: %s/%s hunter %s missing %s\n",
			nh.ChainID, nh.StepID, nh.Hunter, strings.Join(nh.Blocked, ", "))
	}
	if len(priority) == 0 {
		return mods
	}
	var first, rest []string
	for _, m := range mods {
		if priority[strings.TrimSpace(m)] {
			first = append(first, m)
		} else {
			rest = append(rest, m)
		}
	}
	if len(first) > 0 && len(rest) > 0 {
		fmt.Printf("chain feedback: module order reprioritised by queued hops: %s\n",
			strings.Join(append(append([]string{}, first...), rest...), ","))
	}
	return append(first, rest...)
}
