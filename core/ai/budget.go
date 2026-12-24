package ai

import (
	"fmt"
	"time"
)

// Budget is the Budget Governor (L21): per-run caps on AI work.
// Exceeding a cap stops the DAG cleanly with "budget exhausted".
type Budget struct {
	MaxCalls  int
	MaxTokens int
	Deadline  time.Time
	Calls     int
	Tokens    int
}

// NewBudget builds a budget: 50 calls, 200k tokens, 60s wall time.
func NewBudget() *Budget {
	return &Budget{
		MaxCalls:  50,
		MaxTokens: 200000,
		Deadline:  time.Now().Add(60 * time.Second),
	}
}

// CountTokens is a local heuristic (chars/4). No API call is made.
func CountTokens(text string) int {
	return len(text)/4 + 1
}

// Use records one agent step. It returns an error when a cap is hit.
func (b *Budget) Use(text string) error {
	if time.Now().After(b.Deadline) {
		return fmt.Errorf("budget exhausted: 60s wall-time cap reached")
	}
	if b.Calls >= b.MaxCalls {
		return fmt.Errorf("budget exhausted: %d calls cap reached", b.MaxCalls)
	}
	tokens := CountTokens(text)
	if b.Tokens+tokens > b.MaxTokens {
		return fmt.Errorf("budget exhausted: %d tokens cap reached", b.MaxTokens)
	}
	b.Calls++
	b.Tokens += tokens
	return nil
}
