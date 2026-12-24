package orchestrate

import (
	"context"
	"testing"
	"time"
)

func TestWave9UnionRunsAllSources(t *testing.T) {
	mk := func(names ...string) Runner {
		return func(ctx context.Context, st *State) (*StepOutput, error) {
			return &StepOutput{Count: len(names), Subdomains: names, Note: names[0]}, nil
		}
	}
	d := &DAG{Steps: []*Step{{ID: StepSubdomains, Name: "enum", Outputs: []string{KeySubdomains}, Required: true,
		Primary: mk("example.com", "a.example.com"),
		Union: []NamedRunner{
			{Name: "amass", Run: mk("example.com", "b.example.com")},
			{Name: "assetfinder", Run: mk("c.example.com")},
		},
		Fallbacks: []NamedRunner{{Name: "seed", Run: mk("example.com")}},
		Timeout:   time.Second}}}
	res := d.Run(context.Background(), NewState("example.com", "https://example.com"))
	if len(res.State.Subdomains) != 4 {
		t.Fatalf("union dedup distinct want 4 got %v", res.State.Subdomains)
	}
	if res.Steps[0].FallbackUsed {
		t.Fatal("fallback must not fire when union produced results")
	}
}
