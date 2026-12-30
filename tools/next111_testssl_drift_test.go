package tools

// NEXT111 testssl drift root-fix (28 Dec 2026): catalog/flow/
// pipelines binary "testssl.sh" hai (apt package bhi wahi,
// launcher bundled/testssl.sh), par strategy-profiles binary +
// base_argv[0] "testssl" reh gaya tha aur do purane argv test
// wahi stale argv0 expect karte the -- ek tool, do binary sach.
// Ye test chaaro embedded sach ko ek rakhta hai: jo tool
// catalog me hai, uska binary pipelines/strategy me bhi wahi,
// aur strategy base_argv[0] bhi wahi binary.
import "testing"

func TestNext111BinaryParityNoDrift(t *testing.T) {
	cat, err := parseCatalog(embeddedCatalog)
	if err != nil {
		t.Fatalf("catalog: %v", err)
	}
	binary := map[string]string{}
	for _, tool := range cat.Tools {
		binary[tool.Name] = tool.Binary
	}
	if got := binary["testssl"]; got != "testssl.sh" {
		t.Fatalf("catalog testssl binary=%q, want testssl.sh", got)
	}
	pipes, err := LoadPipelines()
	if err != nil {
		t.Fatalf("pipelines: %v", err)
	}
	for _, p := range pipes.Tools {
		if want, ok := binary[p.Name]; ok && p.Binary != want {
			t.Errorf("pipelines %s binary=%q, catalog %q (drift)", p.Name, p.Binary, want)
		}
	}
	for _, p := range pipes.NonWebExcluded {
		if want, ok := binary[p.Name]; ok && p.Binary != want {
			t.Errorf("pipelines excluded %s binary=%q, catalog %q (drift)", p.Name, p.Binary, want)
		}
	}
	strat, err := LoadStrategyProfiles()
	if err != nil {
		t.Fatalf("strategy: %v", err)
	}
	for _, p := range strat.Tools {
		if want, ok := binary[p.Name]; ok && p.Binary != want {
			t.Errorf("strategy %s binary=%q, catalog %q (drift)", p.Name, p.Binary, want)
		}
		if len(p.BaseArgv) > 0 && p.BaseArgv[0] != p.Binary {
			t.Errorf("strategy %s base_argv[0]=%q, binary %q (drift)", p.Name, p.BaseArgv[0], p.Binary)
		}
	}
}
