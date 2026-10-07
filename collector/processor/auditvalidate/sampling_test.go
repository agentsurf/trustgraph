package auditvalidate

import (
	"fmt"
	"testing"

	"github.com/agentsurf/trustgraph/internal/contract"
)

// A sampled class is thinned by its published rule. A control class is
// never sampled, at any volume.
func TestSamplingFollowsTheClass(t *testing.T) {
	reg, err := LoadRegistry("")
	if err != nil {
		t.Fatal(err)
	}
	v := &validator{reg: reg}
	const n = 20000
	kept := map[string]int{}
	for _, class := range []string{"sample.metric", "sample.action", "agent.tool.call", "sample.view"} {
		for i := 0; i < n; i++ {
			ev := map[string]any{contract.FieldClass: class, contract.FieldClassVersion: float64(1), contract.FieldID: fmt.Sprintf("id-%s-%d", class, i)}
			if !v.sampledOut(ev) {
				kept[class]++
			}
			// The decision depends on the id alone: asked again, it is the same.
			if v.sampledOut(ev) != v.sampledOut(ev) {
				t.Fatal("the sampling decision is not stable")
			}
		}
	}
	if share := float64(kept["sample.metric"]) / n; share < 0.08 || share > 0.12 {
		t.Fatalf("sample.metric kept %.3f of its events; its rule says 0.1", share)
	}
	for _, class := range []string{"sample.action", "agent.tool.call"} {
		if c, _ := reg.Lookup(class, 1); c.RetentionClass != "control" {
			t.Fatalf("%s is not a control class", class)
		}
		if kept[class] != n {
			t.Fatalf("%d of %d control-class %s events were sampled out", n-kept[class], n, class)
		}
	}
	if kept["sample.view"] != n {
		t.Fatal("a class with no sampling rule was sampled")
	}
	// No class in the registry is both control and sampled.
	for _, c := range reg.All() {
		if c.RetentionClass == "control" && !c.Sampling.None {
			t.Fatalf("control class %s has a sampling rule", c.Name)
		}
	}
}
