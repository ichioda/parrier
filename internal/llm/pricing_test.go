package llm

import (
	"math"
	"testing"
)

func rate(v float64) *float64 { return &v }

func TestPriceCostBillsCachedOnce(t *testing.T) {
	p := Price{Input: rate(0.15), CachedInput: rate(0.03), Output: rate(0.50)}
	if !p.Complete() {
		t.Fatal("complete price")
	}
	cost, complete := p.Cost(1_000_000, 0, 0)
	if !complete || math.Abs(cost-0.15) > 1e-12 {
		t.Fatalf("uncached cost=%v complete=%v", cost, complete)
	}
	cost, _ = p.Cost(1_000_000, 1_000_000, 0)
	if math.Abs(cost-0.03) > 1e-12 {
		t.Fatalf("fully cached cost=%v", cost)
	}
	cost, _ = p.Cost(1_000_000, 500_000, 2_000)
	want := 0.5*0.15 + 0.5*0.03 + 0.002*0.50
	if math.Abs(cost-want) > 1e-12 {
		t.Fatalf("cost=%v want %v", cost, want)
	}
	// cached > input never makes uncached negative
	cost, _ = p.Cost(10, 100, 0)
	if cost < 0 {
		t.Fatalf("negative cost: %v", cost)
	}
}

func TestPartialPriceIsIncomplete(t *testing.T) {
	p := Price{Input: rate(1), CachedInput: rate(0.1)}
	cost, complete := p.Cost(1_000_000, 0, 1_000_000)
	if complete {
		t.Fatal("missing output rate marked complete")
	}
	if math.Abs(cost-1) > 1e-12 {
		t.Fatalf("known input cost=%v", cost)
	}
	if (Price{}).Complete() {
		t.Fatal("zero price complete")
	}
}

func TestPricingTablePrecedenceAndResolution(t *testing.T) {
	table, err := LoadPricing(PricingConfig{
		Input: rate(0.5), CachedInput: rate(0.05), Output: rate(1),
		JSON: `{
			"default":{"input_per_mtok":0.4,"output_per_mtok":0.9},
			"deepseek/deepseek-chat":{"input_per_mtok":0.27,"cached_input_per_mtok":0.07,"output_per_mtok":1.10}
		}`,
	})
	if err != nil {
		t.Fatal(err)
	}
	// Env global wins over JSON default; per-model wins over both.
	if *table.For("unknown/model").Input != 0.5 || *table.For("unknown/model").Output != 1 {
		t.Fatalf("global=%+v", table.For("unknown/model"))
	}
	got := table.For("deepseek/deepseek-chat", "deepseek-chat")
	if *got.Input != 0.27 || *got.CachedInput != 0.07 || *got.Output != 1.10 {
		t.Fatalf("per-model=%+v", got)
	}
	// A provider-prefixed ref can resolve a bare model-id entry.
	tableBare, err := LoadPricing(PricingConfig{JSON: `{"deepseek-chat":{"input_per_mtok":1,"cached_input_per_mtok":0.1,"output_per_mtok":2}}`})
	if err != nil {
		t.Fatal(err)
	}
	if got := tableBare.For("deepseek/deepseek-chat"); *got.Input != 1 || *got.Output != 2 {
		t.Fatalf("bare entry not resolved: %+v", got)
	}

	// A model ref with only some rates inherits the rest from the global.
	table2, err := LoadPricing(PricingConfig{
		Input: rate(1), CachedInput: rate(0.1), Output: rate(2),
		JSON: `{"m1":{"output_per_mtok":5}}`,
	})
	if err != nil {
		t.Fatal(err)
	}
	m1 := table2.For("m1")
	if *m1.Input != 1 || *m1.CachedInput != 0.1 || *m1.Output != 5 {
		t.Fatalf("partial override=%+v", m1)
	}
}

func TestPricingUnknownIsNotFree(t *testing.T) {
	table, err := LoadPricing(PricingConfig{})
	if err != nil {
		t.Fatal(err)
	}
	price := table.For("mock/test")
	if price.Complete() {
		t.Fatal("unknown pricing marked complete")
	}
	cost, complete := price.Cost(1_000_000, 0, 1_000_000)
	if cost != 0 || complete {
		t.Fatalf("cost=%v complete=%v", cost, complete)
	}
}

func TestPricingJSONFailsLoud(t *testing.T) {
	cases := []string{
		`{`,
		`{"m":{"input_per_mtok":-1}}`,
		`{"m":{"bogus_per_mtok":1}}`,
		`{"m":{}}`,
		`{"":{"input_per_mtok":1}}`,
	}
	for _, raw := range cases {
		if _, err := LoadPricing(PricingConfig{JSON: raw}); err == nil {
			t.Errorf("want error for %s", raw)
		}
	}
}
