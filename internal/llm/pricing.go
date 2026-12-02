package llm

import (
	"encoding/json"
	"fmt"
	"math"
	"strings"
)

// Price is USD per 1M tokens for the three billable components. A nil rate is
// UNKNOWN, not free: a turn priced with a nil component is a partial cost and
// must be reported with cost_complete=false.
type Price struct {
	Input       *float64
	CachedInput *float64
	Output      *float64
}

// Complete reports whether every billable component has an explicit rate.
func (p Price) Complete() bool {
	return p.Input != nil && p.CachedInput != nil && p.Output != nil
}

// Cost returns (known USD, complete). Cached input bills at CachedInput only;
// it is not charged again at Input. Uncached = input - cached (never negative).
func (p Price) Cost(input, cached, output int64) (float64, bool) {
	if cached < 0 {
		cached = 0
	}
	uncached := input - cached
	if uncached < 0 {
		uncached = 0
	}
	cost := 0.0
	if p.Input != nil {
		cost += float64(uncached) * *p.Input / 1e6
	}
	if p.CachedInput != nil {
		cost += float64(cached) * *p.CachedInput / 1e6
	}
	if p.Output != nil {
		cost += float64(output) * *p.Output / 1e6
	}
	return cost, p.Complete()
}

// PricingTable resolves a model ref to a price: per-model JSON entries first,
// then global fallback rates.
type PricingTable struct {
	Global Price
	Models map[string]Price
}

// For returns the price for the first matching ref (exact match), else the
// global fallback. Refs may include the configured ref and the provider-
// stripped model id.
func (t PricingTable) For(refs ...string) Price {
	for _, ref := range refs {
		ref = strings.TrimSpace(ref)
		if p, ok := t.Models[ref]; ok {
			return p
		}
		// A ref like provider/model may be priced under the bare model id.
		if i := strings.IndexByte(ref, '/'); i >= 0 {
			if p, ok := t.Models[ref[i+1:]]; ok {
				return p
			}
		}
	}
	return t.Global
}

// PricingConfig is the config-layer pricing input.
type PricingConfig struct {
	JSON        string
	Input       *float64
	CachedInput *float64
	Output      *float64
}

// LoadPricing builds the table. Precedence for each rate:
// per-model JSON > global env/config rate > JSON "default"/"*".
//
// Malformed JSON, unknown keys, negative or non-finite rates fail loud: a
// typo must never silently make a priced model look free.
func LoadPricing(cfg PricingConfig) (PricingTable, error) {
	table := PricingTable{Models: map[string]Price{}}
	table.Global = Price{Input: cfg.Input, CachedInput: cfg.CachedInput, Output: cfg.Output}

	if strings.TrimSpace(cfg.JSON) == "" {
		return table, nil
	}
	var raw map[string]map[string]float64
	if err := json.Unmarshal([]byte(cfg.JSON), &raw); err != nil {
		return PricingTable{}, fmt.Errorf("PARRIER_PRICING must be a JSON object of model refs: %w", err)
	}
	var jsonDefault Price
	for ref, rates := range raw {
		price, err := parseRates(ref, rates)
		if err != nil {
			return PricingTable{}, err
		}
		if ref == "default" || ref == "*" {
			jsonDefault = mergePrice(price, jsonDefault)
			continue
		}
		if strings.TrimSpace(ref) == "" {
			return PricingTable{}, fmt.Errorf("PARRIER_PRICING contains an empty model ref")
		}
		table.Models[strings.TrimSpace(ref)] = price
	}

	// A JSON default fills only rates the global config did not already set;
	// env/config still wins for the same field.
	table.Global = mergePrice(jsonDefault, table.Global)
	for ref, price := range table.Models {
		table.Models[ref] = mergePrice(table.Global, price)
	}
	return table, nil
}

// mergePrice overlays set fields from overlay onto base.
func mergePrice(base, overlay Price) Price {
	out := base
	if overlay.Input != nil {
		out.Input = overlay.Input
	}
	if overlay.CachedInput != nil {
		out.CachedInput = overlay.CachedInput
	}
	if overlay.Output != nil {
		out.Output = overlay.Output
	}
	return out
}

func parseRates(ref string, rates map[string]float64) (Price, error) {
	var p Price
	for key, value := range rates {
		if math.IsNaN(value) || math.IsInf(value, 0) || value < 0 {
			return Price{}, fmt.Errorf("PARRIER_PRICING[%q].%s must be a non-negative number", ref, key)
		}
		v := value
		switch key {
		case "input_per_mtok", "input":
			p.Input = &v
		case "cached_input_per_mtok", "cached_input":
			p.CachedInput = &v
		case "output_per_mtok", "output":
			p.Output = &v
		default:
			return Price{}, fmt.Errorf("PARRIER_PRICING[%q] has unknown rate %q (want input_per_mtok, cached_input_per_mtok, output_per_mtok)", ref, key)
		}
	}
	if p.Input == nil && p.CachedInput == nil && p.Output == nil {
		return Price{}, fmt.Errorf("PARRIER_PRICING[%q] has no rates", ref)
	}
	return p, nil
}
