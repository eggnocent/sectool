package taint

import (
	"golang.org/x/tools/go/ssa"
)

// flow tracks the sinks that reach an SSA value. local is taint produced
// inside the function itself (request parameters, source calls, binders).
// params maps a parameter index to the sink mask that flows from that
// parameter into the value. Callers instantiate params with their actual
// argument taint, which makes cross-function and cross-package summaries
// possible without conflating different arguments.
type flow struct {
	local  Sink
	params map[int]Sink
}

func (f flow) empty() bool {
	return f.local == 0 && len(f.params) == 0
}

func unionFlow(dst *flow, src flow) bool {
	changed := false
	if src.local&^dst.local != 0 {
		dst.local |= src.local
		changed = true
	}
	if len(src.params) > 0 {
		if dst.params == nil {
			dst.params = make(map[int]Sink, len(src.params))
		}
		for i, m := range src.params {
			if m&^dst.params[i] != 0 {
				dst.params[i] |= m
				changed = true
			}
		}
	}
	return changed
}

// clearFlow removes the sinks neutralized by a sanitizer mask.
func clearFlow(f flow, sanitize Sink) flow {
	if sanitize == 0 {
		return f
	}
	keep := allSinks &^ sanitize
	if keep == 0 {
		return flow{}
	}
	out := flow{local: f.local & keep}
	if len(f.params) > 0 {
		m := make(map[int]Sink, len(f.params))
		for i, v := range f.params {
			if v &= keep; v != 0 {
				m[i] = v
			}
		}
		if len(m) > 0 {
			out.params = m
		}
	}
	return out
}

// addMaskedFlow adds src's taint restricted to the sink mask.
func addMaskedFlow(dst *flow, src flow, mask Sink) {
	if mask == 0 || src.empty() {
		return
	}
	if v := src.local & mask; v != 0 {
		dst.local |= v
	}
	if len(src.params) > 0 {
		if dst.params == nil {
			dst.params = make(map[int]Sink, len(src.params))
		}
		for i, s := range src.params {
			if v := s & mask; v != 0 {
				dst.params[i] |= v
			}
		}
	}
}

// ResultSummary describes taint leaving a function through one result.
type ResultSummary struct {
	Local  Sink   `json:"local,omitempty"`
	Params []Sink `json:"params,omitempty"`
}

// FuncSummary is the go/analysis object fact exported for exported functions
// and methods. Results[i].Params[j] is the sink mask that flows from
// parameter j to result i. Local taint is produced without any input.
type FuncSummary struct {
	Params  int             `json:"params"`
	Results []ResultSummary `json:"results,omitempty"`
}

// AFact marks FuncSummary as an analysis fact.
func (*FuncSummary) AFact() {}

func newFuncSummary(nParams, nResults int) *FuncSummary {
	sum := &FuncSummary{
		Params:  nParams,
		Results: make([]ResultSummary, nResults),
	}
	for i := range sum.Results {
		if nParams > 0 {
			sum.Results[i].Params = make([]Sink, nParams)
		}
	}
	return sum
}

func summaryEqual(a, b *FuncSummary) bool {
	if a.Params != b.Params || len(a.Results) != len(b.Results) {
		return false
	}
	for i := range a.Results {
		ra, rb := a.Results[i], b.Results[i]
		if ra.Local != rb.Local {
			return false
		}
		for j := 0; j < a.Params; j++ {
			if sinkAt(ra.Params, j) != sinkAt(rb.Params, j) {
				return false
			}
		}
	}
	return true
}

func sinkAt(m []Sink, i int) Sink {
	if i < 0 || i >= len(m) {
		return 0
	}
	return m[i]
}

// applySummary instantiates sum with concrete argument flows and emits each
// tainted result. Function-level sanitizers clear both arguments and results.
func applySummary(sum *FuncSummary, argFlows []flow, sanitize Sink, emit func(result int, f flow)) {
	if sum == nil || len(argFlows) != sum.Params {
		return
	}
	for ri, rs := range sum.Results {
		out := flow{local: rs.Local}
		for pi, pf := range argFlows {
			mask := sinkAt(rs.Params, pi)
			if mask == 0 {
				continue
			}
			clean := clearFlow(pf, sanitize)
			addMaskedFlow(&out, clean, mask)
		}
		out = clearFlow(out, sanitize)
		if !out.empty() {
			emit(ri, out)
		}
	}
}

func flowsOfReturn(fn *ssa.Function, m map[ssa.Value]flow) *FuncSummary {
	nResults := fn.Signature.Results().Len()
	sum := newFuncSummary(len(fn.Params), nResults)
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			ret, ok := instr.(*ssa.Return)
			if !ok {
				continue
			}
			for i, res := range ret.Results {
				if i >= nResults || !taintCarrier(fn.Signature.Results().At(i).Type()) {
					continue
				}
				f := m[res]
				sum.Results[i].Local |= f.local
				for pi, mask := range f.params {
					if pi < sum.Params {
						sum.Results[i].Params[pi] |= mask
					}
				}
			}
		}
	}
	for i := range sum.Results {
		r := &sum.Results[i]
		// Always allocate Params so callers can index it without bounds checks.
		if r.Params == nil && sum.Params > 0 {
			r.Params = make([]Sink, sum.Params)
		}
	}
	return sum
}
