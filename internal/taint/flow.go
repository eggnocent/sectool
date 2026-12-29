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
// Mutations[i] describes taint written through parameter i (when it is a
// pointer, slice, map, or interface) back into the caller's value.
type FuncSummary struct {
	Params    int             `json:"params"`
	Results   []ResultSummary `json:"results,omitempty"`
	Mutations []ResultSummary `json:"mutations,omitempty"`
}

// AFact marks FuncSummary as an analysis fact.
func (*FuncSummary) AFact() {}

func newFuncSummary(nParams, nResults int) *FuncSummary {
	sum := &FuncSummary{
		Params:    nParams,
		Results:   make([]ResultSummary, nResults),
		Mutations: make([]ResultSummary, nParams),
	}
	for i := range sum.Results {
		if nParams > 0 {
			sum.Results[i].Params = make([]Sink, nParams)
		}
	}
	for i := range sum.Mutations {
		if nParams > 0 {
			sum.Mutations[i].Params = make([]Sink, nParams)
		}
	}
	return sum
}

func summaryEqual(a, b *FuncSummary) bool {
	if a.Params != b.Params || len(a.Results) != len(b.Results) ||
		len(a.Mutations) != len(b.Mutations) {
		return false
	}
	for i := range a.Results {
		if !resultSummaryEqual(a.Results[i], b.Results[i], a.Params) {
			return false
		}
	}
	for i := range a.Mutations {
		if !resultSummaryEqual(a.Mutations[i], b.Mutations[i], a.Params) {
			return false
		}
	}
	return true
}

func resultSummaryEqual(a, b ResultSummary, nParams int) bool {
	if a.Local != b.Local {
		return false
	}
	for j := 0; j < nParams; j++ {
		if sinkAt(a.Params, j) != sinkAt(b.Params, j) {
			return false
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

// applyMutationSummary instantiates taint written through parameters with the
// concrete argument flows. emit receives the parameter index and the flow
// written into that parameter by the callee.
func applyMutationSummary(sum *FuncSummary, argFlows []flow, sanitize Sink, emit func(param int, f flow)) {
	if sum == nil || len(argFlows) != sum.Params || len(sum.Mutations) == 0 {
		return
	}
	for pi, ms := range sum.Mutations {
		if pi >= len(argFlows) {
			continue
		}
		out := flow{local: ms.Local}
		for ai, af := range argFlows {
			mask := sinkAt(ms.Params, ai)
			if mask == 0 {
				continue
			}
			clean := clearFlow(af, sanitize)
			addMaskedFlow(&out, clean, mask)
		}
		out = clearFlow(out, sanitize)
		if !out.empty() {
			emit(pi, out)
		}
	}
}

func flowsOfFunction(fn *ssa.Function, m map[ssa.Value]flow, mutations map[int]flow) *FuncSummary {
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
				addResultSummary(&sum.Results[i], m[res], sum.Params)
			}
		}
	}
	for pi, f := range mutations {
		if pi >= 0 && pi < len(sum.Mutations) {
			addResultSummary(&sum.Mutations[pi], f, sum.Params)
		}
	}
	for i := range sum.Results {
		r := &sum.Results[i]
		// Always allocate Params so callers can index it without bounds checks.
		if r.Params == nil && sum.Params > 0 {
			r.Params = make([]Sink, sum.Params)
		}
	}
	for i := range sum.Mutations {
		r := &sum.Mutations[i]
		if r.Params == nil && sum.Params > 0 {
			r.Params = make([]Sink, sum.Params)
		}
	}
	return sum
}

func addResultSummary(dst *ResultSummary, f flow, nParams int) {
	dst.Local |= f.local
	for pi, mask := range f.params {
		if pi >= 0 && pi < nParams {
			dst.Params[pi] |= mask
		}
	}
}
