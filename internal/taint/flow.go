package taint

import (
	"encoding/binary"
	"fmt"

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
// and methods. results[i].Params[j] is the sink mask that flows from
// parameter j to result i. Local taint is produced without any input.
// mutations[i] describes taint written through parameter i (when it is a
// pointer, slice, map, or interface) back into the caller's value.
//
// The fields are unexported so gob sends only the constant-size GobEncoder
// type descriptor; otherwise every fresh encoder/decoder in go/analysis's
// fact sanity check would describe all nested struct and slice types.
type FuncSummary struct {
	nParams   int
	results   []ResultSummary
	mutations []ResultSummary
}

// AFact marks FuncSummary as an analysis fact.
func (*FuncSummary) AFact() {}

// GobEncode and GobDecode use a compact deterministic encoding instead of
// gob's reflection-based struct codec. go/analysis serializes every inherited
// fact during SanityCheck runs (used by analysistest), so avoiding repeated
// type compilation keeps tests and fact-based analysis fast.
func (s *FuncSummary) GobEncode() ([]byte, error) {
	buf := binary.AppendUvarint(nil, uint64(s.nParams))
	buf = appendResultSummaries(buf, s.results)
	buf = appendResultSummaries(buf, s.mutations)
	return buf, nil
}

func appendResultSummaries(buf []byte, summaries []ResultSummary) []byte {
	buf = binary.AppendUvarint(buf, uint64(len(summaries)))
	for _, sum := range summaries {
		buf = append(buf, byte(sum.Local))
		buf = binary.AppendUvarint(buf, uint64(len(sum.Params)))
		for _, p := range sum.Params {
			buf = append(buf, byte(p))
		}
	}
	return buf
}

func (s *FuncSummary) GobDecode(data []byte) error {
	params, rest, err := readUvarint(data)
	if err != nil {
		return err
	}
	results, rest, err := readResultSummaries(rest)
	if err != nil {
		return err
	}
	mutations, rest, err := readResultSummaries(rest)
	if err != nil {
		return err
	}
	if len(rest) != 0 {
		return fmt.Errorf("taint: trailing bytes in FuncSummary")
	}
	*s = FuncSummary{
		nParams:   int(params),
		results:   results,
		mutations: mutations,
	}
	return nil
}

func readResultSummaries(data []byte) ([]ResultSummary, []byte, error) {
	n, rest, err := readUvarint(data)
	if err != nil {
		return nil, nil, err
	}
	if n > uint64(len(rest)) {
		return nil, nil, fmt.Errorf("taint: invalid result summary count %d", n)
	}
	out := make([]ResultSummary, n)
	for i := range out {
		if len(rest) == 0 {
			return nil, nil, fmt.Errorf("taint: truncated ResultSummary")
		}
		out[i].Local = Sink(rest[0])
		rest = rest[1:]
		m, next, err := readUvarint(rest)
		if err != nil {
			return nil, nil, err
		}
		rest = next
		if m > uint64(len(rest)) {
			return nil, nil, fmt.Errorf("taint: invalid parameter summary count %d", m)
		}
		if m > 0 {
			out[i].Params = make([]Sink, m)
			for j := range out[i].Params {
				out[i].Params[j] = Sink(rest[j])
			}
			rest = rest[m:]
		}
	}
	return out, rest, nil
}

func readUvarint(data []byte) (uint64, []byte, error) {
	v, n := binary.Uvarint(data)
	if n <= 0 {
		return 0, nil, fmt.Errorf("taint: invalid uvarint in FuncSummary")
	}
	return v, data[n:], nil
}

func newFuncSummary(nParams, nResults int) *FuncSummary {
	sum := &FuncSummary{
		nParams:   nParams,
		results:   make([]ResultSummary, nResults),
		mutations: make([]ResultSummary, nParams),
	}
	for i := range sum.results {
		if nParams > 0 {
			sum.results[i].Params = make([]Sink, nParams)
		}
	}
	for i := range sum.mutations {
		if nParams > 0 {
			sum.mutations[i].Params = make([]Sink, nParams)
		}
	}
	return sum
}

// summaryHasFlow reports whether a summary carries any taint flow. Importing a
// missing fact yields the same empty summary as a zero-valued fact, so zero
// summaries are omitted to keep the exported fact set small and serialization
// fast.
func summaryHasFlow(sum *FuncSummary) bool {
	if sum == nil {
		return false
	}
	hasFlow := func(s ResultSummary) bool {
		if s.Local != 0 {
			return true
		}
		for _, p := range s.Params {
			if p != 0 {
				return true
			}
		}
		return false
	}
	for _, s := range sum.results {
		if hasFlow(s) {
			return true
		}
	}
	for _, s := range sum.mutations {
		if hasFlow(s) {
			return true
		}
	}
	return false
}

func summaryEqual(a, b *FuncSummary) bool {
	if a.nParams != b.nParams || len(a.results) != len(b.results) ||
		len(a.mutations) != len(b.mutations) {
		return false
	}
	for i := range a.results {
		if !resultSummaryEqual(a.results[i], b.results[i], a.nParams) {
			return false
		}
	}
	for i := range a.mutations {
		if !resultSummaryEqual(a.mutations[i], b.mutations[i], a.nParams) {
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
	if sum == nil || len(argFlows) != sum.nParams {
		return
	}
	for ri, rs := range sum.results {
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
	if sum == nil || len(argFlows) != sum.nParams || len(sum.mutations) == 0 {
		return
	}
	for pi, ms := range sum.mutations {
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
				addResultSummary(&sum.results[i], m[res], sum.nParams)
			}
		}
	}
	for pi, f := range mutations {
		if pi >= 0 && pi < len(sum.mutations) {
			addResultSummary(&sum.mutations[pi], f, sum.nParams)
		}
	}
	for i := range sum.results {
		r := &sum.results[i]
		// Always allocate Params so callers can index it without bounds checks.
		if r.Params == nil && sum.nParams > 0 {
			r.Params = make([]Sink, sum.nParams)
		}
	}
	for i := range sum.mutations {
		r := &sum.mutations[i]
		if r.Params == nil && sum.nParams > 0 {
			r.Params = make([]Sink, sum.nParams)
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
