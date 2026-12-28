package taint

import (
	"go/token"
	"go/types"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/passes/buildssa"
	"golang.org/x/tools/go/ssa"

	"github.com/eggnocent/sectool/internal/analysisutil"
)

type result struct {
	funcs   []*ssa.Function
	tainted map[*ssa.Function]sinkSet
	guards  map[*ssa.BasicBlock][]guard
}

func run(pass *analysis.Pass) (any, error) {
	s, ok := pass.ResultOf[buildssa.Analyzer].(*buildssa.SSA)
	if !ok {
		return &result{}, nil
	}
	var funcs []*ssa.Function
	inPkg := make(map[*ssa.Function]bool)
	byObj := make(map[*types.Func]*ssa.Function)
	byKey := make(map[string]*ssa.Function)
	for _, fn := range s.SrcFuncs {
		if len(fn.Blocks) == 0 {
			continue
		}
		funcs = append(funcs, fn)
		inPkg[fn] = true
		if obj, ok := fn.Object().(*types.Func); ok && obj != nil {
			byObj[obj] = fn
			if origin := obj.Origin(); origin != nil && origin != obj {
				byObj[origin] = fn
			}
			byKey[funcKey(obj)] = fn
		}
	}

	lookupFunc := func(obj *types.Func) *ssa.Function {
		if obj == nil {
			return nil
		}
		if fn := byObj[obj]; fn != nil {
			return fn
		}
		if origin := obj.Origin(); origin != nil {
			if fn := byObj[origin]; fn != nil {
				return fn
			}
		}
		return byKey[funcKey(obj)]
	}

	facts := make(map[*types.Func]*FuncSummary)
	imported := func(obj *types.Func) *FuncSummary {
		if obj == nil || obj.Pkg() == nil || pass.Pkg == nil || obj.Pkg().Path() == pass.Pkg.Path() {
			return nil
		}
		origin := obj.Origin()
		if origin == nil {
			origin = obj
		}
		if v, ok := facts[origin]; ok {
			return v
		}
		var sum FuncSummary
		if pass.ImportObjectFact(origin, &sum) {
			facts[origin] = &sum
			return &sum
		}
		facts[origin] = nil
		return nil
	}

	summaries := make(map[*ssa.Function]*FuncSummary, len(funcs))
	for _, fn := range funcs {
		summaries[fn] = newFuncSummary(len(fn.Params), fn.Signature.Results().Len())
	}

	flows := make(map[*ssa.Function]map[ssa.Value]flow, len(funcs))
	for {
		pkgChanged := false
		for _, fn := range funcs {
			m := seedFlows(fn)
			for {
				changed := false
				for _, b := range fn.Blocks {
					for _, instr := range b.Instrs {
						propagateFlow(instr, m, &changed, pass, inPkg, summaries, lookupFunc, imported)
					}
				}
				if !changed {
					break
				}
			}
			flows[fn] = m
			sum := flowsOfReturn(fn, m)
			if !summaryEqual(summaries[fn], sum) {
				summaries[fn] = sum
				pkgChanged = true
			}
		}
		if !pkgChanged {
			break
		}
	}

	exported := make(map[types.Object]bool)
	for _, fn := range funcs {
		obj, ok := fn.Object().(*types.Func)
		if !ok || obj == nil || obj.Pkg() != pass.Pkg || !obj.Exported() || fn.Synthetic != "" {
			continue
		}
		if exported[obj] {
			continue
		}
		exported[obj] = true
		if sum := summaries[fn]; sum != nil {
			pass.ExportObjectFact(obj, cloneSummary(sum))
		}
	}

	// Instantiate parameter-taint for reporting sinks inside helper functions.
	paramActual := make(map[*ssa.Function][]Sink, len(funcs))
	for _, fn := range funcs {
		paramActual[fn] = make([]Sink, len(fn.Params))
	}
	actualMask := func(fn *ssa.Function, v ssa.Value) Sink {
		f := flows[fn][v]
		mask := f.local
		for i, m := range f.params {
			if i < len(paramActual[fn]) {
				mask |= paramActual[fn][i] & m
			}
		}
		return mask
	}
	for {
		changed := false
		for _, fn := range funcs {
			for _, b := range fn.Blocks {
				for _, instr := range b.Instrs {
					c := callCommon(instr)
					if c == nil {
						continue
					}
					if callee := c.StaticCallee(); callee != nil && inPkg[callee] && len(callee.Params) == len(c.Args) {
						san := sanitizerMask(calleeObject(c))
						for i, arg := range c.Args {
							mask := actualMask(fn, arg) &^ san
							if mask&^paramActual[callee][i] != 0 {
								paramActual[callee][i] |= mask
								changed = true
							}
						}
						continue
					}
					if c.IsInvoke() {
						recv := receiver(c)
						args := make([]ssa.Value, 0, len(c.Args)+1)
						args = append(args, recv)
						args = append(args, c.Args...)
						for _, obj := range resolveInvoke(c) {
							callee := lookupFunc(obj)
							if callee == nil || !inPkg[callee] || len(callee.Params) != len(args) {
								continue
							}
							san := sanitizerMask(obj)
							for i, arg := range args {
								mask := actualMask(fn, arg) &^ san
								if mask&^paramActual[callee][i] != 0 {
									paramActual[callee][i] |= mask
									changed = true
								}
							}
						}
					}
				}
			}
		}
		if !changed {
			break
		}
	}

	tainted := make(map[*ssa.Function]sinkSet, len(funcs))
	guards := make(map[*ssa.BasicBlock][]guard)
	for _, fn := range funcs {
		t := make(sinkSet, len(flows[fn]))
		for v, f := range flows[fn] {
			mask := f.local
			for i, m := range f.params {
				if i < len(paramActual[fn]) {
					mask |= paramActual[fn][i] & m
				}
			}
			if mask != 0 {
				t[v] = mask
			}
		}
		tainted[fn] = t
		for b, gs := range computeBlockGuards(fn) {
			guards[b] = gs
		}
	}
	return &result{funcs: funcs, tainted: tainted, guards: guards}, nil
}

func seedFlows(fn *ssa.Function) map[ssa.Value]flow {
	m := make(map[ssa.Value]flow)
	for i, param := range fn.Params {
		if analysisutil.IsNamed(param.Type(), "net/http", "Request") {
			m[param] = flow{local: allSinks}
		} else if taintCarrier(param.Type()) {
			m[param] = flow{params: map[int]Sink{i: allSinks}}
		}
	}
	return m
}

func cloneSummary(sum *FuncSummary) *FuncSummary {
	out := newFuncSummary(sum.Params, len(sum.Results))
	for i, r := range sum.Results {
		out.Results[i].Local = r.Local
		if len(r.Params) > 0 {
			out.Results[i].Params = append([]Sink(nil), r.Params...)
		}
	}
	return out
}

// Check invokes check for every statically resolved call in the package using
// the taint result computed by Analyzer.
func Check(pass *analysis.Pass, sink Sink, check Callback) {
	res, ok := pass.ResultOf[Analyzer].(*result)
	if !ok {
		return
	}
	res.check(sink, check)
}

func (r *result) check(sink Sink, check Callback) {
	for _, fn := range r.funcs {
		t := r.tainted[fn]
		for _, b := range fn.Blocks {
			guards := r.guards[b]
			for _, instr := range b.Instrs {
				common := callCommon(instr)
				if common == nil {
					continue
				}
				fnObj := calleeObject(common)
				if fnObj == nil {
					continue
				}
				tainted := func(v ssa.Value) bool {
					if v == nil || t[v]&sink == 0 {
						return false
					}
					return !r.valueSafe(t, sink, v, guards, nil)
				}
				check(common, fnObj, tainted, instr.Pos())
			}
		}
	}
}

func addValueFlow(m map[ssa.Value]flow, v ssa.Value, f flow, changed *bool) {
	if v == nil || f.empty() {
		return
	}
	cur := m[v]
	if unionFlow(&cur, f) {
		m[v] = cur
		*changed = true
	}
}

func addMaskedValueFlow(m map[ssa.Value]flow, v ssa.Value, src flow, mask Sink, changed *bool) {
	var f flow
	addMaskedFlow(&f, src, mask)
	addValueFlow(m, v, f, changed)
}

func propagateFlow(instr ssa.Instruction, m map[ssa.Value]flow, changed *bool, pass *analysis.Pass,
	inPkg map[*ssa.Function]bool, summaries map[*ssa.Function]*FuncSummary,
	lookupFunc func(*types.Func) *ssa.Function, imported func(*types.Func) *FuncSummary) {
	add := func(v ssa.Value, f flow) { addValueFlow(m, v, f, changed) }
	copyTo := func(dst, src ssa.Value) {
		if f := m[src]; !f.empty() {
			add(dst, f)
		}
	}
	both := func(a, b ssa.Value) {
		fa, fb := m[a], m[b]
		unionFlow(&fa, fb)
		unionFlow(&fb, fa)
		if !fa.empty() {
			add(a, fa)
		}
		if !fb.empty() {
			add(b, fb)
		}
	}
	switch in := instr.(type) {
	case *ssa.BinOp:
		if !taintCarrier(in.Type()) {
			return
		}
		f := m[in.X]
		unionFlow(&f, m[in.Y])
		add(in, f)
	case *ssa.UnOp:
		if in.Op == token.ARROW || !taintCarrier(in.Type()) {
			return
		}
		copyTo(in, in.X)
	case *ssa.Store:
		copyTo(in.Addr, in.Val)
	case *ssa.FieldAddr:
		f := m[in.X]
		if isSourceField(in.X.Type(), fieldName(in.X.Type(), in.Field)) {
			f.local |= allSinks
		}
		add(in, f)
		if !f.empty() {
			add(in.X, f)
		}
	case *ssa.Field:
		f := m[in.X]
		if isSourceField(in.X.Type(), fieldName(in.X.Type(), in.Field)) {
			f.local |= allSinks
		}
		add(in, f)
	case *ssa.IndexAddr:
		both(in, in.X)
	case *ssa.Index:
		if taintCarrier(in.Type()) {
			copyTo(in, in.X)
		}
	case *ssa.Slice:
		both(in, in.X)
	case *ssa.ChangeType:
		if taintCarrier(in.Type()) {
			copyTo(in, in.X)
		}
	case *ssa.Convert:
		if taintCarrier(in.Type()) {
			copyTo(in, in.X)
		}
	case *ssa.ChangeInterface:
		copyTo(in, in.X)
	case *ssa.MakeInterface:
		copyTo(in, in.X)
	case *ssa.TypeAssert:
		if taintCarrier(in.Type()) {
			copyTo(in, in.X)
		}
	case *ssa.Extract:
		if taintCarrier(in.Type()) {
			copyTo(in, in.Tuple)
		}
	case *ssa.Phi:
		var f flow
		for _, edge := range in.Edges {
			unionFlow(&f, m[edge])
		}
		add(in, f)
	case *ssa.Lookup:
		if taintCarrier(in.Type()) {
			copyTo(in, in.X)
		}
	case *ssa.Range:
		copyTo(in, in.X)
	case *ssa.Next:
		copyTo(in, in.Iter)
	case *ssa.Call:
		propagateCallFlow(in, &in.Call, m, add)
		propagateBindFlow(in, m, add)
		applyCallSummaries(in, m, add, pass, inPkg, summaries, lookupFunc, imported)
	}
}

func propagateCallFlow(call ssa.Value, c *ssa.CallCommon, m map[ssa.Value]flow, add func(ssa.Value, flow)) {
	fn := calleeObject(c)
	sanitized := sanitizerMask(fn)

	if isSourceCall(fn) {
		add(call, flow{local: allSinks &^ sanitized})
	}

	recv := receiver(c)
	args := ExplicitArgs(c)
	if recv != nil && resultCarriesTaint(fn) {
		add(call, clearFlow(m[recv], sanitized))
	}
	if recv != nil && isBuilder(recv.Type()) {
		var f flow
		for _, a := range args {
			unionFlow(&f, m[a])
		}
		add(recv, clearFlow(f, sanitized))
	}
	if fn != nil && fn.Pkg() != nil && propagators[fn.Pkg().Path()+"."+fn.Name()] {
		var f flow
		for _, a := range args {
			unionFlow(&f, m[a])
		}
		add(call, clearFlow(f, sanitized))
	}
}

func applyCallSummaries(call *ssa.Call, m map[ssa.Value]flow, add func(ssa.Value, flow),
	pass *analysis.Pass, inPkg map[*ssa.Function]bool, summaries map[*ssa.Function]*FuncSummary,
	lookupFunc func(*types.Func) *ssa.Function, imported func(*types.Func) *FuncSummary) {
	c := &call.Call
	type candidate struct {
		sum      *FuncSummary
		args     []flow
		sanitize Sink
	}
	var candidates []candidate
	if callee := c.StaticCallee(); callee != nil {
		obj := calleeObject(c)
		var sum *FuncSummary
		if inPkg[callee] {
			sum = summaries[callee]
		} else {
			sum = imported(obj)
		}
		if sum != nil {
			args := make([]flow, len(c.Args))
			for i, a := range c.Args {
				args[i] = m[a]
			}
			candidates = append(candidates, candidate{sum: sum, args: args, sanitize: sanitizerMask(obj)})
		}
	} else if c.IsInvoke() {
		recv := receiver(c)
		args := make([]flow, 0, len(c.Args)+1)
		args = append(args, m[recv])
		for _, a := range c.Args {
			args = append(args, m[a])
		}
		for _, obj := range resolveInvoke(c) {
			var sum *FuncSummary
			if fn := lookupFunc(obj); fn != nil && inPkg[fn] {
				sum = summaries[fn]
			} else {
				sum = imported(obj)
			}
			if sum != nil {
				candidates = append(candidates, candidate{sum: sum, args: args, sanitize: sanitizerMask(obj)})
			}
		}
	}
	for _, cand := range candidates {
		emit := func(ri int, out flow) {
			if ri >= len(cand.sum.Results) {
				return
			}
			n := len(cand.sum.Results)
			if n == 1 {
				add(call, out)
			} else {
				markCallResultFlow(call, ri, out, add)
			}
		}
		applySummary(cand.sum, cand.args, cand.sanitize, emit)
	}
}

func markCallResultFlow(call *ssa.Call, index int, f flow, add func(ssa.Value, flow)) {
	if f.empty() {
		return
	}
	refs := call.Referrers()
	if refs == nil {
		return
	}
	for _, ref := range *refs {
		extract, ok := ref.(*ssa.Extract)
		if ok && extract.Index == index {
			add(extract, f)
		}
	}
}

func propagateBindFlow(call *ssa.Call, m map[ssa.Value]flow, add func(ssa.Value, flow)) {
	c := &call.Call
	fn := calleeObject(c)
	if fn == nil || fn.Pkg() == nil {
		return
	}
	args := ExplicitArgs(c)

	if methods, ok := frameworkBinders[receiverNamed(fn)]; ok {
		if dst, ok := methods[fn.Name()]; ok && dst < len(args) {
			taintIndirectFlow(args[dst], flow{local: allSinks}, add)
		}
		return
	}

	if analysisutil.IsPackageFunc(fn) {
		if argsIdx, ok := unmarshalFuncs[fn.Pkg().Path()+"."+fn.Name()]; ok {
			src, dst := argsIdx[0], argsIdx[1]
			if src < len(args) && dst < len(args) {
				if f := m[args[src]]; !f.empty() {
					taintIndirectFlow(args[dst], f, add)
				}
			}
			return
		}
	}

	if dst, ok := decoderDecode[receiverNamed(fn)+"."+fn.Name()]; ok {
		if recv := receiver(c); recv != nil && dst < len(args) {
			if f := m[recv]; !f.empty() {
				taintIndirectFlow(args[dst], f, add)
			}
		}
	}
}

func taintIndirectFlow(v ssa.Value, f flow, add func(ssa.Value, flow)) {
	for v != nil {
		switch x := v.(type) {
		case *ssa.MakeInterface:
			v = x.X
		case *ssa.ChangeInterface:
			v = x.X
		case *ssa.ChangeType:
			v = x.X
		case *ssa.Convert:
			v = x.X
		case *ssa.TypeAssert:
			v = x.X
		default:
			add(v, f)
			return
		}
	}
}

func funcKey(fn *types.Func) string {
	if fn == nil || fn.Pkg() == nil {
		return ""
	}
	sig, _ := fn.Type().(*types.Signature)
	recv := ""
	if sig != nil && sig.Recv() != nil {
		recv = types.TypeString(sig.Recv().Type(), func(p *types.Package) string { return p.Path() })
	}
	return fn.Pkg().Path() + "." + recv + "." + fn.Name()
}

func resolveInvoke(c *ssa.CallCommon) []*types.Func {
	if !c.IsInvoke() || c.Method == nil {
		return nil
	}
	typesFound := concreteTypes(c.Value, 0, make(map[ssa.Value]bool))
	seen := make(map[*types.Func]bool)
	var out []*types.Func
	for _, t := range typesFound {
		obj, _, _ := types.LookupFieldOrMethod(t, true, c.Method.Pkg(), c.Method.Name())
		fn, ok := obj.(*types.Func)
		if !ok || fn == nil {
			continue
		}
		origin := fn.Origin()
		if origin == nil {
			origin = fn
		}
		if seen[origin] {
			continue
		}
		seen[origin] = true
		out = append(out, origin)
	}
	return out
}

func concreteTypes(v ssa.Value, depth int, seen map[ssa.Value]bool) []types.Type {
	if v == nil || depth > 16 || seen[v] {
		return nil
	}
	seen[v] = true
	defer delete(seen, v)

	addUnique := func(dst []types.Type, t types.Type) []types.Type {
		for _, existing := range dst {
			if types.Identical(existing, t) {
				return dst
			}
		}
		return append(dst, t)
	}
	switch x := v.(type) {
	case *ssa.MakeInterface:
		return []types.Type{x.X.Type()}
	case *ssa.ChangeInterface:
		return concreteTypes(x.X, depth+1, seen)
	case *ssa.ChangeType:
		return concreteTypes(x.X, depth+1, seen)
	case *ssa.TypeAssert:
		if _, ok := x.Type().Underlying().(*types.Interface); !ok {
			return []types.Type{x.Type()}
		}
	case *ssa.Phi:
		var out []types.Type
		for _, edge := range x.Edges {
			for _, t := range concreteTypes(edge, depth+1, seen) {
				out = addUnique(out, t)
				if len(out) > 8 {
					return nil
				}
			}
		}
		return out
	}
	return nil
}
