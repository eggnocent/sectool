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

type closureSite struct {
	parent   *ssa.Function
	target   *ssa.Function
	bindings []ssa.Value
}

type paramKey struct {
	fn    *ssa.Function
	index int
}

type candidate struct {
	sum      *FuncSummary
	args     []flow
	values   []ssa.Value
	sanitize Sink
}

type valueCacheKey struct {
	fn    *ssa.Function
	v     ssa.Value
	subst uintptr
}

type cellCacheKey struct {
	fn    *ssa.Function
	root  ssa.Value
	path  string
	subst uintptr
}

type fieldCacheKey struct {
	fn    *ssa.Function
	v     ssa.Value
	path  string
	subst uintptr
}

// callSite records a call's argument list for one caller function.
type callSite struct {
	caller *ssa.Function
	c      *ssa.CallCommon
	values []ssa.Value
}

type engine struct {
	pass          *analysis.Pass
	funcs         []*ssa.Function
	inPkg         map[*ssa.Function]bool
	byObj         map[*types.Func]*ssa.Function
	byKey         map[string]*ssa.Function
	summaries     map[*ssa.Function]*FuncSummary
	importedFacts map[*types.Func]*FuncSummary
	flows         map[*ssa.Function]map[ssa.Value]flow
	mutations     map[*ssa.Function]map[int]flow
	closureSites  map[*ssa.Function][]closureSite
	paramOf       map[*ssa.Parameter]paramKey
	paramTargets  map[paramKey]map[*ssa.Function]bool
	invokeCache   map[invokeKey][]*types.Func

	staticSites    map[*ssa.Function][]callSite
	invokeSites    map[string][]callSite
	valueSites     []callSite
	concreteCache  map[valueCacheKey][]types.Type
	concreteActive map[valueCacheKey]bool
	cellCache      map[cellCacheKey][]types.Type
	cellActive     map[cellCacheKey]bool
	fieldCache     map[fieldCacheKey][]types.Type
	fieldActive    map[fieldCacheKey]bool
	returns        map[*ssa.Function][]*ssa.Return
}

func run(pass *analysis.Pass) (any, error) {
	s, ok := pass.ResultOf[buildssa.Analyzer].(*buildssa.SSA)
	if !ok {
		return &result{}, nil
	}
	e := &engine{
		pass:           pass,
		inPkg:          make(map[*ssa.Function]bool),
		byObj:          make(map[*types.Func]*ssa.Function),
		byKey:          make(map[string]*ssa.Function),
		summaries:      make(map[*ssa.Function]*FuncSummary),
		importedFacts:  make(map[*types.Func]*FuncSummary),
		flows:          make(map[*ssa.Function]map[ssa.Value]flow),
		mutations:      make(map[*ssa.Function]map[int]flow),
		closureSites:   make(map[*ssa.Function][]closureSite),
		paramOf:        make(map[*ssa.Parameter]paramKey),
		paramTargets:   make(map[paramKey]map[*ssa.Function]bool),
		invokeCache:    make(map[invokeKey][]*types.Func),
		staticSites:    make(map[*ssa.Function][]callSite),
		invokeSites:    make(map[string][]callSite),
		concreteCache:  make(map[valueCacheKey][]types.Type),
		concreteActive: make(map[valueCacheKey]bool),
		cellCache:      make(map[cellCacheKey][]types.Type),
		cellActive:     make(map[cellCacheKey]bool),
		fieldCache:     make(map[fieldCacheKey][]types.Type),
		fieldActive:    make(map[fieldCacheKey]bool),
		returns:        make(map[*ssa.Function][]*ssa.Return),
	}
	for _, fn := range s.SrcFuncs {
		if len(fn.Blocks) == 0 {
			continue
		}
		e.funcs = append(e.funcs, fn)
		e.inPkg[fn] = true
		if obj, ok := fn.Object().(*types.Func); ok && obj != nil {
			e.byObj[obj] = fn
			if origin := obj.Origin(); origin != nil && origin != obj {
				e.byObj[origin] = fn
			}
			e.byKey[funcKey(obj)] = fn
		}
		for i, param := range fn.Params {
			e.paramOf[param] = paramKey{fn: fn, index: i}
		}
		e.summaries[fn] = newFuncSummary(len(fn.Params), fn.Signature.Results().Len())
		e.flows[fn] = seedFlows(fn)
		e.mutations[fn] = make(map[int]flow)
	}
	for _, fn := range e.funcs {
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				mc, ok := instr.(*ssa.MakeClosure)
				if !ok {
					continue
				}
				target, ok := mc.Fn.(*ssa.Function)
				if !ok || target == nil || !e.inPkg[target] {
					continue
				}
				e.closureSites[target] = append(e.closureSites[target], closureSite{
					parent:   fn,
					target:   target,
					bindings: mc.Bindings,
				})
			}
		}
	}

	e.indexCallSites()
	e.computeParamTargets()
	if len(e.paramTargets) > 0 {
		// Resolution caches populated while paramTargets was still growing may
		// be incomplete; recompute them once the target sets are final.
		e.clearResolutionCaches()
	}

	// Global fixed point over all functions in the package. Flows are
	// monotonic, so keeping the maps between passes avoids losing captured
	// closure state and interprocedural mutations.
	for {
		pkgChanged := false
		for _, fn := range e.funcs {
			m := e.flows[fn]
			mut := e.mutations[fn]
			e.seedCapturedFlows(fn, m, &pkgChanged)
			for {
				changed := false
				add := func(v ssa.Value, f flow) {
					if v == nil || f.empty() {
						return
					}
					grew := false
					addValueFlow(m, v, f, &grew)
					if grew {
						changed = true
					}
					if idx := paramRootIndex(fn, v); idx >= 0 {
						cur := mut[idx]
						if unionFlow(&cur, f) {
							mut[idx] = cur
							changed = true
						}
					}
				}
				for _, b := range fn.Blocks {
					for _, instr := range b.Instrs {
						e.propagateFlow(instr, fn, m, add)
					}
				}
				if !changed {
					break
				}
				pkgChanged = true
			}
			e.propagateCapturedWrites(fn, m, &pkgChanged)
			sum := flowsOfFunction(fn, m, mut)
			if !summaryEqual(e.summaries[fn], sum) {
				e.summaries[fn] = sum
				pkgChanged = true
			}
		}
		if !pkgChanged {
			break
		}
	}

	e.exportFacts()

	// Instantiate parameter-taint for reporting sinks inside helper functions.
	paramActual := make(map[*ssa.Function][]Sink, len(e.funcs))
	for _, fn := range e.funcs {
		paramActual[fn] = make([]Sink, len(fn.Params))
	}
	actualMask := func(fn *ssa.Function, v ssa.Value) Sink {
		f := e.flows[fn][v]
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
		for _, fn := range e.funcs {
			for _, b := range fn.Blocks {
				for _, instr := range b.Instrs {
					c := callCommon(instr)
					if c == nil {
						continue
					}
					if c.IsInvoke() {
						recv := receiver(c)
						values := make([]ssa.Value, 0, len(c.Args)+1)
						values = append(values, recv)
						values = append(values, c.Args...)
						for _, obj := range e.resolveInvoke(fn, c) {
							callee := e.lookupFunc(obj)
							if callee == nil || !e.inPkg[callee] || len(callee.Params) != len(values) {
								continue
							}
							san := sanitizerMask(obj)
							for i, arg := range values {
								mask := actualMask(fn, arg) &^ san
								if mask&^paramActual[callee][i] != 0 {
									paramActual[callee][i] |= mask
									changed = true
								}
							}
						}
						continue
					}
					var targets []*ssa.Function
					var values []ssa.Value
					if callee := c.StaticCallee(); callee != nil {
						target := e.calleeTarget(callee)
						if target == nil || !e.inPkg[target] {
							continue
						}
						targets = []*ssa.Function{target}
						values = c.Args
					} else if c.Value != nil {
						targets = e.resolveTargets(fn, c.Value, nil, 0)
						values = c.Args
					} else {
						continue
					}
					for _, callee := range targets {
						if !e.inPkg[callee] || len(callee.Params) != len(values) {
							continue
						}
						san := Sink(0)
						if obj, ok := callee.Object().(*types.Func); ok {
							san = sanitizerMask(obj)
						}
						for i, arg := range values {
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
		if !changed {
			break
		}
	}

	// Resolve captured-variable taint against parent parameter instantiations.
	// Symbolic flows across closure boundaries are kept separate during the
	// main fixed point; this pass injects concrete masks for reporting.
	for {
		changedAll := false
		for _, fn := range e.funcs {
			for _, site := range e.closureSites[fn] {
				n := len(site.bindings)
				if len(fn.FreeVars) < n {
					n = len(fn.FreeVars)
				}
				for i := 0; i < n; i++ {
					mask := actualMask(site.parent, site.bindings[i])
					if mask != 0 {
						addValueFlow(e.flows[fn], fn.FreeVars[i], flow{local: mask}, &changedAll)
					}
				}
			}
		}
		for _, fn := range e.funcs {
			m := e.flows[fn]
			for {
				changed := false
				add := func(v ssa.Value, f flow) {
					if v == nil || f.empty() {
						return
					}
					addValueFlow(m, v, f, &changed)
				}
				for _, b := range fn.Blocks {
					for _, instr := range b.Instrs {
						e.propagateFlow(instr, fn, m, add)
					}
				}
				if changed {
					changedAll = true
					continue
				}
				break
			}
			for _, site := range e.closureSites[fn] {
				n := len(site.bindings)
				if len(fn.FreeVars) < n {
					n = len(fn.FreeVars)
				}
				for i := 0; i < n; i++ {
					mask := actualMask(fn, fn.FreeVars[i])
					if mask != 0 {
						addValueFlow(e.flows[site.parent], site.bindings[i], flow{local: mask}, &changedAll)
					}
				}
			}
		}
		if !changedAll {
			break
		}
	}

	tainted := make(map[*ssa.Function]sinkSet, len(e.funcs))
	guards := make(map[*ssa.BasicBlock][]guard)
	for _, fn := range e.funcs {
		t := make(sinkSet, len(e.flows[fn]))
		for v, f := range e.flows[fn] {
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
	return &result{funcs: e.funcs, tainted: tainted, guards: guards}, nil
}

func (e *engine) exportFacts() {
	exported := make(map[types.Object]bool)
	for _, fn := range e.funcs {
		obj, ok := fn.Object().(*types.Func)
		if !ok || obj == nil || obj.Pkg() != e.pass.Pkg || !obj.Exported() || fn.Synthetic != "" {
			continue
		}
		if exported[obj] {
			continue
		}
		exported[obj] = true
		if sum := e.summaries[fn]; summaryHasFlow(sum) {
			e.pass.ExportObjectFact(obj, cloneSummary(sum))
		}
	}
}

func (e *engine) lookupFunc(obj *types.Func) *ssa.Function {
	if obj == nil {
		return nil
	}
	if fn := e.byObj[obj]; fn != nil {
		return fn
	}
	if origin := obj.Origin(); origin != nil {
		if fn := e.byObj[origin]; fn != nil {
			return fn
		}
	}
	return e.byKey[funcKey(obj)]
}

func (e *engine) imported(obj *types.Func) *FuncSummary {
	if obj == nil || obj.Pkg() == nil || e.pass.Pkg == nil || obj.Pkg().Path() == e.pass.Pkg.Path() {
		return nil
	}
	origin := obj.Origin()
	if origin == nil {
		origin = obj
	}
	if v, ok := e.importedFacts[origin]; ok {
		return v
	}
	var sum FuncSummary
	if e.pass.ImportObjectFact(origin, &sum) {
		e.importedFacts[origin] = &sum
		return &sum
	}
	e.importedFacts[origin] = nil
	return nil
}

// calleeTarget maps a static callee, including generic instantiations, to the
// analyzed function in this package.
func (e *engine) calleeTarget(callee *ssa.Function) *ssa.Function {
	if callee == nil {
		return nil
	}
	if e.inPkg[callee] {
		return callee
	}
	if obj, ok := callee.Object().(*types.Func); ok {
		if target := e.lookupFunc(obj); target != nil && e.inPkg[target] {
			return target
		}
	}
	return nil
}

func (e *engine) summaryForStatic(callee *ssa.Function, obj *types.Func) *FuncSummary {
	if e.inPkg[callee] {
		return e.summaries[callee]
	}
	if target := e.lookupFunc(obj); target != nil && e.inPkg[target] {
		return e.summaries[target]
	}
	return e.imported(obj)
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

func (e *engine) seedCapturedFlows(fn *ssa.Function, m map[ssa.Value]flow, changed *bool) {
	for _, site := range e.closureSites[fn] {
		parentFlows := e.flows[site.parent]
		n := len(site.bindings)
		if len(fn.FreeVars) < n {
			n = len(fn.FreeVars)
		}
		for i := 0; i < n; i++ {
			f := parentFlows[site.bindings[i]]
			// Keep only local taint across the boundary: parameter indices in
			// the flow belong to the parent's signature, not the closure's.
			if f.local != 0 {
				addValueFlow(m, fn.FreeVars[i], flow{local: f.local}, changed)
			}
		}
	}
}

func (e *engine) propagateCapturedWrites(fn *ssa.Function, m map[ssa.Value]flow, changed *bool) {
	for _, site := range e.closureSites[fn] {
		parentFlows := e.flows[site.parent]
		n := len(site.bindings)
		if len(fn.FreeVars) < n {
			n = len(fn.FreeVars)
		}
		for i := 0; i < n; i++ {
			f := m[fn.FreeVars[i]]
			if f.local != 0 {
				addValueFlow(parentFlows, site.bindings[i], flow{local: f.local}, changed)
			}
		}
	}
}

func cloneSummary(sum *FuncSummary) *FuncSummary {
	out := newFuncSummary(sum.nParams, len(sum.results))
	for i, r := range sum.results {
		out.results[i].Local = r.Local
		if len(r.Params) > 0 {
			out.results[i].Params = append([]Sink(nil), r.Params...)
		}
	}
	for i, m := range sum.mutations {
		if i >= len(out.mutations) {
			break
		}
		out.mutations[i].Local = m.Local
		if len(m.Params) > 0 {
			out.mutations[i].Params = append([]Sink(nil), m.Params...)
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

// CheckConversion invokes check for every explicit conversion to a type that
// matches target when the source value carries taint for sink. It is used for
// conversions that bypass a safety mechanism, such as template.HTML.
func CheckConversion(pass *analysis.Pass, sink Sink, target func(types.Type) bool, check func(pos token.Pos, source ssa.Value, tainted func(ssa.Value) bool)) {
	res, ok := pass.ResultOf[Analyzer].(*result)
	if !ok {
		return
	}
	res.checkConversion(sink, target, check)
}

func (r *result) checkConversion(sink Sink, target func(types.Type) bool, check func(pos token.Pos, source ssa.Value, tainted func(ssa.Value) bool)) {
	for _, fn := range r.funcs {
		t := r.tainted[fn]
		for _, b := range fn.Blocks {
			guards := r.guards[b]
			for _, instr := range b.Instrs {
				var source ssa.Value
				var typ types.Type
				switch in := instr.(type) {
				case *ssa.ChangeType:
					source, typ = in.X, in.Type()
				case *ssa.Convert:
					source, typ = in.X, in.Type()
				default:
					continue
				}
				if target == nil || !target(typ) {
					continue
				}
				tainted := func(v ssa.Value) bool {
					if v == nil || t[v]&sink == 0 {
						return false
					}
					return !r.valueSafe(t, sink, v, guards, nil)
				}
				check(instr.Pos(), source, tainted)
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

func addressBase(v ssa.Value) ssa.Value {
	switch x := v.(type) {
	case *ssa.FieldAddr:
		return x.X
	case *ssa.IndexAddr:
		return x.X
	case *ssa.Slice:
		return x.X
	case *ssa.ChangeType:
		return x.X
	case *ssa.Convert:
		return x.X
	case *ssa.TypeAssert:
		return x.X
	case *ssa.MakeInterface:
		return x.X
	}
	return nil
}

// paramRootIndex returns the parameter index when v points into a parameter
// value (a pointer, slice, map, or interface parameter).
func paramRootIndex(fn *ssa.Function, v ssa.Value) int {
	for v != nil {
		if p, ok := v.(*ssa.Parameter); ok {
			for i, param := range fn.Params {
				if param == p {
					return i
				}
			}
			return -1
		}
		v = addressBase(v)
	}
	return -1
}

// fieldAddrMayRead reports whether a field address can be loaded from or
// escapes. A FieldAddr used only as a Store destination is a pure write:
// initializing a request field must not make the whole request
// attacker-controlled.
func fieldAddrMayRead(in *ssa.FieldAddr) bool {
	refs := in.Referrers()
	if refs == nil {
		return true
	}
	for _, ref := range *refs {
		if st, ok := ref.(*ssa.Store); ok && st.Addr == in {
			continue
		}
		return true
	}
	return len(*refs) == 0
}

func (e *engine) propagateFlow(instr ssa.Instruction, fn *ssa.Function, m map[ssa.Value]flow, add func(ssa.Value, flow)) {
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
		if f := m[in.Val]; !f.empty() {
			for cur := addressBase(in.Addr); cur != nil; cur = addressBase(cur) {
				add(cur, f)
			}
		}
	case *ssa.MapUpdate:
		var f flow
		unionFlow(&f, m[in.Key])
		unionFlow(&f, m[in.Value])
		if !f.empty() {
			add(in.Map, f)
		}
	case *ssa.FieldAddr:
		f := m[in.X]
		if isSourceField(in.X.Type(), fieldName(in.X.Type(), in.Field)) && fieldAddrMayRead(in) {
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
		e.propagateBindFlow(&in.Call, m, add)
		e.applyCallSummaries(fn, &in.Call, in, m, add)
	case *ssa.Defer:
		// Results of deferred calls are discarded, but receiver and
		// destination side effects (builders, binders, pointer writes) still
		// propagate taint.
		propagateCallFlow(nil, &in.Call, m, add)
		e.propagateBindFlow(&in.Call, m, add)
		e.applyCallSummaries(fn, &in.Call, nil, m, add)
	case *ssa.Go:
		propagateCallFlow(nil, &in.Call, m, add)
		e.propagateBindFlow(&in.Call, m, add)
		e.applyCallSummaries(fn, &in.Call, nil, m, add)
	}
}

func propagateCallFlow(call ssa.Value, c *ssa.CallCommon, m map[ssa.Value]flow, add func(ssa.Value, flow)) {
	fn := calleeObject(c)
	sanitized := sanitizerMask(fn)

	if call != nil && isSourceCall(fn) {
		add(call, flow{local: allSinks &^ sanitized})
	}

	recv := receiver(c)
	args := ExplicitArgs(c)
	if call != nil && recv != nil && resultCarriesTaint(fn) {
		add(call, clearFlow(m[recv], sanitized))
	}
	if recv != nil && isBuilder(recv.Type()) {
		var f flow
		for _, a := range args {
			unionFlow(&f, m[a])
		}
		add(recv, clearFlow(f, sanitized))
	}
	if call != nil && fn != nil && fn.Pkg() != nil && propagators[fn.Pkg().Path()+"."+fn.Name()] {
		var f flow
		for _, a := range args {
			unionFlow(&f, m[a])
		}
		add(call, clearFlow(f, sanitized))
	}
}

func (e *engine) callCandidates(fn *ssa.Function, c *ssa.CallCommon, m map[ssa.Value]flow) []candidate {
	var candidates []candidate
	addCand := func(sum *FuncSummary, sanitize Sink, values []ssa.Value) {
		if sum == nil || len(values) != sum.nParams {
			return
		}
		args := make([]flow, len(values))
		for i, v := range values {
			if v != nil {
				args[i] = m[v]
			}
		}
		candidates = append(candidates, candidate{
			sum:      sum,
			args:     args,
			values:   values,
			sanitize: sanitize,
		})
	}
	if c.IsInvoke() {
		recv := receiver(c)
		values := make([]ssa.Value, 0, len(c.Args)+1)
		values = append(values, recv)
		values = append(values, c.Args...)
		for _, obj := range e.resolveInvoke(fn, c) {
			var sum *FuncSummary
			if fn := e.lookupFunc(obj); fn != nil && e.inPkg[fn] {
				sum = e.summaries[fn]
			} else {
				sum = e.imported(obj)
			}
			addCand(sum, sanitizerMask(obj), values)
		}
		return candidates
	}
	if callee := c.StaticCallee(); callee != nil {
		obj := calleeObject(c)
		addCand(e.summaryForStatic(callee, obj), sanitizerMask(obj), c.Args)
		return candidates
	}
	if c.Value != nil {
		for _, target := range e.resolveTargets(fn, c.Value, nil, 0) {
			if !e.inPkg[target] {
				continue
			}
			obj, _ := target.Object().(*types.Func)
			addCand(e.summaries[target], sanitizerMask(obj), c.Args)
		}
	}
	return candidates
}

func (e *engine) applyCallSummaries(fn *ssa.Function, c *ssa.CallCommon, call *ssa.Call, m map[ssa.Value]flow, add func(ssa.Value, flow)) {
	candidates := e.callCandidates(fn, c, m)
	for _, cand := range candidates {
		if call != nil {
			emit := func(ri int, out flow) {
				if ri >= len(cand.sum.results) {
					return
				}
				if len(cand.sum.results) == 1 {
					add(call, out)
				} else {
					markCallResultFlow(call, ri, out, add)
				}
			}
			applySummary(cand.sum, cand.args, cand.sanitize, emit)
		}
		applyMutationSummary(cand.sum, cand.args, cand.sanitize, func(pi int, out flow) {
			if pi < 0 || pi >= len(cand.values) {
				return
			}
			taintIndirectFlow(cand.values[pi], out, add)
		})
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

func (e *engine) propagateBindFlow(c *ssa.CallCommon, m map[ssa.Value]flow, add func(ssa.Value, flow)) {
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
			for cur := addressBase(v); cur != nil; cur = addressBase(cur) {
				add(cur, f)
			}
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

func isFuncValueType(t types.Type) bool {
	if t == nil {
		return false
	}
	_, ok := t.Underlying().(*types.Signature)
	return ok
}

// indexCallSites groups statically resolvable calls by callee and keeps
// interface/invoke and function-value calls for dynamic resolution.
func (e *engine) indexCallSites() {
	for _, fn := range e.funcs {
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				c := callCommon(instr)
				if c == nil {
					continue
				}
				switch {
				case c.IsInvoke():
					values := make([]ssa.Value, 0, len(c.Args)+1)
					values = append(values, receiver(c))
					values = append(values, c.Args...)
					if c.Method != nil {
						name := c.Method.Name()
						e.invokeSites[name] = append(e.invokeSites[name], callSite{caller: fn, c: c, values: values})
					}
				case c.StaticCallee() != nil:
					target := e.calleeTarget(c.StaticCallee())
					if target != nil && e.inPkg[target] {
						e.staticSites[target] = append(e.staticSites[target], callSite{caller: fn, c: c, values: c.Args})
					}
				case c.Value != nil:
					e.valueSites = append(e.valueSites, callSite{caller: fn, c: c, values: c.Args})
				}
			}
		}
	}
}

func (e *engine) clearResolutionCaches() {
	e.invokeCache = make(map[invokeKey][]*types.Func)
	e.concreteCache = make(map[valueCacheKey][]types.Type)
	e.concreteActive = make(map[valueCacheKey]bool)
	e.cellCache = make(map[cellCacheKey][]types.Type)
	e.cellActive = make(map[cellCacheKey]bool)
	e.fieldCache = make(map[fieldCacheKey][]types.Type)
	e.fieldActive = make(map[fieldCacheKey]bool)
}

func (e *engine) computeParamTargets() {
	for {
		changed := false
		for _, fn := range e.funcs {
			for _, b := range fn.Blocks {
				for _, instr := range b.Instrs {
					c := callCommon(instr)
					if c == nil {
						continue
					}
					var targets []*ssa.Function
					var values []ssa.Value
					switch {
					case c.IsInvoke():
						recv := receiver(c)
						if !methodHasFuncValueSlot(c) {
							continue
						}
						targets = e.resolveInvokeTargets(fn, c)
						values = make([]ssa.Value, 0, len(c.Args)+1)
						values = append(values, recv)
						values = append(values, c.Args...)
					case c.StaticCallee() != nil:
						target := e.calleeTarget(c.StaticCallee())
						if target == nil {
							continue
						}
						targets = []*ssa.Function{target}
						values = c.Args
					case c.Value != nil:
						targets = e.resolveTargets(fn, c.Value, nil, 0)
						values = c.Args
					default:
						continue
					}
					for _, target := range targets {
						if !e.inPkg[target] || len(target.Params) != len(values) {
							continue
						}
						for i, arg := range values {
							if !isFuncValueType(target.Params[i].Type()) {
								continue
							}
							for _, tgt := range e.resolveTargets(fn, arg, nil, 0) {
								if e.addParamTarget(paramKey{fn: target, index: i}, tgt) {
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
		e.clearResolutionCaches()
	}
}

// methodHasFuncValueSlot reports whether an interface method call could pass a
// function value into one of the concrete method's parameters (including the
// receiver slot). Param-target propagation only needs interface resolution for
// such calls, which avoids resolving unrelated interface dispatch on large
// dependency packages.
func methodHasFuncValueSlot(c *ssa.CallCommon) bool {
	if c.Method == nil {
		return false
	}
	sig, ok := c.Method.Type().(*types.Signature)
	if !ok {
		return false
	}
	if sig.Recv() != nil && isFuncValueType(sig.Recv().Type()) {
		return true
	}
	for i := 0; i < sig.Params().Len(); i++ {
		if isFuncValueType(sig.Params().At(i).Type()) {
			return true
		}
	}
	return false
}

func (e *engine) resolveInvokeTargets(fn *ssa.Function, c *ssa.CallCommon) []*ssa.Function {
	var out []*ssa.Function
	for _, obj := range e.resolveInvoke(fn, c) {
		if fn := e.lookupFunc(obj); fn != nil && e.inPkg[fn] {
			out = append(out, fn)
		}
	}
	return out
}

func (e *engine) addParamTarget(key paramKey, target *ssa.Function) bool {
	if target == nil || !e.inPkg[target] {
		return false
	}
	set := e.paramTargets[key]
	if set == nil {
		set = make(map[*ssa.Function]bool)
		e.paramTargets[key] = set
	}
	if set[target] {
		return false
	}
	set[target] = true
	return true
}

func substituteValue(v ssa.Value, subst map[ssa.Value]ssa.Value) ssa.Value {
	for {
		next, ok := subst[v]
		if !ok || next == v {
			return v
		}
		v = next
	}
}

func mergeTargets(dst []*ssa.Function, src ...*ssa.Function) []*ssa.Function {
	for _, fn := range src {
		if fn == nil {
			continue
		}
		found := false
		for _, existing := range dst {
			if existing == fn {
				found = true
				break
			}
		}
		if !found {
			dst = append(dst, fn)
		}
	}
	return dst
}

// resolveTargets resolves a function-typed SSA value to the concrete
// functions it can hold. It follows closures, phis, conversions, function
// parameters (through call-site bindings), and same-package helper calls.
func (e *engine) resolveTargets(fn *ssa.Function, v ssa.Value, subst map[ssa.Value]ssa.Value, depth int) []*ssa.Function {
	if v == nil || depth > 16 {
		return nil
	}
	v = substituteValue(v, subst)
	switch x := v.(type) {
	case *ssa.Function:
		return []*ssa.Function{x}
	case *ssa.MakeClosure:
		if fn, ok := x.Fn.(*ssa.Function); ok {
			return []*ssa.Function{fn}
		}
		return nil
	case *ssa.Parameter:
		if ref, ok := e.paramOf[x]; ok {
			var out []*ssa.Function
			for target := range e.paramTargets[ref] {
				out = append(out, target)
			}
			return out
		}
		return nil
	case *ssa.Phi:
		var out []*ssa.Function
		for _, edge := range x.Edges {
			out = mergeTargets(out, e.resolveTargets(fn, edge, subst, depth+1)...)
		}
		return out
	case *ssa.ChangeType:
		return e.resolveTargets(fn, x.X, subst, depth+1)
	case *ssa.Convert:
		return e.resolveTargets(fn, x.X, subst, depth+1)
	case *ssa.MakeInterface:
		return e.resolveTargets(fn, x.X, subst, depth+1)
	case *ssa.ChangeInterface:
		return e.resolveTargets(fn, x.X, subst, depth+1)
	case *ssa.TypeAssert:
		return e.resolveTargets(fn, x.X, subst, depth+1)
	case *ssa.Call:
		return e.resolveCallReturnTargets(fn, &x.Call, 0, subst, depth+1)
	case *ssa.Extract:
		if call, ok := x.Tuple.(*ssa.Call); ok {
			return e.resolveCallReturnTargets(fn, &call.Call, x.Index, subst, depth+1)
		}
		return nil
	}
	return nil
}

func (e *engine) resolveCallReturnTargets(fn *ssa.Function, c *ssa.CallCommon, resultIndex int, subst map[ssa.Value]ssa.Value, depth int) []*ssa.Function {
	var targets []*ssa.Function
	switch {
	case c.IsInvoke():
		targets = e.resolveInvokeTargets(fn, c)
	case c.StaticCallee() != nil:
		if target := e.calleeTarget(c.StaticCallee()); target != nil {
			targets = []*ssa.Function{target}
		}
	case c.Value != nil:
		targets = e.resolveTargets(fn, c.Value, subst, depth+1)
	}
	var out []*ssa.Function
	for _, target := range targets {
		if len(target.Blocks) == 0 {
			continue
		}
		nParams := len(target.Params)
		nResults := target.Signature.Results().Len()
		if resultIndex >= nResults {
			continue
		}
		// Calls through function values have no receiver; static method calls
		// include the receiver in both c.Args and Params.
		callArgs := c.Args
		if c.IsInvoke() {
			recv := receiver(c)
			callArgs = append([]ssa.Value{recv}, c.Args...)
		}
		next := make(map[ssa.Value]ssa.Value, len(subst)+nParams)
		for k, val := range subst {
			next[k] = val
		}
		for i, param := range target.Params {
			if i < len(callArgs) {
				next[param] = substituteValue(callArgs[i], subst)
			}
		}
		for _, b := range target.Blocks {
			for _, instr := range b.Instrs {
				ret, ok := instr.(*ssa.Return)
				if !ok || resultIndex >= len(ret.Results) {
					continue
				}
				out = mergeTargets(out, e.resolveTargets(target, ret.Results[resultIndex], next, depth+1)...)
			}
		}
	}
	return out
}
