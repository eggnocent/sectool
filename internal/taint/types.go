package taint

import (
	"go/constant"
	"go/token"
	"go/types"
	"reflect"
	"strconv"
	"strings"

	"golang.org/x/tools/go/ssa"
)

// substKey identifies a substitution map so active-path cycle guards can
// distinguish different caller contexts. Maps are only used for identity here;
// persistent results are cached only for empty substitutions.
func substKey(subst map[ssa.Value]valRef) uintptr {
	if len(subst) == 0 {
		return 0
	}
	return reflect.ValueOf(subst).Pointer()
}

// maxConcreteDepth bounds recursive resolution of interface concrete types
// through helper calls. Real helper chains are shallow; a bound keeps large
// dependency packages from doing exponential work on deep wrapper graphs.
const maxConcreteDepth = 12

type invokeKey struct {
	fn     *ssa.Function
	recv   ssa.Value
	method *types.Func
}

type valRef struct {
	fn    *ssa.Function
	v     ssa.Value
	subst map[ssa.Value]valRef
}

type pathElem struct {
	isIndex  bool
	wildcard bool
	field    int
	index    int64
}

type callScope struct {
	target *ssa.Function
	subst  map[ssa.Value]valRef
}

func isInterfaceType(t types.Type) bool {
	if t == nil {
		return false
	}
	_, ok := t.Underlying().(*types.Interface)
	return ok
}

func mergeConcreteTypes(dst []types.Type, src ...types.Type) []types.Type {
	for _, t := range src {
		if t == nil {
			continue
		}
		found := false
		for _, existing := range dst {
			if types.Identical(existing, t) {
				found = true
				break
			}
		}
		if !found {
			dst = append(dst, t)
		}
	}
	return dst
}

func (e *engine) resolveInvoke(fn *ssa.Function, c *ssa.CallCommon) []*types.Func {
	if !c.IsInvoke() || c.Method == nil {
		return nil
	}
	key := invokeKey{fn: fn, recv: c.Value, method: c.Method}
	if cached, ok := e.invokeCache[key]; ok {
		return cached
	}
	// Guard against recursive interface resolution before populating the
	// cache; an in-progress resolution contributes no concrete types.
	e.invokeCache[key] = nil
	typesFound := e.concreteTypesIn(fn, c.Value, nil, 0)
	seen := make(map[*types.Func]bool)
	var out []*types.Func
	for _, t := range typesFound {
		obj, _, _ := types.LookupFieldOrMethod(t, true, c.Method.Pkg(), c.Method.Name())
		method, ok := obj.(*types.Func)
		if !ok || method == nil {
			continue
		}
		origin := method.Origin()
		if origin == nil {
			origin = method
		}
		if seen[origin] {
			continue
		}
		seen[origin] = true
		out = append(out, origin)
	}
	e.invokeCache[key] = out
	return out
}

// concreteTypesIn returns the concrete runtime types that an interface-typed
// SSA value can hold. It follows values through function parameters, same-
// package return values, local fields/allocations, loads, and phis.
func (e *engine) concreteTypesIn(fn *ssa.Function, v ssa.Value, subst map[ssa.Value]valRef, depth int) []types.Type {
	if v == nil || depth > maxConcreteDepth {
		return nil
	}
	key := valueCacheKey{fn: fn, v: v, subst: substKey(subst)}
	if key.subst == 0 {
		if res, ok := e.concreteCache[key]; ok {
			return res
		}
	}
	activeKey := key
	activeKey.subst = 0
	if e.concreteActive[activeKey] {
		return nil
	}
	e.concreteActive[activeKey] = true
	res := e.concreteTypesInUncached(fn, v, subst, depth)
	delete(e.concreteActive, activeKey)
	if key.subst == 0 {
		e.concreteCache[key] = res
	}
	return res
}

func (e *engine) concreteTypesInUncached(fn *ssa.Function, v ssa.Value, subst map[ssa.Value]valRef, depth int) []types.Type {
	if ref, ok := subst[v]; ok {
		return e.concreteTypesRef(ref, depth+1)
	}
	if t := v.Type(); t != nil && !isInterfaceType(t) {
		if _, isTuple := t.(*types.Tuple); !isTuple {
			return []types.Type{t}
		}
	}
	switch x := v.(type) {
	case *ssa.MakeInterface:
		return []types.Type{x.X.Type()}
	case *ssa.ChangeInterface:
		return e.concreteTypesIn(fn, x.X, subst, depth+1)
	case *ssa.ChangeType:
		return e.concreteTypesIn(fn, x.X, subst, depth+1)
	case *ssa.Convert:
		return e.concreteTypesIn(fn, x.X, subst, depth+1)
	case *ssa.TypeAssert:
		if _, ok := x.Type().Underlying().(*types.Interface); !ok {
			return []types.Type{x.Type()}
		}
		return e.concreteTypesIn(fn, x.X, subst, depth+1)
	case *ssa.Phi:
		var out []types.Type
		for _, edge := range x.Edges {
			out = mergeConcreteTypes(out, e.concreteTypesIn(fn, edge, subst, depth+1)...)
		}
		return out
	case *ssa.Parameter:
		return e.concreteTypesFromParam(x, depth+1)
	case *ssa.Call:
		return e.concreteTypesFromCall(fn, &x.Call, 0, subst, depth+1)
	case *ssa.Extract:
		if call, ok := x.Tuple.(*ssa.Call); ok {
			return e.concreteTypesFromCall(fn, &call.Call, x.Index, subst, depth+1)
		}
	case *ssa.UnOp:
		if x.Op == token.MUL {
			return e.resolveAddressTypes(fn, x.X, subst, depth+1)
		}
	case *ssa.Field:
		return e.resolveFieldOfValue(fn, x.X, []pathElem{{field: x.Field}}, subst, depth+1)
	}
	return nil
}

func (e *engine) concreteTypesRef(ref valRef, depth int) []types.Type {
	return e.concreteTypesIn(ref.fn, ref.v, ref.subst, depth+1)
}

func isNilInterfaceConst(v ssa.Value) bool {
	c, ok := v.(*ssa.Const)
	return ok && c.Value == nil && isInterfaceType(v.Type())
}

func (e *engine) concreteTypesFromParam(p *ssa.Parameter, depth int) []types.Type {
	ref, ok := e.paramOf[p]
	if !ok {
		return nil
	}
	var out []types.Type
	unknown := false
	e.forEachParamArg(ref, func(caller *ssa.Function, arg ssa.Value) {
		if unknown {
			return
		}
		got := e.concreteTypesIn(caller, arg, nil, depth+1)
		// Merging concrete types across call sites is only sound for dispatch
		// when every call site supplies a known concrete type. If any caller
		// passes an unresolved interface value, the receiver type at a given
		// call site cannot be correlated with the tainted arguments coming
		// from other call sites.
		if len(got) == 0 && isInterfaceType(arg.Type()) && !isNilInterfaceConst(arg) {
			unknown = true
			return
		}
		out = mergeConcreteTypes(out, got...)
	})
	if unknown {
		return nil
	}
	return out
}

func (e *engine) forEachParamArg(key paramKey, visit func(caller *ssa.Function, arg ssa.Value)) {
	for _, site := range e.staticSites[key.fn] {
		if key.index < len(site.values) {
			visit(site.caller, site.values[key.index])
		}
	}
	if obj, ok := key.fn.Object().(*types.Func); ok && obj != nil {
		for _, site := range e.invokeSites[obj.Name()] {
			if key.index >= len(site.values) {
				continue
			}
			for _, resolved := range e.resolveInvoke(site.caller, site.c) {
				if target := e.lookupFunc(resolved); target == key.fn && e.inPkg[target] {
					visit(site.caller, site.values[key.index])
					break
				}
			}
		}
	}
	for _, site := range e.valueSites {
		if key.index >= len(site.values) {
			continue
		}
		for _, target := range e.resolveTargets(site.caller, site.c.Value, nil, 0) {
			if target == key.fn {
				visit(site.caller, site.values[key.index])
				break
			}
		}
	}
}

func (e *engine) callTargetScopes(fn *ssa.Function, c *ssa.CallCommon, subst map[ssa.Value]valRef, depth int) []callScope {
	var scopes []callScope
	addScope := func(target *ssa.Function, values []ssa.Value) {
		if target == nil || !e.inPkg[target] || len(target.Params) != len(values) {
			return
		}
		next := make(map[ssa.Value]valRef, len(target.Params))
		for i, param := range target.Params {
			next[param] = valRef{fn: fn, v: values[i], subst: subst}
		}
		scopes = append(scopes, callScope{target: target, subst: next})
	}
	switch {
	case c.IsInvoke():
		values := make([]ssa.Value, 0, len(c.Args)+1)
		values = append(values, c.Value)
		values = append(values, c.Args...)
		for _, obj := range e.resolveInvoke(fn, c) {
			if target := e.lookupFunc(obj); target != nil && e.inPkg[target] {
				addScope(target, values)
			}
		}
	case c.StaticCallee() != nil:
		if target := e.calleeTarget(c.StaticCallee()); target != nil {
			addScope(target, c.Args)
		}
	case c.Value != nil:
		for _, target := range e.resolveTargets(fn, c.Value, nil, depth+1) {
			addScope(target, c.Args)
		}
	}
	return scopes
}

func (e *engine) returnsOf(fn *ssa.Function) []*ssa.Return {
	if fn == nil {
		return nil
	}
	if rets, ok := e.returns[fn]; ok {
		return rets
	}
	var rets []*ssa.Return
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			if ret, ok := instr.(*ssa.Return); ok {
				rets = append(rets, ret)
			}
		}
	}
	e.returns[fn] = rets
	return rets
}

func (e *engine) concreteTypesFromCall(fn *ssa.Function, c *ssa.CallCommon, resultIndex int, subst map[ssa.Value]valRef, depth int) []types.Type {
	if depth > maxConcreteDepth {
		return nil
	}
	var out []types.Type
	for _, scope := range e.callTargetScopes(fn, c, subst, depth) {
		if scope.target.Signature.Results().Len() <= resultIndex {
			continue
		}
		for _, ret := range e.returnsOf(scope.target) {
			if resultIndex >= len(ret.Results) {
				continue
			}
			out = mergeConcreteTypes(out, e.concreteTypesIn(scope.target, ret.Results[resultIndex], scope.subst, depth+1)...)
		}
	}
	return out
}

func addressRootPath(v ssa.Value) (ssa.Value, []pathElem) {
	switch x := v.(type) {
	case *ssa.FieldAddr:
		root, p := addressRootPath(x.X)
		return root, append(p, pathElem{field: x.Field})
	case *ssa.IndexAddr:
		root, p := addressRootPath(x.X)
		if c, ok := x.Index.(*ssa.Const); ok && c.Value != nil && c.Value.Kind() == constant.Int {
			if i, ok := constant.Int64Val(c.Value); ok {
				return root, append(p, pathElem{isIndex: true, index: i})
			}
		}
		return root, append(p, pathElem{isIndex: true, wildcard: true})
	case *ssa.Slice:
		return addressRootPath(x.X)
	case *ssa.ChangeType:
		return addressRootPath(x.X)
	case *ssa.Convert:
		return addressRootPath(x.X)
	case *ssa.TypeAssert:
		return addressRootPath(x.X)
	}
	return v, nil
}

func pathElemEqual(a, b pathElem) bool {
	if a.isIndex != b.isIndex {
		return false
	}
	if a.isIndex {
		if a.wildcard || b.wildcard {
			return true
		}
		return a.index == b.index
	}
	return a.field == b.field
}

func pathEqual(a, b []pathElem) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if !pathElemEqual(a[i], b[i]) {
			return false
		}
	}
	return true
}

func pathPrefix(prefix, path []pathElem) bool {
	if len(prefix) > len(path) {
		return false
	}
	for i := range prefix {
		if !pathElemEqual(prefix[i], path[i]) {
			return false
		}
	}
	return true
}

func (e *engine) resolveAddressTypes(fn *ssa.Function, addr ssa.Value, subst map[ssa.Value]valRef, depth int) []types.Type {
	root, path := addressRootPath(addr)
	return e.resolveCellTypes(fn, root, path, subst, depth)
}

func pathKey(path []pathElem) string {
	if len(path) == 0 {
		return ""
	}
	var b strings.Builder
	for _, p := range path {
		if p.isIndex {
			if p.wildcard {
				b.WriteString("i*")
			} else {
				b.WriteByte('i')
				b.WriteString(strconv.FormatInt(p.index, 10))
			}
		} else {
			b.WriteByte('f')
			b.WriteString(strconv.Itoa(p.field))
		}
		b.WriteByte('/')
	}
	return b.String()
}

func (e *engine) resolveCellTypes(fn *ssa.Function, root ssa.Value, path []pathElem, subst map[ssa.Value]valRef, depth int) []types.Type {
	if root == nil || depth > maxConcreteDepth {
		return nil
	}
	key := cellCacheKey{fn: fn, root: root, path: pathKey(path), subst: substKey(subst)}
	if key.subst == 0 {
		if res, ok := e.cellCache[key]; ok {
			return res
		}
	}
	activeKey := key
	activeKey.subst = 0
	if e.cellActive[activeKey] {
		return nil
	}
	e.cellActive[activeKey] = true
	res := e.resolveCellTypesUncached(fn, root, path, subst, depth)
	delete(e.cellActive, activeKey)
	if key.subst == 0 {
		e.cellCache[key] = res
	}
	return res
}

func (e *engine) resolveCellTypesUncached(fn *ssa.Function, root ssa.Value, path []pathElem, subst map[ssa.Value]valRef, depth int) []types.Type {
	var out []types.Type
	for _, b := range fn.Blocks {
		for _, instr := range b.Instrs {
			store, ok := instr.(*ssa.Store)
			if !ok {
				continue
			}
			sroot, spath := addressRootPath(store.Addr)
			if sroot != root {
				continue
			}
			switch {
			case pathEqual(spath, path):
				out = mergeConcreteTypes(out, e.concreteTypesIn(fn, store.Val, subst, depth+1)...)
			case pathPrefix(spath, path):
				out = mergeConcreteTypes(out, e.resolveFieldOfValue(fn, store.Val, path[len(spath):], subst, depth+1)...)
			}
		}
	}
	if len(out) > 0 {
		return out
	}

	// No local write explains the cell; resolve it at the parameter/call-site
	// or closure binding that supplied the root.
	if ref, ok := subst[root]; ok {
		rroot, rpath := addressRootPath(ref.v)
		combined := make([]pathElem, 0, len(rpath)+len(path))
		combined = append(combined, rpath...)
		combined = append(combined, path...)
		return e.resolveCellTypes(ref.fn, rroot, combined, ref.subst, depth+1)
	}
	if p, ok := root.(*ssa.Parameter); ok {
		if key, ok := e.paramOf[p]; ok {
			e.forEachParamArg(key, func(caller *ssa.Function, arg ssa.Value) {
				aroot, apath := addressRootPath(arg)
				combined := make([]pathElem, 0, len(apath)+len(path))
				combined = append(combined, apath...)
				combined = append(combined, path...)
				out = mergeConcreteTypes(out, e.resolveCellTypes(caller, aroot, combined, nil, depth+1)...)
			})
		}
		return out
	}
	if fv, ok := root.(*ssa.FreeVar); ok {
		for _, site := range e.closureSites[fn] {
			for i, free := range fn.FreeVars {
				if free != fv || i >= len(site.bindings) {
					continue
				}
				broot, bpath := addressRootPath(site.bindings[i])
				combined := make([]pathElem, 0, len(bpath)+len(path))
				combined = append(combined, bpath...)
				combined = append(combined, path...)
				out = mergeConcreteTypes(out, e.resolveCellTypes(site.parent, broot, combined, nil, depth+1)...)
			}
		}
	}
	return out
}

func (e *engine) resolveFieldOfValue(fn *ssa.Function, v ssa.Value, path []pathElem, subst map[ssa.Value]valRef, depth int) []types.Type {
	if v == nil || depth > maxConcreteDepth || len(path) == 0 {
		return nil
	}
	key := fieldCacheKey{fn: fn, v: v, path: pathKey(path), subst: substKey(subst)}
	if key.subst == 0 {
		if res, ok := e.fieldCache[key]; ok {
			return res
		}
	}
	activeKey := key
	activeKey.subst = 0
	if e.fieldActive[activeKey] {
		return nil
	}
	e.fieldActive[activeKey] = true
	res := e.resolveFieldOfValueUncached(fn, v, path, subst, depth)
	delete(e.fieldActive, activeKey)
	if key.subst == 0 {
		e.fieldCache[key] = res
	}
	return res
}

func (e *engine) resolveFieldOfValueUncached(fn *ssa.Function, v ssa.Value, path []pathElem, subst map[ssa.Value]valRef, depth int) []types.Type {
	if ref, ok := subst[v]; ok {
		return e.resolveFieldOfValue(ref.fn, ref.v, path, ref.subst, depth+1)
	}
	if t := v.Type(); t != nil {
		if _, isPtr := t.Underlying().(*types.Pointer); isPtr {
			root, base := addressRootPath(v)
			combined := make([]pathElem, 0, len(base)+len(path))
			combined = append(combined, base...)
			combined = append(combined, path...)
			return e.resolveCellTypes(fn, root, combined, subst, depth+1)
		}
	}
	switch x := v.(type) {
	case *ssa.UnOp:
		if x.Op == token.MUL {
			root, base := addressRootPath(x.X)
			combined := make([]pathElem, 0, len(base)+len(path))
			combined = append(combined, base...)
			combined = append(combined, path...)
			return e.resolveCellTypes(fn, root, combined, subst, depth+1)
		}
	case *ssa.Field:
		next := make([]pathElem, 0, len(path)+1)
		next = append(next, pathElem{field: x.Field})
		next = append(next, path...)
		return e.resolveFieldOfValue(fn, x.X, next, subst, depth+1)
	case *ssa.Phi:
		var out []types.Type
		for _, edge := range x.Edges {
			out = mergeConcreteTypes(out, e.resolveFieldOfValue(fn, edge, path, subst, depth+1)...)
		}
		return out
	case *ssa.Parameter:
		if key, ok := e.paramOf[x]; ok {
			var out []types.Type
			e.forEachParamArg(key, func(caller *ssa.Function, arg ssa.Value) {
				out = mergeConcreteTypes(out, e.resolveFieldOfValue(caller, arg, path, nil, depth+1)...)
			})
			return out
		}
	case *ssa.Call:
		var out []types.Type
		for _, scope := range e.callTargetScopes(fn, &x.Call, subst, depth) {
			for _, ret := range e.returnsOf(scope.target) {
				if len(ret.Results) == 0 {
					continue
				}
				out = mergeConcreteTypes(out, e.resolveFieldOfValue(scope.target, ret.Results[0], path, scope.subst, depth+1)...)
			}
		}
		return out
	case *ssa.Alloc:
		return e.resolveCellTypes(fn, x, path, subst, depth+1)
	}
	return nil
}
