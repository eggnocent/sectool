package taint

import (
	"go/token"
	"go/types"
	"strings"

	"golang.org/x/tools/go/ssa"
)

type guardKind uint8

const (
	guardAllowlist guardKind = iota
	guardPathBase
	guardHasPrefix
	guardHasNotPrefix
)

type guard struct {
	kind   guardKind
	value  ssa.Value
	prefix string
}

// computeBlockGuards records, for every basic block, the branch conditions
// that must hold on every path reaching that block. A condition contributes
// only when the block is dominated by the branch edge, so clearing taint is
// conservative: all paths to a sink must pass through the validation.
func computeBlockGuards(fn *ssa.Function) map[*ssa.BasicBlock][]guard {
	out := make(map[*ssa.BasicBlock][]guard, len(fn.Blocks))
	for _, b := range fn.Blocks {
		var gs []guard
		for d := b.Idom(); d != nil; d = d.Idom() {
			if len(d.Instrs) == 0 {
				continue
			}
			ifInstr, ok := d.Instrs[len(d.Instrs)-1].(*ssa.If)
			if !ok || len(d.Succs) < 2 {
				continue
			}
			trueSucc, falseSucc := d.Succs[0], d.Succs[1]
			if edgeDominates(d, trueSucc, falseSucc, b) {
				gs = append(gs, parseGuard(ifInstr.Cond, true)...)
			} else if edgeDominates(d, falseSucc, trueSucc, b) {
				gs = append(gs, parseGuard(ifInstr.Cond, false)...)
			}
		}
		if len(gs) > 0 {
			out[b] = gs
		}
	}
	return out
}

func edgeDominates(branch, edge, other, target *ssa.BasicBlock) bool {
	if edge == target {
		for _, p := range target.Preds {
			// A loop back-edge or the branch itself is allowed; another entry
			// can bypass the branch edge.
			if p != branch && !target.Dominates(p) {
				return false
			}
		}
		return !other.Dominates(target)
	}
	return edge.Dominates(target) && !other.Dominates(target)
}

func parseGuard(cond ssa.Value, wantTrue bool) []guard {
	if cond == nil {
		return nil
	}
	switch c := cond.(type) {
	case *ssa.UnOp:
		if c.Op == token.NOT {
			return parseGuard(c.X, !wantTrue)
		}
	case *ssa.MakeInterface:
		return parseGuard(c.X, wantTrue)
	case *ssa.ChangeType:
		return parseGuard(c.X, wantTrue)
	case *ssa.BinOp:
		return parseComparisonGuard(c, wantTrue)
	case *ssa.Extract:
		if wantTrue && c.Index == 1 {
			if lk, ok := c.Tuple.(*ssa.Lookup); ok && lk.CommaOk {
				return []guard{{kind: guardAllowlist, value: lk.Index}}
			}
		}
	case *ssa.Lookup:
		if wantTrue {
			if b, ok := c.X.Type().Underlying().(*types.Map); ok {
				if basic, ok := b.Elem().Underlying().(*types.Basic); ok && basic.Info()&types.IsBoolean != 0 {
					return []guard{{kind: guardAllowlist, value: c.Index}}
				}
			}
		}
	case *ssa.Call:
		return parseCallGuard(&c.Call, wantTrue)
	}
	return nil
}

func parseComparisonGuard(b *ssa.BinOp, wantTrue bool) []guard {
	if b.Op != token.EQL && b.Op != token.NEQ {
		return nil
	}
	wantEqual := (b.Op == token.EQL) == wantTrue
	if !wantEqual {
		return nil
	}
	if arg, ok := baseSanitizerArg(b.X); ok && arg == b.Y {
		return []guard{{kind: guardPathBase, value: b.Y}}
	}
	if arg, ok := baseSanitizerArg(b.Y); ok && arg == b.X {
		return []guard{{kind: guardPathBase, value: b.X}}
	}
	if s, ok := ConstantString(b.X); ok {
		_ = s
		if !isStringConst(b.Y) && isStringValue(b.Y) {
			return []guard{{kind: guardAllowlist, value: b.Y}}
		}
	}
	if _, ok := ConstantString(b.Y); ok {
		if !isStringConst(b.X) && isStringValue(b.X) {
			return []guard{{kind: guardAllowlist, value: b.X}}
		}
	}
	return nil
}

func isStringConst(v ssa.Value) bool {
	_, ok := ConstantString(v)
	return ok
}

func isStringValue(v ssa.Value) bool {
	if v == nil {
		return false
	}
	b, ok := v.Type().Underlying().(*types.Basic)
	return ok && b.Info()&types.IsString != 0
}

func baseSanitizerArg(v ssa.Value) (ssa.Value, bool) {
	call, ok := v.(*ssa.Call)
	if !ok {
		return nil, false
	}
	fn := calleeObject(&call.Call)
	if fn == nil || fn.Pkg() == nil {
		return nil, false
	}
	if fn.Name() != "Base" {
		return nil, false
	}
	if p := fn.Pkg().Path(); p != "path/filepath" && p != "path" {
		return nil, false
	}
	args := ExplicitArgs(&call.Call)
	if len(args) != 1 {
		return nil, false
	}
	return args[0], true
}

func parseCallGuard(c *ssa.CallCommon, wantTrue bool) []guard {
	fn := calleeObject(c)
	if fn == nil || fn.Pkg() == nil {
		return nil
	}
	args := ExplicitArgs(c)
	switch fn.Pkg().Path() + "." + fn.Name() {
	case "strings.HasPrefix":
		if len(args) != 2 {
			return nil
		}
		prefix, ok := ConstantString(args[1])
		if !ok {
			return nil
		}
		kind := guardHasPrefix
		if !wantTrue {
			kind = guardHasNotPrefix
		}
		return []guard{{kind: kind, value: args[0], prefix: prefix}}
	case "slices.Contains":
		if wantTrue && len(args) == 2 {
			return []guard{{kind: guardAllowlist, value: args[1]}}
		}
	}
	return nil
}

func guardAllows(v ssa.Value, sink Sink, guards []guard) bool {
	if v == nil || len(guards) == 0 {
		return false
	}
	havePrefix := false
	notPrefix := make(map[string]bool)
	for _, g := range guards {
		if g.value != v {
			continue
		}
		switch g.kind {
		case guardAllowlist:
			return true
		case guardPathBase:
			if sink == SinkPath {
				return true
			}
		case guardHasPrefix:
			if sink == SinkRedirect && redirectAnchored(g.prefix) {
				return true
			}
			if sink == SinkRedirect && g.prefix == "/" {
				havePrefix = true
			}
		case guardHasNotPrefix:
			if sink == SinkRedirect {
				notPrefix[g.prefix] = true
			}
		}
	}
	// A leading "/" is only safe when both "//" and "/\" are ruled out.
	return havePrefix && sink == SinkRedirect && notPrefix["//"] && notPrefix["/\\"]
}

func redirectAnchored(prefix string) bool {
	if strings.HasPrefix(prefix, "/") {
		return len(prefix) >= 2 && prefix[1] != '/' && prefix[1] != '\\'
	}
	for _, scheme := range []string{"https://", "http://"} {
		if !strings.HasPrefix(prefix, scheme) {
			continue
		}
		rest := prefix[len(scheme):]
		return strings.IndexAny(rest, "/?#") > 0
	}
	return false
}

// allocSafe reports whether every value stored into an allocation is safe.
// Variadic calls pack arguments into a synthetic array allocation, so this is
// what lets a guard on an argument flow through filepath.Join("/srv", name).
func allocSafe(alloc *ssa.Alloc, safe, tainted func(ssa.Value) bool) bool {
	seen := make(map[ssa.Value]bool)
	stores := 0
	taintedStores := 0
	var visit func(ssa.Value) bool
	visit = func(v ssa.Value) bool {
		if seen[v] {
			return true
		}
		seen[v] = true
		refs := v.Referrers()
		if refs == nil {
			return true
		}
		for _, ref := range *refs {
			switch r := ref.(type) {
			case *ssa.Store:
				if r.Addr != v {
					continue
				}
				stores++
				if tainted(r.Val) {
					taintedStores++
				}
				if !safe(r.Val) {
					return false
				}
			case *ssa.IndexAddr:
				if r.X == v && !visit(r) {
					return false
				}
			case *ssa.FieldAddr:
				if r.X == v && !visit(r) {
					return false
				}
			case *ssa.Slice:
				if r.X == v && !visit(r) {
					return false
				}
			}
		}
		return true
	}
	// An allocation that is tainted only through pointer writes, captured
	// variables, or call mutations has no tainted store to explain that
	// taint, so it cannot be cleared by checking its stores.
	return visit(alloc) && stores > 0 && taintedStores > 0
}

// valueSafe reports whether taint reaching v for sink is neutralized at the
// sink use by a dominating validation guard. Composed values are safe when
// every tainted operand is safe, so an allowlisted filename stays safe through
// filepath.Join or string concatenation.
func (r *result) valueSafe(t sinkSet, sink Sink, v ssa.Value, guards []guard, seen map[ssa.Value]bool) bool {
	if v == nil || t[v]&sink == 0 {
		return true
	}
	if guardAllows(v, sink, guards) {
		return true
	}
	if seen == nil {
		seen = make(map[ssa.Value]bool)
	}
	if seen[v] {
		return false
	}
	seen[v] = true
	defer delete(seen, v)

	safe := func(x ssa.Value) bool { return r.valueSafe(t, sink, x, guards, seen) }
	switch x := v.(type) {
	case *ssa.BinOp:
		return safe(x.X) && safe(x.Y)
	case *ssa.UnOp:
		if x.Op == token.ARROW {
			return false
		}
		return safe(x.X)
	case *ssa.ChangeType:
		return safe(x.X)
	case *ssa.Convert:
		return safe(x.X)
	case *ssa.ChangeInterface:
		return safe(x.X)
	case *ssa.MakeInterface:
		return safe(x.X)
	case *ssa.TypeAssert:
		return safe(x.X)
	case *ssa.Slice:
		return safe(x.X)
	case *ssa.Index:
		return safe(x.X)
	case *ssa.IndexAddr:
		return safe(x.X)
	case *ssa.Lookup:
		return safe(x.X)
	case *ssa.Field:
		return safe(x.X)
	case *ssa.FieldAddr:
		return safe(x.X)
	case *ssa.Phi:
		if len(x.Edges) == 0 {
			return false
		}
		for _, edge := range x.Edges {
			if !safe(edge) {
				return false
			}
		}
		return true
	case *ssa.Alloc:
		return allocSafe(x, safe, func(y ssa.Value) bool { return t[y]&sink != 0 })
	case *ssa.Call:
		args := ExplicitArgs(&x.Call)
		operands := make([]ssa.Value, 0, len(args)+1)
		operands = append(operands, args...)
		if recv := receiver(&x.Call); recv != nil {
			operands = append(operands, recv)
		}
		if len(operands) == 0 {
			return false
		}
		// Only recurse when at least one operand is actually tainted;
		// otherwise a source call with constant arguments (e.g. an accessor
		// on a global) would be vacuous.
		anyTainted := false
		for _, a := range operands {
			if t[a]&sink != 0 {
				anyTainted = true
				break
			}
		}
		if !anyTainted {
			return false
		}
		for _, a := range operands {
			if !safe(a) {
				return false
			}
		}
		return true
	}
	return false
}
