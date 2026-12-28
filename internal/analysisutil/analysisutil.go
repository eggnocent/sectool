// Package analysisutil provides small helpers shared by sectool analyzers.
package analysisutil

import (
	"go/ast"
	"go/constant"
	"go/types"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/types/typeutil"
)

// IsNamed reports whether t (after dereferencing a pointer) is the named type
// pkgPath.name.
func IsNamed(t types.Type, pkgPath, name string) bool {
	if t == nil {
		return false
	}
	if p, ok := t.(*types.Pointer); ok {
		t = p.Elem()
	}
	n, ok := t.(*types.Named)
	if !ok {
		return false
	}
	obj := n.Obj()
	return obj != nil && obj.Pkg() != nil && obj.Pkg().Path() == pkgPath && obj.Name() == name
}

// ConstBool returns the constant boolean value of e, if e is constant.
func ConstBool(pass *analysis.Pass, e ast.Expr) (bool, bool) {
	tv, ok := pass.TypesInfo.Types[e]
	if !ok || tv.Value == nil || tv.Value.Kind() != constant.Bool {
		return false, false
	}
	return constant.BoolVal(tv.Value), true
}

// ConstInt returns the constant integer value of e, if e is constant.
func ConstInt(pass *analysis.Pass, e ast.Expr) (int64, bool) {
	tv, ok := pass.TypesInfo.Types[e]
	if !ok || tv.Value == nil || tv.Value.Kind() != constant.Int {
		return 0, false
	}
	v, ok := constant.Int64Val(tv.Value)
	return v, ok
}

// StaticCallee returns the statically resolved function or method called by
// call, or nil if the call target cannot be resolved statically.
func StaticCallee(pass *analysis.Pass, call *ast.CallExpr) *types.Func {
	return typeutil.StaticCallee(pass.TypesInfo, call)
}

// IsFunc reports whether fn belongs to package pkgPath and has the given name.
func IsFunc(fn *types.Func, pkgPath, name string) bool {
	if fn == nil {
		return false
	}
	origin := fn.Origin()
	if origin == nil {
		origin = fn
	}
	return origin.Pkg() != nil && origin.Pkg().Path() == pkgPath && origin.Name() == name
}
