// Package analysisutil provides small helpers shared by sectool analyzers.
package analysisutil

import (
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"
	"path"
	"strconv"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/types/typeutil"
)

// Named returns the named type t (after dereferencing a pointer), or nil if t
// is not a named type.
func Named(t types.Type) *types.Named {
	if t == nil {
		return nil
	}
	if p, ok := t.(*types.Pointer); ok {
		t = p.Elem()
	}
	n, _ := t.(*types.Named)
	return n
}

// IsNamed reports whether t (after dereferencing a pointer) is the named type
// pkgPath.name.
func IsNamed(t types.Type, pkgPath, name string) bool {
	n := Named(t)
	if n == nil {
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

// ReceiverIs reports whether fn is a method whose receiver (after
// dereferencing a pointer) is the named type pkgPath.name.
func ReceiverIs(fn *types.Func, pkgPath, name string) bool {
	if fn == nil {
		return false
	}
	sig, ok := fn.Type().(*types.Signature)
	if !ok || sig.Recv() == nil {
		return false
	}
	return IsNamed(sig.Recv().Type(), pkgPath, name)
}

// IsPackageFunc reports whether fn is a package-level function rather than a
// method.
func IsPackageFunc(fn *types.Func) bool {
	if fn == nil {
		return false
	}
	sig, ok := fn.Type().(*types.Signature)
	return ok && sig.Recv() == nil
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

// ImportName returns the local name under which importPath is imported in the
// file containing pos. Dot and blank imports are not usable for generating
// qualified references and return false.
func ImportName(pass *analysis.Pass, pos token.Pos, importPath string) (string, bool) {
	for _, f := range pass.Files {
		if pos < f.Pos() || pos >= f.End() {
			continue
		}
		for _, imp := range f.Imports {
			p, err := strconv.Unquote(imp.Path.Value)
			if err != nil || p != importPath {
				continue
			}
			if imp.Name != nil {
				if imp.Name.Name == "_" || imp.Name.Name == "." {
					return "", false
				}
				return imp.Name.Name, true
			}
			return path.Base(importPath), true
		}
		return "", false
	}
	return "", false
}
