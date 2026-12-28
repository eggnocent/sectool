// Package cookiedefaults defines an analyzer that reports http.SetCookie calls
// whose cookie literal is missing important security attributes.
package cookiedefaults

import (
	"go/ast"
	"go/token"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/passes/inspect"
	"golang.org/x/tools/go/ast/inspector"

	"sectool/internal/analysisutil"
)

// Analyzer checks http.SetCookie calls for missing Secure, HttpOnly, and
// SameSite attributes.
var Analyzer = &analysis.Analyzer{
	Name:     "cookiedefaults",
	Doc:      "check http.SetCookie calls for missing Secure, HttpOnly, and SameSite attributes",
	Requires: []*analysis.Analyzer{inspect.Analyzer},
	Run:      run,
}

func run(pass *analysis.Pass) (any, error) {
	insp := pass.ResultOf[inspect.Analyzer].(*inspector.Inspector)

	insp.Preorder([]ast.Node{(*ast.CallExpr)(nil)}, func(n ast.Node) {
		call := n.(*ast.CallExpr)
		fn := analysisutil.StaticCallee(pass, call)
		if !analysisutil.IsFunc(fn, "net/http", "SetCookie") || len(call.Args) != 2 {
			return
		}
		cl := cookieLiteral(call.Args[1])
		if cl == nil || !analysisutil.IsNamed(pass.TypesInfo.TypeOf(cl), "net/http", "Cookie") {
			return
		}
		checkCookie(pass, cl)
	})
	return nil, nil
}

// cookieLiteral unwraps a &http.Cookie{...} argument.
func cookieLiteral(arg ast.Expr) *ast.CompositeLit {
	arg = ast.Unparen(arg)
	u, ok := arg.(*ast.UnaryExpr)
	if !ok || u.Op != token.AND {
		return nil
	}
	cl, _ := ast.Unparen(u.X).(*ast.CompositeLit)
	return cl
}

func checkCookie(pass *analysis.Pass, cl *ast.CompositeLit) {
	fields := make(map[string]ast.Expr)
	for _, elt := range cl.Elts {
		kv, ok := elt.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		id, ok := kv.Key.(*ast.Ident)
		if !ok {
			continue
		}
		fields[id.Name] = kv.Value
	}

	secureSet, secureSafe := boolAttr(pass, fields, "Secure")
	if !secureSet {
		pass.Reportf(cl.Pos(), "http.Cookie is missing the Secure attribute (CWE-614)")
	} else if !secureSafe {
		pass.Reportf(cl.Pos(), "http.Cookie has Secure set to false (CWE-614)")
	}

	httpOnlySet, httpOnlySafe := boolAttr(pass, fields, "HttpOnly")
	if !httpOnlySet {
		pass.Reportf(cl.Pos(), "http.Cookie is missing the HttpOnly attribute (CWE-1004)")
	} else if !httpOnlySafe {
		pass.Reportf(cl.Pos(), "http.Cookie has HttpOnly set to false (CWE-1004)")
	}

	sameSite, ok := fields["SameSite"]
	if !ok {
		pass.Reportf(cl.Pos(), "http.Cookie is missing the SameSite attribute (CWE-1275)")
		return
	}
	v, known := analysisutil.ConstInt(pass, sameSite)
	if !known {
		return
	}
	switch {
	// 0 is unset; 1 is http.SameSiteDefaultMode.
	case v == 0 || v == 1:
		pass.Reportf(cl.Pos(), "http.Cookie uses the default SameSite mode (CWE-1275)")
	// 4 is http.SameSiteNoneMode, which browsers require to be paired with Secure.
	case v == 4 && (!secureSet || !secureSafe):
		pass.Reportf(cl.Pos(), "SameSite=None requires Secure (CWE-1275)")
	}
}

// boolAttr reports whether the attribute is present and whether it is known to
// be true. A non-constant value is assumed safe to avoid false positives.
func boolAttr(pass *analysis.Pass, fields map[string]ast.Expr, name string) (set, safe bool) {
	expr, ok := fields[name]
	if !ok {
		return false, false
	}
	if v, known := analysisutil.ConstBool(pass, expr); known {
		return true, v
	}
	return true, true
}
