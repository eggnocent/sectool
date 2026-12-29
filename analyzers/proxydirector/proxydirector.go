// Package proxydirector defines an analyzer that reports assignments to the
// deprecated httputil.ReverseProxy.Director field.
package proxydirector

import (
	"go/ast"
	"go/token"
	"go/types"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/passes/inspect"
	"golang.org/x/tools/go/ast/inspector"

	"github.com/eggnocent/sectool/internal/analysisutil"
)

const (
	pkgPath  = "net/http/httputil"
	typeName = "ReverseProxy"
)

// Analyzer reports ReverseProxy.Director configuration in favor of Rewrite.
var Analyzer = &analysis.Analyzer{
	Name:     "proxydirector",
	Doc:      "reports use of the deprecated httputil.ReverseProxy.Director hook instead of Rewrite",
	Requires: []*analysis.Analyzer{inspect.Analyzer},
	Run:      run,
}

func run(pass *analysis.Pass) (any, error) {
	insp := pass.ResultOf[inspect.Analyzer].(*inspector.Inspector)
	rep := analysisutil.NewReporter(pass)

	insp.Preorder([]ast.Node{(*ast.CompositeLit)(nil), (*ast.AssignStmt)(nil)}, func(n ast.Node) {
		switch n := n.(type) {
		case *ast.CompositeLit:
			checkCompositeLit(pass, rep, n)
		case *ast.AssignStmt:
			checkAssign(pass, rep, n)
		}
	})
	return nil, nil
}

func checkCompositeLit(pass *analysis.Pass, rep *analysisutil.Reporter, cl *ast.CompositeLit) {
	if !isReverseProxy(pass.TypesInfo.TypeOf(cl)) {
		return
	}
	for _, elt := range cl.Elts {
		kv, ok := elt.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		key, ok := kv.Key.(*ast.Ident)
		if !ok || key.Name != "Director" {
			continue
		}
		if isNilExpr(kv.Value) {
			continue
		}
		report(rep, key.Pos())
	}
}

func checkAssign(pass *analysis.Pass, rep *analysisutil.Reporter, as *ast.AssignStmt) {
	for i, lhs := range as.Lhs {
		sel, ok := lhs.(*ast.SelectorExpr)
		if !ok || sel.Sel.Name != "Director" {
			continue
		}
		if !isReverseProxy(pass.TypesInfo.TypeOf(sel.X)) {
			continue
		}
		var rhs ast.Expr
		switch {
		case len(as.Rhs) == len(as.Lhs):
			rhs = as.Rhs[i]
		case len(as.Rhs) == 1:
			rhs = as.Rhs[0]
		}
		if isNilExpr(rhs) {
			continue
		}
		report(rep, sel.Pos())
	}
}

func report(rep *analysisutil.Reporter, pos token.Pos) {
	rep.Reportf(pos, "CWE-444", "httputil.ReverseProxy.Director is deprecated because hop-by-hop headers can strip headers added by Director; use ReverseProxy.Rewrite instead")
}

func isReverseProxy(t types.Type) bool {
	return analysisutil.IsNamed(t, pkgPath, typeName)
}

func isNilExpr(e ast.Expr) bool {
	for {
		p, ok := e.(*ast.ParenExpr)
		if !ok {
			break
		}
		e = p.X
	}
	id, ok := e.(*ast.Ident)
	return ok && id.Name == "nil"
}
