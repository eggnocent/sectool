// Package tlsconfig defines an analyzer that reports insecure crypto/tls.Config
// settings.
package tlsconfig

import (
	"go/ast"
	"go/token"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/passes/inspect"
	"golang.org/x/tools/go/ast/inspector"

	"github.com/eggnocent/sectool/internal/analysisutil"
)

const (
	pkgPath  = "crypto/tls"
	typeName = "Config"

	// tls.VersionTLS12 is 0x0303.
	minSafeTLSVersion = 0x0303
)

// Analyzer checks crypto/tls.Config literals and assignments for insecure
// settings.
var Analyzer = &analysis.Analyzer{
	Name:     "tlsconfig",
	Doc:      "check crypto/tls.Config for insecure settings",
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
	if !analysisutil.IsNamed(pass.TypesInfo.TypeOf(cl), pkgPath, typeName) {
		return
	}
	for _, elt := range cl.Elts {
		kv, ok := elt.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		key, ok := kv.Key.(*ast.Ident)
		if !ok {
			continue
		}
		checkField(pass, rep, key.Name, kv.Value, kv.Pos())
	}
}

func checkAssign(pass *analysis.Pass, rep *analysisutil.Reporter, as *ast.AssignStmt) {
	for i, lhs := range as.Lhs {
		sel, ok := lhs.(*ast.SelectorExpr)
		if !ok {
			continue
		}
		if !analysisutil.IsNamed(pass.TypesInfo.TypeOf(sel.X), pkgPath, typeName) {
			continue
		}
		// For x, y = f() use the single RHS expression for both assignments.
		var rhs ast.Expr
		switch {
		case len(as.Rhs) == len(as.Lhs):
			rhs = as.Rhs[i]
		case len(as.Rhs) == 1:
			rhs = as.Rhs[0]
		default:
			continue
		}
		checkField(pass, rep, sel.Sel.Name, rhs, sel.Pos())
	}
}

func checkField(pass *analysis.Pass, rep *analysisutil.Reporter, field string, value ast.Expr, pos token.Pos) {
	switch field {
	case "InsecureSkipVerify":
		if v, ok := analysisutil.ConstBool(pass, value); ok && v {
			rep.Reportf(pos, "CWE-295", "tls.Config.InsecureSkipVerify disables certificate verification")
		}
	case "MinVersion":
		v, ok := analysisutil.ConstInt(pass, value)
		if !ok || v >= minSafeTLSVersion {
			return
		}
		const msg = "tls.Config.MinVersion is below TLS 1.2"
		alias, ok := analysisutil.ImportName(pass, value.Pos(), pkgPath)
		if !ok {
			rep.Reportf(pos, "CWE-327", "%s", msg)
			return
		}
		fix := analysis.SuggestedFix{
			Message: "Raise MinVersion to TLS 1.2",
			TextEdits: []analysis.TextEdit{{
				Pos:     value.Pos(),
				End:     value.End(),
				NewText: []byte(alias + ".VersionTLS12"),
			}},
		}
		rep.ReportWithFix(pos, "CWE-327", msg, fix)
	}
}
