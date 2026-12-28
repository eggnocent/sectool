// Package httpservertimeout defines an analyzer that reports HTTP servers that
// lack read timeouts and package-level serve calls that use http.DefaultServer.
package httpservertimeout

import (
	"go/ast"
	"go/types"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/passes/inspect"
	"golang.org/x/tools/go/ast/inspector"

	"github.com/eggnocent/sectool/internal/analysisutil"
)

// Analyzer reports http.Server values without read timeouts and direct calls
// to the package-level serve functions.
var Analyzer = &analysis.Analyzer{
	Name:     "httpservertimeout",
	Doc:      "reports http.Server values without read timeouts and direct ListenAndServe calls",
	Requires: []*analysis.Analyzer{inspect.Analyzer},
	Run:      run,
}

func run(pass *analysis.Pass) (any, error) {
	insp := pass.ResultOf[inspect.Analyzer].(*inspector.Inspector)
	rep := analysisutil.NewReporter(pass)

	insp.Preorder([]ast.Node{(*ast.CompositeLit)(nil), (*ast.CallExpr)(nil)}, func(n ast.Node) {
		switch n := n.(type) {
		case *ast.CompositeLit:
			checkServerLit(pass, rep, n)
		case *ast.CallExpr:
			checkDirectServe(pass, rep, n)
		}
	})
	return nil, nil
}

func checkServerLit(pass *analysis.Pass, rep *analysisutil.Reporter, cl *ast.CompositeLit) {
	if !analysisutil.IsNamed(pass.TypesInfo.TypeOf(cl), "net/http", "Server") {
		return
	}
	hasTimeout := false
	for _, elt := range cl.Elts {
		kv, ok := elt.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		key, ok := kv.Key.(*ast.Ident)
		if !ok {
			continue
		}
		if key.Name != "ReadHeaderTimeout" && key.Name != "ReadTimeout" {
			continue
		}
		// A constant zero timeout means no timeout at all.
		if v, known := analysisutil.ConstInt(pass, kv.Value); known && v <= 0 {
			continue
		}
		hasTimeout = true
	}
	if !hasTimeout {
		rep.Reportf(cl.Pos(), "CWE-400", "http.Server has no ReadHeaderTimeout or ReadTimeout; vulnerable to slowloris")
	}
}

func checkDirectServe(pass *analysis.Pass, rep *analysisutil.Reporter, call *ast.CallExpr) {
	fn := analysisutil.StaticCallee(pass, call)
	if fn == nil {
		return
	}
	sig, ok := fn.Type().(*types.Signature)
	if !ok || sig.Recv() != nil {
		return
	}
	switch {
	case analysisutil.IsFunc(fn, "net/http", "ListenAndServe"),
		analysisutil.IsFunc(fn, "net/http", "ListenAndServeTLS"),
		analysisutil.IsFunc(fn, "net/http", "Serve"):
		rep.Reportf(call.Pos(), "CWE-400", "http.%s uses http.DefaultServer with no timeouts; configure an http.Server with ReadHeaderTimeout", fn.Name())
	}
}
