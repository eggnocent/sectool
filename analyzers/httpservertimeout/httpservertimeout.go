// Package httpservertimeout defines an analyzer that reports HTTP servers that
// lack read timeouts and package-level serve calls that use http.DefaultServer.
package httpservertimeout

import (
	"go/ast"
	"go/token"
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

type facts struct {
	// safeTimeout records server variables that receive a positive or dynamic
	// ReadHeaderTimeout/ReadTimeout assignment somewhere in the package.
	safeTimeout map[*types.Var]bool
	// literalOwner maps an http.Server composite literal to the variable it
	// initializes (when directly assigned to one).
	literalOwner map[*ast.CompositeLit]*types.Var
	// zeroServer records variables holding a zero-value http.Server created
	// with "var s http.Server" or "new(http.Server)".
	zeroServer map[*types.Var]bool
	// reported tracks zero-value servers already reported at a serve call.
	reported map[*types.Var]bool
}

func run(pass *analysis.Pass) (any, error) {
	insp := pass.ResultOf[inspect.Analyzer].(*inspector.Inspector)
	rep := analysisutil.NewReporter(pass)

	f := collectFacts(pass, insp)
	insp.Preorder([]ast.Node{(*ast.CompositeLit)(nil), (*ast.CallExpr)(nil)}, func(n ast.Node) {
		switch n := n.(type) {
		case *ast.CompositeLit:
			checkServerLit(pass, rep, n, f)
		case *ast.CallExpr:
			checkDirectServe(pass, rep, n)
			checkZeroServerServe(pass, rep, n, f)
		}
	})
	return nil, nil
}

func collectFacts(pass *analysis.Pass, insp *inspector.Inspector) *facts {
	f := &facts{
		safeTimeout:  make(map[*types.Var]bool),
		literalOwner: make(map[*ast.CompositeLit]*types.Var),
		zeroServer:   make(map[*types.Var]bool),
		reported:     make(map[*types.Var]bool),
	}
	insp.Preorder([]ast.Node{(*ast.AssignStmt)(nil), (*ast.ValueSpec)(nil)}, func(n ast.Node) {
		switch n := n.(type) {
		case *ast.AssignStmt:
			collectAssign(pass, n, f)
		case *ast.ValueSpec:
			collectValueSpec(pass, n, f)
		}
	})
	return f
}

func collectAssign(pass *analysis.Pass, as *ast.AssignStmt, f *facts) {
	// Track server timeout fields assigned after construction.
	if len(as.Lhs) == len(as.Rhs) {
		for i, lhs := range as.Lhs {
			if v := timeoutTargetVar(pass, lhs); v != nil && timeoutExprSafe(pass, as.Rhs[i]) {
				f.safeTimeout[v] = true
			}
		}
	}
	if as.Tok != token.DEFINE && as.Tok != token.ASSIGN {
		return
	}
	if len(as.Lhs) == len(as.Rhs) {
		for i, lhs := range as.Lhs {
			recordServerInit(pass, lhs, as.Rhs[i], f)
		}
	}
}

func collectValueSpec(pass *analysis.Pass, vs *ast.ValueSpec, f *facts) {
	// var s http.Server (no initializer) is a zero-value server.
	if len(vs.Values) == 0 && len(vs.Names) > 0 && isServerType(pass, vs.Type) {
		for _, name := range vs.Names {
			if v := varObject(pass, name); v != nil {
				f.zeroServer[v] = true
			}
		}
		return
	}
	if len(vs.Values) == len(vs.Names) {
		for i, name := range vs.Names {
			recordServerInit(pass, name, vs.Values[i], f)
		}
	}
}

// recordServerInit associates a variable assignment with a server literal or
// zero-value server constructor.
func recordServerInit(pass *analysis.Pass, lhs, rhs ast.Expr, f *facts) {
	v := varObject(pass, ast.Unparen(lhs))
	if v == nil {
		return
	}
	if cl := serverLiteral(rhs); cl != nil {
		f.literalOwner[cl] = v
		return
	}
	if isNewServer(pass, rhs) {
		f.zeroServer[v] = true
	}
}

func serverLiteral(e ast.Expr) *ast.CompositeLit {
	e = ast.Unparen(e)
	if u, ok := e.(*ast.UnaryExpr); ok && u.Op == token.AND {
		e = ast.Unparen(u.X)
	}
	cl, _ := e.(*ast.CompositeLit)
	return cl
}

func isNewServer(pass *analysis.Pass, e ast.Expr) bool {
	call, ok := ast.Unparen(e).(*ast.CallExpr)
	if !ok || len(call.Args) != 1 {
		return false
	}
	tv, ok := pass.TypesInfo.Types[call.Fun]
	if !ok || !tv.IsBuiltin() {
		return false
	}
	ident, ok := ast.Unparen(call.Fun).(*ast.Ident)
	if !ok || ident.Name != "new" {
		return false
	}
	return isServerType(pass, call.Args[0])
}

func isServerType(pass *analysis.Pass, e ast.Expr) bool {
	if e == nil {
		return false
	}
	t := pass.TypesInfo.TypeOf(e)
	if _, isPtr := t.(*types.Pointer); isPtr {
		return false
	}
	return analysisutil.IsNamed(t, "net/http", "Server")
}

// timeoutTargetVar returns the server variable whose ReadHeaderTimeout or
// ReadTimeout field is assigned by lhs, or nil.
func timeoutTargetVar(pass *analysis.Pass, lhs ast.Expr) *types.Var {
	sel, ok := ast.Unparen(lhs).(*ast.SelectorExpr)
	if !ok {
		return nil
	}
	if sel.Sel.Name != "ReadHeaderTimeout" && sel.Sel.Name != "ReadTimeout" {
		return nil
	}
	if !analysisutil.IsNamed(pass.TypesInfo.TypeOf(sel.X), "net/http", "Server") {
		return nil
	}
	return varObject(pass, ast.Unparen(sel.X))
}

func timeoutExprSafe(pass *analysis.Pass, e ast.Expr) bool {
	v, known := analysisutil.ConstInt(pass, e)
	return !known || v > 0
}

func varObject(pass *analysis.Pass, e ast.Expr) *types.Var {
	id, ok := ast.Unparen(e).(*ast.Ident)
	if !ok {
		return nil
	}
	if obj, ok := pass.TypesInfo.Defs[id].(*types.Var); ok {
		return obj
	}
	obj, _ := pass.TypesInfo.Uses[id].(*types.Var)
	return obj
}

func checkServerLit(pass *analysis.Pass, rep *analysisutil.Reporter, cl *ast.CompositeLit, f *facts) {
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
		if !timeoutExprSafe(pass, kv.Value) {
			continue
		}
		hasTimeout = true
	}
	if !hasTimeout {
		// The variable that owns the literal may receive a timeout later.
		if owner := f.literalOwner[cl]; owner != nil && f.safeTimeout[owner] {
			return
		}
		rep.Reportf(cl.Pos(), "CWE-400", "http.Server has no ReadHeaderTimeout or ReadTimeout; vulnerable to slowloris")
	}
}

func checkZeroServerServe(pass *analysis.Pass, rep *analysisutil.Reporter, call *ast.CallExpr, f *facts) {
	fn := analysisutil.StaticCallee(pass, call)
	if !analysisutil.ReceiverIs(fn, "net/http", "Server") {
		return
	}
	switch fn.Name() {
	case "ListenAndServe", "ListenAndServeTLS", "Serve", "ServeTLS":
	default:
		return
	}
	sel, ok := ast.Unparen(call.Fun).(*ast.SelectorExpr)
	if !ok {
		return
	}
	v := varObject(pass, sel.X)
	if v == nil || !f.zeroServer[v] || f.safeTimeout[v] || f.reported[v] {
		return
	}
	f.reported[v] = true
	rep.Reportf(call.Pos(), "CWE-400", "http.Server has no ReadHeaderTimeout or ReadTimeout; vulnerable to slowloris")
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
