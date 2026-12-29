// Package cors defines an analyzer that reports permissive CORS response
// header configurations.
package cors

import (
	"go/ast"
	"go/constant"
	"go/token"
	"go/types"
	"strings"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/ssa"

	"github.com/eggnocent/sectool/internal/analysisutil"
	"github.com/eggnocent/sectool/internal/taint"
)

// Analyzer reports wildcard CORS with credentials and reflected Origin values.
var Analyzer = &analysis.Analyzer{
	Name:     "cors",
	Doc:      "reports permissive CORS configurations and reflected Origin headers (taint analysis)",
	Requires: []*analysis.Analyzer{taint.Analyzer},
	Run:      run,
}

const (
	headerAllowOrigin      = "Access-Control-Allow-Origin"
	headerAllowCredentials = "Access-Control-Allow-Credentials"
)

func run(pass *analysis.Pass) (any, error) {
	rep := analysisutil.NewReporter(pass)

	// Reflecting untrusted request data into ACAO lets an attacker choose
	// the allowed origin.
	taint.Check(pass, taint.SinkCORS, func(c *ssa.CallCommon, fn *types.Func, tainted func(ssa.Value) bool, pos token.Pos) {
		if fn == nil || fn.Pkg() == nil {
			return
		}
		key, value, ok := corsHeaderCall(c, fn)
		if !ok || !strings.EqualFold(key, headerAllowOrigin) || value == nil {
			return
		}
		if tainted(value) {
			rep.Reportf(pos, "CWE-942", "Access-Control-Allow-Origin reflects untrusted input; validate the Origin against an explicit allowlist")
		}
	})

	// Detect wildcard ACAO combined with credentials in one response handler.
	for _, f := range pass.Files {
		ast.Inspect(f, func(n ast.Node) bool {
			switch fn := n.(type) {
			case *ast.FuncDecl:
				if fn.Body != nil {
					checkFunction(pass, rep, fn.Body)
				}
			case *ast.FuncLit:
				if fn.Body != nil {
					checkFunction(pass, rep, fn.Body)
				}
			}
			return true
		})
	}
	return nil, nil
}

func checkFunction(pass *analysis.Pass, rep *analysisutil.Reporter, body *ast.BlockStmt) {
	var wildcardPos, credentialsPos token.Pos
	ast.Inspect(body, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.FuncLit:
			// Nested functions are checked separately.
			return false
		case *ast.CallExpr:
			key, value, ok := constHeaderCall(pass, n)
			if !ok {
				return true
			}
			v, ok := constString(pass, value)
			if !ok {
				return true
			}
			switch {
			case strings.EqualFold(key, headerAllowOrigin) && strings.TrimSpace(v) == "*":
				if wildcardPos == 0 || n.Pos() < wildcardPos {
					wildcardPos = n.Pos()
				}
			case strings.EqualFold(key, headerAllowCredentials) && strings.EqualFold(strings.TrimSpace(v), "true"):
				if credentialsPos == 0 || n.Pos() < credentialsPos {
					credentialsPos = n.Pos()
				}
			}
		}
		return true
	})
	if wildcardPos != 0 && credentialsPos != 0 {
		rep.Reportf(credentialsPos, "CWE-942", "Access-Control-Allow-Origin: * combined with Access-Control-Allow-Credentials: true allows any site to make credentialed requests; set an explicit origin allowlist")
	}
}

// constHeaderCall recognizes header setter calls in net/http and web
// frameworks and returns the constant-evaluable key and value expressions.
func constHeaderCall(pass *analysis.Pass, call *ast.CallExpr) (string, ast.Expr, bool) {
	fn := analysisutil.StaticCallee(pass, call)
	if fn == nil || fn.Pkg() == nil || len(call.Args) < 2 {
		return "", nil, false
	}
	pkg := fn.Pkg().Path()
	name := fn.Name()
	switch {
	case pkg == "net/http" && (name == "Set" || name == "Add") && analysisutil.ReceiverIs(fn, "net/http", "Header"):
		// Standard net/http header methods.
	case pkg == "github.com/gin-gonic/gin" && name == "Header" && analysisutil.ReceiverIs(fn, pkg, "Context"):
	case (pkg == "github.com/gofiber/fiber/v2" || pkg == "github.com/gofiber/fiber/v3") &&
		(name == "Set" || name == "Append") && analysisutil.ReceiverIs(fn, pkg, "Ctx"):
	default:
		return "", nil, false
	}
	key, ok := constString(pass, call.Args[0])
	if !ok {
		return "", nil, false
	}
	return key, call.Args[1], true
}

func constString(pass *analysis.Pass, e ast.Expr) (string, bool) {
	tv, ok := pass.TypesInfo.Types[e]
	if !ok || tv.Value == nil || tv.Value.Kind() != constant.String {
		return "", false
	}
	return constant.StringVal(tv.Value), true
}

// corsHeaderCall returns the header key and value arguments of an SSA call to
// a header setter that can carry ACAO.
func corsHeaderCall(c *ssa.CallCommon, fn *types.Func) (string, ssa.Value, bool) {
	if fn.Pkg() == nil {
		return "", nil, false
	}
	pkg := fn.Pkg().Path()
	name := fn.Name()
	args := taint.ExplicitArgs(c)
	if len(args) < 2 {
		return "", nil, false
	}
	switch {
	case pkg == "net/http" && (name == "Set" || name == "Add") && analysisutil.ReceiverIs(fn, "net/http", "Header"):
	case pkg == "github.com/gin-gonic/gin" && name == "Header" && analysisutil.ReceiverIs(fn, pkg, "Context"):
	case (pkg == "github.com/gofiber/fiber/v2" || pkg == "github.com/gofiber/fiber/v3") &&
		(name == "Set" || name == "Append") && analysisutil.ReceiverIs(fn, pkg, "Ctx"):
	default:
		return "", nil, false
	}
	key, ok := taint.ConstantString(args[0])
	if !ok {
		return "", nil, false
	}
	return key, args[1], true
}
