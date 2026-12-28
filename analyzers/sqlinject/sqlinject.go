// Package sqlinject defines an analyzer that reports SQL queries built from
// untrusted input using intraprocedural taint analysis.
package sqlinject

import (
	"go/token"
	"go/types"
	"strings"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/passes/buildssa"
	"golang.org/x/tools/go/ssa"

	"github.com/eggnocent/sectool/internal/analysisutil"
	"github.com/eggnocent/sectool/internal/taint"
)

// Analyzer reports database/sql query calls whose query string is derived from
// untrusted input.
var Analyzer = &analysis.Analyzer{
	Name:     "sqlinject",
	Doc:      "reports SQL queries built from untrusted input (intraprocedural taint analysis)",
	Requires: []*analysis.Analyzer{buildssa.Analyzer},
	Run:      run,
}

var queryMethods = map[string]bool{
	"Query":           true,
	"QueryContext":    true,
	"QueryRow":        true,
	"QueryRowContext": true,
	"Exec":            true,
	"ExecContext":     true,
	"Prepare":         true,
	"PrepareContext":  true,
}

func run(pass *analysis.Pass) (any, error) {
	rep := analysisutil.NewReporter(pass)

	taint.Run(pass, func(c *ssa.CallCommon, fn *types.Func, tainted map[ssa.Value]bool, pos token.Pos) {
		if fn.Pkg() == nil || fn.Pkg().Path() != "database/sql" || !queryMethods[fn.Name()] {
			return
		}
		sig, ok := fn.Type().(*types.Signature)
		if !ok || sig.Recv() == nil {
			return
		}
		recv := analysisutil.Named(sig.Recv().Type())
		if recv == nil || recv.Obj() == nil || recv.Obj().Pkg() == nil || recv.Obj().Pkg().Path() != "database/sql" {
			return
		}
		switch recv.Obj().Name() {
		case "DB", "Tx", "Conn":
		default:
			return
		}
		args := taint.ExplicitArgs(c)
		idx := 0
		if strings.HasSuffix(fn.Name(), "Context") {
			idx = 1
		}
		if idx >= len(args) {
			return
		}
		if tainted[args[idx]] {
			rep.Reportf(pos, "CWE-89", "SQL query is built from untrusted input; use parameterized queries")
		}
	})
	return nil, nil
}
