// Package pathtraversal defines an analyzer that reports filesystem operations
// whose path is derived from untrusted input.
package pathtraversal

import (
	"go/token"
	"go/types"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/passes/buildssa"
	"golang.org/x/tools/go/ssa"

	"github.com/eggnocent/sectool/internal/analysisutil"
	"github.com/eggnocent/sectool/internal/taint"
)

// Analyzer reports os and net/http file operations that use a tainted path.
var Analyzer = &analysis.Analyzer{
	Name:     "pathtraversal",
	Doc:      "reports filesystem operations whose path is built from untrusted input (intraprocedural taint analysis)",
	Requires: []*analysis.Analyzer{buildssa.Analyzer},
	Run:      run,
}

// osPathArg records the argument index of the path parameter for os functions.
var osPathArg = map[string]int{
	"Open":       0,
	"OpenFile":   0,
	"Create":     0,
	"CreateTemp": 1,
	"ReadFile":   0,
	"WriteFile":  0,
	"Remove":     0,
	"RemoveAll":  0,
	"Stat":       0,
	"Lstat":      0,
	"Mkdir":      0,
	"MkdirAll":   0,
	"MkdirTemp":  1,
	"Chdir":      0,
	"Chmod":      0,
	"Chown":      0,
	"Rename":     0,
	"Link":       0,
	"Symlink":    0,
	"Readlink":   0,
	"Truncate":   0,
}

func run(pass *analysis.Pass) (any, error) {
	rep := analysisutil.NewReporter(pass)

	taint.Run(pass, func(c *ssa.CallCommon, fn *types.Func, tainted map[ssa.Value]bool, pos token.Pos) {
		if fn.Pkg() == nil {
			return
		}
		args := taint.ExplicitArgs(c)
		switch fn.Pkg().Path() {
		case "os":
			idx, ok := osPathArg[fn.Name()]
			if !ok || idx >= len(args) || !tainted[args[idx]] {
				return
			}
			rep.Reportf(pos, "CWE-22", "os.%s path is built from untrusted input; validate or sanitize it (e.g. filepath.Base) and confine it to a base directory", fn.Name())
		case "net/http":
			if fn.Name() != "ServeFile" && fn.Name() != "ServeFileFS" {
				return
			}
			if len(args) < 3 || !tainted[args[2]] {
				return
			}
			rep.Reportf(pos, "CWE-22", "http.%s path is built from untrusted input; validate or sanitize the path", fn.Name())
		}
	})
	return nil, nil
}
