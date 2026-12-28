// Package cmdinject defines an analyzer that reports os/exec commands built
// from untrusted input using intraprocedural taint analysis.
package cmdinject

import (
	"go/token"
	"go/types"
	"path"
	"strings"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/passes/buildssa"
	"golang.org/x/tools/go/ssa"

	"github.com/eggnocent/sectool/internal/analysisutil"
	"github.com/eggnocent/sectool/internal/taint"
)

// Analyzer reports exec.Command calls whose executable or shell command is
// derived from untrusted input.
var Analyzer = &analysis.Analyzer{
	Name:     "cmdinject",
	Doc:      "reports command execution built from untrusted input (intraprocedural taint analysis)",
	Requires: []*analysis.Analyzer{buildssa.Analyzer},
	Run:      run,
}

var shellPrograms = map[string]bool{
	"sh":             true,
	"bash":           true,
	"zsh":            true,
	"dash":           true,
	"ksh":            true,
	"csh":            true,
	"tcsh":           true,
	"fish":           true,
	"cmd":            true,
	"cmd.exe":        true,
	"powershell":     true,
	"powershell.exe": true,
	"pwsh":           true,
}

func run(pass *analysis.Pass) (any, error) {
	rep := analysisutil.NewReporter(pass)

	taint.Run(pass, func(c *ssa.CallCommon, fn *types.Func, tainted map[ssa.Value]bool, pos token.Pos) {
		if fn.Pkg() == nil || fn.Pkg().Path() != "os/exec" {
			return
		}
		if fn.Name() != "Command" && fn.Name() != "CommandContext" {
			return
		}
		args := taint.ExplicitArgs(c)
		if fn.Name() == "CommandContext" {
			if len(args) < 2 {
				return
			}
			args = args[1:]
		}
		if len(args) == 0 {
			return
		}

		// The executable itself comes from an untrusted source.
		if tainted[args[0]] {
			rep.Reportf(pos, "CWE-78", "command executable is derived from untrusted input")
			return
		}

		// Passing untrusted arguments to a fixed, non-shell program is not
		// command injection. Only shell interpreters are flagged.
		prog, ok := taint.ConstantString(args[0])
		if !ok {
			return
		}
		base := path.Base(strings.ReplaceAll(prog, `\`, "/"))
		if !shellPrograms[strings.ToLower(base)] {
			return
		}
		for _, a := range args[1:] {
			if tainted[a] {
				rep.Reportf(pos, "CWE-78", "shell command is built from untrusted input")
				return
			}
		}
	})
	return nil, nil
}
