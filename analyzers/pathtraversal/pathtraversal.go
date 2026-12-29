// Package pathtraversal defines an analyzer that reports filesystem and
// archive extraction operations whose path is derived from untrusted input.
package pathtraversal

import (
	"go/token"
	"go/types"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/ssa"

	"github.com/eggnocent/sectool/internal/analysisutil"
	"github.com/eggnocent/sectool/internal/taint"
)

// Analyzer reports os, archive, and net/http file operations that use a
// tainted path.
var Analyzer = &analysis.Analyzer{
	Name:     "pathtraversal",
	Doc:      "reports filesystem and archive operations whose path is built from untrusted input (taint analysis)",
	Requires: []*analysis.Analyzer{taint.Analyzer},
	Run:      run,
}

// osPathArg records the argument index of the path parameter for os functions.
var osPathArg = map[string]int{
	"Open":       0,
	"OpenFile":   0,
	"OpenRoot":   0,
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

// ioutilPathArg records the argument index of the path parameter for the
// deprecated io/ioutil helpers still common in older Go code.
var ioutilPathArg = map[string]int{
	"ReadFile":  0,
	"WriteFile": 0,
	"ReadDir":   0,
	"TempFile":  0,
	"TempDir":   0,
}

func run(pass *analysis.Pass) (any, error) {
	rep := analysisutil.NewReporter(pass)

	taint.Check(pass, taint.SinkPath, func(c *ssa.CallCommon, fn *types.Func, tainted func(ssa.Value) bool, pos token.Pos) {
		if fn.Pkg() == nil {
			return
		}
		args := taint.ExplicitArgs(c)
		switch fn.Pkg().Path() {
		case "os":
			// Methods on os.Root are name-confined to their root directory
			// and are safe to pass untrusted relative paths to.
			if !analysisutil.IsPackageFunc(fn) {
				return
			}
			idx, ok := osPathArg[fn.Name()]
			if !ok || idx >= len(args) || !tainted(args[idx]) {
				return
			}
			rep.Reportf(pos, "CWE-22", "os.%s path is built from untrusted input; validate or sanitize it (e.g. filepath.Base) and confine it to a base directory or use os.OpenRoot/os.Root", fn.Name())
		case "io/ioutil":
			if !analysisutil.IsPackageFunc(fn) {
				return
			}
			idx, ok := ioutilPathArg[fn.Name()]
			if !ok || idx >= len(args) || !tainted(args[idx]) {
				return
			}
			rep.Reportf(pos, "CWE-22", "ioutil.%s path is built from untrusted input; validate or sanitize it (e.g. filepath.Base) and confine it to a base directory or use os.Root", fn.Name())
		case "archive/zip":
			if !analysisutil.IsPackageFunc(fn) || fn.Name() != "OpenReader" || len(args) == 0 || !tainted(args[0]) {
				return
			}
			rep.Reportf(pos, "CWE-22", "zip.OpenReader path is built from untrusted input; validate or sanitize it (e.g. filepath.Base) and confine extraction with os.Root")
		case "net/http":
			if !analysisutil.IsPackageFunc(fn) {
				return
			}
			idx := -1
			switch fn.Name() {
			case "ServeFile":
				idx = 2
			case "ServeFileFS":
				idx = 3
			}
			if idx < 0 || idx >= len(args) || !tainted(args[idx]) {
				return
			}
			rep.Reportf(pos, "CWE-22", "http.%s path is built from untrusted input; validate or sanitize the path or serve files from os.Root.FS()", fn.Name())
		}
	})
	return nil, nil
}
