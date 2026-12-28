// Package ssrf defines an analyzer that reports outbound HTTP requests whose
// URL is derived from untrusted input.
package ssrf

import (
	"go/token"
	"go/types"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/passes/buildssa"
	"golang.org/x/tools/go/ssa"

	"github.com/eggnocent/sectool/internal/analysisutil"
	"github.com/eggnocent/sectool/internal/taint"
)

// Analyzer reports net/http requests to URLs built from untrusted input.
var Analyzer = &analysis.Analyzer{
	Name:     "ssrf",
	Doc:      "reports outbound HTTP requests whose URL is built from untrusted input (intraprocedural taint analysis)",
	Requires: []*analysis.Analyzer{buildssa.Analyzer},
	Run:      run,
}

// packageFuncs maps net/http package functions to the index of their URL argument.
var packageFuncs = map[string]int{
	"Get":                   0,
	"Head":                  0,
	"Post":                  0,
	"PostForm":              0,
	"NewRequest":            1,
	"NewRequestWithContext": 2,
}

// clientMethods maps *http.Client methods to the index of their URL argument.
var clientMethods = map[string]bool{
	"Get":      true,
	"Head":     true,
	"Post":     true,
	"PostForm": true,
}

func run(pass *analysis.Pass) (any, error) {
	rep := analysisutil.NewReporter(pass)

	taint.Run(pass, func(c *ssa.CallCommon, fn *types.Func, tainted map[ssa.Value]bool, pos token.Pos) {
		if fn.Pkg() == nil || fn.Pkg().Path() != "net/http" {
			return
		}
		args := taint.ExplicitArgs(c)
		if idx, ok := packageFuncs[fn.Name()]; ok && isPackageFunc(fn) {
			if idx < len(args) && tainted[args[idx]] {
				rep.Reportf(pos, "CWE-918", "http.%s URL is built from untrusted input; validate against an allowlist of hosts and schemes", fn.Name())
			}
			return
		}
		if clientMethods[fn.Name()] && isClientMethod(fn) {
			if len(args) > 0 && tainted[args[0]] {
				rep.Reportf(pos, "CWE-918", "http.Client.%s URL is built from untrusted input; validate against an allowlist of hosts and schemes", fn.Name())
			}
		}
	})
	return nil, nil
}

func isPackageFunc(fn *types.Func) bool {
	sig, ok := fn.Type().(*types.Signature)
	return ok && sig.Recv() == nil
}

func isClientMethod(fn *types.Func) bool {
	sig, ok := fn.Type().(*types.Signature)
	if !ok || sig.Recv() == nil {
		return false
	}
	return analysisutil.IsNamed(sig.Recv().Type(), "net/http", "Client")
}
