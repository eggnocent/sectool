package taint_test

import (
	"go/token"
	"go/types"
	"testing"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/analysistest"
	"golang.org/x/tools/go/ssa"

	"github.com/eggnocent/sectool/internal/taint"
)

var testAnalyzer = &analysis.Analyzer{
	Name:     "taintflowtest",
	Doc:      "test harness for the shared taint engine",
	Requires: []*analysis.Analyzer{taint.Analyzer},
	Run: func(pass *analysis.Pass) (any, error) {
		report := func(sink taint.Sink, name string) {
			taint.Check(pass, sink, func(c *ssa.CallCommon, fn *types.Func, tainted func(ssa.Value) bool, pos token.Pos) {
				if fn.Pkg() == nil || fn.Pkg().Name() != "flow" || fn.Name() != name {
					return
				}
				args := taint.ExplicitArgs(c)
				if len(args) > 0 && tainted(args[0]) {
					pass.Reportf(pos, "tainted %s", name)
				}
			})
		}
		report(taint.SinkPath, "sinkPath")
		report(taint.SinkSQL, "sinkSQL")
		report(taint.SinkRedirect, "sinkRedirect")
		return nil, nil
	},
}

func TestTaintEngine(t *testing.T) {
	analysistest.Run(t, analysistest.TestData(), testAnalyzer, "flow")
}
