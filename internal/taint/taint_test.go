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

func newTestAnalyzer(pkgName string) *analysis.Analyzer {
	return &analysis.Analyzer{
		Name:     "taintflowtest",
		Doc:      "test harness for the shared taint engine",
		Requires: []*analysis.Analyzer{taint.Analyzer},
		Run: func(pass *analysis.Pass) (any, error) {
			report := func(sink taint.Sink, name string) {
				taint.Check(pass, sink, func(c *ssa.CallCommon, fn *types.Func, tainted func(ssa.Value) bool, pos token.Pos) {
					if fn.Pkg() == nil || fn.Pkg().Name() != pkgName || fn.Name() != name {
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
			report(taint.SinkXSS, "sinkXSS")
			report(taint.SinkLog, "sinkLog")
			report(taint.SinkCORS, "sinkCORS")
			return nil, nil
		},
	}
}

func TestTaintEngine(t *testing.T) {
	analysistest.Run(t, analysistest.TestData(), newTestAnalyzer("flow"), "flow")
}

func TestCrossPackageTaint(t *testing.T) {
	analysistest.Run(t, analysistest.TestData(), newTestAnalyzer("crosspkg"), "crosspkg")
}

func TestValidationGuards(t *testing.T) {
	analysistest.Run(t, analysistest.TestData(), newTestAnalyzer("guard"), "guard")
}

func TestConfigureSanitizers(t *testing.T) {
	if err := taint.ConfigureSanitizers(map[string][]string{
		"path":     {"custom.safeName"},
		"redirect": {"custom.safeRedirect"},
		"xss":      {"custom.safeHTML"},
		"log":      {"custom.safeLog"},
		"cors":     {"custom.safeCORS"},
	}); err != nil {
		t.Fatalf("ConfigureSanitizers: %v", err)
	}
	analysistest.Run(t, analysistest.TestData(), newTestAnalyzer("custom"), "custom")
}

func TestConfigureSanitizersRejectsBadInput(t *testing.T) {
	if err := taint.ConfigureSanitizers(map[string][]string{"bogus": {"pkg.F"}}); err == nil {
		t.Error("expected error for unknown sink")
	}
	for _, fn := range []string{"", "missingdot", "pkg."} {
		if err := taint.ConfigureSanitizers(map[string][]string{"path": {fn}}); err == nil {
			t.Errorf("expected error for function %q", fn)
		}
	}
}

func TestAdvancedTaint(t *testing.T) {
	analysistest.Run(t, analysistest.TestData(), newTestAnalyzer("advanced"), "advanced")
}

func TestPaketASinks(t *testing.T) {
	analysistest.Run(t, analysistest.TestData(), newTestAnalyzer("sinks"), "sinks")
}
