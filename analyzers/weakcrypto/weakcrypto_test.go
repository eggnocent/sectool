package weakcrypto

import (
	"go/ast"
	"go/parser"
	"go/token"
	"strings"
	"testing"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/analysistest"

	"github.com/eggnocent/sectool/internal/analysisutil"
)

func TestAnalyzer(t *testing.T) {
	analysistest.Run(t, analysistest.TestData(), Analyzer, "a")
}

func TestGoDebugDirectives(t *testing.T) {
	src := `//go:debug tlsrsakex=1
//go:debug tls10server=0
//go:debug tls3des=1
package main
`
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "debug.go", src, parser.ParseComments)
	if err != nil {
		t.Fatal(err)
	}
	var diags []analysis.Diagnostic
	pass := &analysis.Pass{
		Analyzer: Analyzer,
		Fset:     fset,
		Files:    []*ast.File{file},
		Report:   func(d analysis.Diagnostic) { diags = append(diags, d) },
	}
	checkDebugDirectives(pass, analysisutil.NewReporter(pass))
	if len(diags) != 2 {
		t.Fatalf("got %d diagnostics, want 2: %+v", len(diags), diags)
	}
	if !strings.Contains(diags[0].Message, "tlsrsakex=1") || !strings.Contains(diags[1].Message, "tls3des=1") {
		t.Errorf("diagnostics = %+v", diags)
	}
	for _, d := range diags {
		if !strings.Contains(d.Message, "CWE-327") {
			t.Errorf("diagnostic missing CWE: %q", d.Message)
		}
	}
}
