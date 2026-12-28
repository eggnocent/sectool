package analysisutil

import (
	"go/token"
	"testing"

	"golang.org/x/tools/go/analysis"
)

func TestFilterDropsDiagnosticsAfterSuppression(t *testing.T) {
	fset := token.NewFileSet()
	file := fset.AddFile("a.go", -1, 20)
	pos := file.Pos(1)
	var got []analysis.Diagnostic
	pass := &analysis.Pass{
		Fset:   fset,
		Report: func(d analysis.Diagnostic) { got = append(got, d) },
	}
	var filteredMsgs []string
	SetFilter(func(p *analysis.Pass, at token.Pos, cwe, msg string) bool {
		if p != pass || at != pos {
			t.Errorf("filter got wrong args: %p %v", p, at)
		}
		filteredMsgs = append(filteredMsgs, cwe+":"+msg)
		return msg == "drop me (CWE-89)"
	})
	t.Cleanup(func() { SetFilter(nil) })

	rep := NewReporter(pass)
	if rep.Reportf(pos, "CWE-89", "drop me") {
		t.Error("filtered Reportf returned true")
	}
	if !rep.Reportf(pos, "CWE-22", "keep me") {
		t.Error("kept Reportf returned false")
	}
	if len(got) != 1 || got[0].Message != "keep me (CWE-22)" {
		t.Fatalf("reported diagnostics = %+v, want only keep me", got)
	}
	if len(filteredMsgs) != 2 || filteredMsgs[0] != "CWE-89:drop me (CWE-89)" {
		t.Errorf("filter calls = %v", filteredMsgs)
	}
}
