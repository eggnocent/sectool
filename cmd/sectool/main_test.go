package main

import (
	"fmt"
	"go/parser"
	"go/token"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"golang.org/x/tools/go/analysis"

	"github.com/eggnocent/sectool/internal/baseline"
	"github.com/eggnocent/sectool/internal/config"
)

func TestExtractGlobalFlags(t *testing.T) {
	args := []string{"-config", ".sectool.json", "-baseline=base.json", "-test=false", "./..."}
	rest, flags, err := extractGlobalFlags(args)
	if err != nil {
		t.Fatalf("extractGlobalFlags: %v", err)
	}
	if !reflect.DeepEqual(rest, []string{"-test=false", "./..."}) {
		t.Errorf("rest = %v", rest)
	}
	if !flags.hasConfig || flags.configPath != ".sectool.json" || !flags.hasBaseline || flags.baselinePath != "base.json" {
		t.Errorf("flags = %+v", flags)
	}
	if _, _, err := extractGlobalFlags([]string{"-config"}); err == nil {
		t.Error("expected error for missing config value")
	}
	if _, _, err := extractGlobalFlags([]string{"-baseline="}); err == nil {
		t.Error("expected error for empty baseline value")
	}
}

func TestSelectAnalyzers(t *testing.T) {
	all := allAnalyzers()
	kept, err := selectAnalyzers(all, []string{"weakcrypto", "tlsconfig"})
	if err != nil {
		t.Fatalf("selectAnalyzers: %v", err)
	}
	if len(kept) != len(all)-2 {
		t.Errorf("kept %d analyzers, want %d", len(kept), len(all)-2)
	}
	for _, a := range kept {
		if a.Name == "weakcrypto" || a.Name == "tlsconfig" {
			t.Errorf("disabled analyzer %q was kept", a.Name)
		}
	}
	if _, err := selectAnalyzers(all, []string{"nope"}); err == nil {
		t.Error("expected error for unknown analyzer")
	}
}

func TestBaselineFindings(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "pkg", "a.go")
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("package a\n\nfunc f() {\n\tdb.Query(q)\n}\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	msg := "SQL query is built from untrusted input; use parameterized queries (CWE-89)"
	posn := path + ":4:2"
	input := fmt.Sprintf(`{"pkg": {"sqlinject": [{"posn": %q, "end": %q, "message": %q}]}}`, posn, posn, msg)
	findings, err := baselineFindings([]byte(input), dir)
	if err != nil {
		t.Fatalf("baselineFindings: %v", err)
	}
	if len(findings) != 1 {
		t.Fatalf("got %d findings, want 1", len(findings))
	}
	f := findings[0]
	if f.File != "pkg/a.go" || f.CWE != "CWE-89" || f.Message != msg {
		t.Errorf("finding = %+v", f)
	}
	wantFP := baseline.Fingerprint("pkg/a.go", "db.Query(q)", "CWE-89", msg)
	if f.Fingerprint != wantFP {
		t.Errorf("fingerprint = %q, want %q", f.Fingerprint, wantFP)
	}

	if _, err := baselineFindings([]byte(`{"pkg":{"a":{"error":"boom"}}}`), dir); err == nil {
		t.Error("expected analyzer error to propagate")
	}
	if _, err := baselineFindings([]byte(`{"pkg":{"a":[{"posn":"bad","message":"x"}]}}`), dir); err == nil {
		t.Error("expected invalid position error")
	}
}

func TestMakeDiagnosticFilter(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "a.go")
	src := "package a\n\nfunc f() {\n\tsink()\n}\n"
	if err := os.WriteFile(path, []byte(src), 0o644); err != nil {
		t.Fatal(err)
	}
	fset := token.NewFileSet()
	astFile, err := parser.ParseFile(fset, path, src, 0)
	if err != nil {
		t.Fatal(err)
	}
	tokFile := fset.File(astFile.Pos())
	pos := tokFile.Pos(strings.Index(src, "sink()"))
	pass := &analysis.Pass{Fset: fset}

	cfgFile := filepath.Join(dir, ".sectool.json")
	if err := os.WriteFile(cfgFile, []byte(`{"exclude":["**/ignored.go"]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := config.Load(cfgFile)
	if err != nil {
		t.Fatal(err)
	}
	msg := "SQL (CWE-89)"
	bf := &baseline.File{Version: baseline.Version, Findings: []baseline.Finding{
		{Fingerprint: baseline.Fingerprint("a.go", "sink()", "CWE-89", msg), File: "a.go", CWE: "CWE-89", Message: msg},
	}}
	filter := makeDiagnosticFilter(cfg, baseline.NewMatcher(bf), dir)
	if filter(pass, pos, "CWE-89", msg) != true {
		t.Error("baseline finding was not filtered")
	}
	if filter(pass, pos, "CWE-89", msg) != false {
		t.Error("baseline entry should only be consumed once")
	}
	if filter(pass, pos, "CWE-22", "Path (CWE-22)") != false {
		t.Error("unrelated diagnostic was filtered")
	}

	excludeCfgFile := filepath.Join(dir, "exclude.json")
	if err := os.WriteFile(excludeCfgFile, []byte(`{"exclude":["**/a.go"]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	excludeCfg, err := config.Load(excludeCfgFile)
	if err != nil {
		t.Fatal(err)
	}
	filter = makeDiagnosticFilter(excludeCfg, nil, dir)
	if !filter(pass, pos, "CWE-89", msg) {
		t.Error("excluded file diagnostic was not filtered")
	}
}

func TestVersionInfo(t *testing.T) {
	oldVersion, oldCommit := version, commit
	t.Cleanup(func() { version, commit = oldVersion, oldCommit })
	version, commit = "v1.2.3", ""
	if got := versionInfo(); got != "v1.2.3" {
		t.Errorf("versionInfo = %q", got)
	}
	commit = "abc123"
	if got := versionInfo(); got != "v1.2.3 (abc123)" {
		t.Errorf("versionInfo with commit = %q", got)
	}
}
