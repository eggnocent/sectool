package baseline

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFingerprintUsesStableIdentity(t *testing.T) {
	a := Fingerprint("pkg/a.go", `db.Query("SELECT " + name)`, "CWE-89", "SQL query is built from untrusted input (CWE-89)")
	b := Fingerprint("pkg/a.go", `db.Query("SELECT " + name)`, "CWE-89", "SQL query is built from untrusted input (CWE-89)")
	if a != b || !strings.HasPrefix(a, "sha256:") {
		t.Fatalf("fingerprints differ: %q vs %q", a, b)
	}
	c := Fingerprint("pkg/a.go", `db.Query("SELECT 1")`, "CWE-89", "SQL query is built from untrusted input (CWE-89)")
	if a == c {
		t.Fatal("fingerprint did not change when source line changed")
	}
}

func TestRelativePath(t *testing.T) {
	base := filepath.Join(string(filepath.Separator), "work", "repo")
	if got := RelativePath(filepath.Join(base, "pkg", "a.go"), base); got != "pkg/a.go" {
		t.Errorf("RelativePath inside base = %q, want pkg/a.go", got)
	}
	if got := RelativePath("pkg/a.go", base); got != "pkg/a.go" {
		t.Errorf("RelativePath relative input = %q, want pkg/a.go", got)
	}
	outside := filepath.Join(string(filepath.Separator), "other", "b.go")
	if got := RelativePath(outside, base); got != "/other/b.go" {
		t.Errorf("RelativePath outside base = %q, want /other/b.go", got)
	}
}

func TestSourceLine(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "a.go")
	if err := os.WriteFile(path, []byte("first\r\n  second  \nthird\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := SourceLine(path, 2); got != "second" {
		t.Errorf("SourceLine(2) = %q, want second", got)
	}
	if got := SourceLine(path, 99); got != "" {
		t.Errorf("SourceLine(99) = %q, want empty", got)
	}
	if got := SourceLine(filepath.Join(dir, "missing.go"), 1); got != "" {
		t.Errorf("SourceLine(missing) = %q, want empty", got)
	}
}

func TestWriteLoadAndMatcher(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "nested", "baseline.json")
	line := "db.Query(q)"
	fp := Fingerprint("a.go", line, "CWE-89", "SQL (CWE-89)")
	entries := []Finding{
		{Fingerprint: fp, File: "a.go", CWE: "CWE-89", Message: "SQL (CWE-89)"},
		{Fingerprint: fp, File: "a.go", CWE: "CWE-89", Message: "SQL (CWE-89)"},
		{Fingerprint: Fingerprint("b.go", "os.Open(p)", "CWE-22", "Path (CWE-22)"), File: "b.go", CWE: "CWE-22", Message: "Path (CWE-22)"},
	}
	if err := Write(path, entries); err != nil {
		t.Fatalf("Write: %v", err)
	}
	file, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if file.Version != Version || len(file.Findings) != 3 {
		t.Fatalf("unexpected baseline: %+v", file)
	}
	m := NewMatcher(file)
	if !m.Match("a.go", line, "CWE-89", "SQL (CWE-89)") {
		t.Fatal("first matching duplicate was not suppressed")
	}
	if !m.Match("a.go", line, "CWE-89", "SQL (CWE-89)") {
		t.Fatal("second matching duplicate was not suppressed")
	}
	if m.Match("a.go", line, "CWE-89", "SQL (CWE-89)") {
		t.Fatal("third occurrence must not be suppressed")
	}
	if m.Match("a.go", "different line", "CWE-89", "SQL (CWE-89)") {
		t.Fatal("changed source line must not match")
	}
	if !m.Match("b.go", "os.Open(p)", "CWE-22", "Path (CWE-22)") {
		t.Fatal("second entry was not matched")
	}
}

func TestLoadRejectsInvalidBaselines(t *testing.T) {
	dir := t.TempDir()
	badVersion := filepath.Join(dir, "bad-version.json")
	if err := os.WriteFile(badVersion, []byte(`{"version":2,"findings":[]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(badVersion); err == nil {
		t.Fatal("expected error for unsupported version")
	}
	unknownField := filepath.Join(dir, "unknown.json")
	if err := os.WriteFile(unknownField, []byte(`{"version":1,"oops":true}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(unknownField); err == nil {
		t.Fatal("expected error for unknown field")
	}
	noFingerprint := filepath.Join(dir, "no-fp.json")
	if err := os.WriteFile(noFingerprint, []byte(`{"version":1,"findings":[{"message":"x"}]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(noFingerprint); err == nil {
		t.Fatal("expected error for missing fingerprint")
	}
}
