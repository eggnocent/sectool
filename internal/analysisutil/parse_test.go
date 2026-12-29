package analysisutil

import "testing"

func TestParsePosition(t *testing.T) {
	file, line, col, ok := ParsePosition("/work/pkg/a.go:12:34")
	if !ok || file != "/work/pkg/a.go" || line != 12 || col != 34 {
		t.Errorf("ParsePosition = (%q, %d, %d, %v)", file, line, col, ok)
	}
	for _, bad := range []string{"", "nocolon", "file:1", "file:0:1", "file:1:0", "file:x:1", "file:1:y"} {
		if _, _, _, ok := ParsePosition(bad); ok {
			t.Errorf("ParsePosition(%q) unexpectedly succeeded", bad)
		}
	}
}

func TestCWESuffix(t *testing.T) {
	if got := CWESuffix("SQL query (CWE-89)"); got != "CWE-89" {
		t.Errorf("CWESuffix = %q, want CWE-89", got)
	}
	if got := CWESuffix("no suffix"); got != "" {
		t.Errorf("CWESuffix = %q, want empty", got)
	}
}
