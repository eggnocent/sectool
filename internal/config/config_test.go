package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestLoad(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, ".sectool.json")
	data := `{
		"disable": ["weakcrypto", " tlsconfig "],
		"exclude": ["**/vendor/**", "**/*_test.go", "*.gen.go"],
		"baseline": "baselines/old.json",
		"sanitizers": {
			"path": ["example.com/app/files.CleanName"],
			"redirect": [" example.com/app/files.SafeRedirect "]
		}
	}`
	if err := os.WriteFile(path, []byte(data), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(cfg.Disable) != 2 || cfg.Disable[0] != "weakcrypto" || cfg.Disable[1] != "tlsconfig" {
		t.Errorf("Disable = %v", cfg.Disable)
	}
	if want := filepath.Join(dir, "baselines", "old.json"); cfg.Baseline != want {
		t.Errorf("Baseline = %q, want %q", cfg.Baseline, want)
	}
	if got := cfg.Sanitizers["redirect"][0]; got != "example.com/app/files.SafeRedirect" {
		t.Errorf("sanitizer not trimmed: %q", got)
	}
	for _, rel := range []string{"vendor/x/a.go", "a/vendor/x/a.go", "pkg/a_test.go", "root_test.go", "root.gen.go"} {
		if !cfg.MatchExclude(rel) {
			t.Errorf("expected %q to be excluded", rel)
		}
	}
	for _, rel := range []string{"pkg/a.go", "vendor.go"} {
		if cfg.MatchExclude(rel) {
			t.Errorf("expected %q not to be excluded", rel)
		}
	}
}

func TestGlobRegexp(t *testing.T) {
	tests := []struct {
		pattern string
		path    string
		want    bool
	}{
		{"*.go", "a.go", true},
		{"*.go", "pkg/a.go", false},
		{"**/*.go", "a.go", true},
		{"**/*.go", "pkg/sub/a.go", true},
		{"vendor/**", "vendor/a/b.go", true},
		{"vendor/**", "vendor/a.go", true},
		{"vendor/**", "app/vendor/a.go", false},
		{"pkg/*/gen.go", "pkg/a/gen.go", true},
		{"pkg/*/gen.go", "pkg/a/b/gen.go", false},
		{"p?c.go", "pac.go", true},
		{"p?c.go", "p/c.go", false},
		{"a+b.go", "a+b.go", true},
		{"a+b.go", "aab.go", false},
	}
	for _, tt := range tests {
		re, err := GlobRegexp(tt.pattern)
		if err != nil {
			t.Fatalf("GlobRegexp(%q): %v", tt.pattern, err)
		}
		if got := re.MatchString(tt.path); got != tt.want {
			t.Errorf("GlobRegexp(%q).Match(%q) = %v, want %v", tt.pattern, tt.path, got, tt.want)
		}
	}
}

func TestLoadRejectsBadConfig(t *testing.T) {
	dir := t.TempDir()
	cases := []string{
		`{"version":1}`,
		`{"exclude":[""]}`,
		`{"disable":[""]}`,
		`{"sanitizers":{"path":[]}}`,
		`{"sanitizers":{"path":[""]}}`,
		`{"sanitizers":{"":["pkg.F"]}}`,
		`{"disable":["a"]} trailing`,
	}
	for i, data := range cases {
		path := filepath.Join(dir, "bad"+string(rune('a'+i))+".json")
		if err := os.WriteFile(path, []byte(data), 0o644); err != nil {
			t.Fatal(err)
		}
		if _, err := Load(path); err == nil {
			t.Errorf("case %q: expected error", data)
		}
	}
	if _, err := Load(filepath.Join(dir, "missing.json")); err == nil {
		t.Error("expected error for missing file")
	}
}
