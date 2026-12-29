package main

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// TestScanGo127Module guards against regressions in toolchain compatibility:
// sectool must be able to load a Go 1.27 module and analyze Go 1.26/1.27
// syntax, including generic methods, new(expr), and encoding/json/v2.
func TestScanGo127Module(t *testing.T) {
	root := t.TempDir()
	exe := "sectool"
	if runtime.GOOS == "windows" {
		exe += ".exe"
	}
	bin := filepath.Join(root, exe)

	build := exec.Command("go", "build", "-o", bin, ".")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build sectool: %v\n%s", err, out)
	}

	module := filepath.Join(root, "modern")
	if err := os.MkdirAll(module, 0o755); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		"go.mod": "module example.com/modern\n\ngo 1.27.0\n",
		"modern.go": `package modern

import (
	"crypto/tls"
	json "encoding/json/v2"
)

type Box struct{ V int }

// Generic methods are a Go 1.27 language feature.
func (b Box) Get[T any](v T) T { return v }

func Parse(data []byte) (Box, error) {
	var b Box
	err := json.Unmarshal(data, &b)
	return b, err
}

// new(expr) is a Go 1.26 language feature.
var N = new(1)

func Insecure() *tls.Config {
	return &tls.Config{InsecureSkipVerify: true}
}
`,
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(module, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	cmd := exec.Command(bin, "-test=false", "./...")
	cmd.Dir = module
	out, err := cmd.CombinedOutput()
	var exitErr *exec.ExitError
	if !errors.As(err, &exitErr) {
		t.Fatalf("sectool on Go 1.27 module: err=%v, want exit status 3\n%s", err, out)
	}
	if exitErr.ExitCode() != 3 {
		t.Fatalf("sectool on Go 1.27 module: exit=%d, want 3\n%s", exitErr.ExitCode(), out)
	}
	if !strings.Contains(string(out), "CWE-295") {
		t.Fatalf("sectool on Go 1.27 module: missing CWE-295 diagnostic\n%s", out)
	}
}
