package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"

	"github.com/eggnocent/sectool/internal/sarif"
)

// runSarif implements the "sectool sarif" subcommand. It runs the analysis
// driver in JSON mode and converts its output to a SARIF 2.1.0 log on stdout.
// It exits 0 when analysis succeeds, even if diagnostics were found.
func runSarif(args []string) int {
	exe, err := os.Executable()
	if err != nil {
		fmt.Fprintln(os.Stderr, "sectool sarif:", err)
		return 1
	}

	cmd := exec.Command(exe, append([]string{"-json"}, args...)...)
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		os.Stderr.Write(stderr.Bytes())
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			return exitErr.ExitCode()
		}
		fmt.Fprintln(os.Stderr, "sectool sarif:", err)
		return 1
	}
	if stderr.Len() > 0 {
		os.Stderr.Write(stderr.Bytes())
	}

	wd, err := os.Getwd()
	if err != nil {
		wd = ""
	}
	log, err := sarif.ConvertWithVersion(stdout.Bytes(), wd, version)
	if err != nil {
		fmt.Fprintln(os.Stderr, "sectool sarif:", err)
		return 1
	}
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	enc.SetEscapeHTML(false)
	if err := enc.Encode(log); err != nil {
		fmt.Fprintln(os.Stderr, "sectool sarif:", err)
		return 1
	}
	return 0
}
