package main

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"github.com/eggnocent/sectool/internal/baseline"
)

const (
	defaultBaselineFile = ".sectool-baseline.json"
	baselineUsage       = "usage: sectool baseline [-o file] [sectool flags] packages..."
)

var cweSuffixRe = regexp.MustCompile(`\(CWE-([0-9]+)\)$`)

// runBaseline implements "sectool baseline". It runs the analysis driver in
// JSON mode and records stable fingerprints of the findings.
func runBaseline(args []string) int {
	outPath := defaultBaselineFile
	rest := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "-o" || arg == "--out" || arg == "-out":
			if i+1 >= len(args) {
				fmt.Fprintln(os.Stderr, baselineUsage)
				return 1
			}
			i++
			outPath = args[i]
		case strings.HasPrefix(arg, "-o=") || strings.HasPrefix(arg, "--out=") || strings.HasPrefix(arg, "-out="):
			outPath = strings.SplitN(arg, "=", 2)[1]
		default:
			rest = append(rest, arg)
		}
	}
	if outPath == "" {
		fmt.Fprintln(os.Stderr, baselineUsage)
		return 1
	}
	if len(rest) == 0 {
		fmt.Fprintln(os.Stderr, baselineUsage)
		return 1
	}

	exe, err := os.Executable()
	if err != nil {
		fmt.Fprintln(os.Stderr, "sectool baseline:", err)
		return 1
	}
	cmd := exec.Command(exe, append([]string{"-json"}, rest...)...)
	// Do not filter existing baseline entries while recording a new baseline.
	cmd.Env = append(os.Environ(), "SECTOOL_NO_BASELINE=1")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	if err := cmd.Run(); err != nil {
		var exitErr *exec.ExitError
		if !errors.As(err, &exitErr) || exitErr.ExitCode() != 3 {
			os.Stderr.Write(stderr.Bytes())
			fmt.Fprintln(os.Stderr, "sectool baseline:", err)
			return 1
		}
	}
	if stderr.Len() > 0 {
		os.Stderr.Write(stderr.Bytes())
	}

	cwd, err := os.Getwd()
	if err != nil {
		fmt.Fprintln(os.Stderr, "sectool baseline:", err)
		return 1
	}
	findings, err := baselineFindings(stdout.Bytes(), cwd)
	if err != nil {
		fmt.Fprintln(os.Stderr, "sectool baseline:", err)
		return 1
	}
	if err := baseline.Write(outPath, findings); err != nil {
		fmt.Fprintln(os.Stderr, "sectool baseline:", err)
		return 1
	}
	fmt.Printf("recorded %d findings in %s\n", len(findings), outPath)
	return 0
}

type driverDiagnostic struct {
	Posn    string `json:"posn"`
	End     string `json:"end"`
	Message string `json:"message"`
}

// baselineFindings converts analysis driver JSON output into baseline entries.
func baselineFindings(data []byte, baseDir string) ([]baseline.Finding, error) {
	var tree map[string]map[string]json.RawMessage
	if err := json.Unmarshal(data, &tree); err != nil {
		return nil, fmt.Errorf("decode analysis JSON: %w", err)
	}
	var findings []baseline.Finding
	for _, pkg := range tree {
		for analyzer, raw := range pkg {
			trimmed := strings.TrimSpace(string(raw))
			if !strings.HasPrefix(trimmed, "[") {
				var ae struct {
					Error string `json:"error"`
				}
				if err := json.Unmarshal(raw, &ae); err == nil && ae.Error != "" {
					return nil, fmt.Errorf("analyzer %s: %s", analyzer, ae.Error)
				}
				continue
			}
			var diags []driverDiagnostic
			if err := json.Unmarshal(raw, &diags); err != nil {
				return nil, fmt.Errorf("decode %s diagnostics: %w", analyzer, err)
			}
			for _, d := range diags {
				file, line, _, ok := parsePosn(d.Posn)
				if !ok {
					return nil, fmt.Errorf("invalid position %q in analyzer %s", d.Posn, analyzer)
				}
				absFile := file
				if !filepath.IsAbs(absFile) {
					absFile = filepath.Join(baseDir, absFile)
				}
				rel := baseline.RelativePath(file, baseDir)
				cwe := cweFromMessage(d.Message)
				findings = append(findings, baseline.Finding{
					Fingerprint: baseline.Fingerprint(rel, baseline.SourceLine(absFile, line), cwe, d.Message),
					File:        rel,
					CWE:         cwe,
					Message:     d.Message,
				})
			}
		}
	}
	sort.SliceStable(findings, func(i, j int) bool {
		a, b := findings[i], findings[j]
		if a.File != b.File {
			return a.File < b.File
		}
		if a.Message != b.Message {
			return a.Message < b.Message
		}
		return a.Fingerprint < b.Fingerprint
	})
	return findings, nil
}

func cweFromMessage(msg string) string {
	m := cweSuffixRe.FindStringSubmatch(msg)
	if m == nil {
		return ""
	}
	return "CWE-" + m[1]
}

// parsePosn parses "file:line:column" as produced by go/token.Position.
func parsePosn(s string) (file string, line, col int, ok bool) {
	if s == "" {
		return "", 0, 0, false
	}
	i := strings.LastIndexByte(s, ':')
	if i < 0 {
		return "", 0, 0, false
	}
	j := strings.LastIndexByte(s[:i], ':')
	if j < 0 {
		return "", 0, 0, false
	}
	ln, err1 := strconv.Atoi(s[j+1 : i])
	cl, err2 := strconv.Atoi(s[i+1:])
	if err1 != nil || err2 != nil || ln <= 0 || cl <= 0 {
		return "", 0, 0, false
	}
	return s[:j], ln, cl, true
}
