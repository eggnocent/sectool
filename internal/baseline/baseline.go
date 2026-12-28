// Package baseline records and matches diagnostic fingerprints so existing
// findings can be suppressed while new findings are still reported.
package baseline

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
)

// Version is the baseline file format version.
const Version = 1

// Finding is one recorded baseline entry. Fingerprint is the matching key;
// File, CWE, and Message are metadata for people reviewing the file.
type Finding struct {
	Fingerprint string `json:"fingerprint"`
	File        string `json:"file"`
	CWE         string `json:"cwe,omitempty"`
	Message     string `json:"message"`
}

// File is the on-disk baseline format.
type File struct {
	Version  int       `json:"version"`
	Findings []Finding `json:"findings"`
}

// Fingerprint returns a stable hash of a diagnostic identity. The source line
// text is included instead of the line number so unrelated edits above the
// finding do not invalidate the baseline.
func Fingerprint(relFile, lineText, cwe, message string) string {
	h := sha256.New()
	fmt.Fprintf(h, "%s\x00%s\x00%s\x00%s", filepath.ToSlash(relFile), lineText, cwe, message)
	return "sha256:" + hex.EncodeToString(h.Sum(nil))
}

// RelativePath returns file relative to baseDir when it is inside baseDir, and
// a cleaned slash-separated path otherwise.
func RelativePath(file, baseDir string) string {
	file = filepath.Clean(file)
	if baseDir != "" {
		baseDir = filepath.Clean(baseDir)
		abs := file
		if !filepath.IsAbs(abs) {
			abs = filepath.Join(baseDir, abs)
		}
		if rel, err := filepath.Rel(baseDir, abs); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return filepath.ToSlash(rel)
		}
		return filepath.ToSlash(abs)
	}
	return filepath.ToSlash(file)
}

// SourceLine returns the trimmed source text at a 1-based line number, or an
// empty string when the file or line cannot be read.
func SourceLine(filename string, line int) string {
	if line <= 0 {
		return ""
	}
	data, err := os.ReadFile(filename)
	if err != nil {
		return ""
	}
	lines := bytes.Split(data, []byte{'\n'})
	if line > len(lines) {
		return ""
	}
	return strings.TrimSpace(strings.TrimSuffix(string(lines[line-1]), "\r"))
}

// Load reads and validates a baseline file.
func Load(path string) (*File, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var file File
	if err := dec.Decode(&file); err != nil {
		return nil, fmt.Errorf("decode baseline %s: %w", path, err)
	}
	if file.Version != Version {
		return nil, fmt.Errorf("unsupported baseline version %d in %s (want %d)", file.Version, path, Version)
	}
	for i, f := range file.Findings {
		if strings.TrimSpace(f.Fingerprint) == "" {
			return nil, fmt.Errorf("finding %d in baseline %s has no fingerprint", i+1, path)
		}
	}
	return &file, nil
}

// Write writes a sorted baseline file.
func Write(path string, findings []Finding) error {
	sorted := append([]Finding(nil), findings...)
	sort.SliceStable(sorted, func(i, j int) bool {
		a, b := sorted[i], sorted[j]
		if a.File != b.File {
			return a.File < b.File
		}
		if a.Message != b.Message {
			return a.Message < b.Message
		}
		return a.Fingerprint < b.Fingerprint
	})
	file := File{Version: Version, Findings: sorted}
	data, err := json.MarshalIndent(file, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	if dir := filepath.Dir(path); dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			return err
		}
	}
	return os.WriteFile(path, data, 0o644)
}

// Matcher suppresses findings recorded in a baseline. It consumes one entry
// per matching diagnostic so duplicate entries are preserved.
type Matcher struct {
	mu        sync.Mutex
	remaining map[string]int
}

// NewMatcher returns a matcher for file, or nil when file has no findings.
func NewMatcher(file *File) *Matcher {
	if file == nil || len(file.Findings) == 0 {
		return nil
	}
	m := &Matcher{remaining: make(map[string]int, len(file.Findings))}
	for _, f := range file.Findings {
		m.remaining[f.Fingerprint]++
	}
	return m
}

// Match reports whether a diagnostic matches a remaining baseline entry.
func (m *Matcher) Match(relFile, lineText, cwe, message string) bool {
	if m == nil {
		return false
	}
	fp := Fingerprint(relFile, lineText, cwe, message)
	m.mu.Lock()
	defer m.mu.Unlock()
	n := m.remaining[fp]
	if n == 0 {
		return false
	}
	if n == 1 {
		delete(m.remaining, fp)
	} else {
		m.remaining[fp] = n - 1
	}
	return true
}
