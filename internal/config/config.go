// Package config loads optional sectool project configuration.
package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// DefaultFile is the project configuration file looked up in the working
// directory when no -config flag is given.
const DefaultFile = ".sectool.json"

// File is the JSON schema accepted in a project config file.
type File struct {
	Disable    []string            `json:"disable,omitempty"`
	Exclude    []string            `json:"exclude,omitempty"`
	Baseline   string              `json:"baseline,omitempty"`
	Sanitizers map[string][]string `json:"sanitizers,omitempty"`
}

// Config is a validated project configuration.
type Config struct {
	Disable    []string
	Baseline   string
	Sanitizers map[string][]string
	excludes   []*regexp.Regexp
}

// Load reads and validates a config file. A non-empty baseline path is
// resolved relative to the config file's directory.
func Load(path string) (*Config, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var raw File
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&raw); err != nil {
		return nil, fmt.Errorf("decode config %s: %w", path, err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return nil, fmt.Errorf("decode config %s: unexpected trailing data", path)
	}

	cfg := &Config{
		Baseline:   raw.Baseline,
		Sanitizers: raw.Sanitizers,
	}
	for _, name := range raw.Disable {
		name = strings.TrimSpace(name)
		if name == "" {
			return nil, fmt.Errorf("config %s: empty analyzer name in disable", path)
		}
		cfg.Disable = append(cfg.Disable, name)
	}
	for _, pattern := range raw.Exclude {
		pattern = strings.TrimSpace(pattern)
		if pattern == "" {
			return nil, fmt.Errorf("config %s: empty exclude pattern", path)
		}
		re, err := GlobRegexp(pattern)
		if err != nil {
			return nil, fmt.Errorf("config %s: invalid exclude pattern %q: %w", path, pattern, err)
		}
		cfg.excludes = append(cfg.excludes, re)
	}
	if cfg.Baseline != "" && !filepath.IsAbs(cfg.Baseline) {
		cfg.Baseline = filepath.Join(filepath.Dir(path), cfg.Baseline)
	}
	for sink, funcs := range cfg.Sanitizers {
		if strings.TrimSpace(sink) == "" {
			return nil, fmt.Errorf("config %s: empty sanitizer sink", path)
		}
		if len(funcs) == 0 {
			return nil, fmt.Errorf("config %s: sanitizer sink %q has no functions", path, sink)
		}
		cleaned := make([]string, len(funcs))
		for i, fn := range funcs {
			cleaned[i] = strings.TrimSpace(fn)
			if cleaned[i] == "" {
				return nil, fmt.Errorf("config %s: empty sanitizer function for sink %q", path, sink)
			}
		}
		cfg.Sanitizers[sink] = cleaned
	}
	return cfg, nil
}

// MatchExclude reports whether relPath matches any configured exclude glob.
// Patterns use doublestar ** to match across directories, * within one path
// segment, and ? for one non-slash character.
func (c *Config) MatchExclude(relPath string) bool {
	if c == nil || len(c.excludes) == 0 {
		return false
	}
	relPath = filepath.ToSlash(filepath.Clean(relPath))
	for _, re := range c.excludes {
		if re.MatchString(relPath) {
			return true
		}
	}
	return false
}

// GlobRegexp compiles a slash-separated path glob into an anchored regular
// expression. ** matches across directory separators, * matches within one
// segment, and ? matches one non-slash character.
func GlobRegexp(pattern string) (*regexp.Regexp, error) {
	p := filepath.ToSlash(pattern)
	var b strings.Builder
	b.WriteString("^")
	for i := 0; i < len(p); {
		switch p[i] {
		case '*':
			j := i
			for j < len(p) && p[j] == '*' {
				j++
			}
			if j-i > 1 {
				if j < len(p) && p[j] == '/' {
					b.WriteString("(?:.*/)?")
					j++
				} else {
					b.WriteString(".*")
				}
			} else {
				b.WriteString("[^/]*")
			}
			i = j
		case '?':
			b.WriteString("[^/]")
			i++
		default:
			b.WriteString(regexp.QuoteMeta(string(p[i])))
			i++
		}
	}
	b.WriteString("$")
	re, err := regexp.Compile(b.String())
	if err != nil {
		return nil, err
	}
	return re, nil
}
