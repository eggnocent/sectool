// Package sarif converts the JSON output of the analysis driver into SARIF
// 2.1.0 for ingestion by code scanning tools.
package sarif

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

const (
	Schema  = "https://json.schemastore.org/sarif-2.1.0.json"
	Version = "2.1.0"

	// DefaultVersion is reported when no explicit tool version is given.
	DefaultVersion = "0.1.0"
)

// Log is a SARIF log file.
type Log struct {
	Schema  string `json:"$schema"`
	Version string `json:"version"`
	Runs    []Run  `json:"runs"`
}

// Run is a single invocation of a tool.
type Run struct {
	Tool    Tool     `json:"tool"`
	Results []Result `json:"results"`
}

// Tool describes the producing tool.
type Tool struct {
	Driver Driver `json:"driver"`
}

// Driver describes the analysis tool and the rules it can report.
type Driver struct {
	Name            string `json:"name"`
	SemanticVersion string `json:"semanticVersion,omitempty"`
	Rules           []Rule `json:"rules"`
}

// Rule describes one reporting rule.
type Rule struct {
	ID               string         `json:"id"`
	Name             string         `json:"name,omitempty"`
	ShortDescription Message        `json:"shortDescription"`
	HelpURI          string         `json:"helpUri,omitempty"`
	Properties       map[string]any `json:"properties,omitempty"`
}

// Message is a SARIF message.
type Message struct {
	Text string `json:"text"`
}

// Result is a single finding.
type Result struct {
	RuleID    string     `json:"ruleId"`
	Level     string     `json:"level"`
	Message   Message    `json:"message"`
	Locations []Location `json:"locations"`
}

// Location is the source location of a finding.
type Location struct {
	PhysicalLocation PhysicalLocation `json:"physicalLocation"`
}

// PhysicalLocation identifies a file region.
type PhysicalLocation struct {
	ArtifactLocation ArtifactLocation `json:"artifactLocation"`
	Region           Region           `json:"region"`
}

// ArtifactLocation identifies a file.
type ArtifactLocation struct {
	URI string `json:"uri"`
}

// Region identifies a range of source text.
type Region struct {
	StartLine   int `json:"startLine"`
	StartColumn int `json:"startColumn"`
	EndLine     int `json:"endLine"`
	EndColumn   int `json:"endColumn"`
}

// analyzerDescriptions maps analyzer names to a short rule description.
var analyzerDescriptions = map[string]string{
	"tlsconfig":         "Insecure crypto/tls configuration",
	"cookiedefaults":    "Cookie missing security attributes",
	"weakcrypto":        "Use of a weak cryptographic algorithm",
	"httpservertimeout": "HTTP server without read timeouts",
	"sqlinject":         "SQL injection via untrusted input",
	"cmdinject":         "Command injection via untrusted input",
	"pathtraversal":     "Path traversal via untrusted input",
	"ssrf":              "Server-side request forgery via untrusted input",
	"openredirect":      "Open redirect via untrusted input",
	"failopen":          "Error handler fails open after writing a response",
}

var cweRe = regexp.MustCompile(`\(CWE-([0-9]+)\)$`)

type diagnostic struct {
	Category string `json:"category"`
	Posn     string `json:"posn"`
	End      string `json:"end"`
	Message  string `json:"message"`
}

type analyzerError struct {
	Error string `json:"error"`
}

// Convert converts the JSON output of the analysis driver into a SARIF log.
// baseDir is the directory relative to which artifact URIs are reported; files
// outside baseDir keep their absolute path.
func Convert(data []byte, baseDir string) (*Log, error) {
	return ConvertWithVersion(data, baseDir, DefaultVersion)
}

// ConvertWithVersion is Convert with an explicit tool semantic version.
func ConvertWithVersion(data []byte, baseDir, version string) (*Log, error) {
	if version == "" {
		version = DefaultVersion
	}
	var tree map[string]map[string]json.RawMessage
	if err := json.Unmarshal(data, &tree); err != nil {
		return nil, fmt.Errorf("decode analysis JSON: %w", err)
	}

	type ruleKey struct {
		analyzer string
		cwe      string
	}
	type entry struct {
		result Result
		key    ruleKey
	}

	var entries []entry
	for _, pkg := range tree {
		for analyzer, raw := range pkg {
			trimmed := strings.TrimSpace(string(raw))
			if !strings.HasPrefix(trimmed, "[") {
				var ae analyzerError
				if err := json.Unmarshal(raw, &ae); err == nil && ae.Error != "" {
					return nil, fmt.Errorf("analyzer %s: %s", analyzer, ae.Error)
				}
				continue
			}
			var diags []diagnostic
			if err := json.Unmarshal(raw, &diags); err != nil {
				return nil, fmt.Errorf("decode %s diagnostics: %w", analyzer, err)
			}
			for _, d := range diags {
				loc, ok := location(d.Posn, d.End, baseDir)
				if !ok {
					return nil, fmt.Errorf("invalid position %q in analyzer %s", d.Posn, analyzer)
				}
				cwe := ""
				if m := cweRe.FindStringSubmatch(d.Message); m != nil {
					cwe = "CWE-" + m[1]
				}
				ruleID := analyzer
				if cwe != "" {
					ruleID = analyzer + "/" + cwe
				}
				entries = append(entries, entry{
					key: ruleKey{analyzer: analyzer, cwe: cwe},
					result: Result{
						RuleID:    ruleID,
						Level:     "error",
						Message:   Message{Text: d.Message},
						Locations: []Location{{PhysicalLocation: loc}},
					},
				})
			}
		}
	}

	sort.Slice(entries, func(i, j int) bool {
		a, b := entries[i], entries[j]
		la := a.result.Locations[0].PhysicalLocation
		lb := b.result.Locations[0].PhysicalLocation
		if la.ArtifactLocation.URI != lb.ArtifactLocation.URI {
			return la.ArtifactLocation.URI < lb.ArtifactLocation.URI
		}
		if la.Region.StartLine != lb.Region.StartLine {
			return la.Region.StartLine < lb.Region.StartLine
		}
		if la.Region.StartColumn != lb.Region.StartColumn {
			return la.Region.StartColumn < lb.Region.StartColumn
		}
		if a.result.RuleID != b.result.RuleID {
			return a.result.RuleID < b.result.RuleID
		}
		return a.result.Message.Text < b.result.Message.Text
	})

	rules := make(map[ruleKey]Rule)
	results := make([]Result, 0, len(entries))
	for _, e := range entries {
		results = append(results, e.result)
		if _, ok := rules[e.key]; ok {
			continue
		}
		desc := analyzerDescriptions[e.key.analyzer]
		if desc == "" {
			desc = e.key.analyzer + " finding"
		}
		short := desc
		if e.key.cwe != "" {
			short += " (" + e.key.cwe + ")"
		}
		ruleID := e.key.analyzer
		if e.key.cwe != "" {
			ruleID += "/" + e.key.cwe
		}
		rule := Rule{
			ID:               ruleID,
			Name:             e.key.analyzer,
			ShortDescription: Message{Text: short},
			Properties:       map[string]any{"tags": []string{"security"}},
		}
		if e.key.cwe != "" {
			n := strings.TrimPrefix(e.key.cwe, "CWE-")
			rule.HelpURI = "https://cwe.mitre.org/data/definitions/" + n + ".html"
			rule.Properties["tags"] = []string{"security", e.key.cwe}
		}
		rules[e.key] = rule
	}

	ruleKeys := make([]ruleKey, 0, len(rules))
	for k := range rules {
		ruleKeys = append(ruleKeys, k)
	}
	sort.Slice(ruleKeys, func(i, j int) bool {
		a, b := rules[ruleKeys[i]], rules[ruleKeys[j]]
		return a.ID < b.ID
	})
	ruleList := make([]Rule, 0, len(ruleKeys))
	for _, k := range ruleKeys {
		ruleList = append(ruleList, rules[k])
	}

	return &Log{
		Schema:  Schema,
		Version: Version,
		Runs: []Run{{
			Tool: Tool{Driver: Driver{
				Name:            "sectool",
				SemanticVersion: version,
				Rules:           ruleList,
			}},
			Results: results,
		}},
	}, nil
}

func location(posn, end, baseDir string) (PhysicalLocation, bool) {
	file, line, col, ok := parsePosn(posn)
	if !ok {
		return PhysicalLocation{}, false
	}
	endLine, endCol := line, col
	if f, l, c, ok := parsePosn(end); ok && f == file {
		endLine, endCol = l, c
	}
	return PhysicalLocation{
		ArtifactLocation: ArtifactLocation{URI: relativeURI(file, baseDir)},
		Region: Region{
			StartLine:   line,
			StartColumn: col,
			EndLine:     endLine,
			EndColumn:   endCol,
		},
	}, true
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

func relativeURI(file, baseDir string) string {
	file = filepath.Clean(file)
	if baseDir != "" && filepath.IsAbs(file) {
		if rel, err := filepath.Rel(baseDir, file); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return filepath.ToSlash(rel)
		}
	}
	return filepath.ToSlash(file)
}
