// Package sarif converts the JSON output of the analysis driver into SARIF
// 2.1.0 for ingestion by code scanning tools.
package sarif

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"path/filepath"
	"sort"
	"strings"

	"github.com/eggnocent/sectool/internal/analysisutil"
	"github.com/eggnocent/sectool/internal/baseline"
	"github.com/eggnocent/sectool/internal/rulemeta"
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
	ID                   string                  `json:"id"`
	Name                 string                  `json:"name,omitempty"`
	ShortDescription     Message                 `json:"shortDescription"`
	FullDescription      Message                 `json:"fullDescription"`
	Help                 Message                 `json:"help"`
	DefaultConfiguration *ReportingConfiguration `json:"defaultConfiguration,omitempty"`
	HelpURI              string                  `json:"helpUri,omitempty"`
	Properties           map[string]any          `json:"properties,omitempty"`
}

// ReportingConfiguration is the SARIF defaultConfiguration for a rule.
type ReportingConfiguration struct {
	Level string `json:"level,omitempty"`
}

// Message is a SARIF message.
type Message struct {
	Text string `json:"text"`
}

// Result is a single finding.
type Result struct {
	RuleID              string            `json:"ruleId"`
	Level               string            `json:"level"`
	Message             Message           `json:"message"`
	Locations           []Location        `json:"locations"`
	PartialFingerprints map[string]string `json:"partialFingerprints,omitempty"`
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
				cwe := analysisutil.CWESuffix(d.Message)
				ruleID := analyzer
				if cwe != "" {
					ruleID = analyzer + "/" + cwe
				}
				level := "warning"
				if meta, ok := rulemeta.Lookup(analyzer, cwe); ok && meta.Level != "" {
					level = meta.Level
				}
				file, _, col, _ := analysisutil.ParsePosition(d.Posn)
				line := loc.Region.StartLine
				fp := partialFingerprint(ruleID, d.Message, loc.ArtifactLocation.URI, file, baseDir, line, col)
				entries = append(entries, entry{
					key: ruleKey{analyzer: analyzer, cwe: cwe},
					result: Result{
						RuleID:              ruleID,
						Level:               level,
						Message:             Message{Text: d.Message},
						Locations:           []Location{{PhysicalLocation: loc}},
						PartialFingerprints: map[string]string{"sectool/v1": fp},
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
		rules[e.key] = buildRule(e.key.analyzer, e.key.cwe)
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

func buildRule(analyzer, cwe string) Rule {
	meta, found := rulemeta.Lookup(analyzer, cwe)
	desc := meta.ShortDescription
	if desc == "" {
		desc = rulemeta.AnalyzerDescription(analyzer)
	}
	if desc == "" {
		desc = analyzer + " finding"
	}
	short := desc
	if cwe != "" {
		short += " (" + cwe + ")"
	}
	ruleID := analyzer
	if cwe != "" {
		ruleID = analyzer + "/" + cwe
	}

	level := "warning"
	severity := "5.3"
	if found {
		if meta.Level != "" {
			level = meta.Level
		}
		if meta.Severity != "" {
			severity = meta.Severity
		}
	}

	full := meta.FullDescription()
	if full == "" {
		full = short
	}
	help := meta.HelpText()
	if help == "" {
		help = full
	}

	rule := Rule{
		ID:                   ruleID,
		Name:                 analyzer,
		ShortDescription:     Message{Text: short},
		FullDescription:      Message{Text: full},
		Help:                 Message{Text: help},
		DefaultConfiguration: &ReportingConfiguration{Level: level},
		Properties: map[string]any{
			"tags":              []string{"security"},
			"security-severity": severity,
		},
	}
	if cwe != "" {
		n := strings.TrimPrefix(cwe, "CWE-")
		rule.HelpURI = "https://cwe.mitre.org/data/definitions/" + n + ".html"
		rule.Properties["tags"] = []string{"security", cwe}
		rule.Properties["cwe"] = cwe
	}
	if meta.OWASP2025 != "" {
		rule.Properties["owasp-2025"] = meta.OWASP2025
	}
	if len(meta.ASVS) > 0 {
		rule.Properties["asvs-5.0"] = append([]string(nil), meta.ASVS...)
	}
	return rule
}

// partialFingerprint returns a stable hash for a finding. The source line is
// included instead of the line number so edits above the finding do not change
// the fingerprint. When the source file is unavailable, the position is used
// as a fallback.
func partialFingerprint(ruleID, message, uri, file, baseDir string, line, col int) string {
	absFile := file
	if absFile != "" && !filepath.IsAbs(absFile) && baseDir != "" {
		absFile = filepath.Join(baseDir, absFile)
	}
	lineText := baseline.SourceLine(absFile, line)
	if lineText == "" {
		lineText = fmt.Sprintf("%d:%d", line, col)
	}
	h := sha256.New()
	fmt.Fprintf(h, "%s\x00%s\x00%s\x00%s", ruleID, message, uri, lineText)
	return "sha256:" + hex.EncodeToString(h.Sum(nil))
}

func location(posn, end, baseDir string) (PhysicalLocation, bool) {
	file, line, col, ok := analysisutil.ParsePosition(posn)
	if !ok {
		return PhysicalLocation{}, false
	}
	endLine, endCol := line, col
	if f, l, c, ok := analysisutil.ParsePosition(end); ok && f == file {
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

func relativeURI(file, baseDir string) string {
	file = filepath.Clean(file)
	if baseDir != "" && filepath.IsAbs(file) {
		if rel, err := filepath.Rel(baseDir, file); err == nil && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
			return filepath.ToSlash(rel)
		}
	}
	return filepath.ToSlash(file)
}
