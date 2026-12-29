package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/eggnocent/sectool/internal/rulemeta"
)

func TestRulesText(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := rulesCommand(&stdout, &stderr, nil); code != 0 {
		t.Fatalf("rules exited %d: %s", code, stderr.String())
	}
	out := stdout.String()
	for _, want := range []string{
		"sqlinject/CWE-89",
		"level=error severity=8.8",
		"xss/CWE-79",
		"loginject/CWE-117",
		"cors/CWE-942",
		"proxydirector/CWE-444",
		"weakrand/CWE-338",
		"weakcrypto/CWE-780",
		"OWASP Top 10 2025",
		"OWASP ASVS 5.0",
		"Remediation:",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("rules output missing %q", want)
		}
	}
}

func TestRulesJSON(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := rulesCommand(&stdout, &stderr, []string{"-json"}); code != 0 {
		t.Fatalf("rules -json exited %d: %s", code, stderr.String())
	}
	var rules []struct {
		ID          string   `json:"id"`
		Analyzer    string   `json:"analyzer"`
		CWE         string   `json:"cwe"`
		Severity    string   `json:"securitySeverity"`
		Level       string   `json:"level"`
		OWASP2025   string   `json:"owasp2025"`
		ASVS        []string `json:"asvs"`
		Remediation string   `json:"remediation"`
	}
	if err := json.Unmarshal(stdout.Bytes(), &rules); err != nil {
		t.Fatalf("decode rules JSON: %v\n%s", err, stdout.String())
	}
	if len(rules) != len(rulemeta.Catalog()) {
		t.Errorf("got %d rules, want %d", len(rules), len(rulemeta.Catalog()))
	}
	found := false
	for _, r := range rules {
		if r.ID == "cors/CWE-942" {
			found = true
			if r.Analyzer != "cors" || r.CWE != "CWE-942" || r.Severity != "5.4" || r.Level != "warning" {
				t.Errorf("cors metadata = %+v", r)
			}
			if !strings.Contains(r.OWASP2025, "A02:2025") || len(r.ASVS) == 0 || r.Remediation == "" {
				t.Errorf("cors mappings = %+v", r)
			}
		}
	}
	if !found {
		t.Error("cors/CWE-942 not in rules output")
	}
}

func TestRulesFilterAndErrors(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := rulesCommand(&stdout, &stderr, []string{"xss"}); code != 0 {
		t.Fatalf("rules xss exited %d: %s", code, stderr.String())
	}
	if got := stdout.String(); !strings.Contains(got, "xss/CWE-79") || strings.Contains(got, "sqlinject/CWE-89") {
		t.Errorf("filtered rules output = %q", got)
	}

	stdout.Reset()
	stderr.Reset()
	if code := rulesCommand(&stdout, &stderr, []string{"nope"}); code != 1 || !strings.Contains(stderr.String(), "unknown rule or analyzer") {
		t.Errorf("unknown filter: code=%d stderr=%q", code, stderr.String())
	}

	stdout.Reset()
	stderr.Reset()
	if code := rulesCommand(&stdout, &stderr, []string{"xss", "extra"}); code != 1 {
		t.Errorf("extra argument: code=%d", code)
	}
}

func TestAllAnalyzersHaveRuleMetadata(t *testing.T) {
	registered := make(map[string]bool)
	for _, a := range allAnalyzers() {
		registered[a.Name] = true
	}
	documented := make(map[string]bool)
	for _, name := range rulemeta.Analyzers() {
		documented[name] = true
	}
	for name := range registered {
		if !documented[name] {
			t.Errorf("analyzer %q has no rule metadata", name)
		}
	}
	for name := range documented {
		if !registered[name] {
			t.Errorf("rule metadata names analyzer %q which is not registered", name)
		}
	}
}
