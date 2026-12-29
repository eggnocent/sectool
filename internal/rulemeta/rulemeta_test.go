package rulemeta

import (
	"strconv"
	"strings"
	"testing"
)

func TestCatalog(t *testing.T) {
	rules := Catalog()
	if len(rules) == 0 {
		t.Fatal("empty rule catalog")
	}
	seen := make(map[string]bool)
	for i, r := range rules {
		id := r.ID()
		if seen[id] {
			t.Errorf("duplicate rule ID %q", id)
		}
		seen[id] = true
		if i > 0 && rules[i-1].ID() >= id {
			t.Errorf("catalog not sorted: %q before %q", rules[i-1].ID(), id)
		}
		if r.Analyzer == "" || r.CWE == "" || r.ShortDescription == "" || r.CWETitle == "" {
			t.Errorf("rule %s has incomplete identity/metadata: %+v", id, r)
		}
		if !strings.HasPrefix(r.CWE, "CWE-") {
			t.Errorf("rule %s has malformed CWE %q", id, r.CWE)
		}
		if r.OWASP2025 == "" && r.CWE != "CWE-400" {
			t.Errorf("rule %s is missing an OWASP 2025 mapping", id)
		}
		if len(r.ASVS) == 0 {
			t.Errorf("rule %s is missing ASVS 5.0 mappings", id)
		}
		for _, req := range r.ASVS {
			if asvsDescriptions[req] == "" {
				t.Errorf("rule %s has ASVS %s without a description", id, req)
			}
		}
		score, err := strconv.ParseFloat(r.Severity, 64)
		if err != nil || score < 0 || score > 10 {
			t.Errorf("rule %s has invalid severity %q", id, r.Severity)
		}
		switch r.Level {
		case "error", "warning", "note":
		default:
			t.Errorf("rule %s has invalid level %q", id, r.Level)
		}
		full := r.FullDescription()
		if !strings.Contains(full, r.CWE) {
			t.Errorf("rule %s full description missing CWE: %q", id, full)
		}
		if r.OWASP2025 != "" && !strings.Contains(full, r.OWASP2025) {
			t.Errorf("rule %s full description missing OWASP mapping: %q", id, full)
		}
		for _, req := range r.ASVS {
			if !strings.Contains(full, req) {
				t.Errorf("rule %s full description missing ASVS %s: %q", id, req, full)
			}
		}
		if r.HelpText() == "" {
			t.Errorf("rule %s has empty help text", id)
		}
	}
	for _, id := range []string{
		"cmdinject/CWE-78",
		"cookiedefaults/CWE-1004",
		"cookiedefaults/CWE-1275",
		"cookiedefaults/CWE-614",
		"cors/CWE-942",
		"failopen/CWE-755",
		"httpservertimeout/CWE-400",
		"loginject/CWE-117",
		"openredirect/CWE-601",
		"pathtraversal/CWE-22",
		"proxydirector/CWE-444",
		"sqlinject/CWE-89",
		"ssrf/CWE-918",
		"tlsconfig/CWE-295",
		"tlsconfig/CWE-327",
		"weakcrypto/CWE-327",
		"weakcrypto/CWE-328",
		"weakcrypto/CWE-780",
		"weakrand/CWE-338",
		"xss/CWE-79",
	} {
		if !seen[id] {
			t.Errorf("catalog is missing rule %s", id)
		}
	}
}

func TestLookup(t *testing.T) {
	r, ok := Lookup("xss", "CWE-79")
	if !ok {
		t.Fatal("Lookup(xss, CWE-79) failed")
	}
	if r.Level != "warning" || r.Severity != "6.1" {
		t.Errorf("xss metadata = %+v", r)
	}
	if _, ok := Lookup("xss", "CWE-89"); ok {
		t.Error("Lookup returned metadata for unknown analyzer/CWE pair")
	}
	if got := AnalyzerDescription("cors"); got != "Permissive CORS configuration" {
		t.Errorf("AnalyzerDescription(cors) = %q", got)
	}
}
