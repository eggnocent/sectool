package sarif

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
)

func TestConvert(t *testing.T) {
	input := `{
		"example.com/b": {
			"sqlinject": [
				{
					"category": "security",
					"posn": "/work/repo/b/db.go:30:8",
					"end": "/work/repo/b/db.go:30:20",
					"message": "SQL query is built from untrusted input; use parameterized queries (CWE-89)"
				}
			],
			"cookiedefaults": [
				{
					"category": "security",
					"posn": "/work/repo/b/db.go:10:2",
					"end": "/work/repo/b/db.go:10:2",
					"message": "http.Cookie is missing the Secure attribute (CWE-614)"
				},
				{
					"category": "security",
					"posn": "/work/repo/b/db.go:10:2",
					"end": "/work/repo/b/db.go:10:2",
					"message": "http.Cookie is missing the HttpOnly attribute (CWE-1004)"
				}
			]
		},
		"example.com/a": {
			"sqlinject": [
				{
					"category": "security",
					"posn": "/outside/c.go:3:1",
					"end": "/outside/c.go:3:1",
					"message": "SQL query is built from untrusted input; use parameterized queries (CWE-89)"
				}
			],
			"weakcrypto": [
				{
					"category": "security",
					"posn": "/work/repo/a/crypto.go:5:9",
					"end": "/work/repo/a/crypto.go:5:16",
					"message": "md5 is a weak hash function; use SHA-256 or stronger (CWE-328)"
				}
			]
		}
	}`

	log, err := Convert([]byte(input), "/work/repo")
	if err != nil {
		t.Fatalf("Convert: %v", err)
	}
	if log.Version != "2.1.0" || log.Schema == "" {
		t.Errorf("unexpected version/schema: %+v", log)
	}
	if len(log.Runs) != 1 {
		t.Fatalf("got %d runs, want 1", len(log.Runs))
	}
	run := log.Runs[0]

	// Rules are unique per analyzer+CWE and sorted by ID.
	wantRules := []string{
		"cookiedefaults/CWE-1004",
		"cookiedefaults/CWE-614",
		"sqlinject/CWE-89",
		"weakcrypto/CWE-328",
	}
	if len(run.Tool.Driver.Rules) != len(wantRules) {
		t.Fatalf("got %d rules, want %d", len(run.Tool.Driver.Rules), len(wantRules))
	}
	for i, want := range wantRules {
		if got := run.Tool.Driver.Rules[i].ID; got != want {
			t.Errorf("rule[%d] = %q, want %q", i, got, want)
		}
	}
	if got := run.Tool.Driver.Rules[2].HelpURI; got != "https://cwe.mitre.org/data/definitions/89.html" {
		t.Errorf("sqlinject helpUri = %q", got)
	}
	sqlRule := run.Tool.Driver.Rules[2]
	if sqlRule.DefaultConfiguration == nil || sqlRule.DefaultConfiguration.Level != "error" {
		t.Errorf("sqlinject defaultConfiguration = %+v", sqlRule.DefaultConfiguration)
	}
	if got := sqlRule.Properties["security-severity"]; got != "8.8" {
		t.Errorf("sqlinject security-severity = %v", got)
	}
	if got := sqlRule.Properties["cwe"]; got != "CWE-89" {
		t.Errorf("sqlinject cwe = %v", got)
	}
	if got := sqlRule.Properties["owasp-2025"]; !strings.Contains(got.(string), "A05:2025") {
		t.Errorf("sqlinject owasp-2025 = %v", got)
	}
	if got, ok := sqlRule.Properties["asvs-5.0"].([]string); !ok || len(got) == 0 || got[0] != "V1.2.4" {
		t.Errorf("sqlinject asvs-5.0 = %v", sqlRule.Properties["asvs-5.0"])
	}
	if !strings.Contains(sqlRule.FullDescription.Text, "CWE-89") ||
		!strings.Contains(sqlRule.FullDescription.Text, "OWASP Top 10 2025") ||
		!strings.Contains(sqlRule.FullDescription.Text, "OWASP ASVS 5.0") {
		t.Errorf("sqlinject fullDescription = %q", sqlRule.FullDescription.Text)
	}
	if !strings.Contains(sqlRule.Help.Text, "Remediation:") {
		t.Errorf("sqlinject help = %q", sqlRule.Help.Text)
	}

	// Results are sorted by path, then position, then rule.
	var got []string
	for _, r := range run.Results {
		loc := r.Locations[0].PhysicalLocation
		got = append(got, loc.ArtifactLocation.URI+":"+strconv.Itoa(loc.Region.StartLine)+":"+strconv.Itoa(loc.Region.StartColumn)+":"+r.RuleID)
	}
	wantResults := []string{
		"/outside/c.go:3:1:sqlinject/CWE-89",
		"a/crypto.go:5:9:weakcrypto/CWE-328",
		"b/db.go:10:2:cookiedefaults/CWE-1004",
		"b/db.go:10:2:cookiedefaults/CWE-614",
		"b/db.go:30:8:sqlinject/CWE-89",
	}
	if strings.Join(got, "\n") != strings.Join(wantResults, "\n") {
		t.Errorf("results:\n%s\nwant:\n%s", strings.Join(got, "\n"), strings.Join(wantResults, "\n"))
	}

	// End positions are preserved when present.
	r := run.Results[4]
	region := r.Locations[0].PhysicalLocation.Region
	if region.EndLine != 30 || region.EndColumn != 20 {
		t.Errorf("end region = %d:%d, want 30:20", region.EndLine, region.EndColumn)
	}

	if _, err := json.Marshal(log); err != nil {
		t.Errorf("marshal: %v", err)
	}
}

func TestConvertWithVersion(t *testing.T) {
	log, err := ConvertWithVersion([]byte(`{}`), "", "v1.2.3")
	if err != nil {
		t.Fatalf("ConvertWithVersion: %v", err)
	}
	if got := log.Runs[0].Tool.Driver.SemanticVersion; got != "v1.2.3" {
		t.Errorf("SemanticVersion = %q, want v1.2.3", got)
	}
	log, err = ConvertWithVersion([]byte(`{}`), "", "")
	if err != nil {
		t.Fatalf("ConvertWithVersion empty: %v", err)
	}
	if got := log.Runs[0].Tool.Driver.SemanticVersion; got != DefaultVersion {
		t.Errorf("SemanticVersion = %q, want %q", got, DefaultVersion)
	}
}

func TestConvertRuleDescriptions(t *testing.T) {
	input := `{"pkg": {
		"openredirect": [{"posn": "/w/a.go:1:1", "end": "/w/a.go:1:1", "message": "redirect (CWE-601)"}],
		"failopen": [{"posn": "/w/b.go:2:2", "end": "/w/b.go:2:2", "message": "fail open (CWE-755)"}]
	}}`
	log, err := Convert([]byte(input), "/w")
	if err != nil {
		t.Fatalf("Convert: %v", err)
	}
	rules := log.Runs[0].Tool.Driver.Rules
	if len(rules) != 2 {
		t.Fatalf("got %d rules, want 2", len(rules))
	}
	if got, want := rules[0].ShortDescription.Text, "Error handler fails open after writing a response (CWE-755)"; got != want {
		t.Errorf("failopen description = %q, want %q", got, want)
	}
	if got, want := rules[1].ShortDescription.Text, "Open redirect via untrusted input (CWE-601)"; got != want {
		t.Errorf("openredirect description = %q, want %q", got, want)
	}
}

func TestConvertRuleSeverities(t *testing.T) {
	input := `{"pkg": {
		"xss": [{"posn": "/w/a.go:1:1", "end": "/w/a.go:1:1", "message": "xss (CWE-79)"}],
		"cors": [{"posn": "/w/b.go:2:2", "end": "/w/b.go:2:2", "message": "cors (CWE-942)"}],
		"proxydirector": [{"posn": "/w/c.go:3:3", "end": "/w/c.go:3:3", "message": "director (CWE-444)"}],
		"weakrand": [{"posn": "/w/d.go:4:4", "end": "/w/d.go:4:4", "message": "rand (CWE-338)"}],
		"weakcrypto": [
			{"posn": "/w/e.go:5:5", "end": "/w/e.go:5:5", "message": "rsa (CWE-780)"},
			{"posn": "/w/e.go:6:6", "end": "/w/e.go:6:6", "message": "md5 (CWE-328)"}
		]
	}}`
	log, err := Convert([]byte(input), "/w")
	if err != nil {
		t.Fatalf("Convert: %v", err)
	}
	run := log.Runs[0]
	want := map[string]struct {
		severity string
		level    string
	}{
		"xss/CWE-79":            {"6.1", "warning"},
		"cors/CWE-942":          {"5.4", "warning"},
		"proxydirector/CWE-444": {"5.9", "warning"},
		"weakrand/CWE-338":      {"5.9", "warning"},
		"weakcrypto/CWE-780":    {"5.9", "warning"},
		"weakcrypto/CWE-328":    {"5.3", "warning"},
	}
	for _, rule := range run.Tool.Driver.Rules {
		w, ok := want[rule.ID]
		if !ok {
			t.Errorf("unexpected rule %q", rule.ID)
			continue
		}
		if got := rule.Properties["security-severity"]; got != w.severity {
			t.Errorf("%s security-severity = %v, want %s", rule.ID, got, w.severity)
		}
		if rule.DefaultConfiguration == nil || rule.DefaultConfiguration.Level != w.level {
			t.Errorf("%s default level = %+v, want %s", rule.ID, rule.DefaultConfiguration, w.level)
		}
	}
	for _, result := range run.Results {
		w := want[result.RuleID]
		if result.Level != w.level {
			t.Errorf("%s result level = %q, want %q", result.RuleID, result.Level, w.level)
		}
		fp := result.PartialFingerprints["sectool/v1"]
		if !strings.HasPrefix(fp, "sha256:") || len(fp) != len("sha256:")+64 {
			t.Errorf("%s fingerprint = %q", result.RuleID, fp)
		}
	}
}

func TestPartialFingerprintStableAcrossLineShift(t *testing.T) {
	dir := t.TempDir()
	file := filepath.Join(dir, "a.go")
	message := "SQL query is built from untrusted input; use parameterized queries (CWE-89)"
	input := func(line int) []byte {
		return []byte(`{"pkg":{"sqlinject":[{"posn":` + strconv.Quote(file+":"+strconv.Itoa(line)+":2") +
			`,"end":` + strconv.Quote(file+":"+strconv.Itoa(line)+":10") +
			`,"message":` + strconv.Quote(message) + `}]}}`)
	}
	fingerprintAt := func(line int) string {
		t.Helper()
		log, err := Convert(input(line), dir)
		if err != nil {
			t.Fatalf("Convert: %v", err)
		}
		return log.Runs[0].Results[0].PartialFingerprints["sectool/v1"]
	}

	if err := os.WriteFile(file, []byte("package a\n\ndb.Query(q)\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	first := fingerprintAt(3)
	if err := os.WriteFile(file, []byte("package a\n\n// inserted comment\n\ndb.Query(q)\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	shifted := fingerprintAt(5)
	if first != shifted {
		t.Errorf("fingerprint changed after line shift: %q != %q", first, shifted)
	}
	if err := os.WriteFile(file, []byte("package a\n\n// inserted comment\n\ndb.Query(q2)\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	changed := fingerprintAt(5)
	if first == changed {
		t.Errorf("fingerprint unchanged after source line edit: %q", first)
	}
}

func TestConvertAnalyzerError(t *testing.T) {
	input := `{"pkg": {"bad": {"error": "boom"}}}`
	if _, err := Convert([]byte(input), ""); err == nil || !strings.Contains(err.Error(), "boom") {
		t.Fatalf("expected error containing boom, got %v", err)
	}
}

func TestConvertBadInput(t *testing.T) {
	if _, err := Convert([]byte("not json"), ""); err == nil {
		t.Fatal("expected error for invalid JSON")
	}
	if _, err := Convert([]byte(`{"pkg":{"a":[{"posn":"bad","message":"x"}]}}`), ""); err == nil {
		t.Fatal("expected error for invalid position")
	}
}
