package sarif

import (
	"encoding/json"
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
