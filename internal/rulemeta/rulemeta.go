// Package rulemeta contains shared metadata for sectool rules: severity,
// CWE, OWASP Top 10 2025, OWASP ASVS 5.0, and remediation guidance.
package rulemeta

import (
	"sort"
	"strings"
)

// Rule describes one reporting rule. Rule IDs follow <analyzer>/<cwe>.
type Rule struct {
	Analyzer         string   `json:"analyzer"`
	CWE              string   `json:"cwe"`
	ShortDescription string   `json:"shortDescription"`
	CWETitle         string   `json:"cweTitle"`
	OWASP2025        string   `json:"owasp2025,omitempty"`
	ASVS             []string `json:"asvs,omitempty"`
	Severity         string   `json:"securitySeverity"`
	Level            string   `json:"level"`
	Remediation      string   `json:"remediation,omitempty"`
}

// ID returns the SARIF rule identifier.
func (r Rule) ID() string {
	if r.CWE == "" {
		return r.Analyzer
	}
	return r.Analyzer + "/" + r.CWE
}

// FullDescription returns a description combining the rule summary with CWE,
// OWASP Top 10 2025, and ASVS 5.0 context.
func (r Rule) FullDescription() string {
	var parts []string
	if r.ShortDescription != "" {
		parts = append(parts, strings.TrimSuffix(r.ShortDescription, ".")+".")
	}
	if r.CWE != "" {
		if r.CWETitle != "" {
			parts = append(parts, r.CWE+": "+r.CWETitle+".")
		} else {
			parts = append(parts, r.CWE+".")
		}
	}
	if r.OWASP2025 != "" {
		parts = append(parts, "OWASP Top 10 2025: "+r.OWASP2025+".")
	}
	if len(r.ASVS) > 0 {
		var reqs []string
		for _, id := range r.ASVS {
			if desc := asvsDescriptions[id]; desc != "" {
				reqs = append(reqs, id+" ("+desc+")")
			} else {
				reqs = append(reqs, id)
			}
		}
		parts = append(parts, "OWASP ASVS 5.0: "+strings.Join(reqs, "; ")+".")
	}
	return strings.Join(parts, " ")
}

// HelpText returns remediation guidance for SARIF help and the rules command.
func (r Rule) HelpText() string {
	if r.Remediation != "" {
		return "Remediation: " + r.Remediation
	}
	return r.FullDescription()
}

const (
	owaspA01 = "A01:2025 Broken Access Control"
	owaspA02 = "A02:2025 Security Misconfiguration"
	owaspA04 = "A04:2025 Cryptographic Failures"
	owaspA05 = "A05:2025 Injection"
	owaspA06 = "A06:2025 Insecure Design"
	owaspA07 = "A07:2025 Authentication Failures"
	owaspA09 = "A09:2025 Security Logging & Alerting Failures"
	owaspA10 = "A10:2025 Mishandling of Exceptional Conditions"
)

var asvsDescriptions = map[string]string{
	"V1.2.1":  "context-correct output encoding",
	"V1.2.4":  "parameterized database queries",
	"V1.2.5":  "OS command injection protection",
	"V1.3.6":  "SSRF allowlist validation",
	"V3.3.1":  "Secure cookie attribute",
	"V3.3.2":  "SameSite cookie attribute",
	"V3.3.4":  "HttpOnly cookie attribute",
	"V3.4.2":  "CORS Origin allowlist validation",
	"V3.7.2":  "redirect destination allowlist",
	"V4.2.1":  "HTTP message boundary handling",
	"V5.3.2":  "file path validation and sanitization",
	"V5.3.3":  "archive extraction ignores user paths",
	"V6.4.1":  "secure random initial secrets",
	"V6.5.3":  "CSPRNG for lookup secrets and OTP seeds",
	"V7.2.3":  "CSPRNG session reference tokens",
	"V11.3.1": "no weak padding such as PKCS #1 v1.5",
	"V11.3.2": "approved ciphers and modes",
	"V11.4.1": "approved hash functions",
	"V11.5.1": "CSPRNG for non-guessable values",
	"V12.1.1": "TLS 1.2 or 1.3 only",
	"V12.1.2": "recommended TLS cipher suites",
	"V12.3.2": "TLS certificate validation",
	"V13.1.3": "resource management and timeout strategies",
	"V13.2.4": "external resource allowlist",
	"V16.4.1": "encode log data to prevent log injection",
	"V16.5.3": "fail securely without fail-open conditions",
}

var catalog = []Rule{
	{
		Analyzer:         "cmdinject",
		CWE:              "CWE-78",
		ShortDescription: "Command injection via untrusted input",
		CWETitle:         "Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection')",
		OWASP2025:        owaspA05,
		ASVS:             []string{"V1.2.5"},
		Severity:         "8.8",
		Level:            "error",
		Remediation:      "Use exec.Command with a fixed executable and separate arguments; avoid shell invocation or validate input against a strict allowlist.",
	},
	{
		Analyzer:         "cookiedefaults",
		CWE:              "CWE-614",
		ShortDescription: "Cookie missing security attributes",
		CWETitle:         "Sensitive Cookie in HTTPS Session Without 'Secure' Attribute",
		OWASP2025:        owaspA02,
		ASVS:             []string{"V3.3.1"},
		Severity:         "4.3",
		Level:            "warning",
		Remediation:      "Set Secure on cookies used over HTTPS, or use the __Host- or __Secure- cookie name prefix.",
	},
	{
		Analyzer:         "cookiedefaults",
		CWE:              "CWE-1004",
		ShortDescription: "Cookie missing security attributes",
		CWETitle:         "Sensitive Cookie Without 'HttpOnly' Flag",
		OWASP2025:        owaspA02,
		ASVS:             []string{"V3.3.4"},
		Severity:         "3.1",
		Level:            "warning",
		Remediation:      "Set HttpOnly on cookies that client-side scripts do not need to access, especially session cookies.",
	},
	{
		Analyzer:         "cookiedefaults",
		CWE:              "CWE-1275",
		ShortDescription: "Cookie missing security attributes",
		CWETitle:         "Sensitive Cookie with Improper SameSite Attribute",
		OWASP2025:        owaspA02,
		ASVS:             []string{"V3.3.2"},
		Severity:         "4.3",
		Level:            "warning",
		Remediation:      "Set SameSite explicitly (for example SameSite=Lax or Strict) and pair SameSite=None with Secure.",
	},
	{
		Analyzer:         "cors",
		CWE:              "CWE-942",
		ShortDescription: "Permissive CORS configuration",
		CWETitle:         "Permissive Cross-domain Policy with Untrusted Domains",
		OWASP2025:        owaspA02,
		ASVS:             []string{"V3.4.2"},
		Severity:         "5.4",
		Level:            "warning",
		Remediation:      "Use a fixed Access-Control-Allow-Origin value or validate the Origin header against an explicit allowlist; avoid wildcard origins with credentials.",
	},
	{
		Analyzer:         "failopen",
		CWE:              "CWE-755",
		ShortDescription: "Error handler fails open after writing a response",
		CWETitle:         "Improper Handling of Exceptional Conditions",
		OWASP2025:        owaspA10,
		ASVS:             []string{"V16.5.3"},
		Severity:         "5.3",
		Level:            "warning",
		Remediation:      "Return immediately after writing an error response so the handler cannot continue processing the request.",
	},
	{
		Analyzer:         "httpservertimeout",
		CWE:              "CWE-400",
		ShortDescription: "HTTP server without read timeouts",
		CWETitle:         "Uncontrolled Resource Consumption",
		ASVS:             []string{"V13.1.3"},
		Severity:         "5.3",
		Level:            "warning",
		Remediation:      "Configure an http.Server with ReadHeaderTimeout and ReadTimeout (and appropriate idle/write timeouts) instead of using package-level helpers.",
	},
	{
		Analyzer:         "loginject",
		CWE:              "CWE-117",
		ShortDescription: "Log injection via untrusted input",
		CWETitle:         "Improper Output Neutralization for Logs",
		OWASP2025:        owaspA09,
		ASVS:             []string{"V16.4.1"},
		Severity:         "5.3",
		Level:            "warning",
		Remediation:      "Neutralize line breaks and control characters before logging untrusted data, for example with strconv.Quote or structured logging fields.",
	},
	{
		Analyzer:         "openredirect",
		CWE:              "CWE-601",
		ShortDescription: "Open redirect via untrusted input",
		CWETitle:         "URL Redirection to Untrusted Site ('Open Redirect')",
		OWASP2025:        owaspA01,
		ASVS:             []string{"V3.7.2"},
		Severity:         "6.1",
		Level:            "warning",
		Remediation:      "Validate redirect targets against an explicit allowlist or restrict them to fixed local paths.",
	},
	{
		Analyzer:         "pathtraversal",
		CWE:              "CWE-22",
		ShortDescription: "Path traversal via untrusted input",
		CWETitle:         "Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal')",
		OWASP2025:        owaspA01,
		ASVS:             []string{"V5.3.2", "V5.3.3"},
		Severity:         "7.5",
		Level:            "error",
		Remediation:      "Validate or sanitize paths (for example with filepath.Base where appropriate) and confine access to a base directory using os.OpenRoot/os.Root or an equivalent restricted filesystem.",
	},
	{
		Analyzer:         "proxydirector",
		CWE:              "CWE-444",
		ShortDescription: "ReverseProxy uses deprecated Director hook",
		CWETitle:         "Inconsistent Interpretation of HTTP Requests ('HTTP Request/Response Smuggling')",
		OWASP2025:        owaspA06,
		ASVS:             []string{"V4.2.1"},
		Severity:         "5.9",
		Level:            "warning",
		Remediation:      "Use httputil.ReverseProxy.Rewrite instead of Director so the proxy can sanitize hop-by-hop headers and control both inbound and outbound requests.",
	},
	{
		Analyzer:         "sqlinject",
		CWE:              "CWE-89",
		ShortDescription: "SQL injection via untrusted input",
		CWETitle:         "Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection')",
		OWASP2025:        owaspA05,
		ASVS:             []string{"V1.2.4"},
		Severity:         "8.8",
		Level:            "error",
		Remediation:      "Use parameterized queries or an ORM; never concatenate untrusted input into SQL text.",
	},
	{
		Analyzer:         "ssrf",
		CWE:              "CWE-918",
		ShortDescription: "Server-side request forgery via untrusted input",
		CWETitle:         "Server-Side Request Forgery (SSRF)",
		OWASP2025:        owaspA01,
		ASVS:             []string{"V1.3.6", "V13.2.4"},
		Severity:         "8.6",
		Level:            "error",
		Remediation:      "Validate outbound URLs against an allowlist of hosts, schemes, ports, and paths and reject internal or special-purpose addresses.",
	},
	{
		Analyzer:         "tlsconfig",
		CWE:              "CWE-295",
		ShortDescription: "Insecure crypto/tls configuration",
		CWETitle:         "Improper Certificate Validation",
		OWASP2025:        owaspA07,
		ASVS:             []string{"V12.3.2"},
		Severity:         "7.4",
		Level:            "error",
		Remediation:      "Do not disable certificate verification; use a trusted CA pool or pin specific certificates when required.",
	},
	{
		Analyzer:         "tlsconfig",
		CWE:              "CWE-327",
		ShortDescription: "Insecure crypto/tls configuration",
		CWETitle:         "Use of a Broken or Risky Cryptographic Algorithm",
		OWASP2025:        owaspA04,
		ASVS:             []string{"V12.1.1"},
		Severity:         "5.9",
		Level:            "warning",
		Remediation:      "Require TLS 1.2 or TLS 1.3 by setting MinVersion to tls.VersionTLS12 or later.",
	},
	{
		Analyzer:         "weakcrypto",
		CWE:              "CWE-327",
		ShortDescription: "Use of a weak cryptographic algorithm",
		CWETitle:         "Use of a Broken or Risky Cryptographic Algorithm",
		OWASP2025:        owaspA04,
		ASVS:             []string{"V11.3.2", "V12.1.1", "V12.1.2"},
		Severity:         "5.9",
		Level:            "warning",
		Remediation:      "Use AES-GCM, approved TLS 1.2/1.3 cipher suites and TLS 1.2+, and remove legacy TLS GODEBUG overrides.",
	},
	{
		Analyzer:         "weakcrypto",
		CWE:              "CWE-328",
		ShortDescription: "Use of a weak cryptographic algorithm",
		CWETitle:         "Use of Weak Hash",
		OWASP2025:        owaspA04,
		ASVS:             []string{"V11.4.1"},
		Severity:         "5.3",
		Level:            "warning",
		Remediation:      "Use SHA-256 or a stronger approved hash function.",
	},
	{
		Analyzer:         "weakcrypto",
		CWE:              "CWE-780",
		ShortDescription: "Use of a weak cryptographic algorithm",
		CWETitle:         "Use of RSA Algorithm without OAEP",
		OWASP2025:        owaspA04,
		ASVS:             []string{"V11.3.1"},
		Severity:         "5.9",
		Level:            "warning",
		Remediation:      "Replace PKCS #1 v1.5 encryption with RSA-OAEP (rsa.EncryptOAEP/rsa.DecryptOAEP) or hybrid encryption.",
	},
	{
		Analyzer:         "weakrand",
		CWE:              "CWE-338",
		ShortDescription: "Non-cryptographic random value in security context",
		CWETitle:         "Use of Cryptographically Weak Pseudo-Random Number Generator (PRNG)",
		OWASP2025:        owaspA04,
		ASVS:             []string{"V6.4.1", "V6.5.3", "V7.2.3", "V11.5.1"},
		Severity:         "5.9",
		Level:            "warning",
		Remediation:      "Use crypto/rand (for example crypto/rand.Text) for tokens, sessions, passwords, nonces, and other security-sensitive values.",
	},
	{
		Analyzer:         "xss",
		CWE:              "CWE-79",
		ShortDescription: "Cross-site scripting via untrusted input",
		CWETitle:         "Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')",
		OWASP2025:        owaspA05,
		ASVS:             []string{"V1.2.1"},
		Severity:         "6.1",
		Level:            "warning",
		Remediation:      "HTML-escape untrusted data for the output context or render it with html/template; avoid casting untrusted input to template.HTML.",
	},
}

// Catalog returns all known rules sorted by rule ID.
func Catalog() []Rule {
	out := make([]Rule, len(catalog))
	copy(out, catalog)
	sort.Slice(out, func(i, j int) bool { return out[i].ID() < out[j].ID() })
	return out
}

// Lookup returns metadata for analyzer and cwe.
func Lookup(analyzer, cwe string) (Rule, bool) {
	for _, r := range catalog {
		if r.Analyzer == analyzer && r.CWE == cwe {
			return r, true
		}
	}
	return Rule{}, false
}

// AnalyzerDescription returns the default short description for an analyzer
// when no CWE-specific rule metadata matches.
func AnalyzerDescription(analyzer string) string {
	for _, r := range catalog {
		if r.Analyzer == analyzer {
			return r.ShortDescription
		}
	}
	return ""
}

// Analyzers returns the unique analyzer names in the catalog.
func Analyzers() []string {
	seen := make(map[string]bool)
	var names []string
	for _, r := range catalog {
		if !seen[r.Analyzer] {
			seen[r.Analyzer] = true
			names = append(names, r.Analyzer)
		}
	}
	sort.Strings(names)
	return names
}
