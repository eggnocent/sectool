package analysisutil

import (
	"fmt"
	"go/ast"
	"go/token"
	"strings"
	"sync"

	"golang.org/x/tools/go/analysis"
)

// A suppression is a //sectool:ignore directive on a line. If cwes is empty
// the directive suppresses every diagnostic on the line; otherwise it only
// suppresses diagnostics whose CWE is listed.
type suppression struct {
	cwes map[string]bool
}

// Filter decides whether a diagnostic should be dropped by project-level
// configuration such as path exclusions or a baseline. It receives the final
// message (including the CWE suffix) and runs after inline suppressions.
type Filter func(pass *analysis.Pass, pos token.Pos, cwe, msg string) bool

var (
	filterMu     sync.RWMutex
	activeFilter Filter
)

// SetFilter installs a diagnostic filter for all reporters in the process. It
// must be called before analyzers run. Passing nil removes the filter.
func SetFilter(f Filter) {
	filterMu.Lock()
	activeFilter = f
	filterMu.Unlock()
}

func filtered(pass *analysis.Pass, pos token.Pos, cwe, msg string) bool {
	filterMu.RLock()
	f := activeFilter
	filterMu.RUnlock()
	return f != nil && f(pass, pos, cwe, msg)
}

// Reporter reports diagnostics while honoring //sectool:ignore directives.
//
// A directive applies to diagnostics on the same line or on the next line:
//
//	//sectool:ignore CWE-89 -- query reviewed, input validated upstream
//	db.Query(q)
//
// Supplying no CWE ignores every diagnostic on the line. A reason after "--"
// is optional and ignored.
type Reporter struct {
	pass         *analysis.Pass
	suppressions map[int][]suppression
}

// NewReporter scans the package comments for suppression directives.
func NewReporter(pass *analysis.Pass) *Reporter {
	r := &Reporter{pass: pass, suppressions: make(map[int][]suppression)}
	for _, f := range pass.Files {
		for _, cg := range f.Comments {
			for _, c := range cg.List {
				r.addComment(c)
			}
		}
	}
	return r
}

func (r *Reporter) addComment(c *ast.Comment) {
	baseLine := r.pass.Fset.Position(c.Slash).Line
	text := c.Text
	switch {
	case strings.HasPrefix(text, "//"):
		text = text[2:]
	case strings.HasPrefix(text, "/*"):
		text = strings.TrimSuffix(strings.TrimPrefix(text, "/*"), "*/")
	}
	for i, raw := range strings.Split(text, "\n") {
		lineText := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(raw), "*"))
		for _, prefix := range []string{"sectool:ignore", "nolint:sectool"} {
			rest, ok := strings.CutPrefix(lineText, prefix)
			if !ok {
				continue
			}
			if rest != "" && !strings.ContainsRune(" \t:", rune(rest[0])) {
				continue
			}
			// Drop the optional reason after "--".
			if j := strings.Index(rest, "--"); j >= 0 {
				rest = rest[:j]
			}
			rest = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(rest), ":"))
			sup := suppression{}
			for _, field := range strings.FieldsFunc(rest, func(r rune) bool {
				return r == ',' || r == ' ' || r == '\t'
			}) {
				cwe := strings.ToUpper(field)
				if !strings.HasPrefix(cwe, "CWE-") {
					continue
				}
				if sup.cwes == nil {
					sup.cwes = make(map[string]bool)
				}
				sup.cwes[cwe] = true
			}
			line := baseLine + i
			r.suppressions[line] = append(r.suppressions[line], sup)
			break
		}
	}
}

// Suppressed reports whether a diagnostic with the given CWE at pos is
// suppressed by a directive.
func (r *Reporter) Suppressed(pos token.Pos, cwe string) bool {
	line := r.pass.Fset.Position(pos).Line
	cwe = strings.ToUpper(cwe)
	for _, ln := range [...]int{line, line - 1} {
		for _, sup := range r.suppressions[ln] {
			if len(sup.cwes) == 0 || sup.cwes[cwe] {
				return true
			}
		}
	}
	return false
}

// Reportf reports a diagnostic with message format, appending " (cwe)" when
// cwe is non-empty. It returns false when the diagnostic was suppressed.
func (r *Reporter) Reportf(pos token.Pos, cwe, format string, args ...any) bool {
	return r.report(pos, cwe, fmt.Sprintf(format, args...), nil)
}

// ReportWithFix reports a diagnostic with an attached suggested fix.
func (r *Reporter) ReportWithFix(pos token.Pos, cwe, msg string, fix analysis.SuggestedFix) bool {
	return r.report(pos, cwe, msg, &fix)
}

func (r *Reporter) report(pos token.Pos, cwe, msg string, fix *analysis.SuggestedFix) bool {
	if r.Suppressed(pos, cwe) {
		return false
	}
	if cwe != "" && !strings.Contains(msg, cwe) {
		msg += " (" + cwe + ")"
	}
	if filtered(r.pass, pos, cwe, msg) {
		return false
	}
	d := analysis.Diagnostic{Pos: pos, Category: "security", Message: msg}
	if fix != nil {
		d.SuggestedFixes = []analysis.SuggestedFix{*fix}
	}
	r.pass.Report(d)
	return true
}
