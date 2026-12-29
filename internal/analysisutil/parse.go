package analysisutil

import (
	"regexp"
	"strconv"
	"strings"
)

var cweSuffixRe = regexp.MustCompile(`\(CWE-([0-9]+)\)$`)

// ParsePosition parses "file:line:column" as produced by go/token.Position.
func ParsePosition(s string) (file string, line, col int, ok bool) {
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

// CWESuffix returns the CWE identifier when msg ends with a "(CWE-<id>)"
// suffix, or "" when it does not.
func CWESuffix(msg string) string {
	m := cweSuffixRe.FindStringSubmatch(msg)
	if m == nil {
		return ""
	}
	return "CWE-" + m[1]
}
