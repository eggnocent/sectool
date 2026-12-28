// Package cookiedefaults defines an analyzer that reports http.SetCookie calls
// whose cookie literal is missing important security attributes.
package cookiedefaults

import (
	"bytes"
	"go/ast"
	"go/token"
	"strings"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/passes/inspect"
	"golang.org/x/tools/go/ast/inspector"

	"github.com/eggnocent/sectool/internal/analysisutil"
)

// Analyzer checks http.SetCookie calls for missing Secure, HttpOnly, and
// SameSite attributes.
var Analyzer = &analysis.Analyzer{
	Name:     "cookiedefaults",
	Doc:      "check http.SetCookie calls for missing Secure, HttpOnly, and SameSite attributes",
	Requires: []*analysis.Analyzer{inspect.Analyzer},
	Run:      run,
}

type issue struct {
	cwe string
	msg string
}

func run(pass *analysis.Pass) (any, error) {
	insp := pass.ResultOf[inspect.Analyzer].(*inspector.Inspector)
	rep := analysisutil.NewReporter(pass)

	insp.Preorder([]ast.Node{(*ast.CallExpr)(nil)}, func(n ast.Node) {
		call := n.(*ast.CallExpr)
		fn := analysisutil.StaticCallee(pass, call)
		if !analysisutil.IsFunc(fn, "net/http", "SetCookie") || len(call.Args) != 2 {
			return
		}
		cl := cookieLiteral(call.Args[1])
		if cl == nil || !analysisutil.IsNamed(pass.TypesInfo.TypeOf(cl), "net/http", "Cookie") {
			return
		}
		checkCookie(pass, rep, cl)
	})
	return nil, nil
}

// cookieLiteral unwraps a &http.Cookie{...} argument.
func cookieLiteral(arg ast.Expr) *ast.CompositeLit {
	arg = ast.Unparen(arg)
	u, ok := arg.(*ast.UnaryExpr)
	if !ok || u.Op != token.AND {
		return nil
	}
	cl, _ := ast.Unparen(u.X).(*ast.CompositeLit)
	return cl
}

func checkCookie(pass *analysis.Pass, rep *analysisutil.Reporter, cl *ast.CompositeLit) {
	fields := make(map[string]ast.Expr)
	for _, elt := range cl.Elts {
		kv, ok := elt.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		id, ok := kv.Key.(*ast.Ident)
		if !ok {
			continue
		}
		fields[id.Name] = kv.Value
	}

	httpName, httpOK := analysisutil.ImportName(pass, cl.Pos(), "net/http")

	var issues []issue
	var edits []analysis.TextEdit
	var added []string

	secureSet, secureSafe, secureExpr := boolAttr(pass, fields, "Secure")
	switch {
	case !secureSet:
		issues = append(issues, issue{"CWE-614", "http.Cookie is missing the Secure attribute"})
		added = append(added, "Secure: true")
	case !secureSafe:
		issues = append(issues, issue{"CWE-614", "http.Cookie has Secure set to false"})
		edits = append(edits, replaceWith(secureExpr, "true"))
	}

	httpOnlySet, httpOnlySafe, httpOnlyExpr := boolAttr(pass, fields, "HttpOnly")
	switch {
	case !httpOnlySet:
		issues = append(issues, issue{"CWE-1004", "http.Cookie is missing the HttpOnly attribute"})
		added = append(added, "HttpOnly: true")
	case !httpOnlySafe:
		issues = append(issues, issue{"CWE-1004", "http.Cookie has HttpOnly set to false"})
		edits = append(edits, replaceWith(httpOnlyExpr, "true"))
	}

	sameSite, sameSiteSet := fields["SameSite"]
	if !sameSiteSet {
		issues = append(issues, issue{"CWE-1275", "http.Cookie is missing the SameSite attribute"})
		if httpOK {
			added = append(added, "SameSite: "+httpName+".SameSiteLaxMode")
		}
	} else if v, known := analysisutil.ConstInt(pass, sameSite); known {
		switch {
		// 0 is unset; 1 is http.SameSiteDefaultMode.
		case v == 0 || v == 1:
			issues = append(issues, issue{"CWE-1275", "http.Cookie uses the default SameSite mode"})
			if httpOK {
				edits = append(edits, replaceWith(sameSite, httpName+".SameSiteLaxMode"))
			}
		// 4 is http.SameSiteNoneMode, which browsers require to be paired with Secure.
		case v == 4 && (!secureSet || !secureSafe):
			issues = append(issues, issue{"CWE-1275", "SameSite=None requires Secure"})
		}
	}

	var fix *analysis.SuggestedFix
	if len(added) > 0 {
		if edit, ok := insertFields(pass, cl, added); ok {
			edits = append(edits, edit)
		}
	}
	if len(edits) > 0 {
		fix = &analysis.SuggestedFix{
			Message:   "Harden cookie security attributes",
			TextEdits: edits,
		}
	}

	attached := false
	for _, iss := range issues {
		if !attached && fix != nil {
			if rep.ReportWithFix(cl.Pos(), iss.cwe, iss.msg, *fix) {
				attached = true
			}
			continue
		}
		rep.Reportf(cl.Pos(), iss.cwe, "%s", iss.msg)
	}
}

func replaceWith(e ast.Expr, text string) analysis.TextEdit {
	return analysis.TextEdit{Pos: e.Pos(), End: e.End(), NewText: []byte(text)}
}

// insertFields returns an edit that adds keyed fields to the cookie literal.
func insertFields(pass *analysis.Pass, cl *ast.CompositeLit, fields []string) (analysis.TextEdit, bool) {
	if pass.Fset.Position(cl.Lbrace).Line == pass.Fset.Position(cl.Rbrace).Line {
		prefix := ""
		if len(cl.Elts) > 0 {
			prefix = ", "
		}
		return analysis.TextEdit{
			Pos:     cl.Rbrace,
			End:     cl.Rbrace,
			NewText: []byte(prefix + strings.Join(fields, ", ")),
		}, true
	}

	indent, ok := lineIndent(pass, cl.Rbrace)
	if !ok {
		return analysis.TextEdit{}, false
	}
	var b strings.Builder
	for _, f := range fields {
		b.WriteString("\t")
		b.WriteString(f)
		b.WriteString(",\n")
		b.WriteString(indent)
	}
	return analysis.TextEdit{
		Pos:     cl.Rbrace,
		End:     cl.Rbrace,
		NewText: []byte(b.String()),
	}, true
}

// lineIndent returns the leading whitespace of the line containing pos.
func lineIndent(pass *analysis.Pass, pos token.Pos) (string, bool) {
	f := pass.Fset.File(pos)
	if f == nil {
		return "", false
	}
	src, err := pass.ReadFile(f.Name())
	if err != nil {
		return "", false
	}
	off := f.Offset(pos)
	lineStart := bytes.LastIndexByte(src[:off], '\n') + 1
	i := lineStart
	for i < off && (src[i] == ' ' || src[i] == '\t') {
		i++
	}
	return string(src[lineStart:i]), true
}

// boolAttr reports whether the attribute is present and whether it is known to
// be true. A non-constant value is assumed safe to avoid false positives.
func boolAttr(pass *analysis.Pass, fields map[string]ast.Expr, name string) (set, safe bool, expr ast.Expr) {
	e, ok := fields[name]
	if !ok {
		return false, false, nil
	}
	if v, known := analysisutil.ConstBool(pass, e); known {
		return true, v, e
	}
	return true, true, e
}
