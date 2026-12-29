// Package weakrand defines an analyzer that reports non-cryptographic random
// number generation in security-sensitive contexts.
package weakrand

import (
	"go/ast"
	"go/constant"
	"strings"
	"unicode"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/passes/inspect"
	"golang.org/x/tools/go/ast/inspector"

	"github.com/eggnocent/sectool/internal/analysisutil"
)

// Analyzer reports math/rand use for tokens, sessions, and other secrets.
var Analyzer = &analysis.Analyzer{
	Name:     "weakrand",
	Doc:      "reports use of math/rand for security-sensitive tokens, sessions, or secrets; use crypto/rand",
	Requires: []*analysis.Analyzer{inspect.Analyzer},
	Run:      run,
}

var weakRandFuncs = map[string]bool{
	"ExpFloat64":  true,
	"Float32":     true,
	"Float64":     true,
	"Int":         true,
	"Int31":       true,
	"Int31n":      true,
	"Int32":       true,
	"Int32N":      true,
	"Int63":       true,
	"Int63n":      true,
	"Int64":       true,
	"Int64N":      true,
	"IntN":        true,
	"Intn":        true,
	"N":           true,
	"NormFloat64": true,
	"Perm":        true,
	"Read":        true,
	"Shuffle":     true,
	"Uint32":      true,
	"Uint32N":     true,
	"Uint64":      true,
	"Uint64N":     true,
	"UintN":       true,
	"Uintptr":     true,
}

func run(pass *analysis.Pass) (any, error) {
	insp := pass.ResultOf[inspect.Analyzer].(*inspector.Inspector)
	rep := analysisutil.NewReporter(pass)

	parents := make(map[ast.Node]ast.Node)
	for _, f := range pass.Files {
		var stack []ast.Node
		ast.Inspect(f, func(n ast.Node) bool {
			if n == nil {
				if len(stack) > 0 {
					stack = stack[:len(stack)-1]
				}
				return false
			}
			if len(stack) > 0 {
				parents[n] = stack[len(stack)-1]
			}
			stack = append(stack, n)
			return true
		})
	}

	insp.Preorder([]ast.Node{(*ast.CallExpr)(nil)}, func(n ast.Node) {
		call := n.(*ast.CallExpr)
		pkg := weakRandPackage(pass, call)
		if pkg == "" {
			return
		}
		if !sensitiveContext(pass, call, parents) {
			return
		}
		rep.Reportf(call.Pos(), "CWE-338", "%s is not cryptographically secure; use crypto/rand.Text (or crypto/rand) for tokens, sessions, and other secrets", pkg)
	})
	return nil, nil
}

func weakRandPackage(pass *analysis.Pass, call *ast.CallExpr) string {
	fn := analysisutil.StaticCallee(pass, call)
	if fn == nil || fn.Pkg() == nil {
		return ""
	}
	pkg := fn.Pkg().Path()
	if pkg != "math/rand" && pkg != "math/rand/v2" {
		return ""
	}
	if !weakRandFuncs[fn.Name()] {
		return ""
	}
	if !analysisutil.IsPackageFunc(fn) && !analysisutil.ReceiverIs(fn, pkg, "Rand") {
		return ""
	}
	return pkg
}

func sensitiveContext(pass *analysis.Pass, call *ast.CallExpr, parents map[ast.Node]ast.Node) bool {
	// rand.Read(dst) is sensitive when dst is named like key material.
	if len(call.Args) > 0 {
		for _, arg := range call.Args {
			if exprSensitiveName(arg) {
				return true
			}
		}
	}
	var child ast.Node = call
	for node := parents[child]; node != nil; child, node = node, parents[node] {
		switch n := node.(type) {
		case *ast.FuncDecl:
			return n.Name != nil && callNameSensitive(n.Name.Name)
		case *ast.FuncLit:
			continue
		case *ast.AssignStmt:
			rhsIdx := indexOfExpr(n.Rhs, child)
			if rhsIdx < 0 {
				continue
			}
			if len(n.Rhs) == len(n.Lhs) {
				if lhsSensitive(n.Lhs[rhsIdx]) {
					return true
				}
			} else {
				for _, lhs := range n.Lhs {
					if lhsSensitive(lhs) {
						return true
					}
				}
			}
		case *ast.ValueSpec:
			valIdx := indexOfExpr(n.Values, child)
			if valIdx < 0 {
				continue
			}
			if len(n.Values) == len(n.Names) {
				if sensitiveName(n.Names[valIdx].Name) {
					return true
				}
			} else {
				for _, name := range n.Names {
					if sensitiveName(name.Name) {
						return true
					}
				}
			}
		case *ast.KeyValueExpr:
			if n.Value != child {
				continue
			}
			if id, ok := n.Key.(*ast.Ident); ok && sensitiveName(id.Name) {
				return true
			}
		case *ast.CompositeLit:
			if cookieSensitive(pass, n) {
				return true
			}
		case *ast.CallExpr:
			if indexOfExpr(n.Args, child) >= 0 && callSensitiveName(n.Fun) {
				return true
			}
		}
	}
	return false
}

func cookieSensitive(pass *analysis.Pass, cl *ast.CompositeLit) bool {
	if !analysisutil.IsNamed(pass.TypesInfo.TypeOf(cl), "net/http", "Cookie") {
		return false
	}
	for _, elt := range cl.Elts {
		kv, ok := elt.(*ast.KeyValueExpr)
		if !ok {
			continue
		}
		key, ok := kv.Key.(*ast.Ident)
		if !ok || key.Name != "Name" {
			continue
		}
		if s, ok := constString(pass, kv.Value); ok && sensitiveName(s) {
			return true
		}
	}
	return false
}

func constString(pass *analysis.Pass, e ast.Expr) (string, bool) {
	tv, ok := pass.TypesInfo.Types[e]
	if !ok || tv.Value == nil || tv.Value.Kind() != constant.String {
		return "", false
	}
	return constant.StringVal(tv.Value), true
}

func indexOfExpr(exprs []ast.Expr, target ast.Node) int {
	for i, e := range exprs {
		if e == target {
			return i
		}
	}
	return -1
}

func lhsSensitive(e ast.Expr) bool {
	switch x := e.(type) {
	case *ast.Ident:
		return sensitiveName(x.Name)
	case *ast.SelectorExpr:
		return sensitiveName(x.Sel.Name)
	case *ast.ParenExpr:
		return lhsSensitive(x.X)
	case *ast.IndexExpr:
		return lhsSensitive(x.X)
	case *ast.StarExpr:
		return lhsSensitive(x.X)
	}
	return false
}

func exprSensitiveName(e ast.Expr) bool {
	switch x := e.(type) {
	case *ast.Ident:
		return sensitiveName(x.Name)
	case *ast.SelectorExpr:
		return sensitiveName(x.Sel.Name)
	case *ast.ParenExpr:
		return exprSensitiveName(x.X)
	case *ast.StarExpr:
		return exprSensitiveName(x.X)
	case *ast.UnaryExpr:
		return exprSensitiveName(x.X)
	case *ast.CallExpr:
		for _, arg := range x.Args {
			if exprSensitiveName(arg) {
				return true
			}
		}
	case *ast.IndexExpr:
		return exprSensitiveName(x.X)
	case *ast.SliceExpr:
		return exprSensitiveName(x.X)
	case *ast.CompositeLit:
		for _, elt := range x.Elts {
			if exprSensitiveName(elt) {
				return true
			}
		}
	case *ast.KeyValueExpr:
		return exprSensitiveName(x.Value)
	case *ast.BinaryExpr:
		return exprSensitiveName(x.X) || exprSensitiveName(x.Y)
	}
	return false
}

func callSensitiveName(fun ast.Expr) bool {
	switch f := fun.(type) {
	case *ast.Ident:
		return callNameSensitive(f.Name)
	case *ast.SelectorExpr:
		return callNameSensitive(f.Sel.Name)
	case *ast.ParenExpr:
		return callSensitiveName(f.X)
	}
	return false
}

// callNameSensitive is like sensitiveName for function names but ignores
// generic cookie plumbing such as http.SetCookie; session cookie values are
// still caught through the cookie name in a composite literal.
func callNameSensitive(name string) bool {
	for _, tok := range identifierTokens(name) {
		if tok == "cookie" || tok == "cookies" {
			continue
		}
		if sensitiveTokens[tok] {
			return true
		}
	}
	return false
}

var sensitiveTokens = map[string]bool{
	"auth":         true,
	"bearer":       true,
	"captcha":      true,
	"cookie":       true,
	"cookies":      true,
	"credential":   true,
	"credentials":  true,
	"csrf":         true,
	"hmac":         true,
	"invite":       true,
	"jwt":          true,
	"magic":        true,
	"nonce":        true,
	"otp":          true,
	"passcode":     true,
	"passphrase":   true,
	"passwd":       true,
	"password":     true,
	"recovery":     true,
	"secret":       true,
	"secrets":      true,
	"session":      true,
	"sessions":     true,
	"salt":         true,
	"token":        true,
	"tokens":       true,
	"verification": true,
	"xsrf":         true,
}

var sensitivePairs = map[string]bool{
	"api key":        true,
	"auth key":       true,
	"encryption key": true,
	"private key":    true,
	"reset code":     true,
	"secret key":     true,
	"session key":    true,
	"signing key":    true,
}

func sensitiveName(name string) bool {
	if name == "" || name == "_" {
		return false
	}
	tokens := identifierTokens(name)
	for _, tok := range tokens {
		if sensitiveTokens[tok] {
			return true
		}
	}
	for i := 0; i+1 < len(tokens); i++ {
		if sensitivePairs[tokens[i]+" "+tokens[i+1]] {
			return true
		}
	}
	return false
}

// identifierTokens splits camelCase, snake_case, and kebab-case identifiers
// into lowercase words, treating acronym boundaries (APIKey, sessionID)
// sensibly.
func identifierTokens(name string) []string {
	var tokens []string
	var cur []rune
	flush := func() {
		if len(cur) > 0 {
			tokens = append(tokens, strings.ToLower(string(cur)))
			cur = cur[:0]
		}
	}
	runes := []rune(name)
	for i, r := range runes {
		if !unicode.IsLetter(r) && !unicode.IsDigit(r) {
			flush()
			continue
		}
		if unicode.IsDigit(r) {
			flush()
			continue
		}
		if len(cur) > 0 && unicode.IsUpper(r) {
			prev := cur[len(cur)-1]
			nextLower := i+1 < len(runes) && unicode.IsLower(runes[i+1])
			if unicode.IsLower(prev) || unicode.IsDigit(prev) || (unicode.IsUpper(prev) && nextLower) {
				flush()
			}
		}
		cur = append(cur, r)
	}
	flush()
	return tokens
}
