// Package openredirect defines an analyzer that reports HTTP redirects whose
// target can be controlled by untrusted input.
package openredirect

import (
	"go/constant"
	"go/token"
	"go/types"
	"strings"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/passes/buildssa"
	"golang.org/x/tools/go/ssa"

	"github.com/eggnocent/sectool/internal/analysisutil"
	"github.com/eggnocent/sectool/internal/taint"
)

// Analyzer reports HTTP redirects whose target is built from untrusted input
// without a fixed origin or path prefix.
var Analyzer = &analysis.Analyzer{
	Name:     "openredirect",
	Doc:      "reports HTTP redirects whose target is built from untrusted input (taint analysis)",
	Requires: []*analysis.Analyzer{buildssa.Analyzer},
	Run:      run,
}

func run(pass *analysis.Pass) (any, error) {
	rep := analysisutil.NewReporter(pass)

	taint.Run(pass, taint.SinkRedirect, func(c *ssa.CallCommon, fn *types.Func, tainted map[ssa.Value]bool, pos token.Pos) {
		if fn.Pkg() == nil {
			return
		}
		target, label := redirectTarget(c, fn)
		if target == nil || !tainted[target] {
			return
		}
		if safeRedirectPrefix(target) {
			return
		}
		rep.Reportf(pos, "CWE-601", "%s redirect target is built from untrusted input; validate it against an allowlist or restrict it to a fixed path", label)
	})
	return nil, nil
}

// redirectTarget returns the redirect location argument and a label for the
// sink, or nil when the call is not a redirect sink.
func redirectTarget(c *ssa.CallCommon, fn *types.Func) (ssa.Value, string) {
	args := taint.ExplicitArgs(c)
	pkg := fn.Pkg().Path()
	if pkg == "net/http" {
		switch fn.Name() {
		case "Redirect":
			if analysisutil.IsPackageFunc(fn) && len(args) >= 3 {
				return args[2], "http.Redirect"
			}
		case "Set", "Add":
			if analysisutil.ReceiverIs(fn, "net/http", "Header") && len(args) >= 2 {
				key, ok := taint.ConstantString(args[0])
				if ok && strings.EqualFold(key, "Location") {
					return args[1], "Location header"
				}
			}
		}
		return nil, ""
	}

	switch {
	case pkg == "github.com/gin-gonic/gin" && analysisutil.ReceiverIs(fn, pkg, "Context"):
		if fn.Name() == "Redirect" && len(args) >= 2 {
			return args[1], "gin.Context.Redirect"
		}
	case pkg == "github.com/labstack/echo/v4" && analysisutil.ReceiverIs(fn, pkg, "Context"):
		if fn.Name() == "Redirect" && len(args) >= 2 {
			return args[1], "echo.Context.Redirect"
		}
	case (pkg == "github.com/gofiber/fiber/v2" || pkg == "github.com/gofiber/fiber/v3") &&
		analysisutil.ReceiverIs(fn, pkg, "Ctx"):
		if fn.Name() == "Redirect" && len(args) >= 1 {
			return args[0], "fiber.Ctx.Redirect"
		}
	}
	return nil, ""
}

// safeRedirectPrefix reports whether v is guaranteed to start with a constant
// prefix that fixes the origin or anchors the path to a single leading slash.
// For example "/items/" + id and fmt.Sprintf("/items/%s", id) stay on the same
// host, while "/" + id and id alone can redirect to another origin. Calls to
// same-package helpers are followed with their arguments substituted.
func safeRedirectPrefix(v ssa.Value) bool {
	return safeRedirectPrefixSubst(v, nil, make(map[*ssa.Function]bool))
}

func safeRedirectPrefixSubst(v ssa.Value, subst map[ssa.Value]ssa.Value, seen map[*ssa.Function]bool) bool {
	v = substitute(v, subst)
	switch v := v.(type) {
	case *ssa.Const:
		return true
	case *ssa.BinOp:
		if v.Op != token.ADD {
			return false
		}
		return anchorsURL(constantPrefixSubst(v.X, subst))
	case *ssa.Call:
		callee := v.Call.StaticCallee()
		if callee == nil {
			return false
		}
		obj, ok := callee.Object().(*types.Func)
		if !ok || obj.Pkg() == nil {
			return false
		}
		args := taint.ExplicitArgs(&v.Call)
		if len(args) == 0 {
			return false
		}
		switch obj.Pkg().Path() + "." + obj.Name() {
		case "fmt.Sprintf":
			format, ok := constantStringSubst(args[0], subst)
			if !ok {
				return false
			}
			return anchorsURL(literalPrefix(format))
		case "fmt.Sprint":
			first, ok := firstVariadicElement(args[0])
			if !ok {
				return false
			}
			prefix, ok := constantStringSubst(first, subst)
			if !ok {
				return false
			}
			return anchorsURL(prefix)
		}
		return safeLocalHelper(v, callee, subst, seen)
	case *ssa.ChangeType:
		return safeRedirectPrefixSubst(v.X, subst, seen)
	case *ssa.MakeInterface:
		return safeRedirectPrefixSubst(v.X, subst, seen)
	case *ssa.Phi:
		if len(v.Edges) == 0 {
			return false
		}
		for _, edge := range v.Edges {
			if !safeRedirectPrefixSubst(edge, subst, seen) {
				return false
			}
		}
		return true
	}
	return false
}

// safeLocalHelper checks every return value of a same-package helper after
// binding its parameters to the call arguments.
func safeLocalHelper(call *ssa.Call, callee *ssa.Function, subst map[ssa.Value]ssa.Value, seen map[*ssa.Function]bool) bool {
	if len(callee.Blocks) == 0 || seen[callee] || callee.Signature.Results().Len() != 1 {
		return false
	}
	seen[callee] = true
	defer delete(seen, callee)

	next := make(map[ssa.Value]ssa.Value, len(callee.Params))
	for i, param := range callee.Params {
		if i < len(call.Call.Args) {
			next[param] = substitute(call.Call.Args[i], subst)
		}
	}
	found := false
	for _, b := range callee.Blocks {
		for _, instr := range b.Instrs {
			ret, ok := instr.(*ssa.Return)
			if !ok || len(ret.Results) == 0 {
				continue
			}
			found = true
			if !safeRedirectPrefixSubst(ret.Results[0], next, seen) {
				return false
			}
		}
	}
	return found
}

// substitute resolves parameter bindings introduced while following helper
// calls.
func substitute(v ssa.Value, subst map[ssa.Value]ssa.Value) ssa.Value {
	for {
		next, ok := subst[v]
		if !ok || next == v {
			return v
		}
		v = next
	}
}

// constantPrefixSubst returns the literal prefix of a string-concatenation
// chain, or "" when the chain does not start with a constant.
func constantPrefixSubst(v ssa.Value, subst map[ssa.Value]ssa.Value) string {
	v = substitute(v, subst)
	switch v := v.(type) {
	case *ssa.Const:
		s, _ := taint.ConstantString(v)
		return s
	case *ssa.BinOp:
		if v.Op != token.ADD {
			return ""
		}
		return constantPrefixSubst(v.X, subst)
	case *ssa.ChangeType:
		return constantPrefixSubst(v.X, subst)
	case *ssa.MakeInterface:
		return constantPrefixSubst(v.X, subst)
	}
	return ""
}

// literalPrefix returns the literal text before the first formatting verb.
func literalPrefix(format string) string {
	if i := strings.IndexByte(format, '%'); i >= 0 {
		return format[:i]
	}
	return format
}

// constantStringSubst returns the value of v when v resolves to a string
// constant, looking through parameter bindings, interfaces, and conversions.
func constantStringSubst(v ssa.Value, subst map[ssa.Value]ssa.Value) (string, bool) {
	v = substitute(v, subst)
	for {
		switch x := v.(type) {
		case *ssa.MakeInterface:
			v = substitute(x.X, subst)
		case *ssa.ChangeType:
			v = substitute(x.X, subst)
		case *ssa.Convert:
			v = substitute(x.X, subst)
		default:
			return taint.ConstantString(v)
		}
	}
}

// firstVariadicElement returns the first element of a variadic call argument
// when it is built as a slice literal, so fmt.Sprint("/prefix", v) can be
// treated like its first ordinary argument.
func firstVariadicElement(v ssa.Value) (ssa.Value, bool) {
	if s, ok := v.(*ssa.Slice); ok {
		v = s.X
	}
	alloc, ok := v.(*ssa.Alloc)
	if !ok || alloc.Referrers() == nil {
		return nil, false
	}
	for _, ref := range *alloc.Referrers() {
		idx, ok := ref.(*ssa.IndexAddr)
		if !ok || !isZeroIndex(idx.Index) || idx.Referrers() == nil {
			continue
		}
		var val ssa.Value
		stores := 0
		for _, iref := range *idx.Referrers() {
			st, ok := iref.(*ssa.Store)
			if !ok {
				continue
			}
			val = st.Val
			stores++
		}
		if stores == 1 {
			return val, true
		}
		return nil, false
	}
	return nil, false
}

func isZeroIndex(v ssa.Value) bool {
	c, ok := v.(*ssa.Const)
	if !ok || c.Value == nil || c.Value.Kind() != constant.Int {
		return false
	}
	i, ok := constant.Int64Val(c.Value)
	return ok && i == 0
}

// anchorsURL reports whether prefix fixes the redirect origin or a non-empty
// relative path that cannot become a protocol-relative URL.
func anchorsURL(prefix string) bool {
	if strings.HasPrefix(prefix, "/") {
		if len(prefix) < 2 {
			return false
		}
		return prefix[1] != '/' && prefix[1] != '\\'
	}
	for _, scheme := range []string{"https://", "http://"} {
		if !strings.HasPrefix(prefix, scheme) {
			continue
		}
		rest := prefix[len(scheme):]
		// Require a non-empty host followed by a path, query, or fragment.
		return strings.IndexAny(rest, "/?#") > 0
	}
	return false
}
