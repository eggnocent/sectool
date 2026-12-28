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

	taint.Run(pass, func(c *ssa.CallCommon, fn *types.Func, tainted map[ssa.Value]bool, pos token.Pos) {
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
// host, while "/" + id and id alone can redirect to another origin.
func safeRedirectPrefix(v ssa.Value) bool {
	switch v := v.(type) {
	case *ssa.BinOp:
		if v.Op != token.ADD {
			return false
		}
		return anchorsURL(constantPrefix(v.X))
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
			format, ok := constantString(args[0])
			if !ok {
				return false
			}
			return anchorsURL(literalPrefix(format))
		case "fmt.Sprint":
			first, ok := firstVariadicElement(args[0])
			if !ok {
				return false
			}
			prefix, ok := constantString(first)
			if !ok {
				return false
			}
			return anchorsURL(prefix)
		}
	case *ssa.ChangeType:
		return safeRedirectPrefix(v.X)
	case *ssa.MakeInterface:
		return safeRedirectPrefix(v.X)
	case *ssa.Phi:
		if len(v.Edges) == 0 {
			return false
		}
		for _, edge := range v.Edges {
			if !safeRedirectPrefix(edge) {
				return false
			}
		}
		return true
	}
	return false
}

// constantPrefix returns the literal prefix of a string-concatenation chain,
// or "" when the chain does not start with a constant.
func constantPrefix(v ssa.Value) string {
	switch v := v.(type) {
	case *ssa.Const:
		s, _ := taint.ConstantString(v)
		return s
	case *ssa.BinOp:
		if v.Op != token.ADD {
			return ""
		}
		return constantPrefix(v.X)
	case *ssa.ChangeType:
		return constantPrefix(v.X)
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

// constantString returns the value of v when v is a string constant, looking
// through interface and type conversions.
func constantString(v ssa.Value) (string, bool) {
	for {
		switch x := v.(type) {
		case *ssa.MakeInterface:
			v = x.X
		case *ssa.ChangeType:
			v = x.X
		case *ssa.Convert:
			v = x.X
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
