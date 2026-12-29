// Package xss defines an analyzer that reports untrusted input written into
// HTTP responses without HTML escaping.
package xss

import (
	"go/token"
	"go/types"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/ssa"

	"github.com/eggnocent/sectool/internal/analysisutil"
	"github.com/eggnocent/sectool/internal/taint"
)

// Analyzer reports unescaped untrusted input reaching HTML response sinks.
var Analyzer = &analysis.Analyzer{
	Name:     "xss",
	Doc:      "reports cross-site scripting via untrusted input written to HTTP responses or text/template (taint analysis)",
	Requires: []*analysis.Analyzer{taint.Analyzer},
	Run:      run,
}

func run(pass *analysis.Pass) (any, error) {
	rep := analysisutil.NewReporter(pass)

	taint.Check(pass, taint.SinkXSS, func(c *ssa.CallCommon, fn *types.Func, tainted func(ssa.Value) bool, pos token.Pos) {
		if fn == nil || fn.Pkg() == nil {
			return
		}
		args := taint.ExplicitArgs(c)
		pkg := fn.Pkg().Path()
		name := fn.Name()
		switch {
		case pkg == "net/http" && name == "Write" && analysisutil.ReceiverIs(fn, "net/http", "ResponseWriter"):
			if len(args) >= 1 && tainted(args[0]) {
				rep.Reportf(pos, "CWE-79", "http.ResponseWriter.Write output is built from untrusted input; HTML-escape it or render it with html/template")
			}
		case pkg == "fmt" && analysisutil.IsPackageFunc(fn) &&
			(name == "Fprint" || name == "Fprintf" || name == "Fprintln"):
			if len(args) >= 2 && isHTTPResponseWriter(args[0]) && anyTainted(args[1:], tainted) {
				rep.Reportf(pos, "CWE-79", "fmt.%s writes untrusted input to an HTTP response; HTML-escape it or render it with html/template", name)
			}
		case pkg == "text/template" && analysisutil.ReceiverIs(fn, "text/template", "Template"):
			idx := -1
			switch name {
			case "Execute":
				idx = 1
			case "ExecuteTemplate":
				idx = 2
			case "Parse":
				idx = 0
			}
			if idx >= 0 && idx < len(args) && tainted(args[idx]) {
				rep.Reportf(pos, "CWE-79", "text/template.%s renders untrusted input without HTML escaping; use html/template or HTML-escape the data", name)
			}
		}
	})

	// Converting untrusted data to template.HTML explicitly opts out of
	// html/template's contextual auto-escaping.
	taint.CheckConversion(pass, taint.SinkXSS, func(t types.Type) bool {
		return analysisutil.IsNamed(t, "html/template", "HTML")
	}, func(pos token.Pos, source ssa.Value, tainted func(ssa.Value) bool) {
		if tainted(source) {
			rep.Reportf(pos, "CWE-79", "converting untrusted input to template.HTML bypasses html/template auto-escaping; sanitize it first or keep it as a string")
		}
	})

	return nil, nil
}

func anyTainted(args []ssa.Value, tainted func(ssa.Value) bool) bool {
	for _, arg := range args {
		if tainted(arg) {
			return true
		}
	}
	return false
}

// isHTTPResponseWriter reports whether v is statically an http.ResponseWriter
// or a concrete type implementing its method set. Restricting fmt.Fprint*
// sinks to response writers avoids flagging CLI or log output as XSS.
func isHTTPResponseWriter(v ssa.Value) bool {
	if v == nil {
		return false
	}
	for {
		switch x := v.(type) {
		case *ssa.ChangeInterface:
			v = x.X
			continue
		case *ssa.MakeInterface:
			v = x.X
			continue
		case *ssa.ChangeType:
			v = x.X
			continue
		case *ssa.TypeAssert:
			if !x.CommaOk {
				v = x.X
				continue
			}
		}
		break
	}
	t := v.Type()
	if analysisutil.IsNamed(t, "net/http", "ResponseWriter") {
		return true
	}
	ms := types.NewMethodSet(t)
	var hasHeader, hasWrite, hasWriteHeader bool
	for i := 0; i < ms.Len(); i++ {
		sel := ms.At(i)
		obj := sel.Obj()
		if obj == nil {
			continue
		}
		sig, ok := obj.Type().(*types.Signature)
		if !ok {
			continue
		}
		switch obj.Name() {
		case "Header":
			if sig.Params().Len() == 0 && sig.Results().Len() == 1 &&
				analysisutil.IsNamed(sig.Results().At(0).Type(), "net/http", "Header") {
				hasHeader = true
			}
		case "Write":
			if sig.Params().Len() == 1 && sig.Results().Len() == 2 &&
				isByteSlice(sig.Params().At(0).Type()) {
				hasWrite = true
			}
		case "WriteHeader":
			if sig.Params().Len() == 1 && sig.Results().Len() == 0 {
				hasWriteHeader = true
			}
		}
	}
	return hasHeader && hasWrite && hasWriteHeader
}

func isByteSlice(t types.Type) bool {
	s, ok := t.Underlying().(*types.Slice)
	if !ok {
		return false
	}
	b, ok := s.Elem().Underlying().(*types.Basic)
	return ok && b.Kind() == types.Byte
}
