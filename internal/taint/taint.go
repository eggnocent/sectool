// Package taint implements a small intraprocedural taint analysis over Go SSA.
//
// Function parameters, HTTP request data, os.Args, and flag values are treated
// as untrusted sources. Taint propagates through string operations, formatting,
// builders, and common data-flow instructions. The analysis is intentionally
// conservative: it never follows values across function calls, so sanitizers
// implemented as helper functions are not recognized.
package taint

import (
	"go/constant"
	"go/token"
	"go/types"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/passes/buildssa"
	"golang.org/x/tools/go/ssa"

	"sectool/internal/analysisutil"
)

// Callback is invoked for every resolved call in a function body. tainted
// holds the SSA values computed to be influenced by untrusted input.
type Callback func(common *ssa.CallCommon, fn *types.Func, tainted map[ssa.Value]bool, pos token.Pos)

// Run computes intraprocedural taint for every source function in the package
// and invokes check for each statically resolved call.
func Run(pass *analysis.Pass, check Callback) {
	s, ok := pass.ResultOf[buildssa.Analyzer].(*buildssa.SSA)
	if !ok {
		return
	}
	for _, fn := range s.SrcFuncs {
		if len(fn.Blocks) == 0 {
			continue
		}
		tainted := compute(fn)
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				common := callCommon(instr)
				if common == nil {
					continue
				}
				fnObj := calleeObject(common)
				if fnObj == nil {
					continue
				}
				check(common, fnObj, tainted, instr.Pos())
			}
		}
	}
}

func compute(fn *ssa.Function) map[ssa.Value]bool {
	t := make(map[ssa.Value]bool)

	// Seed untrusted sources: function parameters (except the receiver).
	start := 0
	if fn.Signature.Recv() != nil && len(fn.Params) > 0 {
		start = 1
	}
	for i := start; i < len(fn.Params); i++ {
		if taintable(fn.Params[i].Type()) {
			t[fn.Params[i]] = true
		}
	}

	for {
		changed := false
		set := func(v ssa.Value) {
			if v != nil && !t[v] {
				t[v] = true
				changed = true
			}
		}
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				propagate(instr, t, set)
			}
		}
		if !changed {
			return t
		}
	}
}

func propagate(instr ssa.Instruction, t map[ssa.Value]bool, set func(ssa.Value)) {
	switch in := instr.(type) {
	case *ssa.BinOp:
		if t[in.X] || t[in.Y] {
			set(in)
		}
	case *ssa.UnOp:
		if in.Op == token.ARROW {
			return
		}
		if t[in.X] {
			set(in)
			return
		}
		if g, ok := in.X.(*ssa.Global); ok && isOSArgs(g) {
			set(in)
		}
	case *ssa.Store:
		if t[in.Val] {
			set(in.Addr)
		}
	case *ssa.FieldAddr:
		if t[in.X] || isSourceField(in.X.Type(), fieldName(in.X.Type(), in.Field)) {
			set(in)
		}
		if t[in] {
			set(in.X)
		}
	case *ssa.Field:
		if t[in.X] || isSourceField(in.X.Type(), fieldName(in.X.Type(), in.Field)) {
			set(in)
		}
	case *ssa.IndexAddr:
		if t[in.X] {
			set(in)
		}
		if t[in] {
			set(in.X)
		}
	case *ssa.Index:
		if t[in.X] {
			set(in)
		}
	case *ssa.Slice:
		if t[in.X] {
			set(in)
		}
		if t[in] {
			set(in.X)
		}
	case *ssa.ChangeType:
		if t[in.X] {
			set(in)
		}
	case *ssa.Convert:
		if t[in.X] {
			set(in)
		}
	case *ssa.ChangeInterface:
		if t[in.X] {
			set(in)
		}
	case *ssa.MakeInterface:
		if t[in.X] {
			set(in)
		}
	case *ssa.TypeAssert:
		if t[in.X] {
			set(in)
		}
	case *ssa.Extract:
		if t[in.Tuple] {
			set(in)
		}
	case *ssa.Phi:
		for _, edge := range in.Edges {
			if t[edge] {
				set(in)
				break
			}
		}
	case *ssa.Lookup:
		if t[in.X] {
			set(in)
		}
	case *ssa.Range:
		if t[in.X] {
			set(in)
		}
	case *ssa.Next:
		if t[in.Iter] {
			set(in)
		}
	case *ssa.Call:
		propagateCall(in, &in.Call, t, set)
	}
}

func propagateCall(call ssa.Value, c *ssa.CallCommon, t map[ssa.Value]bool, set func(ssa.Value)) {
	fn := calleeObject(c)

	if isSourceCall(fn) {
		set(call)
	}

	recv := receiver(c)
	args := ExplicitArgs(c)

	// A tainted receiver producing a string-like result carries the taint.
	if recv != nil && t[recv] && resultTaintable(fn) {
		set(call)
	}

	// String and byte builders accumulate taint from their arguments.
	if recv != nil && isBuilder(recv.Type()) {
		for _, a := range args {
			if t[a] {
				set(recv)
				break
			}
		}
	}

	// Explicit string-propagating helpers carry taint from any argument.
	if fn != nil && fn.Pkg() != nil && propagators[fn.Pkg().Path()+"."+fn.Name()] {
		for _, a := range args {
			if t[a] {
				set(call)
				break
			}
		}
	}
}

// ExplicitArgs returns the call arguments without the receiver.
func ExplicitArgs(c *ssa.CallCommon) []ssa.Value {
	if c.IsInvoke() {
		return c.Args
	}
	fn := c.StaticCallee()
	if fn != nil && fn.Signature.Recv() != nil && len(c.Args) > 0 {
		return c.Args[1:]
	}
	return c.Args
}

func receiver(c *ssa.CallCommon) ssa.Value {
	if c.IsInvoke() {
		return c.Value
	}
	if fn := c.StaticCallee(); fn != nil && fn.Signature.Recv() != nil && len(c.Args) > 0 {
		return c.Args[0]
	}
	return nil
}

// ConstantString returns the value of v when v is a string constant.
func ConstantString(v ssa.Value) (string, bool) {
	c, ok := v.(*ssa.Const)
	if !ok || c.Value == nil || c.Value.Kind() != constant.String {
		return "", false
	}
	return constant.StringVal(c.Value), true
}

func callCommon(instr ssa.Instruction) *ssa.CallCommon {
	switch in := instr.(type) {
	case *ssa.Call:
		return in.Common()
	case *ssa.Defer:
		return in.Common()
	case *ssa.Go:
		return in.Common()
	}
	return nil
}

func calleeObject(c *ssa.CallCommon) *types.Func {
	if c.IsInvoke() {
		return c.Method
	}
	fn := c.StaticCallee()
	if fn == nil {
		return nil
	}
	obj, _ := fn.Object().(*types.Func)
	return obj
}

func taintable(t types.Type) bool {
	if t == nil {
		return false
	}
	switch u := t.Underlying().(type) {
	case *types.Basic:
		return u.Info()&types.IsString != 0
	case *types.Slice:
		b, ok := u.Elem().Underlying().(*types.Basic)
		return ok && b.Kind() == types.Uint8
	}
	return false
}

func fieldName(t types.Type, idx int) string {
	if p, ok := t.Underlying().(*types.Pointer); ok {
		t = p.Elem()
	}
	st, ok := t.Underlying().(*types.Struct)
	if !ok || idx < 0 || idx >= st.NumFields() {
		return ""
	}
	return st.Field(idx).Name()
}

func isSourceField(t types.Type, field string) bool {
	switch {
	case analysisutil.IsNamed(t, "net/http", "Request"):
		switch field {
		case "Body", "RequestURI", "Form", "PostForm", "URL", "Host":
			return true
		}
	case analysisutil.IsNamed(t, "net/url", "URL"):
		switch field {
		case "Path", "RawPath", "RawQuery", "Fragment", "RawFragment":
			return true
		}
	}
	return false
}

func isOSArgs(g *ssa.Global) bool {
	obj := g.Object()
	return obj != nil && obj.Pkg() != nil && obj.Pkg().Path() == "os" && obj.Name() == "Args"
}

func receiverNamed(fn *types.Func) string {
	if fn == nil {
		return ""
	}
	sig, ok := fn.Type().(*types.Signature)
	if !ok || sig.Recv() == nil {
		return ""
	}
	n := analysisutil.Named(sig.Recv().Type())
	if n == nil || n.Obj() == nil || n.Obj().Pkg() == nil {
		return ""
	}
	return n.Obj().Pkg().Path() + "." + n.Obj().Name()
}

func isSourceCall(fn *types.Func) bool {
	if fn == nil || fn.Pkg() == nil {
		return false
	}
	pkg := fn.Pkg().Path()
	name := fn.Name()
	recv := receiverNamed(fn)
	switch {
	case pkg == "net/http" && recv == "net/http.Request" &&
		(name == "FormValue" || name == "PostFormValue" || name == "PathValue" || name == "Cookie"):
		return true
	case pkg == "net/http" && recv == "net/http.Header" && name == "Get":
		return true
	case pkg == "net/url" && recv == "net/url.URL" && name == "Query":
		return true
	case pkg == "flag" && (name == "Arg" || name == "Args"):
		return true
	}
	return false
}

func resultTaintable(fn *types.Func) bool {
	if fn == nil {
		return false
	}
	sig, ok := fn.Type().(*types.Signature)
	if !ok || sig.Results().Len() == 0 {
		return false
	}
	return taintable(sig.Results().At(0).Type())
}

func isBuilder(t types.Type) bool {
	return analysisutil.IsNamed(t, "strings", "Builder") || analysisutil.IsNamed(t, "bytes", "Buffer")
}

var propagators = map[string]bool{
	"fmt.Sprintf":         true,
	"fmt.Sprint":          true,
	"fmt.Sprintln":        true,
	"strings.Join":        true,
	"strings.TrimSpace":   true,
	"strings.Trim":        true,
	"strings.TrimLeft":    true,
	"strings.TrimRight":   true,
	"strings.TrimPrefix":  true,
	"strings.TrimSuffix":  true,
	"strings.ToLower":     true,
	"strings.ToUpper":     true,
	"strings.ToTitle":     true,
	"strings.Replace":     true,
	"strings.ReplaceAll":  true,
	"strings.Repeat":      true,
	"strings.Clone":       true,
	"strings.Cut":         true,
	"strings.CutPrefix":   true,
	"strings.CutSuffix":   true,
	"strconv.Itoa":        true,
	"strconv.FormatInt":   true,
	"strconv.FormatUint":  true,
	"strconv.FormatBool":  true,
	"strconv.FormatFloat": true,
	"path.Join":           true,
	"path/filepath.Join":  true,
	"regexp.QuoteMeta":    true,
}
