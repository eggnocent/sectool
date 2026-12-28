// Package taint implements a small taint analysis over Go SSA.
//
// Untrusted sources are HTTP request data (request fields and accessor methods
// such as FormValue, PostFormValue, Header.Get, URL.Query, PathValue, Cookie),
// request accessors on popular Go web frameworks (Gin, Echo, Fiber, Chi), and
// explicit propagators (fmt.Sprintf, strings.Join, io.ReadAll, ...). Function
// parameters are not assumed untrusted by default; taint flows into them from
// call sites within the same package via static calls, which keeps library and
// CLI functions that merely accept a path or query argument from being flagged
// unless a caller passes untrusted data.
//
// Taint propagation is intraprocedural plus intra-package through static calls:
// arguments flow into callee parameters and callee return values flow back to
// call results. It does not cross package boundaries, does not resolve
// interface dispatch, and does not track struct fields across calls. Calls
// outside the propagator and sanitizer models are treated as stopping taint.
package taint

import (
	"go/constant"
	"go/token"
	"go/types"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/passes/buildssa"
	"golang.org/x/tools/go/ssa"

	"github.com/eggnocent/sectool/internal/analysisutil"
)

// Callback is invoked for every resolved call in a function body. tainted
// holds the SSA values computed to be influenced by untrusted input.
type Callback func(common *ssa.CallCommon, fn *types.Func, tainted map[ssa.Value]bool, pos token.Pos)

// Sink identifies the vulnerability class being analyzed. Sanitizers are
// applied per sink: a function that neutralizes one injection class does not
// necessarily neutralize another.
type Sink string

const (
	SinkPath     Sink = "CWE-22"
	SinkCommand  Sink = "CWE-78"
	SinkSQL      Sink = "CWE-89"
	SinkRedirect Sink = "CWE-601"
	SinkSSRF     Sink = "CWE-918"
)

// Run computes taint for every source function in the package and invokes
// check for each statically resolved call. Taint is propagated within each
// function, from call arguments to parameters of functions in the same
// package, and from callee return values back to call results until a fixed
// point is reached.
func Run(pass *analysis.Pass, sink Sink, check Callback) {
	s, ok := pass.ResultOf[buildssa.Analyzer].(*buildssa.SSA)
	if !ok {
		return
	}
	var funcs []*ssa.Function
	inPkg := make(map[*ssa.Function]bool)
	returns := make(map[*ssa.Function][]*ssa.Return)
	for _, fn := range s.SrcFuncs {
		if len(fn.Blocks) == 0 {
			continue
		}
		funcs = append(funcs, fn)
		inPkg[fn] = true
		for _, b := range fn.Blocks {
			for _, instr := range b.Instrs {
				if ret, ok := instr.(*ssa.Return); ok {
					returns[fn] = append(returns[fn], ret)
				}
			}
		}
	}
	tainted := make(map[*ssa.Function]map[ssa.Value]bool, len(funcs))
	for _, fn := range funcs {
		t := make(map[ssa.Value]bool)
		// Incoming HTTP request objects are untrusted sources. Seeding the
		// request parameter lets request fields and methods carry taint
		// without treating every url.URL or http.Header value in the program
		// as attacker-controlled.
		for _, param := range fn.Params {
			if analysisutil.IsNamed(param.Type(), "net/http", "Request") {
				t[param] = true
			}
		}
		tainted[fn] = t
	}

	for {
		changed := false
		for _, fn := range funcs {
			t := tainted[fn]
			set := func(v ssa.Value) {
				if v != nil && !t[v] {
					t[v] = true
					changed = true
				}
			}
			for _, b := range fn.Blocks {
				for _, instr := range b.Instrs {
					propagate(instr, sink, t, set)
					propagateToCallee(instr, sink, t, inPkg, tainted, &changed)
					if call, ok := instr.(*ssa.Call); ok {
						propagateToCaller(call, sink, inPkg, tainted, returns, set)
					}
				}
			}
		}
		if !changed {
			break
		}
	}

	for _, fn := range funcs {
		t := tainted[fn]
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
				check(common, fnObj, t, instr.Pos())
			}
		}
	}
}

// propagateToCallee marks parameters of a same-package callee as tainted when
// the corresponding argument at a static call site is tainted.
func propagateToCallee(instr ssa.Instruction, sink Sink, t map[ssa.Value]bool, inPkg map[*ssa.Function]bool, tainted map[*ssa.Function]map[ssa.Value]bool, changed *bool) {
	c := callCommon(instr)
	if c == nil {
		return
	}
	callee := c.StaticCallee()
	if callee == nil || !inPkg[callee] || len(callee.Params) != len(c.Args) {
		return
	}
	if isSanitizer(calleeObject(c), sink) {
		return
	}
	ct := tainted[callee]
	for i, arg := range c.Args {
		if t[arg] && !ct[callee.Params[i]] {
			ct[callee.Params[i]] = true
			*changed = true
		}
	}
}

// propagateToCaller marks a call result as tainted when the called function
// returns a tainted value. For multi-result calls, taint is attached only to
// the Extract instructions selecting the tainted result.
func propagateToCaller(call *ssa.Call, sink Sink, inPkg map[*ssa.Function]bool, tainted map[*ssa.Function]map[ssa.Value]bool, returns map[*ssa.Function][]*ssa.Return, set func(ssa.Value)) {
	callee := call.Call.StaticCallee()
	if callee == nil || !inPkg[callee] || isSanitizer(calleeObject(&call.Call), sink) {
		return
	}
	n := callee.Signature.Results().Len()
	if n == 0 {
		return
	}
	ct := tainted[callee]
	for _, ret := range returns[callee] {
		for i, result := range ret.Results {
			if i >= n || !ct[result] {
				continue
			}
			if n == 1 {
				set(call)
			} else {
				markCallResult(call, i, set)
			}
		}
	}
}

func markCallResult(call *ssa.Call, index int, set func(ssa.Value)) {
	refs := call.Referrers()
	if refs == nil {
		return
	}
	for _, ref := range *refs {
		extract, ok := ref.(*ssa.Extract)
		if ok && extract.Index == index {
			set(extract)
		}
	}
}

func propagate(instr ssa.Instruction, sink Sink, t map[ssa.Value]bool, set func(ssa.Value)) {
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
		propagateCall(in, &in.Call, sink, t, set)
	}
}

func propagateCall(call ssa.Value, c *ssa.CallCommon, sink Sink, t map[ssa.Value]bool, set func(ssa.Value)) {
	fn := calleeObject(c)
	if isSanitizer(fn, sink) {
		return
	}

	if isSourceCall(fn) {
		set(call)
	}

	recv := receiver(c)
	args := ExplicitArgs(c)

	// A tainted receiver producing a string, request, or URL-values result
	// carries the taint.
	if recv != nil && t[recv] && resultCarriesTaint(fn) {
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
		case "Body", "RequestURI", "Form", "PostForm", "MultipartForm", "URL", "Host", "Header", "Trailer":
			return true
		}
	case analysisutil.IsNamed(t, "github.com/gin-gonic/gin", "Context"):
		return field == "Request"
	}
	return false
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

type frameworkSource struct {
	recv    string
	methods map[string]bool
}

var fiberSource = frameworkSource{
	recv: "Ctx",
	methods: map[string]bool{
		"AllParams":     true,
		"BaseURL":       true,
		"Body":          true,
		"BodyRaw":       true,
		"Cookie":        true,
		"Cookies":       true,
		"FormFile":      true,
		"FormValue":     true,
		"FormValues":    true,
		"Get":           true,
		"GetReqHeaders": true,
		"Hostname":      true,
		"OriginalURL":   true,
		"Params":        true,
		"Path":          true,
		"Protocol":      true,
		"Queries":       true,
		"Query":         true,
	},
}

var frameworkSources = map[string]frameworkSource{
	"github.com/gin-gonic/gin": {
		recv: "Context",
		methods: map[string]bool{
			"ClientIP":        true,
			"Cookie":          true,
			"DefaultPostForm": true,
			"DefaultQuery":    true,
			"FormFile":        true,
			"GetHeader":       true,
			"GetRawData":      true,
			"MultipartForm":   true,
			"Param":           true,
			"PostForm":        true,
			"PostFormArray":   true,
			"PostFormMap":     true,
			"Query":           true,
			"QueryArray":      true,
			"QueryMap":        true,
		},
	},
	"github.com/labstack/echo/v4": {
		recv: "Context",
		methods: map[string]bool{
			"Cookie":        true,
			"FormFile":      true,
			"FormParams":    true,
			"FormValue":     true,
			"MultipartForm": true,
			"Param":         true,
			"ParamValues":   true,
			"QueryParam":    true,
			"QueryParams":   true,
			"QueryString":   true,
			"Request":       true,
		},
	},
	"github.com/gofiber/fiber/v2": fiberSource,
	"github.com/gofiber/fiber/v3": fiberSource,
}

var packageSources = map[string]map[string]bool{
	"github.com/go-chi/chi/v5": {
		"URLParam":        true,
		"URLParamFromCtx": true,
	},
	"github.com/go-chi/chi": {
		"URLParam":        true,
		"URLParamFromCtx": true,
	},
}

func isSourceCall(fn *types.Func) bool {
	if fn == nil || fn.Pkg() == nil {
		return false
	}
	pkg := fn.Pkg().Path()
	name := fn.Name()
	recv := receiverNamed(fn)
	if pkg == "net/http" && recv == "net/http.Request" {
		switch name {
		case "FormValue", "PostFormValue", "PathValue", "Cookie", "FormFile", "MultipartReader", "Referer":
			return true
		}
	}
	if src, ok := frameworkSources[pkg]; ok && recv == pkg+"."+src.recv {
		return src.methods[name]
	}
	return recv == "" && packageSources[pkg][name]
}

func resultCarriesTaint(fn *types.Func) bool {
	if fn == nil {
		return false
	}
	sig, ok := fn.Type().(*types.Signature)
	if !ok || sig.Results().Len() == 0 {
		return false
	}
	t := sig.Results().At(0).Type()
	if taintable(t) {
		return true
	}
	return analysisutil.IsNamed(t, "net/http", "Request") ||
		analysisutil.IsNamed(t, "net/url", "Values") ||
		analysisutil.IsNamed(t, "io/fs", "FileInfo") ||
		analysisutil.IsNamed(t, "archive/tar", "Header")
}

func isBuilder(t types.Type) bool {
	return analysisutil.IsNamed(t, "strings", "Builder") || analysisutil.IsNamed(t, "bytes", "Buffer")
}

// sanitizers lists functions that neutralize taint for a specific sink.
// For example, filepath.Base removes directory components (safe for path
// traversal) but keeps quotes and shell metacharacters (not safe for SQL or
// command injection). QueryEscape percent-encodes slashes and colons, which
// prevents protocol-relative redirects, but is not a general sanitizer.
var sanitizers = map[Sink]map[string]bool{
	SinkPath: {
		"path/filepath.Base": true,
	},
	SinkRedirect: {
		"net/url.QueryEscape": true,
		// Echo normalizes redirect paths through these helpers before calling
		// c.Redirect; they strip protocol-relative leading slashes.
		"github.com/labstack/echo/v4.sanitizeURI":            true,
		"github.com/labstack/echo/v4/middleware.sanitizeURI": true,
	},
}

func isSanitizer(fn *types.Func, sink Sink) bool {
	if fn == nil || fn.Pkg() == nil {
		return false
	}
	return sanitizers[sink][fn.Pkg().Path()+"."+fn.Name()]
}

var propagators = map[string]bool{
	"fmt.Sprintf":             true,
	"fmt.Sprint":              true,
	"fmt.Sprintln":            true,
	"html.EscapeString":       true,
	"strings.Join":            true,
	"strings.TrimSpace":       true,
	"strings.Trim":            true,
	"strings.TrimLeft":        true,
	"strings.TrimRight":       true,
	"strings.TrimPrefix":      true,
	"strings.TrimSuffix":      true,
	"strings.ToLower":         true,
	"strings.ToUpper":         true,
	"strings.ToTitle":         true,
	"strings.Replace":         true,
	"strings.ReplaceAll":      true,
	"strings.Repeat":          true,
	"strings.Clone":           true,
	"strings.Cut":             true,
	"strings.CutPrefix":       true,
	"strings.CutSuffix":       true,
	"strconv.Itoa":            true,
	"strconv.FormatInt":       true,
	"strconv.FormatUint":      true,
	"strconv.FormatBool":      true,
	"strconv.FormatFloat":     true,
	"path.Base":               true,
	"path.Clean":              true,
	"path.Dir":                true,
	"path.Join":               true,
	"path/filepath.Base":      true,
	"path/filepath.Clean":     true,
	"path/filepath.Dir":       true,
	"path/filepath.Join":      true,
	"regexp.QuoteMeta":        true,
	"io.ReadAll":              true,
	"io/ioutil.ReadAll":       true,
	"net/url.Parse":           true,
	"net/url.ParseRequestURI": true,
	"net/url.QueryEscape":     true,
	"net/url.QueryUnescape":   true,
	"net/url.PathUnescape":    true,
	"bytes.NewReader":         true,
	"bytes.NewBuffer":         true,
	"bytes.NewBufferString":   true,
	"strings.NewReader":       true,
	"bufio.NewReader":         true,
	"bufio.NewReaderSize":     true,
	"archive/zip.NewReader":   true,
	"archive/zip.OpenReader":  true,
	"archive/tar.NewReader":   true,
	"compress/gzip.NewReader": true,
	"compress/zlib.NewReader": true,
}
