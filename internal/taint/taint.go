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
// call results. Struct-binding APIs (JSON/XML/YAML decoding and Gin, Echo, and
// Fiber request binders) mark their destination struct as untrusted. It does
// not cross package boundaries, does not resolve interface dispatch, and does
// not propagate writes through pointer parameters back to callers. Calls
// outside the propagator and sanitizer models are treated as stopping taint.
package taint

import (
	"fmt"
	"go/constant"
	"go/token"
	"go/types"
	"reflect"
	"strings"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/passes/buildssa"
	"golang.org/x/tools/go/ssa"

	"github.com/eggnocent/sectool/internal/analysisutil"
)

// Callback is invoked for every resolved call in a function body. tainted
// reports whether an SSA value is influenced by untrusted input for the
// selected sink.
type Callback func(common *ssa.CallCommon, fn *types.Func, tainted func(ssa.Value) bool, pos token.Pos)

// Sink identifies the vulnerability class being analyzed. Sanitizers are
// applied per sink: a function that neutralizes one injection class does not
// necessarily neutralize another. Sinks are bit flags so one taint fixed point
// can serve every analyzer in a package.
type Sink uint8

const (
	SinkPath Sink = 1 << iota
	SinkCommand
	SinkSQL
	SinkRedirect
	SinkSSRF

	allSinks = SinkPath | SinkCommand | SinkSQL | SinkRedirect | SinkSSRF
)

type sinkSet map[ssa.Value]Sink

type setter func(ssa.Value, Sink)

// Analyzer computes taint masks for every source function in a package. All
// taint-based analyzers share this result instead of re-running the fixed
// point separately.
var Analyzer = &analysis.Analyzer{
	Name:       "taint",
	Doc:        "computes intra-package taint flow for security analyzers",
	Requires:   []*analysis.Analyzer{buildssa.Analyzer},
	ResultType: reflect.TypeOf((*result)(nil)),
	Run:        run,
}

type result struct {
	funcs   []*ssa.Function
	tainted map[*ssa.Function]sinkSet
}

func run(pass *analysis.Pass) (any, error) {
	s, ok := pass.ResultOf[buildssa.Analyzer].(*buildssa.SSA)
	if !ok {
		return &result{}, nil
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
	tainted := make(map[*ssa.Function]sinkSet, len(funcs))
	for _, fn := range funcs {
		t := make(sinkSet)
		// Incoming HTTP request objects are untrusted sources. Seeding the
		// request parameter lets request fields and methods carry taint
		// without treating every url.URL or http.Header value in the program
		// as attacker-controlled.
		for _, param := range fn.Params {
			if analysisutil.IsNamed(param.Type(), "net/http", "Request") {
				t[param] = allSinks
			}
		}
		tainted[fn] = t
	}

	for {
		changed := false
		for _, fn := range funcs {
			t := tainted[fn]
			set := func(v ssa.Value, mask Sink) {
				if v == nil || mask == 0 {
					return
				}
				if t[v]|mask != t[v] {
					t[v] |= mask
					changed = true
				}
			}
			for _, b := range fn.Blocks {
				for _, instr := range b.Instrs {
					propagate(instr, t, set)
					propagateToCallee(instr, t, inPkg, tainted, &changed)
					if call, ok := instr.(*ssa.Call); ok {
						propagateToCaller(call, inPkg, tainted, returns, set)
					}
				}
			}
		}
		if !changed {
			break
		}
	}

	return &result{funcs: funcs, tainted: tainted}, nil
}

// Check invokes check for every statically resolved call in the package using
// the taint result computed by Analyzer.
func Check(pass *analysis.Pass, sink Sink, check Callback) {
	res, ok := pass.ResultOf[Analyzer].(*result)
	if !ok {
		return
	}
	res.check(sink, check)
}

func (r *result) check(sink Sink, check Callback) {
	for _, fn := range r.funcs {
		t := r.tainted[fn]
		tainted := func(v ssa.Value) bool {
			return v != nil && t[v]&sink != 0
		}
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

// propagateToCallee marks parameters of a same-package callee as tainted when
// the corresponding argument at a static call site is tainted. Taint for sinks
// neutralized by the callee is filtered out before it reaches the parameters.
func propagateToCallee(instr ssa.Instruction, t sinkSet, inPkg map[*ssa.Function]bool, tainted map[*ssa.Function]sinkSet, changed *bool) {
	c := callCommon(instr)
	if c == nil {
		return
	}
	callee := c.StaticCallee()
	if callee == nil || !inPkg[callee] || len(callee.Params) != len(c.Args) {
		return
	}
	sanitized := sanitizerMask(calleeObject(c))
	ct := tainted[callee]
	for i, arg := range c.Args {
		mask := t[arg] &^ sanitized
		if mask&^ct[callee.Params[i]] != 0 {
			ct[callee.Params[i]] |= mask
			*changed = true
		}
	}
}

// propagateToCaller marks a call result as tainted when the called function
// returns a tainted value. For multi-result calls, taint is attached only to
// the Extract instructions selecting the tainted result.
func propagateToCaller(call *ssa.Call, inPkg map[*ssa.Function]bool, tainted map[*ssa.Function]sinkSet, returns map[*ssa.Function][]*ssa.Return, set setter) {
	callee := call.Call.StaticCallee()
	if callee == nil || !inPkg[callee] {
		return
	}
	n := callee.Signature.Results().Len()
	if n == 0 {
		return
	}
	sanitized := sanitizerMask(calleeObject(&call.Call))
	ct := tainted[callee]
	for _, ret := range returns[callee] {
		for i, res := range ret.Results {
			if i >= n {
				continue
			}
			mask := ct[res] &^ sanitized
			if mask == 0 {
				continue
			}
			if n == 1 {
				set(call, mask)
			} else {
				markCallResult(call, i, mask, set)
			}
		}
	}
}

func markCallResult(call *ssa.Call, index int, mask Sink, set setter) {
	refs := call.Referrers()
	if refs == nil {
		return
	}
	for _, ref := range *refs {
		extract, ok := ref.(*ssa.Extract)
		if ok && extract.Index == index {
			set(extract, mask)
		}
	}
}

func propagate(instr ssa.Instruction, t sinkSet, set setter) {
	switch in := instr.(type) {
	case *ssa.BinOp:
		set(in, t[in.X]|t[in.Y])
	case *ssa.UnOp:
		if in.Op == token.ARROW {
			return
		}
		set(in, t[in.X])
	case *ssa.Store:
		set(in.Addr, t[in.Val])
	case *ssa.FieldAddr:
		mask := t[in.X]
		if isSourceField(in.X.Type(), fieldName(in.X.Type(), in.Field)) {
			mask |= allSinks
		}
		set(in, mask)
		set(in.X, t[in])
	case *ssa.Field:
		mask := t[in.X]
		if isSourceField(in.X.Type(), fieldName(in.X.Type(), in.Field)) {
			mask |= allSinks
		}
		set(in, mask)
	case *ssa.IndexAddr:
		set(in, t[in.X])
		set(in.X, t[in])
	case *ssa.Index:
		set(in, t[in.X])
	case *ssa.Slice:
		set(in, t[in.X])
		set(in.X, t[in])
	case *ssa.ChangeType:
		set(in, t[in.X])
	case *ssa.Convert:
		set(in, t[in.X])
	case *ssa.ChangeInterface:
		set(in, t[in.X])
	case *ssa.MakeInterface:
		set(in, t[in.X])
	case *ssa.TypeAssert:
		set(in, t[in.X])
	case *ssa.Extract:
		set(in, t[in.Tuple])
	case *ssa.Phi:
		var mask Sink
		for _, edge := range in.Edges {
			mask |= t[edge]
		}
		set(in, mask)
	case *ssa.Lookup:
		set(in, t[in.X])
	case *ssa.Range:
		set(in, t[in.X])
	case *ssa.Next:
		set(in, t[in.Iter])
	case *ssa.Call:
		propagateCall(in, &in.Call, t, set)
		propagateBind(in, t, set)
	}
}

func propagateCall(call ssa.Value, c *ssa.CallCommon, t sinkSet, set setter) {
	fn := calleeObject(c)
	sanitized := sanitizerMask(fn)

	if isSourceCall(fn) {
		set(call, allSinks&^sanitized)
	}

	recv := receiver(c)
	args := ExplicitArgs(c)

	// A tainted receiver producing a string, request, or URL-values result
	// carries the taint.
	if recv != nil && resultCarriesTaint(fn) {
		set(call, t[recv]&^sanitized)
	}

	// String and byte builders accumulate taint from their arguments.
	if recv != nil && isBuilder(recv.Type()) {
		var mask Sink
		for _, a := range args {
			mask |= t[a]
		}
		set(recv, mask&^sanitized)
	}

	// Explicit string-propagating helpers carry taint from any argument.
	if fn != nil && fn.Pkg() != nil && propagators[fn.Pkg().Path()+"."+fn.Name()] {
		var mask Sink
		for _, a := range args {
			mask |= t[a]
		}
		set(call, mask&^sanitized)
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

// sanitizers maps a function to the sink(s) whose taint it neutralizes.
// For example, filepath.Base removes directory components (safe for path
// traversal) but keeps quotes and shell metacharacters (not safe for SQL or
// command injection). QueryEscape percent-encodes slashes and colons, which
// prevents protocol-relative redirects, but is not a general sanitizer.
var sanitizers = map[string]Sink{
	"path/filepath.Base":  SinkPath,
	"net/url.QueryEscape": SinkRedirect,
	// Echo normalizes redirect paths through these helpers before calling
	// c.Redirect; they strip protocol-relative leading slashes.
	"github.com/labstack/echo/v4.sanitizeURI":            SinkRedirect,
	"github.com/labstack/echo/v4/middleware.sanitizeURI": SinkRedirect,
}

func sanitizerMask(fn *types.Func) Sink {
	if fn == nil || fn.Pkg() == nil {
		return 0
	}
	return sanitizers[fn.Pkg().Path()+"."+fn.Name()]
}

// ConfigureSanitizers registers project-specific sanitizers. Keys are sink
// names ("path", "command", "sql", "redirect", "ssrf") and values are fully
// qualified function names ("import/path.Function"). It must be called before
// analyzers run.
func ConfigureSanitizers(extra map[string][]string) error {
	sinkByName := map[string]Sink{
		"path":     SinkPath,
		"command":  SinkCommand,
		"sql":      SinkSQL,
		"redirect": SinkRedirect,
		"ssrf":     SinkSSRF,
	}
	for name, funcs := range extra {
		sink, ok := sinkByName[strings.ToLower(strings.TrimSpace(name))]
		if !ok {
			return fmt.Errorf("unknown sanitizer sink %q (want path, command, sql, redirect, or ssrf)", name)
		}
		for _, fn := range funcs {
			fn = strings.TrimSpace(fn)
			dot := strings.LastIndexByte(fn, '.')
			if dot <= 0 || dot == len(fn)-1 {
				return fmt.Errorf("invalid sanitizer function %q for sink %q (want import/path.Function)", fn, name)
			}
			sanitizers[fn] |= sink
		}
	}
	return nil
}

// unmarshalFuncs maps package-level decoding functions to the argument index
// of the encoded input and the destination pointer. When the input is tainted
// the destination struct becomes tainted for the same sinks.
var unmarshalFuncs = map[string][2]int{
	"encoding/json.Unmarshal":    {0, 1},
	"encoding/xml.Unmarshal":     {0, 1},
	"gopkg.in/yaml.v2.Unmarshal": {0, 1},
	"gopkg.in/yaml.v3.Unmarshal": {0, 1},
	"sigs.k8s.io/yaml.Unmarshal": {0, 1},
}

// decoderDecode maps decoder methods to the destination argument index. The
// decoder carries taint from its input reader (see propagators), so Decode
// transfers that taint to the destination struct.
var decoderDecode = map[string]int{
	"encoding/json.Decoder.Decode":    0,
	"encoding/xml.Decoder.Decode":     0,
	"gopkg.in/yaml.v2.Decoder.Decode": 0,
	"gopkg.in/yaml.v3.Decoder.Decode": 0,
}

var ginBindMethods = map[string]int{
	"Bind":                   0,
	"BindJSON":               0,
	"BindXML":                0,
	"BindQuery":              0,
	"BindYAML":               0,
	"BindTOML":               0,
	"BindHeader":             0,
	"BindUri":                0,
	"MustBindWith":           0,
	"ShouldBind":             0,
	"ShouldBindJSON":         0,
	"ShouldBindXML":          0,
	"ShouldBindQuery":        0,
	"ShouldBindYAML":         0,
	"ShouldBindTOML":         0,
	"ShouldBindHeader":       0,
	"ShouldBindUri":          0,
	"ShouldBindWith":         0,
	"ShouldBindBodyWith":     0,
	"ShouldBindBodyWithJSON": 0,
	"ShouldBindBodyWithXML":  0,
	"ShouldBindBodyWithYAML": 0,
	"ShouldBindBodyWithTOML": 0,
}

var fiberBindMethods = map[string]int{
	"BodyParser":      0,
	"QueryParser":     0,
	"ParamsParser":    0,
	"ReqHeaderParser": 0,
}

// frameworkBinders maps binding method receivers to their destination argument
// indexes. Calls on request contexts always bind attacker-controlled data, so
// the destination is tainted unconditionally.
var frameworkBinders = map[string]map[string]int{
	"github.com/gin-gonic/gin.Context": ginBindMethods,
	"github.com/labstack/echo/v4.Context": {
		"Bind": 0,
	},
	"github.com/labstack/echo/v4.Binder": {
		"Bind": 0,
	},
	"github.com/labstack/echo/v4.DefaultBinder": {
		"Bind":            0,
		"BindBody":        1,
		"BindHeaders":     1,
		"BindPathParams":  1,
		"BindQueryParams": 1,
	},
	"github.com/gofiber/fiber/v2.Ctx": fiberBindMethods,
	"github.com/gofiber/fiber/v3.Ctx": fiberBindMethods,
}

// propagateBind marks a binding call's destination struct as tainted. It
// handles standard-library unmarshalers and decoders (whose taint follows the
// encoded input) and framework request binders (whose data is untrusted by
// construction).
func propagateBind(call *ssa.Call, t sinkSet, set setter) {
	c := &call.Call
	fn := calleeObject(c)
	if fn == nil || fn.Pkg() == nil {
		return
	}
	args := ExplicitArgs(c)

	if methods, ok := frameworkBinders[receiverNamed(fn)]; ok {
		if dst, ok := methods[fn.Name()]; ok && dst < len(args) {
			taintIndirect(args[dst], allSinks, set)
		}
		return
	}

	if analysisutil.IsPackageFunc(fn) {
		if argsIdx, ok := unmarshalFuncs[fn.Pkg().Path()+"."+fn.Name()]; ok {
			src, dst := argsIdx[0], argsIdx[1]
			if src < len(args) && dst < len(args) {
				if mask := t[args[src]]; mask != 0 {
					taintIndirect(args[dst], mask, set)
				}
			}
			return
		}
	}

	if dst, ok := decoderDecode[receiverNamed(fn)+"."+fn.Name()]; ok {
		if recv := receiver(c); recv != nil && dst < len(args) {
			if mask := t[recv]; mask != 0 {
				taintIndirect(args[dst], mask, set)
			}
		}
	}
}

// taintIndirect applies taint to the value behind an interface wrapper or
// pointer conversion so that later field loads observe it.
func taintIndirect(v ssa.Value, mask Sink, set setter) {
	for v != nil {
		switch x := v.(type) {
		case *ssa.MakeInterface:
			v = x.X
		case *ssa.ChangeInterface:
			v = x.X
		case *ssa.ChangeType:
			v = x.X
		case *ssa.Convert:
			v = x.X
		case *ssa.TypeAssert:
			v = x.X
		default:
			set(v, mask)
			return
		}
	}
}

var propagators = map[string]bool{
	"fmt.Sprintf":                 true,
	"fmt.Sprint":                  true,
	"fmt.Sprintln":                true,
	"html.EscapeString":           true,
	"strings.Join":                true,
	"strings.TrimSpace":           true,
	"strings.Trim":                true,
	"strings.TrimLeft":            true,
	"strings.TrimRight":           true,
	"strings.TrimPrefix":          true,
	"strings.TrimSuffix":          true,
	"strings.ToLower":             true,
	"strings.ToUpper":             true,
	"strings.ToTitle":             true,
	"strings.Replace":             true,
	"strings.ReplaceAll":          true,
	"strings.Repeat":              true,
	"strings.Clone":               true,
	"strings.Cut":                 true,
	"strings.CutPrefix":           true,
	"strings.CutSuffix":           true,
	"strconv.Itoa":                true,
	"strconv.FormatInt":           true,
	"strconv.FormatUint":          true,
	"strconv.FormatBool":          true,
	"strconv.FormatFloat":         true,
	"path.Base":                   true,
	"path.Clean":                  true,
	"path.Dir":                    true,
	"path.Join":                   true,
	"path/filepath.Base":          true,
	"path/filepath.Clean":         true,
	"path/filepath.Dir":           true,
	"path/filepath.Join":          true,
	"regexp.QuoteMeta":            true,
	"io.ReadAll":                  true,
	"io/ioutil.ReadAll":           true,
	"net/url.Parse":               true,
	"net/url.ParseRequestURI":     true,
	"net/url.QueryEscape":         true,
	"net/url.QueryUnescape":       true,
	"net/url.PathUnescape":        true,
	"bytes.NewReader":             true,
	"bytes.NewBuffer":             true,
	"bytes.NewBufferString":       true,
	"strings.NewReader":           true,
	"bufio.NewReader":             true,
	"bufio.NewReaderSize":         true,
	"archive/zip.NewReader":       true,
	"archive/zip.OpenReader":      true,
	"archive/tar.NewReader":       true,
	"compress/gzip.NewReader":     true,
	"compress/zlib.NewReader":     true,
	"encoding/json.NewDecoder":    true,
	"encoding/xml.NewDecoder":     true,
	"gopkg.in/yaml.v2.NewDecoder": true,
	"gopkg.in/yaml.v3.NewDecoder": true,
}
