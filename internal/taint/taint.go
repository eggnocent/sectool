// Package taint implements a small taint analysis over Go SSA.
//
// Untrusted sources are HTTP request data (request fields and accessor methods
// such as FormValue, PostFormValue, Header.Get, URL.Query, PathValue, Cookie),
// request accessors on popular Go web frameworks (Gin, Echo, Fiber, Chi), and
// explicit propagators (fmt.Sprintf, strings.Join, io.ReadAll, ...). Function
// parameters are not assumed untrusted by default; taint flows into them from
// call sites, which keeps library and CLI functions that merely accept a path
// or query argument from being flagged unless a caller passes untrusted data.
//
// Taint propagation is interprocedural through function summaries. Summaries
// for exported functions and methods (including mutations through pointer,
// slice, map, and receiver parameters) are exported as go/analysis facts, so
// calls into other packages propagate taint, preserve per-sink sanitizers, and
// flow through concrete interface dispatch when the dynamic type can be derived
// statically in SSA. Writes through pointer/slice/map parameters flow back to
// caller values, and closures and generic instantiations are resolved within
// the analyzed package. Struct-binding APIs (JSON/XML/YAML decoding and Gin,
// Echo, and Fiber request binders) mark their destination struct as untrusted.
// Dominating validation guards (constant allowlists, map or slices.Contains
// checks, filepath.Base equality, and redirect prefixes) can neutralize taint
// at the guarded sink. Calls outside the models or facts stop taint.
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
	SinkXSS
	SinkLog
	SinkCORS

	allSinks = SinkPath | SinkCommand | SinkSQL | SinkRedirect | SinkSSRF |
		SinkXSS | SinkLog | SinkCORS
)

type sinkSet map[ssa.Value]Sink

// Analyzer computes taint masks for every source function in a package. All
// taint-based analyzers share this result instead of re-running the fixed
// point separately.
var Analyzer = &analysis.Analyzer{
	Name:       "taint",
	Doc:        "computes taint flow and function summaries for security analyzers",
	FactTypes:  []analysis.Fact{(*FuncSummary)(nil)},
	Requires:   []*analysis.Analyzer{buildssa.Analyzer},
	ResultType: reflect.TypeOf((*result)(nil)),
	Run:        run,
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

// taintCarrier reports whether values of type t can carry attacker-controlled
// data between operations. Numeric and boolean results do not carry taint:
// conversions such as strconv.Atoi are a validation barrier.
func taintCarrier(t types.Type) bool {
	if t == nil {
		return false
	}
	switch u := t.Underlying().(type) {
	case *types.Basic:
		return u.Info()&types.IsString != 0 || u.Kind() == types.Uint8
	case *types.Slice, *types.Array, *types.Map, *types.Pointer,
		*types.Struct, *types.Interface, *types.Tuple:
		return true
	}
	return false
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
	// HTML escaping and the template helpers neutralize XSS sinks only;
	// taint for SQL, command, path, and other sinks is preserved.
	"html.EscapeString":              SinkXSS,
	"html/template.HTMLEscapeString": SinkXSS,
	"text/template.HTMLEscapeString": SinkXSS,
	// Quoted strings cannot break out of a single log line.
	"strconv.Quote":          SinkLog,
	"strconv.QuoteToASCII":   SinkLog,
	"strconv.QuoteToGraphic": SinkLog,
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
// names ("path", "command", "sql", "redirect", "ssrf", "xss", "log", "cors")
// and values are fully qualified function names ("import/path.Function"). It
// must be called before analyzers run.
func ConfigureSanitizers(extra map[string][]string) error {
	sinkByName := map[string]Sink{
		"path":     SinkPath,
		"command":  SinkCommand,
		"sql":      SinkSQL,
		"redirect": SinkRedirect,
		"ssrf":     SinkSSRF,
		"xss":      SinkXSS,
		"log":      SinkLog,
		"cors":     SinkCORS,
	}
	for name, funcs := range extra {
		sink, ok := sinkByName[strings.ToLower(strings.TrimSpace(name))]
		if !ok {
			return fmt.Errorf("unknown sanitizer sink %q (want path, command, sql, redirect, ssrf, xss, log, or cors)", name)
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

var propagators = map[string]bool{
	"fmt.Sprintf":                    true,
	"fmt.Sprint":                     true,
	"fmt.Sprintln":                   true,
	"html.EscapeString":              true,
	"html/template.HTMLEscapeString": true,
	"text/template.HTMLEscapeString": true,
	"log/slog.Any":                   true,
	"log/slog.AnyValue":              true,
	"log/slog.Bool":                  true,
	"log/slog.Duration":              true,
	"log/slog.Float64":               true,
	"log/slog.Group":                 true,
	"log/slog.Int":                   true,
	"log/slog.Int64":                 true,
	"log/slog.String":                true,
	"log/slog.StringValue":           true,
	"log/slog.Time":                  true,
	"log/slog.Uint64":                true,
	"strings.Join":                   true,
	"strings.TrimSpace":              true,
	"strings.Trim":                   true,
	"strings.TrimLeft":               true,
	"strings.TrimRight":              true,
	"strings.TrimPrefix":             true,
	"strings.TrimSuffix":             true,
	"strings.ToLower":                true,
	"strings.ToUpper":                true,
	"strings.ToTitle":                true,
	"strings.Replace":                true,
	"strings.ReplaceAll":             true,
	"strings.Repeat":                 true,
	"strings.Clone":                  true,
	"strings.Cut":                    true,
	"strings.CutPrefix":              true,
	"strings.CutSuffix":              true,
	"strconv.Itoa":                   true,
	"strconv.FormatInt":              true,
	"strconv.FormatUint":             true,
	"strconv.FormatBool":             true,
	"strconv.FormatFloat":            true,
	"strconv.Quote":                  true,
	"strconv.QuoteToASCII":           true,
	"strconv.QuoteToGraphic":         true,
	"path.Base":                      true,
	"path.Clean":                     true,
	"path.Dir":                       true,
	"path.Join":                      true,
	"path/filepath.Base":             true,
	"path/filepath.Clean":            true,
	"path/filepath.Dir":              true,
	"path/filepath.Join":             true,
	"regexp.QuoteMeta":               true,
	"io.ReadAll":                     true,
	"io/ioutil.ReadAll":              true,
	"net/url.Parse":                  true,
	"net/url.ParseRequestURI":        true,
	"net/url.QueryEscape":            true,
	"net/url.QueryUnescape":          true,
	"net/url.PathUnescape":           true,
	"bytes.NewReader":                true,
	"bytes.NewBuffer":                true,
	"bytes.NewBufferString":          true,
	"strings.NewReader":              true,
	"bufio.NewReader":                true,
	"bufio.NewReaderSize":            true,
	"archive/zip.NewReader":          true,
	"archive/zip.OpenReader":         true,
	"archive/tar.NewReader":          true,
	"compress/gzip.NewReader":        true,
	"compress/zlib.NewReader":        true,
	"encoding/json.NewDecoder":       true,
	"encoding/xml.NewDecoder":        true,
	"gopkg.in/yaml.v2.NewDecoder":    true,
	"gopkg.in/yaml.v3.NewDecoder":    true,
}
