// Package loginject defines an analyzer that reports untrusted input written
// to log output without neutralizing line breaks.
package loginject

import (
	"go/token"
	"go/types"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/ssa"

	"github.com/eggnocent/sectool/internal/analysisutil"
	"github.com/eggnocent/sectool/internal/taint"
)

// Analyzer reports untrusted input reaching standard library log sinks.
var Analyzer = &analysis.Analyzer{
	Name:     "loginject",
	Doc:      "reports log injection via untrusted input written to log or slog sinks (taint analysis)",
	Requires: []*analysis.Analyzer{taint.Analyzer},
	Run:      run,
}

var logFuncs = map[string]bool{
	"Print":   true,
	"Printf":  true,
	"Println": true,
	"Fatal":   true,
	"Fatalf":  true,
	"Fatalln": true,
	"Panic":   true,
	"Panicf":  true,
	"Panicln": true,
	"Output":  true,
}

var slogFuncs = map[string]bool{
	"Debug":        true,
	"DebugContext": true,
	"Info":         true,
	"InfoContext":  true,
	"Warn":         true,
	"WarnContext":  true,
	"Error":        true,
	"ErrorContext": true,
	"Log":          true,
	"LogAttrs":     true,
}

func run(pass *analysis.Pass) (any, error) {
	rep := analysisutil.NewReporter(pass)

	taint.Check(pass, taint.SinkLog, func(c *ssa.CallCommon, fn *types.Func, tainted func(ssa.Value) bool, pos token.Pos) {
		if fn == nil || fn.Pkg() == nil {
			return
		}
		args := taint.ExplicitArgs(c)
		pkg := fn.Pkg().Path()
		name := fn.Name()

		switch {
		case pkg == "log" && logFuncs[name] &&
			(analysisutil.IsPackageFunc(fn) || analysisutil.ReceiverIs(fn, "log", "Logger")):
			if anyTainted(args, tainted) {
				label := "log." + name
				if analysisutil.ReceiverIs(fn, "log", "Logger") {
					label = "log.Logger." + name
				}
				rep.Reportf(pos, "CWE-117", "%s writes untrusted input to logs; escape or strip newlines before logging", label)
			}
		case pkg == "log/slog" && slogFuncs[name] &&
			(analysisutil.IsPackageFunc(fn) || analysisutil.ReceiverIs(fn, "log/slog", "Logger")):
			if anyTainted(args, tainted) {
				label := "slog." + name
				if analysisutil.ReceiverIs(fn, "log/slog", "Logger") {
					label = "slog.Logger." + name
				}
				rep.Reportf(pos, "CWE-117", "%s writes untrusted input to logs; sanitize newlines in messages and attributes", label)
			}
		case pkg == "fmt" && analysisutil.IsPackageFunc(fn) &&
			(name == "Fprint" || name == "Fprintf" || name == "Fprintln"):
			if len(args) >= 2 && isLogWriter(args[0]) && anyTainted(args[1:], tainted) {
				rep.Reportf(pos, "CWE-117", "fmt.%s writes untrusted input to a log writer; escape or strip newlines before logging", name)
			}
		case pkg == "io" && name == "WriteString" && analysisutil.IsPackageFunc(fn):
			if len(args) >= 2 && isLogWriter(args[0]) && tainted(args[1]) {
				rep.Reportf(pos, "CWE-117", "io.WriteString writes untrusted input to a log writer; escape or strip newlines before logging")
			}
		case pkg == "io" && name == "Write" && analysisutil.ReceiverIs(fn, "io", "Writer"):
			recv := receiver(c)
			if recv != nil && isLogWriter(recv) && len(args) >= 1 && tainted(args[0]) {
				rep.Reportf(pos, "CWE-117", "log writer output is built from untrusted input; escape or strip newlines before logging")
			}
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

func receiver(c *ssa.CallCommon) ssa.Value {
	if c.IsInvoke() {
		return c.Value
	}
	if fn := c.StaticCallee(); fn != nil {
		if sig, ok := fn.Type().(*types.Signature); ok && sig.Recv() != nil && len(c.Args) > 0 {
			return c.Args[0]
		}
	}
	return nil
}

// isLogWriter reports whether v is the writer returned by (*log.Logger).Writer.
func isLogWriter(v ssa.Value) bool {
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
		case *ssa.Convert:
			v = x.X
			continue
		}
		break
	}
	call, ok := v.(*ssa.Call)
	if !ok {
		return false
	}
	fn := call.Call.StaticCallee()
	if fn == nil {
		return false
	}
	obj, ok := fn.Object().(*types.Func)
	if !ok || obj == nil {
		return false
	}
	return analysisutil.IsFunc(obj, "log", "Writer") && analysisutil.ReceiverIs(obj, "log", "Logger")
}
