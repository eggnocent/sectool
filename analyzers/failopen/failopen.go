// Package failopen defines an analyzer that reports http.Error calls that do
// not terminate handler execution.
package failopen

import (
	"go/types"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/passes/buildssa"
	"golang.org/x/tools/go/ssa"

	"github.com/eggnocent/sectool/internal/analysisutil"
)

// Analyzer reports handler functions that send an error response with
// http.Error and then continue executing instead of returning.
var Analyzer = &analysis.Analyzer{
	Name:     "failopen",
	Doc:      "reports http.Error calls that do not return before handler execution continues",
	Requires: []*analysis.Analyzer{buildssa.Analyzer},
	Run:      run,
}

func run(pass *analysis.Pass) (any, error) {
	s, ok := pass.ResultOf[buildssa.Analyzer].(*buildssa.SSA)
	if !ok {
		return nil, nil
	}
	rep := analysisutil.NewReporter(pass)

	for _, fn := range s.SrcFuncs {
		if len(fn.Blocks) == 0 {
			continue
		}
		writers := responseWriterParams(fn)
		if len(writers) == 0 {
			continue
		}
		for _, b := range fn.Blocks {
			for i, instr := range b.Instrs {
				call, ok := instr.(*ssa.Call)
				if !ok || !isHTTPError(&call.Call) || len(call.Call.Args) == 0 {
					continue
				}
				w := unwrap(call.Call.Args[0])
				if writers[w] && continuesToResponseUse(b, i+1, w) {
					rep.Reportf(call.Pos(), "CWE-755", "http.Error response is not followed by return; handler execution continues and can write another response or keep processing the request")
				}
			}
		}
	}
	return nil, nil
}

func responseWriterParams(fn *ssa.Function) map[ssa.Value]bool {
	writers := make(map[ssa.Value]bool)
	for _, param := range fn.Params {
		if analysisutil.IsNamed(param.Type(), "net/http", "ResponseWriter") {
			writers[param] = true
		}
	}
	return writers
}

func isHTTPError(c *ssa.CallCommon) bool {
	if c.IsInvoke() {
		return false
	}
	fn := c.StaticCallee()
	if fn == nil {
		return false
	}
	obj, ok := fn.Object().(*types.Func)
	if !ok || obj.Pkg() == nil {
		return false
	}
	return obj.Pkg().Path() == "net/http" && obj.Name() == "Error"
}

// continuesToResponseUse walks the control flow after the http.Error call and
// reports whether a path reaches a use of the same ResponseWriter without
// first returning, panicking, or exiting.
func continuesToResponseUse(start *ssa.BasicBlock, startIdx int, w ssa.Value) bool {
	type state struct {
		block *ssa.BasicBlock
		idx   int
	}
	seen := make(map[state]bool)
	stack := []state{{start, startIdx}}
	for len(stack) > 0 {
		st := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		if seen[st] {
			continue
		}
		seen[st] = true

		stopped := false
		for i := st.idx; i < len(st.block.Instrs); i++ {
			instr := st.block.Instrs[i]
			if usesResponseWriter(instr, w) {
				return true
			}
			if terminatesFlow(instr) {
				stopped = true
				break
			}
		}
		if stopped {
			continue
		}
		for _, succ := range st.block.Succs {
			stack = append(stack, state{succ, 0})
		}
	}
	return false
}

func usesResponseWriter(instr ssa.Instruction, w ssa.Value) bool {
	call, ok := instr.(*ssa.Call)
	if !ok {
		return false
	}
	c := call.Call
	if c.IsInvoke() {
		if c.Method != nil && c.Method.Pkg() != nil && c.Method.Pkg().Path() == "net/http" {
			switch c.Method.Name() {
			case "Write", "WriteHeader":
				return unwrap(c.Value) == w
			}
		}
		return false
	}
	for _, arg := range c.Args {
		if unwrap(arg) == w {
			return true
		}
	}
	return false
}

func terminatesFlow(instr ssa.Instruction) bool {
	switch instr.(type) {
	case *ssa.Return, *ssa.Panic:
		return true
	}
	call, ok := instr.(*ssa.Call)
	if !ok {
		return false
	}
	fn := call.Call.StaticCallee()
	if fn == nil {
		return false
	}
	obj, ok := fn.Object().(*types.Func)
	if !ok || obj.Pkg() == nil {
		return false
	}
	switch obj.Pkg().Path() + "." + obj.Name() {
	case "os.Exit", "runtime.Goexit",
		"log.Fatal", "log.Fatalf", "log.Fatalln",
		"log.Panic", "log.Panicf", "log.Panicln":
		return true
	}
	return false
}

func unwrap(v ssa.Value) ssa.Value {
	for {
		switch x := v.(type) {
		case *ssa.ChangeInterface:
			v = x.X
		case *ssa.MakeInterface:
			v = x.X
		case *ssa.ChangeType:
			v = x.X
		case *ssa.Convert:
			v = x.X
		default:
			return v
		}
	}
}
