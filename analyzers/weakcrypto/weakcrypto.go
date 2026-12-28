// Package weakcrypto defines an analyzer that reports the use of broken or weak
// cryptographic algorithms from the standard library.
package weakcrypto

import (
	"go/ast"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/passes/inspect"
	"golang.org/x/tools/go/ast/inspector"

	"github.com/eggnocent/sectool/internal/analysisutil"
)

type finding struct {
	cwe string
	msg string
}

// weakCalls maps a package path and function name to the diagnostic.
var weakCalls = map[string]map[string]finding{
	"crypto/md5": {
		"New": {cwe: "CWE-328", msg: "md5 is a weak hash function; use SHA-256 or stronger"},
		"Sum": {cwe: "CWE-328", msg: "md5 is a weak hash function; use SHA-256 or stronger"},
	},
	"crypto/sha1": {
		"New": {cwe: "CWE-328", msg: "sha1 is a weak hash function; use SHA-256 or stronger"},
		"Sum": {cwe: "CWE-328", msg: "sha1 is a weak hash function; use SHA-256 or stronger"},
	},
	"crypto/des": {
		"NewCipher":          {cwe: "CWE-327", msg: "DES is a broken cipher; use AES-GCM instead"},
		"NewTripleDESCipher": {cwe: "CWE-327", msg: "3DES is a broken cipher; use AES-GCM instead"},
	},
	"crypto/rc4": {
		"NewCipher": {cwe: "CWE-327", msg: "RC4 is a broken stream cipher; use AES-GCM instead"},
	},
}

// Analyzer reports calls to known-weak cryptographic primitives.
var Analyzer = &analysis.Analyzer{
	Name:     "weakcrypto",
	Doc:      "reports use of broken or weak cryptographic algorithms",
	Requires: []*analysis.Analyzer{inspect.Analyzer},
	Run:      run,
}

func run(pass *analysis.Pass) (any, error) {
	insp := pass.ResultOf[inspect.Analyzer].(*inspector.Inspector)
	rep := analysisutil.NewReporter(pass)

	insp.Preorder([]ast.Node{(*ast.CallExpr)(nil)}, func(n ast.Node) {
		call := n.(*ast.CallExpr)
		fn := analysisutil.StaticCallee(pass, call)
		if fn == nil || fn.Pkg() == nil {
			return
		}
		if f, ok := weakCalls[fn.Pkg().Path()][fn.Name()]; ok {
			rep.Reportf(call.Pos(), f.cwe, "%s", f.msg)
		}
	})
	return nil, nil
}
