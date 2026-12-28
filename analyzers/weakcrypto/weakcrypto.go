// Package weakcrypto defines an analyzer that reports the use of broken or weak
// cryptographic algorithms from the standard library.
package weakcrypto

import (
	"go/ast"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/passes/inspect"
	"golang.org/x/tools/go/ast/inspector"

	"sectool/internal/analysisutil"
)

// weakCalls maps a package path and function name to the diagnostic message.
var weakCalls = map[string]map[string]string{
	"crypto/md5": {
		"New": "md5 is a weak hash function; use SHA-256 or stronger (CWE-328)",
		"Sum": "md5 is a weak hash function; use SHA-256 or stronger (CWE-328)",
	},
	"crypto/sha1": {
		"New": "sha1 is a weak hash function; use SHA-256 or stronger (CWE-328)",
		"Sum": "sha1 is a weak hash function; use SHA-256 or stronger (CWE-328)",
	},
	"crypto/des": {
		"NewCipher":          "DES is a broken cipher; use AES-GCM instead (CWE-327)",
		"NewTripleDESCipher": "3DES is a broken cipher; use AES-GCM instead (CWE-327)",
	},
	"crypto/rc4": {
		"NewCipher": "RC4 is a broken stream cipher; use AES-GCM instead (CWE-327)",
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

	insp.Preorder([]ast.Node{(*ast.CallExpr)(nil)}, func(n ast.Node) {
		call := n.(*ast.CallExpr)
		fn := analysisutil.StaticCallee(pass, call)
		if fn == nil || fn.Pkg() == nil {
			return
		}
		if msg, ok := weakCalls[fn.Pkg().Path()][fn.Name()]; ok {
			pass.Reportf(call.Pos(), "%s", msg)
		}
	})
	return nil, nil
}
