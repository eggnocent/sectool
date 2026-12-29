// Package weakcrypto defines an analyzer that reports the use of broken or weak
// cryptographic algorithms and legacy TLS settings from the standard library.
package weakcrypto

import (
	"go/ast"
	"go/token"
	"strconv"
	"strings"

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
	"crypto/rsa": {
		"EncryptPKCS1v15":           {cwe: "CWE-780", msg: "rsa.EncryptPKCS1v15 uses unsafe PKCS #1 v1.5 padding; use rsa.EncryptOAEP"},
		"DecryptPKCS1v15":           {cwe: "CWE-780", msg: "rsa.DecryptPKCS1v15 uses unsafe PKCS #1 v1.5 padding; use rsa.DecryptOAEP"},
		"DecryptPKCS1v15SessionKey": {cwe: "CWE-780", msg: "rsa.DecryptPKCS1v15SessionKey uses unsafe PKCS #1 v1.5 padding; use rsa.DecryptOAEP"},
	},
}

// weakTLSConstants maps deprecated crypto/tls constants to a diagnostic.
var weakTLSConstants = map[string]finding{
	"VersionSSL30": {cwe: "CWE-327", msg: "tls.VersionSSL30 enables SSL 3.0; use TLS 1.2 or later"},
	"VersionTLS10": {cwe: "CWE-327", msg: "tls.VersionTLS10 enables legacy TLS 1.0; use TLS 1.2 or later"},
	"VersionTLS11": {cwe: "CWE-327", msg: "tls.VersionTLS11 enables legacy TLS 1.1; use TLS 1.2 or later"},
}

// insecureCipherSuites lists cipher suite constants returned by
// crypto/tls.InsecureCipherSuites in current Go releases, plus legacy 3DES.
var insecureCipherSuites = map[string]bool{
	"TLS_RSA_WITH_RC4_128_SHA":                true,
	"TLS_RSA_WITH_3DES_EDE_CBC_SHA":           true,
	"TLS_RSA_WITH_AES_128_CBC_SHA":            true,
	"TLS_RSA_WITH_AES_256_CBC_SHA":            true,
	"TLS_RSA_WITH_AES_128_CBC_SHA256":         true,
	"TLS_RSA_WITH_AES_128_GCM_SHA256":         true,
	"TLS_RSA_WITH_AES_256_GCM_SHA384":         true,
	"TLS_ECDHE_ECDSA_WITH_RC4_128_SHA":        true,
	"TLS_ECDHE_RSA_WITH_RC4_128_SHA":          true,
	"TLS_ECDHE_RSA_WITH_3DES_EDE_CBC_SHA":     true,
	"TLS_ECDHE_ECDSA_WITH_AES_128_CBC_SHA256": true,
	"TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA256":   true,
}

// legacyTLSGODEBUG lists GODEBUG settings that restore insecure legacy TLS
// behavior and will be removed in Go 1.27.
var legacyTLSGODEBUG = map[string]bool{
	"tlsunsafeekm": true,
	"tlsrsakex":    true,
	"tls3des":      true,
	"tls10server":  true,
}

// Analyzer reports calls to known-weak cryptographic primitives and legacy TLS
// configuration.
var Analyzer = &analysis.Analyzer{
	Name:     "weakcrypto",
	Doc:      "reports use of broken or weak cryptographic algorithms and legacy TLS settings",
	Requires: []*analysis.Analyzer{inspect.Analyzer},
	Run:      run,
}

func run(pass *analysis.Pass) (any, error) {
	insp := pass.ResultOf[inspect.Analyzer].(*inspector.Inspector)
	rep := analysisutil.NewReporter(pass)

	checkDebugDirectives(pass, rep)

	insp.Preorder([]ast.Node{(*ast.CallExpr)(nil), (*ast.SelectorExpr)(nil), (*ast.BasicLit)(nil)}, func(n ast.Node) {
		switch n := n.(type) {
		case *ast.CallExpr:
			checkCall(pass, rep, n)
		case *ast.SelectorExpr:
			checkSelector(pass, rep, n)
		case *ast.BasicLit:
			checkStringLiteral(pass, rep, n)
		}
	})
	return nil, nil
}

func checkCall(pass *analysis.Pass, rep *analysisutil.Reporter, call *ast.CallExpr) {
	fn := analysisutil.StaticCallee(pass, call)
	if fn == nil || fn.Pkg() == nil {
		return
	}
	if f, ok := weakCalls[fn.Pkg().Path()][fn.Name()]; ok {
		rep.Reportf(call.Pos(), f.cwe, "%s", f.msg)
	}
}

func checkSelector(pass *analysis.Pass, rep *analysisutil.Reporter, sel *ast.SelectorExpr) {
	obj := pass.TypesInfo.Uses[sel.Sel]
	if obj == nil || obj.Pkg() == nil || obj.Pkg().Path() != "crypto/tls" {
		return
	}
	if f, ok := weakTLSConstants[obj.Name()]; ok {
		rep.Reportf(sel.Pos(), f.cwe, "%s", f.msg)
		return
	}
	if insecureCipherSuites[obj.Name()] {
		rep.Reportf(sel.Pos(), "CWE-327", "tls.%s is an insecure TLS cipher suite; use a TLS 1.3 suite or an ECDHE AEAD TLS 1.2 suite", obj.Name())
	}
}

func checkStringLiteral(pass *analysis.Pass, rep *analysisutil.Reporter, lit *ast.BasicLit) {
	if lit.Kind != token.STRING {
		return
	}
	value, err := strconv.Unquote(lit.Value)
	if err != nil {
		return
	}
	for _, setting := range insecureGODEBUGSettings(value) {
		rep.Reportf(lit.Pos(), "CWE-327", "GODEBUG setting %s re-enables insecure legacy TLS behavior; remove it and use modern TLS defaults", setting)
		return
	}
}

func checkDebugDirectives(pass *analysis.Pass, rep *analysisutil.Reporter) {
	for _, f := range pass.Files {
		for _, cg := range f.Comments {
			for _, c := range cg.List {
				text := strings.TrimSpace(c.Text)
				rest, ok := strings.CutPrefix(text, "//go:debug")
				if !ok || (rest != "" && rest[0] != ' ' && rest[0] != '\t') {
					continue
				}
				for _, setting := range insecureGODEBUGSettings(rest) {
					rep.Reportf(c.Pos(), "CWE-327", "//go:debug %s re-enables insecure legacy TLS behavior; remove it and use modern TLS defaults", setting)
				}
			}
		}
	}
}

// insecureGODEBUGSettings returns the legacy insecure TLS GODEBUG settings
// enabled by text. It recognizes space/comma separated key=value pairs as well
// as a leading "GODEBUG=" prefix.
func insecureGODEBUGSettings(text string) []string {
	var found []string
	fields := strings.FieldsFunc(text, func(r rune) bool {
		return r == ',' || r == ' ' || r == '\t' || r == '\n' || r == '\r'
	})
	for _, field := range fields {
		field = strings.TrimPrefix(field, "GODEBUG=")
		name, value, ok := strings.Cut(field, "=")
		if !ok || value != "1" || !legacyTLSGODEBUG[name] {
			continue
		}
		found = append(found, field)
	}
	return found
}
