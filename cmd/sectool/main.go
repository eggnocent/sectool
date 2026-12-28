// Command sectool is a static analysis tool that reports common security
// issues in Go code.
package main

import (
	"os"

	"golang.org/x/tools/go/analysis/multichecker"

	"sectool/analyzers/cmdinject"
	"sectool/analyzers/cookiedefaults"
	"sectool/analyzers/httpservertimeout"
	"sectool/analyzers/pathtraversal"
	"sectool/analyzers/sqlinject"
	"sectool/analyzers/ssrf"
	"sectool/analyzers/tlsconfig"
	"sectool/analyzers/weakcrypto"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "sarif" {
		os.Exit(runSarif(os.Args[2:]))
	}
	multichecker.Main(
		cmdinject.Analyzer,
		cookiedefaults.Analyzer,
		httpservertimeout.Analyzer,
		pathtraversal.Analyzer,
		sqlinject.Analyzer,
		ssrf.Analyzer,
		tlsconfig.Analyzer,
		weakcrypto.Analyzer,
	)
}
