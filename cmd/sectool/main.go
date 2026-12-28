// Command sectool is a static analysis tool that reports common security
// issues in Go code.
package main

import (
	"golang.org/x/tools/go/analysis/multichecker"

	"sectool/analyzers/cmdinject"
	"sectool/analyzers/cookiedefaults"
	"sectool/analyzers/httpservertimeout"
	"sectool/analyzers/sqlinject"
	"sectool/analyzers/tlsconfig"
	"sectool/analyzers/weakcrypto"
)

func main() {
	multichecker.Main(
		cmdinject.Analyzer,
		cookiedefaults.Analyzer,
		httpservertimeout.Analyzer,
		sqlinject.Analyzer,
		tlsconfig.Analyzer,
		weakcrypto.Analyzer,
	)
}
