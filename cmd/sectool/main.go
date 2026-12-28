// Command sectool is a static analysis tool that reports common security
// issues in Go code.
package main

import (
	"golang.org/x/tools/go/analysis/multichecker"

	"sectool/analyzers/cookiedefaults"
	"sectool/analyzers/httpservertimeout"
	"sectool/analyzers/tlsconfig"
	"sectool/analyzers/weakcrypto"
)

func main() {
	multichecker.Main(
		cookiedefaults.Analyzer,
		httpservertimeout.Analyzer,
		tlsconfig.Analyzer,
		weakcrypto.Analyzer,
	)
}
