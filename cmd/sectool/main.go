// Command sectool is a static analysis tool that reports common security
// issues in Go code.
package main

import (
	"os"

	"golang.org/x/tools/go/analysis/multichecker"

	"github.com/eggnocent/sectool/analyzers/cmdinject"
	"github.com/eggnocent/sectool/analyzers/cookiedefaults"
	"github.com/eggnocent/sectool/analyzers/failopen"
	"github.com/eggnocent/sectool/analyzers/httpservertimeout"
	"github.com/eggnocent/sectool/analyzers/openredirect"
	"github.com/eggnocent/sectool/analyzers/pathtraversal"
	"github.com/eggnocent/sectool/analyzers/sqlinject"
	"github.com/eggnocent/sectool/analyzers/ssrf"
	"github.com/eggnocent/sectool/analyzers/tlsconfig"
	"github.com/eggnocent/sectool/analyzers/weakcrypto"
)

func main() {
	if len(os.Args) > 1 && os.Args[1] == "sarif" {
		os.Exit(runSarif(os.Args[2:]))
	}
	multichecker.Main(
		cmdinject.Analyzer,
		cookiedefaults.Analyzer,
		failopen.Analyzer,
		httpservertimeout.Analyzer,
		openredirect.Analyzer,
		pathtraversal.Analyzer,
		sqlinject.Analyzer,
		ssrf.Analyzer,
		tlsconfig.Analyzer,
		weakcrypto.Analyzer,
	)
}
