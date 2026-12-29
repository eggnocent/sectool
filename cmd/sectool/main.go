// Command sectool is a static analysis tool that reports common security
// issues in Go code.
package main

import (
	"fmt"
	"go/token"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/tools/go/analysis"
	"golang.org/x/tools/go/analysis/multichecker"

	"github.com/eggnocent/sectool/analyzers/cmdinject"
	"github.com/eggnocent/sectool/analyzers/cookiedefaults"
	"github.com/eggnocent/sectool/analyzers/cors"
	"github.com/eggnocent/sectool/analyzers/failopen"
	"github.com/eggnocent/sectool/analyzers/httpservertimeout"
	"github.com/eggnocent/sectool/analyzers/loginject"
	"github.com/eggnocent/sectool/analyzers/openredirect"
	"github.com/eggnocent/sectool/analyzers/pathtraversal"
	"github.com/eggnocent/sectool/analyzers/proxydirector"
	"github.com/eggnocent/sectool/analyzers/sqlinject"
	"github.com/eggnocent/sectool/analyzers/ssrf"
	"github.com/eggnocent/sectool/analyzers/tlsconfig"
	"github.com/eggnocent/sectool/analyzers/weakcrypto"
	"github.com/eggnocent/sectool/analyzers/weakrand"
	"github.com/eggnocent/sectool/analyzers/xss"
	"github.com/eggnocent/sectool/internal/analysisutil"
	"github.com/eggnocent/sectool/internal/baseline"
	"github.com/eggnocent/sectool/internal/config"
	"github.com/eggnocent/sectool/internal/taint"
)

// version and commit are overridden by release builds with -ldflags
// "-X main.version=... -X main.commit=...".
var (
	version = "0.1.0"
	commit  = ""
)

func allAnalyzers() []*analysis.Analyzer {
	return []*analysis.Analyzer{
		cmdinject.Analyzer,
		cookiedefaults.Analyzer,
		cors.Analyzer,
		failopen.Analyzer,
		httpservertimeout.Analyzer,
		loginject.Analyzer,
		openredirect.Analyzer,
		pathtraversal.Analyzer,
		proxydirector.Analyzer,
		sqlinject.Analyzer,
		ssrf.Analyzer,
		tlsconfig.Analyzer,
		weakcrypto.Analyzer,
		weakrand.Analyzer,
		xss.Analyzer,
	}
}

func versionInfo() string {
	if commit != "" {
		return version + " (" + commit + ")"
	}
	return version
}

type globalFlags struct {
	hasConfig    bool
	configPath   string
	hasBaseline  bool
	baselinePath string
}

func main() {
	if len(os.Args) > 1 {
		switch os.Args[1] {
		case "sarif":
			os.Exit(runSarif(os.Args[2:]))
		case "baseline":
			os.Exit(runBaseline(os.Args[2:]))
		case "rules":
			os.Exit(runRules(os.Args[2:]))
		case "version", "-version", "--version":
			fmt.Println("sectool " + versionInfo())
			return
		}
	}
	os.Exit(run())
}

// extractGlobalFlags removes sectool-wide flags (-config and -baseline) from
// the argument list before handing the rest to the analysis driver.
func extractGlobalFlags(args []string) ([]string, globalFlags, error) {
	var flags globalFlags
	rest := make([]string, 0, len(args))
	for i := 0; i < len(args); i++ {
		arg := args[i]
		switch {
		case arg == "-config" || arg == "--config":
			if i+1 >= len(args) {
				return nil, flags, fmt.Errorf("flag %s requires a path", arg)
			}
			i++
			flags.hasConfig = true
			flags.configPath = args[i]
		case strings.HasPrefix(arg, "-config=") || strings.HasPrefix(arg, "--config="):
			flags.hasConfig = true
			flags.configPath = strings.SplitN(arg, "=", 2)[1]
		case arg == "-baseline" || arg == "--baseline":
			if i+1 >= len(args) {
				return nil, flags, fmt.Errorf("flag %s requires a path", arg)
			}
			i++
			flags.hasBaseline = true
			flags.baselinePath = args[i]
		case strings.HasPrefix(arg, "-baseline=") || strings.HasPrefix(arg, "--baseline="):
			flags.hasBaseline = true
			flags.baselinePath = strings.SplitN(arg, "=", 2)[1]
		default:
			rest = append(rest, arg)
		}
	}
	if flags.hasConfig && flags.configPath == "" {
		return nil, flags, fmt.Errorf("-config requires a non-empty path")
	}
	if flags.hasBaseline && flags.baselinePath == "" {
		return nil, flags, fmt.Errorf("-baseline requires a non-empty path")
	}
	return rest, flags, nil
}

func loadProjectConfig(flags globalFlags) (*config.Config, error) {
	if flags.hasConfig {
		return config.Load(flags.configPath)
	}
	if _, err := os.Stat(config.DefaultFile); err == nil {
		return config.Load(config.DefaultFile)
	} else if !os.IsNotExist(err) {
		return nil, err
	}
	return &config.Config{}, nil
}

func selectAnalyzers(all []*analysis.Analyzer, disable []string) ([]*analysis.Analyzer, error) {
	if len(disable) == 0 {
		return all, nil
	}
	known := make(map[string]bool, len(all))
	for _, a := range all {
		known[a.Name] = true
	}
	drop := make(map[string]bool, len(disable))
	for _, name := range disable {
		if !known[name] {
			return nil, fmt.Errorf("unknown analyzer %q in config disable", name)
		}
		drop[name] = true
	}
	kept := make([]*analysis.Analyzer, 0, len(all))
	for _, a := range all {
		if !drop[a.Name] {
			kept = append(kept, a)
		}
	}
	return kept, nil
}

func makeDiagnosticFilter(cfg *config.Config, matcher *baseline.Matcher, baseDir string) analysisutil.Filter {
	return func(pass *analysis.Pass, pos token.Pos, cwe, msg string) bool {
		position := pass.Fset.Position(pos)
		if position.Filename == "" {
			return false
		}
		rel := baseline.RelativePath(position.Filename, baseDir)
		if cfg.MatchExclude(rel) {
			return true
		}
		if matcher == nil {
			return false
		}
		file := position.Filename
		if !filepath.IsAbs(file) {
			file = filepath.Join(baseDir, file)
		}
		line := baseline.SourceLine(file, position.Line)
		return matcher.Match(rel, line, cwe, msg)
	}
}

func run() int {
	args, flags, err := extractGlobalFlags(os.Args[1:])
	if err != nil {
		fmt.Fprintln(os.Stderr, "sectool:", err)
		return 1
	}
	cfg, err := loadProjectConfig(flags)
	if err != nil {
		fmt.Fprintln(os.Stderr, "sectool:", err)
		return 1
	}
	if err := taint.ConfigureSanitizers(cfg.Sanitizers); err != nil {
		fmt.Fprintln(os.Stderr, "sectool: config:", err)
		return 1
	}
	analyzers, err := selectAnalyzers(allAnalyzers(), cfg.Disable)
	if err != nil {
		fmt.Fprintln(os.Stderr, "sectool: config:", err)
		return 1
	}
	baseDir, err := os.Getwd()
	if err != nil {
		fmt.Fprintln(os.Stderr, "sectool:", err)
		return 1
	}
	var matcher *baseline.Matcher
	if os.Getenv("SECTOOL_NO_BASELINE") != "1" {
		baselinePath := cfg.Baseline
		if flags.hasBaseline {
			baselinePath = flags.baselinePath
		}
		if baselinePath != "" {
			file, err := baseline.Load(baselinePath)
			if err != nil {
				fmt.Fprintln(os.Stderr, "sectool:", err)
				return 1
			}
			matcher = baseline.NewMatcher(file)
		}
	}
	analysisutil.SetFilter(makeDiagnosticFilter(cfg, matcher, baseDir))
	os.Args = append([]string{os.Args[0]}, args...)
	multichecker.Main(analyzers...)
	return 0
}
