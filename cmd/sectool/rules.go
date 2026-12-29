package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"

	"github.com/eggnocent/sectool/internal/rulemeta"
)

const rulesUsage = "usage: sectool rules [-json] [analyzer]"

type ruleJSON struct {
	ID string `json:"id"`
	rulemeta.Rule
}

func runRules(args []string) int {
	return rulesCommand(os.Stdout, os.Stderr, args)
}

func rulesCommand(stdout, stderr io.Writer, args []string) int {
	fs := flag.NewFlagSet("rules", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { fmt.Fprintln(stderr, rulesUsage) }
	jsonOut := fs.Bool("json", false, "print rule metadata as JSON")
	if err := fs.Parse(args); err != nil {
		return 1
	}
	if fs.NArg() > 1 {
		fs.Usage()
		return 1
	}
	filter := ""
	if fs.NArg() == 1 {
		filter = fs.Arg(0)
	}

	var rules []rulemeta.Rule
	for _, r := range rulemeta.Catalog() {
		if filter != "" && r.Analyzer != filter && r.ID() != filter {
			continue
		}
		rules = append(rules, r)
	}
	if filter != "" && len(rules) == 0 {
		fmt.Fprintf(stderr, "sectool rules: unknown rule or analyzer %q\n", filter)
		return 1
	}

	if *jsonOut {
		out := make([]ruleJSON, 0, len(rules))
		for _, r := range rules {
			out = append(out, ruleJSON{ID: r.ID(), Rule: r})
		}
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		enc.SetEscapeHTML(false)
		if err := enc.Encode(out); err != nil {
			fmt.Fprintln(stderr, "sectool rules:", err)
			return 1
		}
		return 0
	}

	for _, r := range rules {
		fmt.Fprintf(stdout, "%s  level=%s severity=%s\n", r.ID(), r.Level, r.Severity)
		fmt.Fprintf(stdout, "  %s\n", r.FullDescription())
		fmt.Fprintf(stdout, "  %s\n\n", r.HelpText())
	}
	return 0
}
