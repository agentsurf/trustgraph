// audit-gen generates SDK constructors from the class registry.
package main

import (
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"

	"github.com/agentsurf/trustgraph/internal/gen"
	"github.com/agentsurf/trustgraph/internal/registry"
)

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("audit-gen", flag.ContinueOnError)
	fs.SetOutput(stderr)
	regDir := fs.String("registry", "registry", "class registry directory")
	lang := fs.String("lang", "all", "language to generate: all, "+strings.Join(gen.LangNames(), ", "))
	out := fs.String("out", "", "output directory (default: the language's SDK directory)")
	check := fs.Bool("check", false, "write nothing; fail if the generated files are out of date")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	langs := []string{*lang}
	if *lang == "all" {
		langs = gen.LangNames()
		if *out != "" {
			fmt.Fprintln(stderr, "--out needs a single --lang")
			return 2
		}
	}

	reg, probs := registry.Load(*regDir)
	if len(probs) > 0 {
		for _, p := range probs {
			fmt.Fprintln(stderr, p.String())
		}
		fmt.Fprintln(stderr, "registry is invalid; nothing generated")
		return 1
	}

	stale := false
	for _, l := range langs {
		files, err := gen.Generate(l, reg)
		if err != nil {
			fmt.Fprintln(stderr, err)
			return 2
		}
		dir := *out
		if dir == "" {
			dir = gen.Langs[l]
		}
		for _, f := range files {
			path := filepath.Join(dir, f.Name)
			if *check {
				have, err := os.ReadFile(path)
				if err != nil || string(have) != f.Content {
					fmt.Fprintf(stderr, "%s is out of date; run audit-gen\n", path)
					stale = true
				}
				continue
			}
			if err := os.MkdirAll(dir, 0o755); err != nil {
				fmt.Fprintln(stderr, err)
				return 1
			}
			if err := os.WriteFile(path, []byte(f.Content), 0o644); err != nil {
				fmt.Fprintln(stderr, err)
				return 1
			}
			fmt.Fprintf(stdout, "wrote %s\n", path)
		}
	}
	if stale {
		return 1
	}
	if *check {
		fmt.Fprintf(stdout, "generated code is up to date for %s\n", strings.Join(langs, ", "))
	}
	return 0
}
