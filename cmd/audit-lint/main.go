// audit-lint validates class files, events and the cross-language hash
// vectors. It runs in the emitting team's build, so a refusal is seen before
// shipping.
package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"

	"github.com/agentsurf/trustgraph/internal/contract"
	"github.com/agentsurf/trustgraph/internal/registry"
)

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("audit-lint", flag.ContinueOnError)
	fs.SetOutput(stderr)
	regDir := fs.String("registry", "registry", "class registry directory")
	baseline := fs.String("baseline", "", "an earlier registry; report changes that are not additive")
	vectors := fs.Bool("vectors", false, "check the canonical JSON hash vectors in every language")
	vectorsFile := fs.String("vectors-file", "docs/spec/vectors/canonical.json", "hash vector file")
	sdkRoot := fs.String("sdk-root", "sdk", "directory holding the language SDKs")
	langs := fs.String("langs", "go,python,typescript", "languages to run the vectors in")
	fs.Usage = func() {
		fmt.Fprintln(stderr, "usage: audit-lint [flags] [registry-dir | class.yaml | event.json]...")
		fs.PrintDefaults()
	}
	if err := fs.Parse(args); err != nil {
		return 2
	}

	if *vectors {
		return runVectors(*vectorsFile, *sdkRoot, strings.Split(*langs, ","), stdout, stderr)
	}

	paths := fs.Args()
	if len(paths) == 0 {
		paths = []string{*regDir}
	}
	failed := false
	var reg *registry.Registry // loaded once, when an event needs it
	for _, p := range paths {
		info, err := os.Stat(p)
		if err != nil {
			fmt.Fprintf(stderr, "%s: %v\n", p, err)
			failed = true
			continue
		}
		switch {
		case info.IsDir():
			r, probs := registry.Load(p)
			if len(probs) == 0 && *baseline != "" {
				base, bprobs := registry.Load(*baseline)
				if len(bprobs) > 0 {
					fmt.Fprintf(stderr, "baseline %s is itself invalid:\n", *baseline)
					probs = bprobs
				} else {
					probs = r.CheckAgainst(base)
				}
			}
			if report(stderr, probs) {
				failed = true
				continue
			}
			fmt.Fprintf(stdout, "%s: %s checked, ok\n", p, count(len(r.All()), "class", "classes"))
		case isYAML(p):
			c, probs := registry.ParseClassFile(p)
			if report(stderr, probs) {
				failed = true
				continue
			}
			fmt.Fprintf(stdout, "%s: class %s v%d, ok\n", p, c.Name, c.Version)
		default:
			if reg == nil {
				r, probs := registry.Load(*regDir)
				if report(stderr, probs) {
					fmt.Fprintf(stderr, "cannot check events: registry %s is invalid\n", *regDir)
					return 1
				}
				reg = r
			}
			n, probs := lintEvents(p, reg)
			if report(stderr, probs) {
				failed = true
				continue
			}
			fmt.Fprintf(stdout, "%s: %s checked, ok\n", p, count(n, "event", "events"))
		}
	}
	if failed {
		return 1
	}
	return 0
}

func count(n int, one, many string) string {
	if n == 1 {
		return "1 " + one
	}
	return fmt.Sprintf("%d %s", n, many)
}

func isYAML(p string) bool { return strings.HasSuffix(p, ".yaml") || strings.HasSuffix(p, ".yml") }

func report(w io.Writer, probs []registry.Problem) bool {
	for _, p := range probs {
		fmt.Fprintln(w, p.String())
	}
	return len(probs) > 0
}

// lintEvents checks a file holding one event or a list of events.
func lintEvents(path string, reg *registry.Registry) (int, []registry.Problem) {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, []registry.Problem{{Path: path, Message: err.Error()}}
	}
	v, err := contract.ParseJSON(data)
	if err != nil {
		return 0, []registry.Problem{{Path: path, Message: "not valid JSON: " + err.Error()}}
	}
	var events []any
	switch t := v.(type) {
	case map[string]any:
		events = []any{t}
	case []any:
		events = t
	default:
		return 0, []registry.Problem{{Path: path, Message: "expected an event object or a list of events"}}
	}
	var probs []registry.Problem
	for i, e := range events {
		prefix := path
		if len(events) > 1 {
			prefix = fmt.Sprintf("%s[%d]", path, i)
		}
		m, ok := e.(map[string]any)
		if !ok {
			probs = append(probs, registry.Problem{Path: prefix, Message: "an event must be an object"})
			continue
		}
		for _, p := range contract.ValidateEmitted(m, reg) {
			probs = append(probs, registry.Problem{Path: prefix + ": " + p.Path, Message: p.Message})
		}
	}
	return len(events), probs
}

type vector struct {
	Name      string `json:"name"`
	Input     string `json:"input"`
	Canonical string `json:"canonical"`
	SHA256    string `json:"sha256"`
	Refused   bool   `json:"refused"`
}

const refused = "REFUSED"

// goVector returns the hash this implementation gives, or refused.
func goVector(v vector) string {
	parsed, err := contract.ParseJSON([]byte(v.Input))
	if err != nil {
		return refused
	}
	c, err := contract.Canonicalize(parsed)
	if err != nil {
		return refused
	}
	if !v.Refused && string(c) != v.Canonical {
		return "WRONG-FORM"
	}
	sum := sha256.Sum256(c)
	return hex.EncodeToString(sum[:])
}

func runVectors(file, sdkRoot string, langs []string, stdout, stderr io.Writer) int {
	for i, lang := range langs {
		langs[i] = strings.TrimSpace(lang)
		switch langs[i] {
		case "go", "python", "typescript":
		default:
			fmt.Fprintf(stderr, "unknown language %q (have go, python, typescript)\n", langs[i])
			return 2
		}
	}
	data, err := os.ReadFile(file)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	var vs []vector
	if err := json.Unmarshal(data, &vs); err != nil {
		fmt.Fprintf(stderr, "%s: %v\n", file, err)
		return 1
	}
	results := map[string]map[string]string{}
	for _, lang := range langs {
		var out map[string]string
		switch lang {
		case "go":
			out = map[string]string{}
			for _, v := range vs {
				out[v.Name] = goVector(v)
			}
		case "python":
			out, err = external(stderr, "python3", filepath.Join(sdkRoot, "python", "vectors.py"), file)
		case "typescript":
			out, err = external(stderr, "node", filepath.Join(sdkRoot, "typescript", "src", "vectors.ts"), file)
		}
		if err != nil {
			fmt.Fprintf(stderr, "%s: %v\n", lang, err)
			return 1
		}
		results[lang] = out
	}

	failed := 0
	for _, v := range vs {
		want := v.SHA256
		if v.Refused {
			want = refused
		}
		fmt.Fprintf(stdout, "%s\n  %-10s %s\n", v.Name, "expected", want)
		for _, lang := range langs {
			got, ok := results[lang][v.Name]
			if !ok {
				got = "MISSING"
			}
			mark := ""
			if got != want {
				mark = "   <-- differs"
				failed++
			}
			fmt.Fprintf(stdout, "  %-10s %s%s\n", lang, got, mark)
		}
	}
	if failed > 0 {
		fmt.Fprintf(stderr, "%d results differ from the expected hash\n", failed)
		return 1
	}
	fmt.Fprintf(stdout, "%d vectors identical in %s\n", len(vs), strings.Join(langs, ", "))
	return 0
}

// external runs another language's vector script, which prints one
// "name<TAB>hash" line per vector.
func external(stderr io.Writer, bin, script, file string) (map[string]string, error) {
	cmd := exec.Command(bin, script, file)
	cmd.Stderr = stderr
	raw, err := cmd.Output()
	if err != nil {
		return nil, fmt.Errorf("%s %s: %w", bin, script, err)
	}
	out := map[string]string{}
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		name, hash, ok := strings.Cut(line, "\t")
		if ok {
			out[name] = strings.TrimSpace(hash)
		}
	}
	return out, nil
}
