package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

const root = "../.."

func lint(args ...string) (code int, stdout, stderr string) {
	var out, errOut bytes.Buffer
	code = run(args, &out, &errOut)
	return code, out.String(), errOut.String()
}

func write(t *testing.T, name, content string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

const event = `{
  "id": "0199be2f-6a00-7c3a-9f41-2b6d8e0a1c55", "class": "audit.hold", "class_version": 1,
  "tenant": "0199be00-0000-7000-8000-00000000ac3e", "source_id": "svc", "emitter_instance": "svc-1", "emitter_seq": 1,
  "event_time": "2026-10-06T14:02:00Z", "principal": [{"kind": "human", "id": "alice"}],
  "action": "audit.hold", "outcome": "succeeded",
  "extension": {"hold_id": "h1", "operation": "placed", "scope": {}}
}`

func TestRegistryDirectory(t *testing.T) {
	code, out, errOut := lint(root + "/registry")
	if code != 0 || !strings.Contains(out, "12 classes checked, ok") {
		t.Fatalf("code %d\n%s\n%s", code, out, errOut)
	}
	// With no path, the --registry directory is linted.
	if code, out, _ := lint("--registry", root+"/registry"); code != 0 || !strings.Contains(out, "12 classes") {
		t.Fatalf("code %d: %s", code, out)
	}
}

func TestClassFileMissingOwner(t *testing.T) {
	src, err := os.ReadFile(root + "/registry/platform/audit.hold.yaml")
	if err != nil {
		t.Fatal(err)
	}
	p := write(t, "copy.yaml", strings.Replace(string(src), "owner: audit-platform\n", "", 1))
	code, _, errOut := lint(p)
	if code != 1 || !strings.Contains(errOut, p) || !strings.Contains(errOut, `missing required key "owner"`) {
		t.Fatalf("code %d: %s", code, errOut)
	}
	good := write(t, "good.yaml", string(src))
	if code, out, _ := lint(good); code != 0 || !strings.Contains(out, "class audit.hold v1, ok") {
		t.Fatalf("code %d: %s", code, out)
	}
}

func TestEvents(t *testing.T) {
	reg := []string{"--registry", root + "/registry"}
	good := write(t, "event.json", event)
	if code, out, errOut := lint(append(reg, good)...); code != 0 || !strings.Contains(out, "1 event checked, ok") {
		t.Fatalf("code %d\n%s\n%s", code, out, errOut)
	}

	unregistered := write(t, "event.json", strings.Replace(event, `"class": "audit.hold"`, `"class": "made.up.thing"`, 1))
	code, _, errOut := lint(append(reg, unregistered)...)
	if code != 1 || !strings.Contains(errOut, `"made.up.thing" is not a registered class`) {
		t.Fatalf("code %d: %s", code, errOut)
	}

	list := write(t, "events.json", "["+event+","+strings.Replace(event, `"outcome": "succeeded"`, `"outcome": "ok"`, 1)+"]")
	code, _, errOut = lint(append(reg, list)...)
	if code != 1 || !strings.Contains(errOut, "events.json[1]: outcome") || strings.Contains(errOut, "events.json[0]") {
		t.Fatalf("code %d: %s", code, errOut)
	}

	for name, content := range map[string]string{
		"not json":      "{nope",
		"duplicate key": `{"id":"a","id":"b"}`,
		"a string":      `"event"`,
		"list of text":  `["event"]`,
	} {
		if code, _, errOut := lint(append(reg, write(t, "bad.json", content))...); code != 1 || errOut == "" {
			t.Errorf("%s: code %d: %s", name, code, errOut)
		}
	}
}

func TestBrokenRegistryStopsEventLint(t *testing.T) {
	dir := t.TempDir()
	os.MkdirAll(filepath.Join(dir, "demo"), 0o755)
	os.WriteFile(filepath.Join(dir, "demo", "thing.yaml"), []byte("class: demo.thing\n"), 0o644)
	code, _, errOut := lint("--registry", dir, write(t, "event.json", event))
	if code != 1 || !strings.Contains(errOut, "registry "+dir+" is invalid") {
		t.Fatalf("code %d: %s", code, errOut)
	}
	if code, _, _ := lint(dir); code != 1 {
		t.Fatalf("broken registry passed: %d", code)
	}
}

func TestBaseline(t *testing.T) {
	base := root + "/registry"
	// A copy of the registry with a field removed from one class.
	next := t.TempDir()
	entries, _ := os.ReadDir(base + "/platform")
	os.MkdirAll(filepath.Join(next, "platform"), 0o755)
	for _, e := range entries {
		data, _ := os.ReadFile(filepath.Join(base, "platform", e.Name()))
		if e.Name() == "audit.hold.yaml" {
			data = []byte(strings.Replace(string(data), "  reason:    {type: string}\n", "", 1))
		}
		os.WriteFile(filepath.Join(next, "platform", e.Name()), data, 0o644)
	}
	code, _, errOut := lint("--baseline", base, next)
	if code != 1 || !strings.Contains(errOut, "field reason was removed") {
		t.Fatalf("code %d: %s", code, errOut)
	}
	if code, _, errOut := lint("--baseline", base, base); code != 0 {
		t.Fatalf("unchanged registry failed its own baseline: %s", errOut)
	}
	if code, _, errOut := lint("--baseline", t.TempDir(), base); code != 1 || !strings.Contains(errOut, "baseline") {
		t.Fatalf("empty baseline accepted: %d %s", code, errOut)
	}
}

func TestUsageAndMissingPaths(t *testing.T) {
	if code, _, _ := lint("--no-such-flag"); code != 2 {
		t.Errorf("bad flag: code %d", code)
	}
	if code, _, errOut := lint(filepath.Join(t.TempDir(), "missing.json")); code != 1 || errOut == "" {
		t.Errorf("missing path: code %d", code)
	}
	if code, _, _ := lint("--vectors", "--langs", "cobol"); code != 2 {
		t.Errorf("unknown language: code %d", code)
	}
	if code, _, _ := lint("--vectors", "--vectors-file", "nope.json"); code != 1 {
		t.Errorf("missing vector file: code %d", code)
	}
}

func TestVectorsGo(t *testing.T) {
	code, out, errOut := lint("--vectors", "--langs", "go", "--vectors-file", root+"/docs/spec/vectors/canonical.json")
	if code != 0 || !strings.Contains(out, "vectors identical in go") {
		t.Fatalf("code %d\n%s\n%s", code, out, errOut)
	}
	// A vector with the wrong expected hash must fail.
	bad := write(t, "v.json", `[{"name":"x","input":"{}","canonical":"{}","sha256":"00"}]`)
	code, out, _ = lint("--vectors", "--langs", "go", "--vectors-file", bad)
	if code != 1 || !strings.Contains(out, "differs") {
		t.Fatalf("wrong hash passed: %d %s", code, out)
	}
}

// The other languages must give the same hashes, and their generated
// constructors must build events this linter accepts.
func TestOtherLanguages(t *testing.T) {
	for _, bin := range []string{"python3", "node"} {
		if _, err := exec.LookPath(bin); err != nil {
			t.Skipf("%s not installed", bin)
		}
	}
	code, out, errOut := lint("--vectors", "--sdk-root", root+"/sdk", "--vectors-file", root+"/docs/spec/vectors/canonical.json")
	if code != 0 || !strings.Contains(out, "identical in go, python, typescript") {
		t.Fatalf("code %d\n%s\n%s", code, out, errOut)
	}

	samples := map[string]*exec.Cmd{
		"python":     exec.Command("python3", "-m", "tests.samples"),
		"typescript": exec.Command("node", "test/samples.ts"),
	}
	samples["python"].Dir = root + "/sdk/python"
	samples["typescript"].Dir = root + "/sdk/typescript"
	for lang, cmd := range samples {
		raw, err := cmd.Output()
		if err != nil {
			t.Fatalf("%s samples: %v", lang, err)
		}
		p := write(t, lang+".json", string(raw))
		code, out, errOut := lint("--registry", root+"/registry", p)
		if code != 0 || !strings.Contains(out, "12 events checked, ok") {
			t.Errorf("%s constructors built events the contract refuses:\n%s%s", lang, out, errOut)
		}
	}
}
