package main

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const root = "../.."

func generate(args ...string) (int, string, string) {
	var out, errOut bytes.Buffer
	code := run(args, &out, &errOut)
	return code, out.String(), errOut.String()
}

func TestGenerateAndCheck(t *testing.T) {
	dir := t.TempDir()
	code, out, errOut := generate("--registry", root+"/registry", "--lang", "python", "--out", dir)
	if code != 0 || !strings.Contains(out, "classes.py") {
		t.Fatalf("code %d\n%s\n%s", code, out, errOut)
	}
	src, err := os.ReadFile(filepath.Join(dir, "classes.py"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(src), "def audit_query(") {
		t.Fatal("no audit_query constructor")
	}
	if code, out, _ := generate("--registry", root+"/registry", "--lang", "python", "--out", dir, "--check"); code != 0 || !strings.Contains(out, "up to date") {
		t.Fatalf("fresh output reported stale: %d", code)
	}
	os.WriteFile(filepath.Join(dir, "classes.py"), append(src, []byte("# edited\n")...), 0o644)
	code, _, errOut = generate("--registry", root+"/registry", "--lang", "python", "--out", dir, "--check")
	if code != 1 || !strings.Contains(errOut, "out of date") {
		t.Fatalf("edited output passed the check: %d %s", code, errOut)
	}
	// --check writes nothing.
	after, _ := os.ReadFile(filepath.Join(dir, "classes.py"))
	if !strings.HasSuffix(string(after), "# edited\n") {
		t.Fatal("--check rewrote the file")
	}
}

func TestRefusals(t *testing.T) {
	if code, _, _ := generate("--lang", "cobol", "--registry", root+"/registry", "--out", t.TempDir()); code != 2 {
		t.Errorf("unknown language: code %d", code)
	}
	if code, _, _ := generate("--registry", root+"/registry", "--out", t.TempDir()); code != 2 {
		t.Errorf("--out with every language: code %d", code)
	}
	if code, _, _ := generate("--bogus"); code != 2 {
		t.Errorf("bad flag: code %d", code)
	}
	bad := t.TempDir()
	os.MkdirAll(filepath.Join(bad, "demo"), 0o755)
	os.WriteFile(filepath.Join(bad, "demo", "thing.yaml"), []byte("class: demo.thing\n"), 0o644)
	out := t.TempDir()
	code, _, errOut := generate("--registry", bad, "--lang", "go", "--out", out)
	if code != 1 || !strings.Contains(errOut, "nothing generated") {
		t.Fatalf("code %d: %s", code, errOut)
	}
	if entries, _ := os.ReadDir(out); len(entries) != 0 {
		t.Fatal("files written from an invalid registry")
	}
}
