// Package e2e runs the built binaries as an outside user would: separate
// processes, real ports, real files.
package e2e

import (
	"bytes"
	"database/sql"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/minio/minio-go/v7"
	"github.com/minio/minio-go/v7/pkg/credentials"
)

var bin string

func TestMain(m *testing.M) {
	dir, err := os.MkdirTemp("", "trustgraph-e2e-bin-")
	if err != nil {
		panic(err)
	}
	build := exec.Command("go", "build", "-o", dir+string(filepath.Separator), "../../cmd/...")
	if out, err := build.CombinedOutput(); err != nil {
		fmt.Fprintf(os.Stderr, "building the binaries failed: %v\n%s", err, out)
		os.Exit(1)
	}
	bin = dir
	code := m.Run()
	os.RemoveAll(dir)
	os.Exit(code)
}

// logBuffer collects a process's output and can be read while it runs.
type logBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func newLog() *logBuffer { return &logBuffer{} }

func (b *logBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *logBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// lab is one deployment: a data directory and the environment that points
// every binary at it.
type lab struct {
	t       *testing.T
	dir     string
	env     []string
	vars    map[string]string
	procs   []*exec.Cmd
	logs    map[string]*logBuffer
	address string
	api     string // the read API's address
}

func newLab(t *testing.T, extraEnv ...string) *lab {
	t.Helper()
	dir := t.TempDir()
	l := &lab{t: t, dir: dir, vars: map[string]string{}, logs: map[string]*logBuffer{}}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l.address = ln.Addr().String()
	ln.Close()
	apiLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	l.api = apiLn.Addr().String()
	apiLn.Close()
	l.env = append(os.Environ(),
		"TRUSTGRAPH_DATA_DIR="+filepath.Join(dir, "data"),
		"TRUSTGRAPH_LISTEN="+l.address,
		"TRUSTGRAPH_API_LISTEN="+l.api,
		"TRUSTGRAPH_INDEX_INTERVAL=100ms",
		"TRUSTGRAPH_ENDPOINT=http://"+l.address,
		"TRUSTGRAPH_SETTLE=300ms",
		"TRUSTGRAPH_SEAL_INTERVAL=100ms",
	)
	l.env = append(l.env, extraEnv...)
	t.Cleanup(l.stopAll)
	return l
}

// run executes a binary to completion and returns its exit code and output.
func (l *lab) run(name string, args ...string) (code int, stdout, stderr string) {
	l.t.Helper()
	cmd := exec.Command(filepath.Join(bin, name), args...)
	cmd.Env = l.env
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	err := cmd.Run()
	if exit, ok := err.(*exec.ExitError); ok {
		code = exit.ExitCode()
	} else if err != nil {
		l.t.Fatalf("%s: %v", name, err)
	}
	return code, out.String(), errOut.String()
}

// ok runs a binary and fails the test unless it exits 0.
func (l *lab) ok(name string, args ...string) string {
	l.t.Helper()
	code, out, errOut := l.run(name, args...)
	if code != 0 {
		l.t.Fatalf("%s %s: exit %d\n%s%s", name, strings.Join(args, " "), code, out, errOut)
	}
	return out
}

// set reads key=value lines, as the control commands print them, into the
// environment of later commands under the given names.
func (l *lab) set(output string, names map[string]string) {
	for _, line := range strings.Split(output, "\n") {
		k, v, ok := strings.Cut(line, "=")
		if ok {
			l.vars[k] = v
			if env := names[k]; env != "" {
				l.env = append(l.env, env+"="+v)
			}
		}
	}
}

func (l *lab) seed() {
	l.t.Helper()
	l.set(l.ok("auditd", "tenant", "create", "--name", "acme"), map[string]string{"tenant_id": "TRUSTGRAPH_TENANT"})
	l.set(l.ok("auditd", "emitter", "create", "--tenant", "acme", "--name", "lab"), map[string]string{"token": "TRUSTGRAPH_TOKEN"})
}

// start runs a service role in the background and waits for it to be ready.
func (l *lab) start(role string) *exec.Cmd {
	l.t.Helper()
	cmd := exec.Command(filepath.Join(bin, "auditd"), role)
	cmd.Env = l.env
	log := l.logs[role]
	if log == nil {
		log = newLog()
		l.logs[role] = log
	}
	cmd.Stdout, cmd.Stderr = log, log
	if err := cmd.Start(); err != nil {
		l.t.Fatal(err)
	}
	l.procs = append(l.procs, cmd)
	if role == "api" {
		l.waitFor("the read API to answer", func() bool {
			resp, err := http.Get("http://" + l.api + "/healthz")
			if err != nil {
				return false
			}
			resp.Body.Close()
			return resp.StatusCode == 200
		})
	}
	if role == "all" || role == "ingest" {
		l.waitFor("ingest to answer", func() bool {
			resp, err := http.Get("http://" + l.address + "/healthz")
			if err != nil {
				return false
			}
			resp.Body.Close()
			return resp.StatusCode == 200
		})
	}
	return cmd
}

func (l *lab) stop(cmd *exec.Cmd, sig syscall.Signal) {
	if cmd.ProcessState != nil {
		return
	}
	cmd.Process.Signal(sig)
	done := make(chan struct{})
	go func() { cmd.Wait(); close(done) }()
	select {
	case <-done:
	case <-time.After(15 * time.Second):
		cmd.Process.Kill()
		<-done
		l.t.Error("a service did not stop when asked")
	}
}

func (l *lab) stopAll() {
	for _, p := range l.procs {
		l.stop(p, syscall.SIGTERM)
	}
	if l.t.Failed() {
		for role, log := range l.logs {
			lines := strings.Split(strings.TrimSpace(log.String()), "\n")
			if len(lines) > 25 {
				lines = lines[len(lines)-25:]
			}
			l.t.Logf("---- last lines of the auditd %s log ----\n%s", role, strings.Join(lines, "\n"))
		}
	}
}

func (l *lab) waitFor(what string, cond func() bool) {
	l.t.Helper()
	deadline := time.Now().Add(20 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			l.t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(50 * time.Millisecond)
	}
}

func (l *lab) files(sub string) []string {
	var out []string
	filepath.Walk(filepath.Join(l.dir, "data", sub), func(p string, info os.FileInfo, err error) error {
		if err == nil && !info.IsDir() {
			out = append(out, p)
		}
		return nil
	})
	return out
}

func (l *lab) checkpoints() int {
	return len(l.files(filepath.Join("anchor", "t", l.vars["tenant_id"], "ckpt")))
}

// waitSealed waits until verification passes with nothing left unsealed.
func (l *lab) waitSealed() string {
	l.t.Helper()
	var out string
	l.waitFor("everything to be sealed", func() bool {
		code, stdout, _ := l.run("audit-verify")
		out = stdout
		return code == 0 && !strings.Contains(stdout, "not sealed")
	})
	return out
}

func contains(t *testing.T, s string, parts ...string) {
	t.Helper()
	for _, p := range parts {
		if !strings.Contains(s, p) {
			t.Fatalf("want %q in:\n%s", p, s)
		}
	}
}

// One binary, no settings: SQLite and local directories. This is the stage 1
// human test, automated.
func TestSingleBinary(t *testing.T) {
	l := newLab(t)
	l.seed()
	tenant := l.vars["tenant_id"]
	svc := l.start("all")

	// Step 1: send ten events; all are acknowledged.
	contains(t, l.ok("audit-sample", "send", "--direct", "--count", "10"), "sent 10, accepted 10, rejected 0")

	// Steps 2 and 3: segments exist, then a signed checkpoint, copied to the anchor.
	if n := len(l.files(filepath.Join("evidence", "t", tenant, "seg"))); n != 2 {
		t.Fatalf("%d segment files", n)
	}
	out := l.waitSealed()

	// Step 4: the verifier passes with counts.
	contains(t, out, "tenant       "+tenant, "each signature valid and chained", "segments     2", "events       10 sealed (0 marked as duplicates)", "verification passed")
	if n := l.checkpoints(); n < 1 || len(l.files(filepath.Join("evidence", "t", tenant, "ckpt"))) != n {
		t.Fatal("the checkpoint is not in both the evidence log and the anchor")
	}

	// Step 8: an unregistered class is rejected with a reason and recorded.
	contains(t, l.ok("audit-sample", "send", "--direct", "--count", "1", "--raw-class", "made.up.thing"),
		"accepted 0, rejected 1", `unregistered_class`, `"made.up.thing" is not a registered class`)
	contains(t, l.waitSealed(), "events       11 sealed")

	// The sealed events can be read back as JSON lines, with no other tool.
	dump := strings.Split(strings.TrimSpace(l.ok("audit-verify", "--dump")), "\n")
	if len(dump) != 11 || !strings.Contains(dump[len(dump)-1], `"class":"audit.refusal"`) || !strings.HasPrefix(dump[0], `{"action":`) {
		t.Fatalf("dump has %d lines; last: %s", len(dump), dump[len(dump)-1])
	}

	// JSON over HTTP works as well as protobuf.
	contains(t, l.ok("audit-sample", "send", "--direct", "--count", "2", "--json"), "accepted 2")
	contains(t, l.waitSealed(), "events       13 sealed")

	// Step 5: copy the segments, change one character, verify the copy.
	copyDir := filepath.Join(l.dir, "copy")
	segs := l.files(filepath.Join("evidence", "t", tenant, "seg"))
	os.MkdirAll(copyDir, 0o755)
	for _, s := range segs {
		data, _ := os.ReadFile(s)
		os.WriteFile(filepath.Join(copyDir, filepath.Base(s)), data, 0o644)
	}
	contains(t, l.ok("audit-verify", "--segments-dir", copyDir), "verification passed")
	victim := filepath.Join(copyDir, filepath.Base(segs[0]))
	data, _ := os.ReadFile(victim)
	data[len(data)-2] ^= 0x01
	os.WriteFile(victim, data, 0o644)
	code, _, errOut := l.run("audit-verify", "--segments-dir", copyDir)
	if code != 1 {
		t.Fatalf("verification of an altered copy exited %d", code)
	}
	contains(t, errOut, "FAIL", strings.TrimSuffix(filepath.Base(segs[0]), ".jsonl.zst"), "verification FAILED")

	// Step 6: a stored segment cannot be overwritten through the service,
	// and it is read-only on disk.
	if info, _ := os.Stat(segs[0]); info.Mode().Perm() != 0o444 {
		t.Fatalf("segment mode %v", info.Mode())
	}

	// A wrong token is refused.
	code, _, errOut = (&lab{t: t, env: append(append([]string{}, l.env...), "TRUSTGRAPH_TOKEN=tge_wrong")}).run("audit-sample", "send", "--direct")
	if code != 1 || !strings.Contains(errOut, "401") {
		t.Fatalf("wrong token: exit %d: %s", code, errOut)
	}

	// The service stops cleanly when asked, and what it sealed still verifies.
	l.stop(svc, syscall.SIGTERM)
	if !svc.ProcessState.Success() {
		t.Fatalf("auditd exited with %v", svc.ProcessState)
	}
	contains(t, l.logs["all"].String(), "ingest is listening", "sealer is running", "stopped")
	contains(t, l.ok("audit-verify"), "verification passed")

	// Restarting carries on from the same chain.
	l.start("all")
	l.ok("audit-sample", "send", "--direct", "--count", "2")
	contains(t, l.waitSealed(), "events       15 sealed")
	if l.checkpoints() < 4 {
		t.Fatalf("%d checkpoints after four sealed batches", l.checkpoints())
	}
}

// A second verifier, given only the anchor, the segments and the public key
// file, reaches the same result: nothing from the service is needed.
func TestVerifierNeedsOnlyEvidenceAndKey(t *testing.T) {
	l := newLab(t)
	l.seed()
	l.start("all")
	l.ok("audit-sample", "send", "--direct", "--count", "4")
	l.waitSealed()

	keyFile := filepath.Join(l.dir, "tenant.pub")
	os.WriteFile(keyFile, []byte(l.vars["public_key"]+"\n"), 0o644)
	clean := []string{"PATH=" + os.Getenv("PATH")}
	cmd := exec.Command(filepath.Join(bin, "audit-verify"),
		"--tenant", l.vars["tenant_id"],
		"--anchor", "file://"+filepath.Join(l.dir, "data", "anchor"),
		"--evidence", "file://"+filepath.Join(l.dir, "data", "evidence"),
		"--public-key", keyFile)
	cmd.Env = clean
	cmd.Dir = t.TempDir()
	out, err := cmd.CombinedOutput()
	if err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	contains(t, string(out), "verification passed", "events       4 sealed")

	// The wrong public key fails.
	other := newLab(t)
	other.seed()
	os.WriteFile(keyFile, []byte(other.vars["public_key"]+"\n"), 0o644)
	cmd = exec.Command(cmd.Path, cmd.Args[1:]...)
	cmd.Env, cmd.Dir = clean, t.TempDir()
	out, err = cmd.CombinedOutput()
	if err == nil {
		t.Fatalf("verified with another tenant's key:\n%s", out)
	}
	contains(t, string(out), "signed by key")
}

func TestCommandErrors(t *testing.T) {
	l := newLab(t)
	cases := []struct {
		name string
		args []string
		code int
		want string
	}{
		{"auditd", nil, 2, "usage: auditd"},
		{"auditd", []string{"frobnicate"}, 2, "unknown command"},
		{"auditd", []string{"tenant", "create"}, 2, "needs --name"},
		{"auditd", []string{"tenant", "create", "--name", "Bad Name"}, 1, "must be lowercase"},
		{"auditd", []string{"emitter", "create", "--name", "x"}, 2, "needs --tenant and --name"},
		{"auditd", []string{"emitter", "create", "--tenant", "nobody", "--name", "x"}, 1, "not found"},
		{"auditd", []string{"emitter", "revoke"}, 2, "needs --id"},
		{"auditd", []string{"emitter", "revoke", "--id", "nope"}, 1, "not found"},
		{"auditd", []string{"all", "--no-such-flag"}, 2, "flag provided but not defined"},
		{"auditd", []string{"all", "extra"}, 2, "unexpected argument"},
		{"auditd", []string{"all", "--db", "mysql://x"}, 1, "must be sqlite:<path> or a postgres:// URL"},
		{"auditd", []string{"all", "--evidence", "ftp://x"}, 1, "must start with file:// or s3://"},
		{"auditd", []string{"sealer", "--db", "postgres://u:secretpw@127.0.0.1:1/x?connect_timeout=2"}, 1, "database is not reachable"},
		{"audit-verify", nil, 2, "usage: audit-verify"},
		{"audit-verify", []string{"--tenant", "nobody"}, 1, "no checkpoints"},
		{"audit-verify", []string{"--tenant", "x", "--public-key", "/no/such/file"}, 2, "public key"},
		{"audit-verify", []string{"--tenant", "x", "--anchor", "ftp://x"}, 2, "anchor"},
		{"audit-sample", nil, 2, "usage: audit-sample"},
		{"audit-sample", []string{"send"}, 2, "needs --direct"},
		{"audit-sample", []string{"emit", "--class", "made.up.thing"}, 2, "--class must be sample.action, sample.view or sample.metric"},
		{"audit-sample", []string{"emit", "--count", "0"}, 2, "at least 1"},
		{"audit-sample", []string{"emit"}, 2, "Tenant must be the tenant id"},
		{"audit-sample", []string{"lines"}, 2, "lines needs --tenant"},
		{"auditd", []string{"keygen"}, 2, "needs --out"},
		{"auditd", []string{"completeness"}, 2, "needs --tenant"},
		{"auditd", []string{"grant", "create"}, 2, "needs --tenant, --grantee and --ttl"},
		{"auditd", []string{"grant", "create", "--tenant", "nobody", "--grantee", "x", "--ttl", "1h"}, 1, "not found"},
		{"auditd", []string{"grant", "list"}, 2, "needs --tenant"},
		{"auditd", []string{"grant", "revoke"}, 2, "needs --id"},
		{"auditd", []string{"grant", "revoke", "--id", "nope"}, 1, "not found"},
		{"auditd", []string{"rebuild"}, 2, "needs --tenant"},
		{"auditd", []string{"rebuild", "--tenant", "nobody"}, 1, "not found"},
		{"audit-verify", []string{"--export", "/no/such/file"}, 2, "no such file"},
		{"auditd", []string{"completeness", "--tenant", "nobody"}, 1, "not found"},
		{"auditd", []string{"findings"}, 2, "needs --tenant"},
		{"auditd", []string{"findings", "--tenant", "nobody"}, 1, "not found"},
		{"audit-sample", []string{"load", "--count", "0"}, 2, "at least 1"},
		{"audit-sample", []string{"load", "--withhold", "5-1"}, 2, "not a sequence range"},
		{"audit-sample", []string{"load", "--refuse", "1-2"}, 2, "needs TRUSTGRAPH_ENDPOINT and TRUSTGRAPH_TOKEN"},
		{"audit-sample", []string{"account"}, 2, "needs --ledger"},
		{"audit-sample", []string{"agent", "--tools", "0"}, 2, "at least 1"},
		{"audit-sample", []string{"agent"}, 2, "Tenant must be the tenant id"},
		{"audit-sample", []string{"account", "--ledger", "/no/such/ledger"}, 2, "no such file"},
		{"audit-sample", []string{"send", "--direct"}, 2, "--token and --tenant are required"},
		{"audit-sample", []string{"send", "--direct", "--token", "t", "--tenant", "x", "--count", "0"}, 2, "at least 1"},
		{"audit-sample", []string{"send", "--direct", "--token", "t", "--tenant", "x", "--endpoint", "http://127.0.0.1:1"}, 1, "ingest is not reachable"},
	}
	for _, c := range cases {
		code, out, errOut := l.run(c.name, c.args...)
		if code != c.code || !strings.Contains(out+errOut, c.want) {
			t.Errorf("%s %v: exit %d, want %d with %q\n%s%s", c.name, c.args, code, c.code, c.want, out, errOut)
		}
		if strings.Contains(out+errOut, "secretpw") {
			t.Errorf("%s %v leaks a password", c.name, c.args)
		}
	}
	for _, name := range []string{"auditd", "audit-verify"} {
		if code, _, _ := l.run(name, "-h"); code != 0 {
			t.Errorf("%s -h exited %d", name, code)
		}
	}
	// The control commands work and say what they did.
	l.seed()
	contains(t, l.ok("auditd", "tenant", "list"), l.vars["tenant_id"]+"\tacme")
	code, _, errOut := l.run("auditd", "tenant", "create", "--name", "acme")
	if code != 1 || !strings.Contains(errOut, "already exists") {
		t.Fatalf("duplicate tenant: %d %s", code, errOut)
	}
	contains(t, l.ok("auditd", "emitter", "revoke", "--id", l.vars["emitter_id"]), "revoked")
	// A grant must have a time limit, and staff access a reason.
	for _, bad := range [][]string{
		{"--tenant", "acme", "--grantee", "x", "--ttl", "2400h"},
		{"--tenant", "acme", "--grantee", "x", "--ttl", "1h", "--staff"},
		{"--tenant", "acme", "--grantee", "x", "--ttl", "1h", "--from", "yesterday"},
	} {
		if code, _, _ := l.run("auditd", append([]string{"grant", "create"}, bad...)...); code != 1 {
			t.Errorf("grant create %v: exit %d", bad, code)
		}
	}
	contains(t, l.ok("auditd", "rebuild", "--tenant", "acme"), "from 0 checkpoints")
	// Reports on a tenant with nothing yet are empty, not errors, in both forms.
	contains(t, l.ok("auditd", "completeness", "--tenant", "acme"), "0 emitters", "every sequence is complete")
	contains(t, l.ok("auditd", "findings", "--tenant", "acme"), "0 open findings")
	if out := strings.TrimSpace(l.ok("auditd", "findings", "--tenant", "acme", "--json")); out != "[]" {
		t.Fatalf("findings as JSON: %s", out)
	}
	if code, _, errOut := l.run("auditd", "emitter", "create", "--tenant", "acme", "--name", "y", "--public-key", "abcd"); code != 1 || !strings.Contains(errOut, "Ed25519 public key in hex") {
		t.Fatalf("a bad signing key was enrolled: %d %s", code, errOut)
	}
	// A signing key is written once, readable only by its owner, and never
	// over an existing file.
	keyFile := filepath.Join(l.dir, "signing.key")
	contains(t, l.ok("auditd", "keygen", "--out", keyFile), "public_key=", "key_id=ed25519:")
	if info, _ := os.Stat(keyFile); info.Mode().Perm() != 0o600 {
		t.Fatalf("key file mode %v", info.Mode())
	}
	if code, _, errOut := l.run("auditd", "keygen", "--out", keyFile); code != 1 || !strings.Contains(errOut, "must not exist yet") {
		t.Fatalf("keygen over an existing file: %d %s", code, errOut)
	}
	// A port already in use is reported, not ignored.
	ln, _ := net.Listen("tcp", l.address)
	defer ln.Close()
	code, _, errOut = l.run("auditd", "all")
	if code != 1 || !strings.Contains(errOut, "cannot listen") {
		t.Fatalf("port in use: %d %s", code, errOut)
	}
}

// Production shape: PostgreSQL, with ingest and the sealer as separate
// processes. Stopping the database does not stop ingest.
func TestPostgresAndDatabaseOutage(t *testing.T) {
	base := os.Getenv("TRUSTGRAPH_TEST_POSTGRES")
	if base == "" {
		t.Skip("set TRUSTGRAPH_TEST_POSTGRES to run against PostgreSQL")
	}
	admin, err := sql.Open("pgx", base)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	name := fmt.Sprintf("tg_e2e_%d", time.Now().UnixNano())
	if _, err := admin.Exec("create database " + name); err != nil {
		t.Fatal(err)
	}
	dropped := false
	drop := func() {
		if !dropped {
			admin.Exec("drop database if exists " + name + " with (force)")
			dropped = true
		}
	}
	defer drop()
	u, _ := url.Parse(base)
	u.Path = "/" + name

	l := newLab(t, "TRUSTGRAPH_DB="+u.String())
	l.seed()
	ingest := l.start("ingest")
	l.start("sealer")
	l.ok("audit-sample", "send", "--direct", "--count", "6")
	contains(t, l.waitSealed(), "events       6 sealed")
	if len(l.files("trustgraph.db")) != 0 {
		t.Fatal("a SQLite file was created although PostgreSQL is configured")
	}

	// The database goes away while ingest is running.
	drop()
	contains(t, l.ok("audit-sample", "send", "--direct", "--count", "4"), "accepted 4")

	// Ingest restarts with the database still gone.
	l.stop(ingest, syscall.SIGTERM)
	l.start("ingest")
	contains(t, l.logs["ingest"].String(), "ingest is running on saved emitter credentials")
	contains(t, l.ok("audit-sample", "send", "--direct", "--count", "2"), "accepted 2")

	// What was sealed still verifies; what arrived since is accepted and
	// waiting, and nothing is lost.
	out := l.ok("audit-verify")
	contains(t, out, "events       6 sealed", "verification passed", "not sealed   4 segments accepted but not yet in a checkpoint")
}

// Production storage: the evidence log and the anchor in S3-compatible
// buckets with object lock.
func TestS3Storage(t *testing.T) {
	endpoint := os.Getenv("TRUSTGRAPH_TEST_S3_ENDPOINT")
	if endpoint == "" {
		t.Skip("set TRUSTGRAPH_TEST_S3_ENDPOINT to run against an S3-compatible store")
	}
	client, err := minio.New(endpoint, &minio.Options{
		Creds: credentials.NewStaticV4(os.Getenv("AWS_ACCESS_KEY_ID"), os.Getenv("AWS_SECRET_ACCESS_KEY"), ""),
	})
	if err != nil {
		t.Fatal(err)
	}
	bucket := func(kind string, lock bool) string {
		name := fmt.Sprintf("tg-e2e-%s-%d", kind, time.Now().UnixNano())
		if err := client.MakeBucket(t.Context(), name, minio.MakeBucketOptions{ObjectLocking: lock}); err != nil {
			t.Fatal(err)
		}
		return fmt.Sprintf("s3://%s?endpoint=%s&insecure=1", name, endpoint)
	}
	evidence, anchor := bucket("evidence", true), bucket("anchor", true)

	l := newLab(t, "TRUSTGRAPH_EVIDENCE="+evidence, "TRUSTGRAPH_ANCHOR="+anchor)
	l.seed()
	l.start("all")
	contains(t, l.ok("audit-sample", "send", "--direct", "--count", "6"), "accepted 6")
	contains(t, l.waitSealed(), "events       6 sealed", "verification passed")
	if n := len(l.files("evidence")) + len(l.files("anchor")); n != 0 {
		t.Fatalf("%d files written locally although S3 is configured", n)
	}

	// A bucket without object lock is refused at start.
	unlocked := newLab(t, "TRUSTGRAPH_EVIDENCE="+bucket("unlocked", false), "TRUSTGRAPH_ANCHOR="+anchor)
	code, _, errOut := unlocked.run("auditd", "all")
	if code != 1 || !strings.Contains(errOut, "object lock is not enabled") {
		t.Fatalf("exit %d: %s", code, errOut)
	}
}
