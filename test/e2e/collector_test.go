package e2e

import (
	"fmt"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/agentsurf/trustgraph/internal/contract"
	"github.com/agentsurf/trustgraph/internal/segment"
)

// collectorBinary finds the audit collector, which is built by the collector
// builder and not by "go build". Run "make collector" first.
func collectorBinary(t *testing.T) string {
	t.Helper()
	path := os.Getenv("TRUSTGRAPH_AUDITCOL")
	if path == "" {
		path, _ = filepath.Abs("../../bin/auditcol")
	}
	if _, err := os.Stat(path); err != nil {
		t.Skipf("the audit collector is not built (%s); run: make collector", path)
	}
	return path
}

// collectorLab is a lab with ingest on one port and a collector on another,
// and an emitter whose signing key is enrolled.
type collectorLab struct {
	*lab
	binary    string
	collector string // address SDKs send to
	colEnv    []string
	col       *exec.Cmd
	linesFile string
}

func newCollectorLab(t *testing.T, queueSize string) *collectorLab {
	t.Helper()
	c := &collectorLab{lab: newLab(t), binary: collectorBinary(t)}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	c.collector = ln.Addr().String()
	ln.Close()

	c.set(c.ok("auditd", "tenant", "create", "--name", "acme"), map[string]string{"tenant_id": "TRUSTGRAPH_TENANT"})
	keyFile := filepath.Join(c.dir, "collector.key")
	c.set(c.ok("auditd", "keygen", "--out", keyFile), nil)
	collectorKey := c.vars["public_key"]
	c.set(c.ok("auditd", "emitter", "create", "--tenant", "acme", "--name", "collector-1", "--public-key", collectorKey), nil)

	linesDir := filepath.Join(c.dir, "lines")
	os.MkdirAll(linesDir, 0o755)
	c.linesFile = filepath.Join(linesDir, "service.log")
	c.env = append(c.env, "TRUSTGRAPH_COLLECTOR=http://"+c.collector, "TRUSTGRAPH_CREDENTIAL_REFRESH=200ms")
	c.colEnv = append(os.Environ(),
		"AUDITCOL_LISTEN="+c.collector,
		"AUDITCOL_SPOOL_DIR="+filepath.Join(c.dir, "spool"),
		"AUDITCOL_QUEUE_SIZE="+queueSize,
		"AUDITCOL_INGEST=http://"+c.address,
		"AUDITCOL_TOKEN="+c.vars["token"],
		"AUDITCOL_SIGNING_KEY_FILE="+keyFile,
		"AUDITCOL_REIDENTIFY_PUBLIC_KEY="+c.vars["reidentify_public_key"],
		"AUDITCOL_LINES_GLOB="+filepath.Join(linesDir, "*.log"),
		"AUDITCOL_OUTBOX_DB=file:"+filepath.Join(c.dir, "demo.db")+"?mode=rw&_pragma=busy_timeout(5000)",
		"AUDITCOL_OUTBOX_INSTANCE=outbox/demo-ledger",
	)
	return c
}

func (c *collectorLab) startCollector() {
	c.t.Helper()
	config, _ := filepath.Abs("../../collector/config/node-agent.yaml")
	cmd := exec.Command(c.binary, "--config", config)
	cmd.Env = c.colEnv
	log := c.logs["collector"]
	if log == nil {
		log = newLog()
		c.logs["collector"] = log
	}
	cmd.Stdout, cmd.Stderr = log, log
	if err := cmd.Start(); err != nil {
		c.t.Fatal(err)
	}
	c.procs = append(c.procs, cmd)
	c.col = cmd
	c.waitFor("the collector to listen", func() bool {
		conn, err := net.DialTimeout("tcp", c.collector, 200*time.Millisecond)
		if err != nil {
			return false
		}
		conn.Close()
		return true
	})
}

func (c *collectorLab) killCollector() {
	c.t.Helper()
	c.col.Process.Signal(syscall.SIGKILL)
	c.col.Wait()
	c.waitFor("the collector's port to close", func() bool {
		conn, err := net.DialTimeout("tcp", c.collector, 100*time.Millisecond)
		if err != nil {
			return true
		}
		conn.Close()
		return false
	})
}

// stored returns every event in the tenant's evidence log.
func (c *collectorLab) stored() []map[string]any {
	c.t.Helper()
	var out []map[string]any
	for _, f := range c.files(filepath.Join("evidence", "t", c.vars["tenant_id"], "seg")) {
		// A file still being written has a temporary name and may be gone
		// by the time it is read.
		if strings.HasPrefix(filepath.Base(f), ".put-") {
			continue
		}
		data, err := os.ReadFile(f)
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			c.t.Fatal(err)
		}
		lines, err := segment.Decode(data)
		if err != nil {
			c.t.Fatal(err)
		}
		for _, line := range lines {
			v, err := contract.ParseJSON(line)
			if err != nil {
				c.t.Fatal(err)
			}
			out = append(out, v.(map[string]any))
		}
	}
	return out
}

// distinct counts stored events of a class, counting a resent event once.
func (c *collectorLab) distinct(class string, match func(ev map[string]any) bool) int {
	ids := map[string]bool{}
	for _, ev := range c.stored() {
		if ev[contract.FieldClass] == class && (match == nil || match(ev)) {
			ids[ev[contract.FieldID].(string)] = true
		}
	}
	return len(ids)
}

func (c *collectorLab) waitDistinct(class string, n int, match func(ev map[string]any) bool) {
	c.t.Helper()
	c.waitFor("events to reach the evidence log", func() bool { return c.distinct(class, match) >= n })
	time.Sleep(300 * time.Millisecond) // anything extra would arrive in this time
	if got := c.distinct(class, match); got != n {
		c.t.Fatalf("%d %s events in the evidence log, want %d", got, class, n)
	}
}

// The stage 2 "done when": a fail-closed emit returns only after the event
// survives kill -9 of the collector.
func TestFailClosedSurvivesKillingTheCollector(t *testing.T) {
	c := newCollectorLab(t, "1000")
	c.startCollector()

	// Ingest is down, so the only copy of each event is the collector's.
	out := c.ok("audit-sample", "emit", "--class", "sample.action", "--count", "5")
	contains(t, out, "recorded 5 of 5 fail-closed events; the business action ran 5 times")
	c.killCollector()
	if n := len(c.files(filepath.Join("evidence", "t", c.vars["tenant_id"]))); n != 0 {
		t.Fatalf("%d files in the evidence log although ingest never ran", n)
	}

	c.startCollector()
	c.start("all")
	c.waitDistinct("sample.action", 5, nil)
	// At-least-once delivery may send an event twice; sealing marks the
	// second copy, so each appears once.
	out = c.waitSealed()
	contains(t, out, "verification passed")

	// Killed again mid-stream: everything acknowledged still arrives.
	done := make(chan string, 1)
	go func() {
		code, stdout, _ := c.run("audit-sample", "emit", "--class", "sample.action", "--count", "400", "--instance", "mid-stream")
		_ = code
		done <- stdout
	}()
	time.Sleep(400 * time.Millisecond)
	c.killCollector()
	result := <-done
	m := regexp.MustCompile(`recorded (\d+) of 400`).FindStringSubmatch(result)
	if m == nil {
		t.Fatalf("unexpected output: %s", result)
	}
	contains(t, result, "the business action did NOT run")
	acknowledged := 0
	for _, ch := range m[1] {
		acknowledged = acknowledged*10 + int(ch-'0')
	}
	if acknowledged == 0 || acknowledged == 400 {
		t.Fatalf("the kill did not land mid-stream: %d of 400 acknowledged", acknowledged)
	}
	c.startCollector()
	isMid := func(ev map[string]any) bool { return ev[contract.FieldEmitterInstance] == "mid-stream" }
	c.waitFor("the acknowledged events", func() bool { return c.distinct("sample.action", isMid) >= acknowledged })
	// The event in flight when the collector died may or may not have been
	// stored; it was not acknowledged, so the action did not run either way.
	if got := c.distinct("sample.action", isMid); got < acknowledged || got > acknowledged+1 {
		t.Fatalf("%d acknowledged, %d in the evidence log", acknowledged, got)
	}
	contains(t, c.waitSealed(), "verification passed")
}

// A clean stop of the collector, as in a deployment or a reboot, must keep
// what it acknowledged just as a kill does.
func TestCollectorCleanStopKeepsTheSpool(t *testing.T) {
	c := newCollectorLab(t, "1000")
	c.startCollector()
	for round := 1; round <= 3; round++ {
		// Ingest is down, so the collector is mid-retry when it is stopped.
		contains(t, c.ok("audit-sample", "emit", "--class", "sample.action", "--count", "5", "--instance", fmt.Sprintf("round-%d", round)), "recorded 5 of 5")
		time.Sleep(300 * time.Millisecond)
		c.col.Process.Signal(syscall.SIGTERM)
		c.col.Wait()
		c.startCollector()
	}
	c.start("all")
	// Five events and a final heartbeat from each of three runs.
	c.waitDistinct("sample.action", 15, nil)
	c.waitDistinct("emitter.heartbeat", 3, nil)
	contains(t, c.waitSealed(), "verification passed")
}

// With the collector stopped: a fail-closed emit fails and the business
// action does not run; a fail-open emit carries on and counts the drop.
func TestCollectorDown(t *testing.T) {
	c := newCollectorLab(t, "1000")
	code, out, errOut := c.run("audit-sample", "emit", "--class", "sample.action", "--count", "3")
	if code != 1 {
		t.Fatalf("exit %d", code)
	}
	contains(t, out, "the business action did NOT run", "recorded 0 of 3 fail-closed events; the business action ran 0 times")
	contains(t, errOut, "audit event was not recorded", "not reachable")

	contains(t, c.ok("audit-sample", "emit", "--class", "sample.view", "--count", "4"), "handed off 0 fail-open events, dropped 4")
}

// A full spool refuses fail-closed emits and sheds fail-open ones.
func TestSpoolFull(t *testing.T) {
	c := newCollectorLab(t, "3")
	c.startCollector() // ingest is down, so the queue only fills

	code, out, errOut := c.run("audit-sample", "emit", "--class", "sample.action", "--count", "10")
	if code != 1 {
		t.Fatalf("exit %d: %s", code, out)
	}
	m := regexp.MustCompile(`recorded (\d+) of 10`).FindStringSubmatch(out)
	if m == nil || m[1] == "0" || m[1] == "10" {
		t.Fatalf("with a queue of 3, some but not all of 10 should be recorded: %s", out)
	}
	contains(t, out, "the business action did NOT run")
	contains(t, errOut, "sending queue is full")
	contains(t, c.ok("audit-sample", "emit", "--class", "sample.view", "--count", "5"), "dropped")

	// Once ingest is back the spool drains and emits succeed again.
	c.start("all")
	c.waitFor("the spool to drain", func() bool {
		code, _, _ := c.run("audit-sample", "emit", "--class", "sample.action", "--count", "1")
		return code == 0
	})
	contains(t, c.waitSealed(), "verification passed")
}

// A sensitive value is encrypted at the collector and never reaches the
// evidence log readable. Every event is signed by the enrolled key.
func TestRedactionAndSigning(t *testing.T) {
	c := newCollectorLab(t, "1000")
	c.start("all")
	c.startCollector()
	c.ok("audit-sample", "emit", "--class", "sample.action", "--count", "2", "--note", "the launch codes")
	c.waitDistinct("sample.action", 2, nil)

	for _, f := range c.files("evidence") {
		data, _ := os.ReadFile(f)
		if lines, err := segment.Decode(data); err == nil {
			for _, l := range lines {
				if strings.Contains(string(l), "the launch codes") {
					t.Fatalf("the sensitive value is readable in %s", f)
				}
			}
		}
	}
	for _, f := range c.files("spool") {
		data, _ := os.ReadFile(f)
		if strings.Contains(string(data), "the launch codes") {
			t.Fatalf("the sensitive value is readable in the collector's spool file %s", f)
		}
	}
	for _, ev := range c.stored() {
		if ev[contract.FieldSourceClass] != "observed" {
			t.Fatalf("source class %v", ev[contract.FieldSourceClass])
		}
		if ev[contract.FieldClass] != "sample.action" {
			continue
		}
		note := ev[contract.FieldExtension].(map[string]any)["note"]
		if !contract.IsEnvelope(note) {
			t.Fatalf("note is not an envelope: %v", note)
		}
		sig, _ := ev[contract.FieldEmitterSignature].(map[string]any)
		if sig[contract.SigKeyID] != c.vars["key_id"] {
			t.Fatalf("signed by %v, enrolled key is %s", sig[contract.SigKeyID], c.vars["key_id"])
		}
		if ev[contract.FieldCorrelation] == nil {
			t.Fatal("the event lost its correlation on the way")
		}
	}
}

// A collector whose key is not the enrolled one cannot get events in. It
// keeps them, and delivers once its key is put right.
func TestUnenrolledKeyIsRefusedAndSpooled(t *testing.T) {
	c := newCollectorLab(t, "1000")
	c.start("all")
	goodKey := ""
	for i, kv := range c.colEnv {
		if strings.HasPrefix(kv, "AUDITCOL_SIGNING_KEY_FILE=") {
			goodKey = kv
			other := filepath.Join(c.dir, "other.key")
			c.ok("auditd", "keygen", "--out", other)
			c.colEnv[i] = "AUDITCOL_SIGNING_KEY_FILE=" + other
		}
	}
	c.startCollector()
	// The collector takes the events: they are valid and safely on its disk.
	contains(t, c.ok("audit-sample", "emit", "--class", "sample.action", "--count", "3"), "recorded 3 of 3")
	c.waitFor("ingest to refuse the batch", func() bool { return strings.Contains(c.logs["all"].String(), "batch refused") })
	contains(t, c.logs["all"].String(), "not signed with the emitter's enrolled key")
	time.Sleep(500 * time.Millisecond)
	if n := c.distinct("sample.action", nil); n != 0 {
		t.Fatalf("%d events from an unenrolled key reached the evidence log", n)
	}
	for _, ev := range c.stored() {
		if ev[contract.FieldClass] == "audit.refusal" {
			t.Fatalf("the events were recorded as refused; they should stay with the collector: %v", ev[contract.FieldExtension])
		}
	}

	// Put the right key back: the spooled events are delivered.
	c.killCollector()
	for i, kv := range c.colEnv {
		if strings.HasPrefix(kv, "AUDITCOL_SIGNING_KEY_FILE=") {
			c.colEnv[i] = goodKey
		}
	}
	c.startCollector()
	c.waitDistinct("sample.action", 3, nil)
	contains(t, c.waitSealed(), "verification passed")
}

// A service that writes its audit events as lines of JSON to a file is
// covered without an SDK.
func TestStructuredLines(t *testing.T) {
	c := newCollectorLab(t, "1000")
	c.start("all")
	c.startCollector()
	lines := c.ok("audit-sample", "lines", "--count", "4")
	junk := "this line is not an event\n" + `{"class":"made.up.thing"}` + "\n"
	if err := os.WriteFile(c.linesFile, []byte(lines+junk), 0o644); err != nil {
		t.Fatal(err)
	}
	fromLines := func(ev map[string]any) bool { return ev[contract.FieldSourceID] == "audit-sample-lines" }
	c.waitFor("the lines to arrive", func() bool {
		return c.distinct("sample.action", fromLines)+c.distinct("sample.view", fromLines) >= 4
	})
	for _, ev := range c.stored() {
		if fromLines(ev) && (ev[contract.FieldSourceClass] != "observed" || ev[contract.FieldEmitterSignature] == nil) {
			t.Fatalf("a line arrived unsigned or with the wrong source class: %v", ev)
		}
	}
	// The collector remembers how far it read: a restart does not send the
	// file again, and new lines still arrive.
	c.killCollector()
	c.startCollector()
	more := c.ok("audit-sample", "lines", "--count", "2")
	f, _ := os.OpenFile(c.linesFile, os.O_APPEND|os.O_WRONLY, 0o644)
	f.WriteString(more)
	f.Close()
	c.waitFor("the new lines to arrive", func() bool {
		return c.distinct("sample.action", fromLines)+c.distinct("sample.view", fromLines) >= 6
	})
	contains(t, c.waitSealed(), "verification passed")
	contains(t, c.logs["collector"].String(), "event dropped, it does not fit the contract")
}

// The Python and TypeScript SDKs through the real collector.
func TestPythonAndTypeScriptSDKs(t *testing.T) {
	for _, bin := range []string{"python3", "node"} {
		if _, err := exec.LookPath(bin); err != nil {
			t.Skipf("%s not installed", bin)
		}
	}
	c := newCollectorLab(t, "1000")
	sdkPy, _ := filepath.Abs("../../sdk/python")
	sdkTS, _ := filepath.Abs("../../sdk/typescript/src/index.ts")
	scripts, _ := filepath.Abs("scripts")
	runScript := func(lang string, closed, opened string) string {
		var cmd *exec.Cmd
		if lang == "python" {
			cmd = exec.Command("python3", filepath.Join(scripts, "emit.py"), closed, opened)
			cmd.Env = append(c.env, "PYTHONPATH="+sdkPy)
		} else {
			cmd = exec.Command("node", filepath.Join(scripts, "emit.ts"), closed, opened)
			cmd.Env = append(c.env, "TRUSTGRAPH_SDK="+sdkTS)
		}
		out, err := cmd.CombinedOutput()
		if err != nil {
			t.Fatalf("%s script: %v\n%s", lang, err, out)
		}
		return string(out)
	}

	// Collector down: the fail-closed emit fails in both languages.
	for _, lang := range []string{"python", "typescript"} {
		out := runScript(lang, "2", "3")
		contains(t, out, "NOT RECORDED", "not reachable", "recorded 0 dropped 3")
	}

	c.start("all")
	c.startCollector()
	for _, lang := range []string{"python", "typescript"} {
		out := runScript(lang, "3", "4")
		contains(t, out, "recorded 3 dropped 0")
		source := lang + "-sample"
		from := func(ev map[string]any) bool { return ev[contract.FieldSourceID] == source }
		c.waitDistinct("sample.action", 3, from)
		c.waitDistinct("sample.view", 4, from)
		c.waitDistinct("emitter.heartbeat", 1, from)
		seqs := map[float64]bool{}
		for _, ev := range c.stored() {
			if !from(ev) {
				continue
			}
			raw, _ := contract.Canonicalize(ev)
			if strings.Contains(string(raw), lang+" secret") {
				t.Fatalf("the %s SDK's sensitive value reached the evidence log", lang)
			}
			switch ev[contract.FieldClass] {
			case "sample.action":
				seqs[ev[contract.FieldEmitterSeq].(float64)] = true
				corr, _ := ev[contract.FieldCorrelation].(map[string]any)
				if !contract.IsUUIDv7(corr[contract.CorrChainID].(string)) || len(corr[contract.CorrTraceID].(string)) != 32 {
					t.Fatalf("%s correlation %v", lang, corr)
				}
			case "emitter.heartbeat":
				ext := ev[contract.FieldExtension].(map[string]any)
				last := ext["last_seq"].(map[string]any)
				if ext["state"] != "final" || last["sample.action"] != float64(3) || last["sample.view"] != float64(4) {
					t.Fatalf("%s final heartbeat %v", lang, ext)
				}
			}
		}
		if len(seqs) != 3 || !seqs[1] || !seqs[2] || !seqs[3] {
			t.Fatalf("%s sequence numbers %v", lang, seqs)
		}
	}
	contains(t, c.waitSealed(), "verification passed")
}
