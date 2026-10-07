package e2e

import (
	"database/sql"
	"fmt"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// The fault suite. Each test runs a steady load through the SDK and the
// collector, breaks one thing while it runs, puts it back, and then checks
// the accounting identity from two sides:
//
//   - the emitter's own ledger against the verified evidence log: every
//     fail-closed event issued is sealed, refused or reported dropped, and
//     nothing acknowledged is missing;
//   - the service's completeness report: no sequence number unaccounted for.

type faultLab struct {
	*collectorLab
	loadCmd *exec.Cmd
	loadOut *logBuffer
	ledger  string
}

func newFaultLab(t *testing.T, queueSize string) *faultLab {
	t.Helper()
	c := newCollectorLab(t, queueSize)
	c.env = append(c.env, "TRUSTGRAPH_GRACE=1s", "TRUSTGRAPH_SILENT_AFTER=2s")
	// The direct credential lets a run have chosen events refused at ingest.
	c.set(c.ok("auditd", "emitter", "create", "--tenant", "acme", "--name", "direct"), map[string]string{"token": "TRUSTGRAPH_TOKEN"})
	return &faultLab{collectorLab: c}
}

// startLoad begins a load in the background.
func (f *faultLab) startLoad(name string, count, rate int, extra ...string) {
	f.t.Helper()
	f.ledger = filepath.Join(f.dir, name+".ledger")
	args := append([]string{"load", "--count", strconv.Itoa(count), "--rate", strconv.Itoa(rate), "--heartbeat", "300ms",
		"--instance", name, "--ledger", f.ledger}, extra...)
	f.loadCmd = exec.Command(filepath.Join(bin, "audit-sample"), args...)
	f.loadCmd.Env = f.env
	f.loadOut = newLog()
	f.loadCmd.Stdout, f.loadCmd.Stderr = f.loadOut, f.loadOut
	if err := f.loadCmd.Start(); err != nil {
		f.t.Fatal(err)
	}
}

// finishLoad waits for the load to end by itself and returns what it printed.
func (f *faultLab) finishLoad() string {
	f.t.Helper()
	done := make(chan error, 1)
	go func() { done <- f.loadCmd.Wait() }()
	select {
	case <-done:
	case <-time.After(60 * time.Second):
		f.loadCmd.Process.Kill()
		f.t.Fatalf("the load did not finish:\n%s", f.loadOut.String())
	}
	return f.loadOut.String()
}

var accountRow = regexp.MustCompile(`(?m)^(sample\.\w+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)\s+(\d+)$`)

type accountClass struct{ issued, sealed, refused, dropped, unaccounted, broken int }

// account runs the accounting check and fails the test unless it holds.
func (f *faultLab) account() map[string]accountClass {
	f.t.Helper()
	code, out, errOut := f.run("audit-sample", "account", "--ledger", f.ledger, "--wait", "40s")
	if code != 0 || !strings.Contains(out, "the accounting identity holds") {
		f.t.Fatalf("the accounting identity does not hold (exit %d):\n%s%s\nload output:\n%s", code, out, errOut, f.loadOut.String())
	}
	rows := map[string]accountClass{}
	for _, m := range accountRow.FindAllStringSubmatch(out, -1) {
		n := make([]int, 6)
		for i := range n {
			n[i], _ = strconv.Atoi(m[i+2])
		}
		rows[m[1]] = accountClass{n[0], n[1], n[2], n[3], n[4], n[5]}
	}
	if len(rows) != 2 {
		f.t.Fatalf("could not read the accounting table:\n%s", out)
	}
	a := rows["sample.action"]
	if a.issued == 0 || a.broken != 0 || a.issued != a.sealed+a.refused+a.dropped+a.unaccounted {
		f.t.Fatalf("fail-closed accounting is wrong: %+v\n%s", a, out)
	}
	return rows
}

// completeness returns the service's own report for the load's emitter, once
// it shows nothing missing (or after a wait, as it stands).
func (f *faultLab) completeness(instance string, wantMissing int) string {
	f.t.Helper()
	var section string
	missing := regexp.MustCompile(`(?m)^\s+sample\.\w+\s+\d+\s+\d+\s+\d+\s+\d+\s+(\d+)\s+\d+$`)
	deadline := time.Now().Add(20 * time.Second)
	for {
		out := f.ok("auditd", "completeness", "--tenant", "acme")
		section = ""
		if i := strings.Index(out, "emitter "+instance+" "); i >= 0 {
			section = out[i:]
			if j := strings.Index(section[1:], "\nemitter "); j >= 0 {
				section = section[:j+1]
			}
		}
		total := 0
		for _, m := range missing.FindAllStringSubmatch(section, -1) {
			n, _ := strconv.Atoi(m[1])
			total += n
		}
		if section != "" && total == wantMissing {
			return section
		}
		if time.Now().After(deadline) {
			f.t.Fatalf("the completeness report shows %d missing for %s, want %d:\n%s", total, instance, wantMissing, out)
		}
		time.Sleep(300 * time.Millisecond)
	}
}

func (f *faultLab) openFindings() string { return f.ok("auditd", "findings", "--tenant", "acme") }

func (f *faultLab) role(name string) *exec.Cmd {
	for i := len(f.procs) - 1; i >= 0; i-- {
		if p := f.procs[i]; len(p.Args) > 1 && p.Args[1] == name && p.ProcessState == nil {
			return p
		}
	}
	f.t.Fatalf("no running %s process", name)
	return nil
}

func (f *faultLab) kill(cmd *exec.Cmd) {
	cmd.Process.Signal(syscall.SIGKILL)
	cmd.Wait()
}

// No fault: the baseline every other test is compared with.
func TestFaultNone(t *testing.T) {
	f := newFaultLab(t, "5000")
	f.start("all")
	f.startCollector()
	f.startLoad("steady", 400, 400)
	out := f.finishLoad()
	contains(t, out, "sample.action (fail-closed): issued 200, recorded 200, not recorded 0", "sample.view (fail-open): issued 200, handed off 200, dropped 0")
	rows := f.account()
	if rows["sample.action"] != (accountClass{200, 200, 0, 0, 0, 0}) || rows["sample.view"] != (accountClass{200, 200, 0, 0, 0, 0}) {
		t.Fatalf("%+v", rows)
	}
	report := f.completeness("steady", 0)
	contains(t, report, "state quiet")
	contains(t, f.openFindings(), "0 open findings")
}

// Deliberate loss and deliberate refusal: the service finds the first and
// accounts for the second.
func TestFaultLossIsFoundAndRefusalIsExplained(t *testing.T) {
	f := newFaultLab(t, "5000")
	f.start("all")
	f.startCollector()
	f.startLoad("faulty", 100, 400, "--withhold", "41-45", "--refuse", "21-25")
	contains(t, f.finishLoad(), "deliberately lost: sample.action 41-45")
	rows := f.account()
	if rows["sample.action"] != (accountClass{50, 45, 0, 0, 5, 0}) || rows["sample.view"] != (accountClass{50, 45, 5, 0, 0, 0}) {
		t.Fatalf("%+v", rows)
	}
	report := f.completeness("faulty", 5)
	contains(t, report, "sample.action 41-45 (5) MISSING", "sample.view 21 refused: invalid_extension", "sample.view 25 refused: invalid_extension")
	// After the grace period the hole is a finding that names the instance,
	// the class and the numbers.
	var findings string
	f.waitFor("a loss finding", func() bool {
		findings = f.openFindings()
		return strings.Contains(findings, "loss")
	})
	contains(t, findings, "5 events of sample.action from faulty, sequence 41 to 45", "1 open findings")
}

// kill -9 the collector under load.
func TestFaultKillCollector(t *testing.T) {
	f := newFaultLab(t, "5000")
	f.start("all")
	f.startCollector()
	f.startLoad("col-kill", 600, 400)
	time.Sleep(800 * time.Millisecond)
	f.killCollector()
	time.Sleep(700 * time.Millisecond)
	f.startCollector()
	f.finishLoad()
	rows := f.account()
	// While it was down, fail-closed emits failed and fail-open events were
	// shed. Both are reported by the emitter once it is back, so nothing is
	// left unexplained.
	if rows["sample.action"].dropped == 0 || rows["sample.view"].dropped == 0 {
		t.Fatalf("the outage should show as reported drops: %+v", rows)
	}
	if rows["sample.action"].unaccounted != 0 || rows["sample.view"].unaccounted != 0 {
		t.Fatalf("%+v", rows)
	}
	contains(t, f.completeness("col-kill", 0), "dropped: collector_unavailable")
	contains(t, f.openFindings(), "0 open findings")
}

// kill -9 ingest and the sealer under load. The collector spools.
func TestFaultKillIngest(t *testing.T) {
	f := newFaultLab(t, "5000")
	svc := f.start("all")
	f.startCollector()
	f.startLoad("ingest-kill", 600, 400)
	time.Sleep(800 * time.Millisecond)
	f.kill(svc)
	time.Sleep(time.Second)
	f.start("all")
	out := f.finishLoad()
	// The emitter never noticed: every event was taken by the collector.
	contains(t, out, "recorded 300, not recorded 0", "handed off 300, dropped 0")
	rows := f.account()
	if rows["sample.action"] != (accountClass{300, 300, 0, 0, 0, 0}) || rows["sample.view"] != (accountClass{300, 300, 0, 0, 0, 0}) {
		t.Fatalf("%+v", rows)
	}
	f.completeness("ingest-kill", 0)
	contains(t, f.waitSealed(), "verification passed")
}

// Ingest stops answering, as when the network between collector and ingest
// is cut, then comes back.
func TestFaultIngestUnreachable(t *testing.T) {
	f := newFaultLab(t, "5000")
	svc := f.start("all")
	f.startCollector()
	f.startLoad("net-cut", 600, 400)
	time.Sleep(800 * time.Millisecond)
	svc.Process.Signal(syscall.SIGSTOP)
	time.Sleep(1500 * time.Millisecond)
	svc.Process.Signal(syscall.SIGCONT)
	contains(t, f.finishLoad(), "recorded 300, not recorded 0")
	rows := f.account()
	if rows["sample.action"] != (accountClass{300, 300, 0, 0, 0, 0}) {
		t.Fatalf("%+v", rows)
	}
	f.completeness("net-cut", 0)
}

// kill -9 the sealer alone. Events are still accepted; they are sealed when
// it returns, and the lag is visible in between.
func TestFaultKillSealer(t *testing.T) {
	f := newFaultLab(t, "5000")
	f.start("ingest")
	sealer := f.start("sealer")
	f.startCollector()
	f.startLoad("sealer-kill", 800, 400)
	time.Sleep(600 * time.Millisecond)
	f.kill(sealer)
	contains(t, f.finishLoad(), "recorded 400, not recorded 0")
	time.Sleep(time.Second)
	// Accepted, not sealed, and the verifier says so.
	_, out, _ := f.run("audit-verify")
	if !strings.Contains(out, "not sealed") {
		t.Fatalf("with the sealer down the verifier should show the lag:\n%s", out)
	}
	f.start("sealer")
	rows := f.account()
	if rows["sample.action"] != (accountClass{400, 400, 0, 0, 0, 0}) {
		t.Fatalf("%+v", rows)
	}
	f.completeness("sealer-kill", 0)
}

// The collector's spool fills while ingest is down. Fail-closed emits are
// refused and fail-open events shed, and every one is reported.
func TestFaultSpoolFills(t *testing.T) {
	f := newFaultLab(t, "40")
	svc := f.start("all")
	f.startCollector()
	f.startLoad("spool-full", 800, 400)
	time.Sleep(500 * time.Millisecond)
	f.kill(svc)
	time.Sleep(1200 * time.Millisecond)
	f.start("all")
	out := f.finishLoad()
	rows := f.account()
	a := rows["sample.action"]
	if a.dropped == 0 || a.unaccounted != 0 || a.sealed+a.dropped != a.issued {
		t.Fatalf("with a full spool, some fail-closed emits are refused and reported: %+v\n%s", a, out)
	}
	contains(t, f.completeness("spool-full", 0), "dropped: spool_full")
	contains(t, f.openFindings(), "0 open findings")
}

// The evidence store refuses writes for a while. Ingest answers "not stored",
// the collector keeps the batches, and nothing is lost.
func TestFaultObjectStorageFails(t *testing.T) {
	f := newFaultLab(t, "5000")
	f.start("all")
	f.startCollector()
	evidence := filepath.Join(f.dir, "data", "evidence")
	setDirs := func(mode os.FileMode) {
		filepath.Walk(evidence, func(p string, info os.FileInfo, err error) error {
			if err == nil && info.IsDir() {
				os.Chmod(p, mode)
			}
			return nil
		})
	}
	f.startLoad("store-fail", 600, 400)
	time.Sleep(800 * time.Millisecond)
	setDirs(0o555)
	t.Cleanup(func() { setDirs(0o755) })
	time.Sleep(1200 * time.Millisecond)
	if !strings.Contains(f.logs["all"].String(), "batch not stored") {
		t.Fatal("ingest did not report a failed write while the store was read-only")
	}
	setDirs(0o755)
	contains(t, f.finishLoad(), "recorded 300, not recorded 0")
	rows := f.account()
	if rows["sample.action"] != (accountClass{300, 300, 0, 0, 0, 0}) || rows["sample.view"] != (accountClass{300, 300, 0, 0, 0, 0}) {
		t.Fatalf("%+v", rows)
	}
	f.completeness("store-fail", 0)
}

// kill -9 the emitting process. Everything it was told was recorded is
// sealed, and the service notices that it died.
func TestFaultKillEmitter(t *testing.T) {
	f := newFaultLab(t, "5000")
	f.start("all")
	f.startCollector()
	f.startLoad("sdk-kill", 100000, 400)
	time.Sleep(1200 * time.Millisecond)
	f.loadCmd.Process.Signal(syscall.SIGKILL)
	f.loadCmd.Wait()
	code, out, _ := f.run("audit-sample", "account", "--ledger", f.ledger, "--wait", "30s")
	if code != 0 {
		t.Fatalf("exit %d:\n%s", code, out)
	}
	contains(t, out, "the run did not end cleanly: it was killed", "the accounting identity holds")
	m := accountRow.FindStringSubmatch(out)
	if m == nil || m[2] == "0" || m[7] != "0" {
		t.Fatalf("acknowledged events must all be sealed:\n%s", out)
	}
	// No goodbye: after the silence window it is a finding.
	var findings string
	f.waitFor("a silence finding", func() bool {
		findings = f.openFindings()
		return strings.Contains(findings, "silent_emitter")
	})
	contains(t, findings, "sdk-kill stopped reporting with no final heartbeat")
	contains(t, f.completeness("sdk-kill", 0), "state silent")

	// A second emitter that stops cleanly is quiet, not silent.
	f.startLoad("clean-stop", 20, 400)
	f.finishLoad()
	f.account()
	contains(t, f.completeness("clean-stop", 0), "state quiet")
	if strings.Contains(f.openFindings(), "clean-stop") {
		t.Fatal("a cleanly stopped emitter has a finding")
	}
}

// The database goes away under load and comes back. Ingest never stops;
// sealing pauses and catches up. PostgreSQL only: SQLite lives in the
// service and cannot be taken away from it.
func TestFaultDatabaseOutage(t *testing.T) {
	base := os.Getenv("TRUSTGRAPH_TEST_POSTGRES")
	if base == "" {
		t.Skip("set TRUSTGRAPH_TEST_POSTGRES to run against PostgreSQL")
	}
	if _, err := os.Stat(collectorPath()); err != nil {
		t.Skip("the audit collector is not built; run: make collector")
	}
	admin, err := sql.Open("pgx", base)
	if err != nil {
		t.Fatal(err)
	}
	defer admin.Close()
	name := fmt.Sprintf("tg_fault_%d", time.Now().UnixNano())
	away := name + "_away"
	if _, err := admin.Exec("create database " + name); err != nil {
		t.Fatal(err)
	}
	defer func() {
		admin.Exec("drop database if exists " + name + " with (force)")
		admin.Exec("drop database if exists " + away + " with (force)")
	}()
	u, _ := url.Parse(base)
	u.Path = "/" + name
	t.Setenv("TRUSTGRAPH_DB", u.String())

	f := newFaultLab(t, "5000")
	f.start("ingest")
	f.start("sealer")
	f.startCollector()
	f.startLoad("db-outage", 600, 400)
	time.Sleep(800 * time.Millisecond)
	// Take the database away: end its sessions and move it out of reach.
	takeAway := func(from, to string) {
		for i := 0; i < 20; i++ {
			admin.Exec(`select pg_terminate_backend(pid) from pg_stat_activity where datname = $1 and pid <> pg_backend_pid()`, from)
			if _, err = admin.Exec("alter database " + from + " rename to " + to); err == nil {
				return
			}
			time.Sleep(50 * time.Millisecond)
		}
		t.Fatalf("could not move the database: %v", err)
	}
	takeAway(name, away)
	time.Sleep(1500 * time.Millisecond)
	contains(t, f.logs["sealer"].String(), "sealing is paused")
	takeAway(away, name)

	// The emitter never noticed.
	contains(t, f.finishLoad(), "recorded 300, not recorded 0", "handed off 300, dropped 0")
	rows := f.account()
	if rows["sample.action"] != (accountClass{300, 300, 0, 0, 0, 0}) || rows["sample.view"] != (accountClass{300, 300, 0, 0, 0, 0}) {
		t.Fatalf("%+v", rows)
	}
	f.completeness("db-outage", 0)
	contains(t, f.logs["sealer"].String(), "recovered: sealer cannot reach the database")
}

func collectorPath() string {
	if p := os.Getenv("TRUSTGRAPH_AUDITCOL"); p != "" {
		return p
	}
	p, _ := filepath.Abs("../../bin/auditcol")
	return p
}
