package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/agentsurf/trustgraph/internal/contract"
)

// The mock third parties. Each has an audit log, which here is a file of one
// JSON record per line that a tester can read and add to. The pull
// connectors read them over HTTP exactly as they would read a real one.
var mockFeeds = map[string]string{"idp": "/idp/audit", "registry": "/registry/audit", "vendor": "/vendor/audit"}

func feedFile(dir, feed string) string { return filepath.Join(dir, feed+".jsonl") }

func readFeed(dir, feed string) ([]json.RawMessage, error) {
	f, err := os.Open(feedFile(dir, feed))
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []json.RawMessage
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64<<10), 1<<20)
	for sc.Scan() {
		if line := strings.TrimSpace(sc.Text()); line != "" {
			out = append(out, json.RawMessage(line))
		}
	}
	return out, sc.Err()
}

// mock serves the audit logs of a mock identity provider and a mock agent
// registry.
func mock(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("audit-sample mock", flag.ContinueOnError)
	fs.SetOutput(stderr)
	listen := fs.String("listen", "127.0.0.1:4321", "address to serve the mock audit logs on")
	dir := fs.String("dir", "", "directory holding idp.jsonl and registry.jsonl")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if *dir == "" {
		fmt.Fprintln(stderr, "audit-sample: mock needs --dir")
		return 2
	}
	if err := os.MkdirAll(*dir, 0o755); err != nil {
		fmt.Fprintln(stderr, "audit-sample:", err)
		return 1
	}
	mux := http.NewServeMux()
	for feed, path := range mockFeeds {
		mux.HandleFunc("GET "+path, func(w http.ResponseWriter, r *http.Request) {
			records, err := readFeed(*dir, feed)
			if err != nil {
				http.Error(w, err.Error(), http.StatusInternalServerError)
				return
			}
			after, _ := strconv.Atoi(r.URL.Query().Get("after"))
			limit, err := strconv.Atoi(r.URL.Query().Get("limit"))
			if err != nil || limit < 1 {
				limit = 100
			}
			end := min(after+limit, len(records))
			after = min(max(after, 0), end)
			page := records[after:end]
			if page == nil {
				page = []json.RawMessage{}
			}
			w.Header().Set("Content-Type", "application/json")
			json.NewEncoder(w).Encode(map[string]any{"records": page, "next": strconv.Itoa(end)})
		})
	}
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) { fmt.Fprintln(w, "ok") })
	ln, err := net.Listen("tcp", *listen)
	if err != nil {
		fmt.Fprintf(stderr, "audit-sample: the mock cannot listen on %s: %v\n", *listen, err)
		return 1
	}
	fmt.Fprintf(stdout, "mock identity provider   http://%s%s\nmock agent registry      http://%s%s\nmock system of record    http://%s%s\nrecords                  %s\n",
		ln.Addr(), mockFeeds["idp"], ln.Addr(), mockFeeds["registry"], ln.Addr(), mockFeeds["vendor"], *dir)
	ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 5 * time.Second}
	go func() {
		<-ctx.Done()
		srv.Close()
	}()
	if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		fmt.Fprintln(stderr, "audit-sample:", err)
		return 1
	}
	return 0
}

// record appends one record to a mock audit log.
func record(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("audit-sample record", flag.ContinueOnError)
	fs.SetOutput(stderr)
	dir := fs.String("dir", "", "directory holding idp.jsonl and registry.jsonl")
	feed := fs.String("feed", "", "which audit log: idp, registry or vendor")
	kind := fs.String("type", "", "the record's type, such as grant, revoke, identifier.assigned, subject.deactivated, registered, rotated, retired")
	ago := fs.Duration("ago", 0, "date the record this long ago, such as 720h (default: now)")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		return 2
	}
	if _, ok := mockFeeds[*feed]; !ok || *dir == "" || *kind == "" {
		fmt.Fprintln(stderr, "audit-sample: record needs --dir, --feed idp|registry|vendor and --type, then fields as name=value")
		return 2
	}
	if *ago < 0 {
		fmt.Fprintln(stderr, "audit-sample: --ago cannot be negative; a record is not dated in the future")
		return 2
	}
	rec := map[string]any{"time": contract.FormatTime(time.Now().Add(-*ago)), "type": *kind}
	for _, pair := range fs.Args() {
		name, value, ok := strings.Cut(pair, "=")
		if !ok || name == "" || name == "id" || name == "time" || name == "type" {
			fmt.Fprintf(stderr, "audit-sample: %q is not a field written as name=value\n", pair)
			return 2
		}
		switch value {
		case "true":
			rec[name] = true
		case "false":
			rec[name] = false
		default:
			rec[name] = value
		}
	}
	line, err := appendFeed(*dir, *feed, rec)
	if err != nil {
		fmt.Fprintln(stderr, "audit-sample:", err)
		return 1
	}
	fmt.Fprintf(stdout, "%s\n", line)
	return 0
}

// appendFeed adds one record to a mock audit log, giving it the next id.
func appendFeed(dir, feed string, rec map[string]any) ([]byte, error) {
	existing, err := readFeed(dir, feed)
	if err != nil {
		return nil, err
	}
	rec["id"] = fmt.Sprintf("%s-%04d", feed, len(existing)+1)
	if rec["time"] == nil {
		rec["time"] = contract.FormatTime(time.Now())
	}
	line, err := json.Marshal(rec)
	if err != nil {
		return nil, err
	}
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return nil, err
	}
	f, err := os.OpenFile(feedFile(dir, feed), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return nil, err
	}
	_, err = f.Write(append(line, '\n'))
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	return line, err
}
