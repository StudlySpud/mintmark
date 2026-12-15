// Command fakeserve stands in for mintmark serve in the test kit's own tests, so StartServe's
// readiness wait, timeouts and Stop can be tested before and independently of the real server.
// It takes serve's flags, reads "listen:" from the config, and behaves as FAKESERVE_MODE says:
//
//	ok      log a ready event, serve /v1/signing-key
//	hang    log a ready event, accept connections and never answer
//	child   as ok, plus a child process that holds stdout open and ignores SIGTERM
//	orphan  as ok, plus a child process (pid logged as child_pid) that outlives a clean exit
//	silent  serve but never log a ready event
//	audit   as ok, plus a line in each of the data directory's audit.jsonl, attempts.jsonl.1
//	        and attempts.jsonl (FAKESERVE_AUDIT, when set, is written into audit.jsonl's line)
//
// In every mode that serves, a "cert_file:" and "key_file:" line in the config make it serve
// TLS with that pair, and SIGHUP logs a "hup" event.
package main

import (
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

func main() {
	if len(os.Args) < 2 || os.Args[1] != "serve" {
		os.Exit(2)
	}
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	cfg := fs.String("config", "", "")
	fs.String("policy", "", "")
	fs.String("sops-config", "", "")
	dataDir := fs.String("data-dir", "", "")
	_ = fs.Parse(os.Args[2:])
	b, err := os.ReadFile(*cfg)
	if err != nil {
		os.Exit(1)
	}
	var addr, certFile, keyFile string
	for _, l := range strings.Split(string(b), "\n") {
		l = strings.TrimSpace(l)
		if v, ok := strings.CutPrefix(l, "listen: "); ok {
			addr = strings.Trim(v, `"`)
		}
		if v, ok := strings.CutPrefix(l, "cert_file: "); ok {
			certFile = v
		}
		if v, ok := strings.CutPrefix(l, "key_file: "); ok {
			keyFile = v
		}
	}
	l, err := net.Listen("tcp", addr)
	if err != nil {
		fmt.Println(`{"event":"listen_failed"}`)
		os.Exit(1)
	}
	mode := os.Getenv("FAKESERVE_MODE")
	if mode == "child" {
		signal.Ignore(syscall.SIGTERM)
		c := exec.Command("sleep", "300")
		c.Stdout = os.Stdout
		_ = c.Start()
	}
	if mode == "orphan" {
		c := exec.Command("sleep", "300")
		if err := c.Start(); err == nil {
			fmt.Printf("{\"event\":\"child_started\",\"child_pid\":%d}\n", c.Process.Pid)
		}
	}
	if mode == "audit" && *dataDir != "" {
		write := func(name, line string) {
			_ = os.WriteFile(filepath.Join(*dataDir, name), []byte(line+"\n"), 0o600)
		}
		write("audit.jsonl", fmt.Sprintf(`{"event":"mint","note":%q}`, os.Getenv("FAKESERVE_AUDIT")))
		write("attempts.jsonl.1", `{"event":"attempt","n":1}`)
		write("attempts.jsonl", `{"event":"attempt","n":2}`)
	}
	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	go func() {
		for range hup {
			fmt.Println(`{"event":"hup"}`)
		}
	}()
	if mode != "silent" {
		fmt.Println(`{"event":"ready"}`)
	}
	if mode == "hang" {
		for {
			if _, err := l.Accept(); err != nil {
				return
			}
		}
	}
	h := http.NewServeMux()
	h.HandleFunc("/v1/signing-key", func(w http.ResponseWriter, _ *http.Request) {
		// Headers as the real minter sends them: Minter.Do checks every response (N9).
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("Content-Type", "application/json; charset=utf-8")
		fmt.Fprintln(w, `{"name":"fake"}`)
	})
	srv := &http.Server{Handler: h, ReadHeaderTimeout: time.Second}
	if certFile != "" {
		_ = srv.ServeTLS(l, certFile, keyFile)
		return
	}
	_ = srv.Serve(l)
}
