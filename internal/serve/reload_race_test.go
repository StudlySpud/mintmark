package serve

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/StudlySpud/mintmark/internal/audit"
	"github.com/StudlySpud/mintmark/internal/clock"
	"github.com/StudlySpud/mintmark/internal/sopsfile"
	"github.com/StudlySpud/mintmark/internal/testkit"
	"github.com/StudlySpud/mintmark/internal/tokens"
)

// inProcess is a minter built in the test's own process, ready, with a token: for tests that
// drive reload passes directly or need the race detector to see the server.
type inProcess struct {
	s        *Server
	logs     *syncBuffer
	tok      string
	sets     [][]string
	deploy   func(i int) // re-key app-host-01 to sets[i], stamp and sign
	writeCfg func(level string)
	signers  []byte // the operator_signers file it started with
}

func newInProcess(t *testing.T) *inProcess {
	testkit.UseHybridKeygen(t)
	repo, op := testkit.NewRepo(t), testkit.NewOperatorKey(t)
	_, host := testkit.NewAgeKey(t, true)
	_, opAge := testkit.NewAgeKey(t, true)
	_, extraA := testkit.NewAgeKey(t, true)
	_, extraB := testkit.NewAgeKey(t, true)
	sets := [][]string{{host, opAge}, {host, opAge, extraA}, {host, opAge, extraB}}
	deploy := func(i int) {
		repo.WriteSopsYAML(testkit.Rule{PathRegex: `^hosts/app-host-01/`, Age: sets[i]})
		repo.StampPolicy()
		testkit.SignFile(t, repo, ".mintmark/policy.yaml", op.Signer(), testkit.NSPolicy)
		testkit.SignFile(t, repo, ".sops.yaml", op.Signer(), testkit.NSSops)
	}
	repo.WriteSopsYAML(testkit.Rule{PathRegex: `^hosts/app-host-01/`, Age: sets[0]})
	repo.WritePolicy("output:\n  path_template: \"hosts/{host}/secrets/{service}/{name}.env.sops\"\nsops_config_file: /repo/.sops.yaml\n" +
		"operator_recipients:\n  - " + opAge + "\nhosts:\n  app-host-01:\n    recipients: sops_config\n")
	testkit.SignFile(t, repo, ".mintmark/policy.yaml", op.Signer(), testkit.NSPolicy)
	testkit.SignFile(t, repo, ".sops.yaml", op.Signer(), testkit.NSSops)

	data := t.TempDir()
	signers := []byte(testkit.OperatorSigner(op.PublicKey) + "\n")
	if err := os.WriteFile(filepath.Join(data, operatorSignersFile), signers, 0o600); err != nil {
		t.Fatal(err)
	}
	// Limits far above what any test sends, so only a test that sets its own meets one (F2).
	cfgText := "name: mint-01\nrepository: " + testkit.TestRepository + "\nlisten: \"127.0.0.1:1\"\n" +
		"limits:\n  per_token_per_minute: 100000\n  global_per_minute: 100000\n  auth_failures_per_ip_per_minute: 100000\n"
	cfgPath := filepath.Join(t.TempDir(), "mintmark.yaml")
	writeCfg := func(level string) {
		if err := os.WriteFile(cfgPath+".new", []byte(cfgText+"log:\n  level: "+level+"\n"), 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Rename(cfgPath+".new", cfgPath); err != nil {
			t.Fatal(err)
		}
	}
	writeCfg("info")
	o := Options{Config: cfgPath, Policy: repo.Path(".mintmark/policy.yaml"), SopsConfig: repo.Path(".sops.yaml"), DataDir: data}
	cfg, err := readConfig(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	logs := &syncBuffer{}
	log := NewLogger(logs, cfg.LogLevel)
	key, err := loadSigningKey(context.Background(), cfg, data, log)
	if err != nil {
		t.Fatal(err)
	}
	s := newServer(log)
	s.key, s.opts, s.tokens, s.usage = key, o, tokens.NewCache(data), newUsageRecorder(data, log)
	s.cfg.Store(cfg)
	s.rl.cfgSeen = contentHash(mustReadFile(t, cfgPath))
	s.loadTrust()
	if !s.ready() {
		t.Fatalf("not ready:\n%s", logs.String())
	}

	id, tok, hash, err := tokens.New()
	if err != nil {
		t.Fatal(err)
	}
	testkit.RegisterValue(t, tok)
	if err := tokens.Update(data, func(st *tokens.Store) error {
		st.Tokens = append(st.Tokens, tokens.Token{ID: id, Name: "agent", SHA256: hash, Hosts: []string{"app-host-01"},
			Created: tokens.Time(time.Now().Add(-time.Hour))})
		return nil
	}); err != nil {
		t.Fatal(err)
	}

	return &inProcess{s: s, logs: logs, tok: tok, sets: sets, deploy: deploy, writeCfg: writeCfg, signers: signers}
}

// TestReload_US3_AC6_NoMixedState: many mints run while reloads swap the trust and the
// configuration again and again. Every request succeeds, and every response's files were all
// minted under one trust: the same recipient set, which is one of the sets deployed. In process,
// so the race detector (CI runs go test -race) sees the swaps and the requests together.
func TestReload_US3_AC6_NoMixedState(t *testing.T) {
	ip := newInProcess(t)
	s, logs, tok, sets, deploy, writeCfg := ip.s, ip.logs, ip.tok, ip.sets, ip.deploy, ip.writeCfg
	const body = `{"host":"app-host-01","service":"myapp","secrets":[
 {"name":"MYAPP_A","type":"hex","bytes":16,"rotation":"allowed"},
 {"name":"MYAPP_B","type":"hex","bytes":16,"rotation":"allowed"}]}`
	var stop atomic.Bool
	var mints atomic.Int64
	seen := make([]atomic.Int64, len(sets))
	var wg sync.WaitGroup
	for w := 0; w < 4; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for !stop.Load() {
				req := httptest.NewRequest("POST", "/v1/mint", strings.NewReader(body))
				req.Header.Set("Authorization", "Bearer "+tok)
				req.Header.Set("Content-Type", "application/json")
				rec := httptest.NewRecorder()
				s.ServeHTTP(rec, req)
				if rec.Code != http.StatusCreated {
					t.Errorf("a mint during reloads failed: %d %s", rec.Code, rec.Body)
					return
				}
				var out struct {
					Files []struct{ Path, File string }
				}
				if err := json.Unmarshal(rec.Body.Bytes(), &out); err != nil || len(out.Files) != 2 {
					t.Errorf("201 body: %v %s", err, rec.Body)
					return
				}
				var got [][]string
				for _, fl := range out.Files {
					p, err := sopsfile.Parse(fl.Path, []byte(fl.File))
					if err != nil {
						t.Errorf("minted file: %v", err)
						return
					}
					got = append(got, p.RecipientSet)
				}
				if !slices.Equal(got[0], got[1]) {
					t.Errorf("one mint mixed two trusts: %v and %v", got[0], got[1])
					return
				}
				match := -1
				for i, set := range sets {
					if slices.Equal(got[0], sorted(set)) {
						match = i
					}
				}
				if match < 0 {
					t.Errorf("recipients %v are no deployed set", got[0])
					return
				}
				seen[match].Add(1)
				mints.Add(1)
			}
		}()
	}
	levels := []string{"debug", "info"} // both show the info lines checked below
	for i := 0; i < 6 && !t.Failed(); i++ {
		deploy(1 + i%2)
		writeCfg(levels[i%2])
		before := mints.Load()
		s.reloadPass()
		if !strings.Contains(logs.String(), `"serial":`+jsonNum(i+2)) {
			t.Fatalf("reload %d did not apply:\n%s", i, logs.String())
		}
		for mints.Load() < before+2 && !t.Failed() {
			time.Sleep(5 * time.Millisecond)
		}
	}
	stop.Store(true)
	wg.Wait()
	if seen[1].Load() == 0 || seen[2].Load() == 0 {
		t.Errorf("mints under each reloaded trust: %d, %d; want some under both", seen[1].Load(), seen[2].Load())
	}
	if strings.Contains(logs.String(), "policy_rejected") || strings.Contains(logs.String(), "reload_failed") {
		t.Errorf("unexpected log lines:\n%s", logs.String())
	}
	s.swapTrust(nil)
}

func sorted(s []string) []string {
	s = slices.Clone(s)
	slices.Sort(s)
	return s
}

func jsonNum(n int) string { b, _ := json.Marshal(n); return string(b) }

func mustReadFile(t *testing.T, p string) []byte {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// syncBuffer is a bytes.Buffer safe for the logger and the test to share.
type syncBuffer struct {
	mu sync.Mutex
	b  bytes.Buffer
}

func (s *syncBuffer) Write(p []byte) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.Write(p)
}

func (s *syncBuffer) String() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.b.String()
}

// panicOn panics when a log line holding marker is written, standing in for a bug part-way
// through a reload pass.
type panicOn struct {
	w      io.Writer
	marker string
	armed  atomic.Bool
}

func (p *panicOn) Write(b []byte) (int, error) {
	if p.armed.Load() && strings.Contains(string(b), p.marker) {
		panic("injected")
	}
	return p.w.Write(b)
}

// TestReload_L1_InterruptedPassRetried: phase 3 review L1. A pass that stops part-way after
// the serial record took the new policy, but before the swap, is retried by the next pass, so
// the new policy goes into force rather than staying stranded behind the old one.
func TestReload_L1_InterruptedPassRetried(t *testing.T) {
	ip := newInProcess(t)
	s := ip.s
	inj := &panicOn{w: ip.logs, marker: `"event":"config_reload"`}
	s.log.w = inj
	ip.deploy(1)
	inj.armed.Store(true)
	s.reloadPass() // checkSerial records serial 2, then the pass panics before the swap
	inj.armed.Store(false)
	if !strings.Contains(ip.logs.String(), "reload_failed") {
		t.Fatalf("the injected panic was not recovered and logged:\n%s", ip.logs.String())
	}
	s.reloadPass()
	held := s.acquireTrust()
	defer held.release()
	if held.loaded.Policy.Serial != 2 {
		t.Fatalf("serial in force after the retry: %d, want 2:\n%s", held.loaded.Policy.Serial, ip.logs.String())
	}
	s.swapTrust(nil)
}

// TestServe_SizeGuard_AuditFileLarge: past 100,000,000 bytes, audit.jsonl gets audit_file_large
// on stdout and in the file once a day while it stays that large, and nothing is deleted
// (approved 2026-12-14).
func TestServe_SizeGuard_AuditFileLarge(t *testing.T) {
	ip := newInProcess(t)
	s := ip.s
	dir := s.opts.DataDir
	s.log.SetRecordDir(dir)
	fake := clock.NewFake(time.Date(2026, 12, 14, 9, 0, 0, 0, time.UTC))
	s.clock = fake
	count := func() int { return strings.Count(ip.logs.String(), `"event":"audit_file_large"`) }
	s.reloadPass()
	if count() != 0 {
		t.Fatal("warned about a small file")
	}
	p := filepath.Join(dir, audit.AuditFile)
	if err := os.Truncate(p, auditLargeAt+1); err != nil { // sparse: no 100 MB written
		if err := os.WriteFile(p, nil, 0o600); err != nil {
			t.Fatal(err)
		}
		if err := os.Truncate(p, auditLargeAt+1); err != nil {
			t.Fatal(err)
		}
	}
	s.reloadPass()
	if count() != 1 || s.rl.auditLarge != auditLargeAt+1 {
		t.Fatalf("after the first large check: %d warnings, size %d", count(), s.rl.auditLarge)
	}
	fake.Advance(23 * time.Hour)
	s.reloadPass()
	if count() != 1 {
		t.Fatal("warned twice in a day")
	}
	fake.Advance(time.Hour)
	s.reloadPass()
	if count() != 2 {
		t.Fatalf("%d warnings a day later, want 2", count())
	}
	fi, err := os.Stat(p)
	if err != nil || fi.Size() <= auditLargeAt {
		t.Fatalf("the audit file was trimmed: %v %v", fi, err)
	}
	s.swapTrust(nil)
}
