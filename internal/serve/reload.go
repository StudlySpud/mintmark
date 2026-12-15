package serve

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"time"

	"github.com/StudlySpud/mintmark/internal/config"
	"github.com/StudlySpud/mintmark/internal/policy"
	"github.com/StudlySpud/mintmark/internal/sshsig"
	"github.com/StudlySpud/mintmark/internal/tlskey"
)

// reloadEvery is how often the minter checks its files for a change (F30, FR-012).
const reloadEvery = 30 * time.Second

// maxHashed bounds how much of one file a check reads. Every file the minter loads is smaller;
// a larger one still hashes differently from any it loaded, and its load then refuses it.
const maxHashed = 4 << 20

// reloadMemory is what the reload loop saw last (research R4). Startup fills it in before the
// loop starts, and only the loop touches it afterwards.
type reloadMemory struct {
	cfgSeen     string       // hash of mintmark.yaml as last read
	cfgTLSRetry bool         // that content was refused for its TLS files: try them each pass
	cfgTLSError string       // the TLS refusal of that content last logged, logged once
	trustSeen   []hashedFile // the trust inputs as last read
	trustLoaded bool         // those inputs loaded; false: the loop tries them again each pass
	trustFailed string       // the trust failure last logged (inputs and reasons), logged once
	inForce     keptTrust    // the trust in force, for policy_rejected; zero when none

	admin       adminSnapshot // the token store and operator keys as last seen (adminecho.go)
	auditLarge  int64         // audit.jsonl's size when past the warning size, else 0
	auditWarned time.Time     // when audit_file_large was last logged

	tlsFailed string    // the TLS files (paths and stamps) whose load was refused and logged
	tlsWarned time.Time // when tls_certificate_expiring was last logged
}

// keptTrust names the trust in force in a policy_rejected line (phase 3 review L2).
type keptTrust struct {
	serial                   uint64
	policySHA256, sopsSHA256 string
}

// hashedFile is one file's path and the hash of its content, or a marker when it is missing
// or cannot be read.
type hashedFile struct{ path, hash string }

// reloadLoop checks the files every 30 seconds and on SIGHUP until ctx ends (F30, FR-012).
func (s *Server) reloadLoop(ctx context.Context, hup <-chan os.Signal) {
	t := s.clock.NewTicker(reloadEvery)
	defer t.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-t.C():
		case <-hup:
		}
		s.reloadPass()
	}
}

// reloadPass is one check: the configuration, then the trust. Each applies all or nothing.
func (s *Server) reloadPass() {
	defer func() {
		// A bug in a pass must not end the minter, nor log a panic's value (N2, N17).
		if recover() != nil {
			s.log.Log(config.LevelError, "reload_failed", F("reason", "a check of the minter's files failed unexpectedly; the configuration and trust in force are kept"))
		}
	}()
	s.reloadConfig()
	s.reloadTLS()
	s.warnTLSExpiry(false)
	s.reloadTrust()
	s.checkVouched() // also when no file changed: a valid-before date can pass on its own
	s.echoAdmin()
	s.checkAuditSize()
}

// statFile returns the size of name in dir.
func statFile(dir, name string) (int64, error) {
	fi, err := os.Stat(filepath.Join(dir, name))
	if err != nil {
		return 0, err
	}
	return fi.Size(), nil
}

// checkVouched drops the trust in force when the operator keys no longer vouch for a key that
// signed it: removed, outside its dates or namespaces, or the key file missing, empty,
// unreadable or listing the minter's own key. The minter is then not ready, as a restart would
// leave it, until a set signed by a trusted key loads (FR-009, F41; phase 3 review H1).
func (s *Server) checkVouched() {
	held := s.acquireTrust()
	if held == nil {
		return
	}
	pol, sops := held.loaded.PolicyAt, held.loaded.SopsAt
	held.release()
	ops, why := trustedOperators(s.opts, s.key.Public)
	now := s.clock.Now()
	for _, c := range []struct {
		signed policy.Signed
		ns     string
	}{{pol, policy.NamespacePolicy}, {sops, policy.NamespaceSops}} {
		if !vouched(ops, c.signed.Fingerprint, c.ns, now) {
			why = append(why, fmt.Sprintf("the operator key %s (%s) that signed %s is no longer trusted: it is not in %s, or is outside its valid-after, valid-before or namespaces. Deploy a policy and .sops.yaml signed by a trusted key",
				c.signed.Fingerprint, c.signed.Signer, c.signed.Path, filepath.Join(s.opts.DataDir, operatorSignersFile)))
		}
	}
	if len(why) == 0 {
		return
	}
	s.notReady(why)
	s.rl.inForce, s.rl.trustLoaded, s.rl.trustFailed = keptTrust{}, false, ""
	s.log.Warn("not_ready", F("reasons", why), F("action", notReadyAction))
}

// vouched reports whether an operator key with fingerprint fp is trusted for namespace ns now.
func vouched(ops []sshsig.Signer, fp, ns string, now time.Time) bool {
	for _, op := range ops {
		if sshsig.Fingerprint(op.PublicKey) != fp || !op.ValidAt(now) {
			continue
		}
		if op.Namespaces == nil || slices.Contains(op.Namespaces, ns) {
			return true
		}
	}
	return false
}

// reloadConfig applies a changed mintmark.yaml: parsed as at startup, refused whole when
// invalid or when it changes a setting that needs a restart (FR-008, FR-010).
func (s *Server) reloadConfig() {
	path := s.opts.Config
	data, err := readConfigData(path)
	h := contentHash(data)
	if err != nil {
		h = "unreadable: " + err.Error()
	}
	if h == s.rl.cfgSeen && !s.rl.cfgTLSRetry {
		return // unchanged: nothing reloaded, nothing logged
	}
	if h != s.rl.cfgSeen {
		s.rl.cfgTLSError = ""
	}
	s.rl.cfgSeen, s.rl.cfgTLSRetry = h, false
	var cfg *config.Config
	if err == nil {
		cfg, err = parseConfig(path, data)
	}
	if err != nil {
		s.log.Audit(config.LevelWarn, "config_reload", F("outcome", "refused"), F("files", []string{path}), F("reason", err.Error()),
			F("action", "the configuration in force is kept; fix the file and the next check applies it"))
		return
	}
	if fixed := s.config().FixedFieldsDiffer(cfg); len(fixed) > 0 {
		s.log.Audit(config.LevelWarn, "config_reload", F("outcome", "needs_restart"), F("files", []string{path}), F("fields", fixed),
			F("reason", "these settings change only when the minter restarts; the configuration in force is kept whole until then"))
		return
	}
	// New TLS file paths: the pair they name is part of the configuration, so it is loaded
	// first and a pair that fails refuses the whole configuration (final review M1). The files
	// can be fixed without the configuration changing, so a refused pair is tried each pass.
	var pair *tlskey.Pair
	if cur := s.pair.Load(); cur != nil && cfg.TLS != nil && (cfg.TLS.CertFile != cur.CertFile || cfg.TLS.KeyFile != cur.KeyFile) {
		p, err := tlskey.Load(cfg.TLS.CertFile, cfg.TLS.KeyFile, s.clock.Now())
		if err != nil {
			s.rl.cfgTLSRetry = true
			if errors.Is(err, tlskey.ErrChanged) || err.Error() == s.rl.cfgTLSError {
				return // a renewal landing, or a refusal already logged
			}
			s.rl.cfgTLSError = err.Error()
			s.log.Audit(config.LevelWarn, "config_reload", F("outcome", "refused"), F("files", []string{path}),
				F("reason", "tls: "+err.Error()), F("serving_sha256", cur.Summary.SHA256),
				F("action", "the configuration and the certificate in force are kept; fix the TLS files and the next check applies it"))
			return
		}
		pair = p
	}
	s.rl.cfgTLSError = ""
	s.log.Audit(config.LevelInfo, "config_reload", F("outcome", "applied"), F("files", []string{path}))
	s.cfg.Store(cfg)
	s.log.SetLevel(cfg.LogLevel)
	if pair != nil {
		s.pair.Store(pair)
		s.rl.tlsFailed = ""
		s.log.Audit(config.LevelInfo, "tls_reloaded", tlsFields(pair)...)
		s.warnTLSExpiry(true)
	}
}

// reloadTrust loads changed trust files through startup's own load (FR-009). Success puts the
// new trust in force; failure keeps the trust in force, if any, and is logged once per distinct
// failure. While the files as last read did not load, every pass tries them again, so a
// failure that was not in the files (the serial record, say) clears without a change.
func (s *Server) reloadTrust() {
	in := s.trustInputs()
	changed := changedFiles(s.rl.trustSeen, in)
	if len(changed) == 0 && s.rl.trustLoaded {
		return
	}
	s.rl.trustSeen = in
	// Not loaded until the swap below is done: a pass interrupted part-way is retried by the
	// next (phase 3 review L1).
	s.rl.trustLoaded = false
	wasReady := s.ready()
	loaded, reasons := s.tryLoadTrust()
	if len(reasons) > 0 {
		if wasReady {
			// A failure kept the trust in force only while its signers are still trusted.
			s.checkVouched()
			wasReady = s.ready()
		}
		if !wasReady {
			s.notReady(reasons)
		}
		key := failureKey(in, reasons)
		if key == s.rl.trustFailed {
			return
		}
		s.rl.trustFailed = key
		fields := []Field{F("reasons", reasons), F("files", nonNil(changed)),
			F("policy_sha256", in[0].hash), F("sops_config_sha256", in[2].hash)}
		if wasReady {
			k := s.rl.inForce
			fields = append(fields, F("kept", "the policy and .sops.yaml in force"), F("kept_serial", k.serial),
				F("kept_policy_sha256", k.policySHA256), F("kept_sops_config_sha256", k.sopsSHA256))
		} else {
			fields = append(fields, F("kept", "none: the minter stays not ready"))
		}
		s.log.Audit(config.LevelWarn, "policy_rejected", fields...)
		return
	}
	s.rl.trustFailed = ""
	s.log.Audit(config.LevelInfo, "config_reload", F("outcome", "applied"), F("files", nonNil(changed)),
		F("serial", loaded.Policy.Serial), F("policy_sha256", loaded.PolicyAt.SHA256), F("sops_config_sha256", loaded.SopsAt.SHA256),
		F("policy_signer", loaded.PolicyAt.Signer), F("sops_config_signer", loaded.SopsAt.Signer))
	// In force first, then logged: "ready" in the log is never ahead of readiness (phase 5 final
	// check F3).
	s.putInForce(loaded)
	if !wasReady {
		s.logReady(loaded)
	}
	s.rl.trustLoaded = true
}

// putInForce swaps loaded in as the trust and remembers what it is for later log lines.
func (s *Server) putInForce(loaded *policy.Loaded) {
	s.rl.inForce = keptTrust{loaded.Policy.Serial, loaded.PolicyAt.SHA256, loaded.SopsAt.SHA256}
	s.opKeysFailing.Store(false)
	s.swapTrust(newTrustRef(loaded))
}

// trustInputs hashes every file the trust load reads, in a fixed order: the policy and its
// signature, .sops.yaml and its signature, and the operator keys. .sops.yaml is --sops-config,
// or the policy's sops_config_file when the policy parses.
func (s *Server) trustInputs() []hashedFile {
	pol := s.opts.Policy
	sops := s.opts.SopsConfig
	polHash, polData := hashFile(pol)
	if sops == "" && polData != nil {
		if p, err := policy.Parse(polData); err == nil {
			sops = p.SopsConfigFile
		}
	}
	out := []hashedFile{{pol, polHash}, hashed(pol + ".sig")}
	if sops == "" {
		out = append(out, hashedFile{"(the policy's sops_config_file)", "unknown"}, hashedFile{"(its .sig)", "unknown"})
	} else {
		out = append(out, hashed(sops), hashed(sops+".sig"))
	}
	return append(out, hashed(filepath.Join(s.opts.DataDir, operatorSignersFile)))
}

func hashed(path string) hashedFile {
	h, _ := hashFile(path)
	return hashedFile{path, h}
}

// hashFile returns the hash of a file's content and the content, or a marker and nil.
func hashFile(path string) (string, []byte) {
	f, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return "missing", nil
	}
	if err != nil {
		return "unreadable: " + err.Error(), nil
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxHashed))
	if err != nil {
		return "unreadable: " + err.Error(), nil
	}
	return contentHash(data), data
}

// contentHash is the lowercase hex SHA-256 of data.
func contentHash(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// changedFiles names the files whose hash differs between two readings of the trust inputs.
func changedFiles(before, after []hashedFile) []string {
	var out []string
	for i, a := range after {
		if i >= len(before) || before[i] != a {
			out = append(out, a.path)
		}
	}
	return out
}

// failureKey identifies one failure: the inputs as read and the reasons given.
func failureKey(in []hashedFile, reasons []string) string {
	var b strings.Builder
	for _, f := range in {
		b.WriteString(f.path + "\x00" + f.hash + "\x00")
	}
	b.WriteString("\x01" + strings.Join(reasons, "\x00"))
	return b.String()
}
