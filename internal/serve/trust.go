package serve

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"golang.org/x/crypto/ssh"

	"github.com/StudlySpud/mintmark/internal/policy"
	"github.com/StudlySpud/mintmark/internal/sshsig"
)

// operatorSignersFile holds the operator keys the minter trusts, in the data directory (F40).
const operatorSignersFile = "operator_signers"

// notReadyAction is the not-ready log's advice (contract mintmark-config.md): since milestone 5
// the minter retries by itself.
const notReadyAction = "fix each reason; the minter checks its files again every 30 seconds, and at once on SIGHUP"

// loadTrust is startup step 7: the operator keys, the signed policy and .sops.yaml, and the
// serial record. On success the server is ready and logs it; otherwise it logs every reason
// and stays up, not ready, until the reload loop loads a valid set (contract mintmark-config.md).
func (s *Server) loadTrust() {
	s.rl.trustSeen = s.trustInputs() // before loading: a change during the load is seen next pass
	loaded, reasons := s.tryLoadTrust()
	if len(reasons) > 0 {
		s.rl.trustFailed = failureKey(s.rl.trustSeen, reasons)
		s.setNotReady(reasons)
		s.log.Warn("not_ready", F("reasons", reasons), F("action", notReadyAction))
		return
	}
	s.putInForce(loaded) // before the log line, so "ready" is never ahead of readiness (F3)
	s.logReady(loaded)
	s.rl.trustLoaded = true
}

// logReady logs the trust just loaded, from that trust itself, never from a second acquire
// (phase 2 review L1).
func (s *Server) logReady(t *policy.Loaded) {
	s.log.Info("ready", F("policy", t.PolicyAt.Path), F("serial", t.Policy.Serial), F("policy_sha256", t.PolicyAt.SHA256),
		F("sops_config", t.SopsAt.Path), F("sops_config_sha256", t.SopsAt.SHA256),
		F("policy_signer", t.PolicyAt.Signer), F("sops_config_signer", t.SopsAt.Signer), F("warnings", nonNil(t.Warnings)))
}

// tryLoadTrust loads the trust as startup does, with the serial record, and returns it without
// putting it in force, or every reason it cannot be loaded. The caller swaps it in.
func (s *Server) tryLoadTrust() (*policy.Loaded, []string) {
	loaded, reasons := loadTrustFiles(s.opts, s.config().Repository, s.key.Public)
	if loaded == nil {
		return nil, reasons
	}
	out, reason, err := checkSerial(s.opts.DataDir, loaded.Policy.Serial, loaded.PolicyAt.SHA256)
	switch {
	case err != nil:
		reason = err.Error()
	case out == serialFirst:
		s.log.Info("policy_serial_first", F("serial", loaded.Policy.Serial), F("policy_sha256", loaded.PolicyAt.SHA256),
			F("note", "no serial record: this policy is accepted as the first; check its serial and hash against the repository (F82, F86)"))
	}
	if reason != "" {
		_ = loaded.Close()
		return nil, []string{reason}
	}
	return loaded, nil
}

// loadTrustFiles loads the operator keys, then the signed policy and .sops.yaml, as every
// reader of the minter's trust does, without the serial record. minter is the minter's public
// key, or nil when there is none yet. It returns the loaded trust, or nil and every reason.
func loadTrustFiles(o Options, repository string, minter ssh.PublicKey) (*policy.Loaded, []string) {
	ops, reasons := trustedOperators(o, minter)
	loaded, lr := policy.Load(o.Policy, o.SopsConfig, repository, ops)
	reasons = append(reasons, lr...)
	if loaded == nil || len(reasons) > 0 {
		if loaded != nil {
			_ = loaded.Close()
		}
		return nil, reasons
	}
	return loaded, nil
}

// trustedOperators reads the data directory's operator keys as every load does: none when the
// file cannot be read or lists the minter's own key, with the reasons.
func trustedOperators(o Options, minter ssh.PublicKey) ([]sshsig.Signer, []string) {
	var reasons []string
	ops, err := operatorSigners(o.DataDir)
	if err != nil {
		reasons = append(reasons, err.Error())
	}
	// Invariant 7: the minter's key never stands in for an operator key.
	for _, op := range ops {
		if minter != nil && bytes.Equal(op.PublicKey.Marshal(), minter.Marshal()) {
			reasons = append(reasons, fmt.Sprintf("the minter's own signing key (%s) is listed in %s: an operator key must be the operator's, never the minter's (invariant 7); remove it with mintmark operator-key remove",
				sshsig.Fingerprint(minter), filepath.Join(o.DataDir, operatorSignersFile)))
			break
		}
	}
	if len(reasons) > 0 {
		ops = nil
	}
	return ops, reasons
}

// operatorSigners reads the data directory's operator keys. None is not an error here:
// policy.Load reports it as the reason to add one.
func operatorSigners(dataDir string) ([]sshsig.Signer, error) {
	path := filepath.Join(dataDir, operatorSignersFile)
	data, err := os.ReadFile(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("cannot read %s: %v", path, err)
	}
	ss, err := sshsig.ParseOperatorSigners(data)
	if err != nil {
		return nil, fmt.Errorf("%s: %v", path, err)
	}
	return ss, nil
}

func nonNil(s []string) []string {
	if s == nil {
		return []string{}
	}
	return s
}

// LoadForTokens loads the minter's trust as the minter would, for mintmark token create
// (research R11, F22, F86): the configuration's repository, the data directory's operator keys,
// the signed policy and .sops.yaml, and the serial record, read but never written. It returns
// the loaded trust, or nil and every reason it is not valid; err is a configuration that cannot
// be read. The caller closes the trust.
func LoadForTokens(o Options) (*policy.Loaded, []string, error) {
	cfg, err := readConfig(o.Config)
	if err != nil {
		return nil, nil, err
	}
	var minter ssh.PublicKey
	if _, k, err := ShowSigningKey(o.Config, o.DataDir); err == nil {
		minter = k.Public
	} else if !errors.Is(err, ErrNoSigningKey) {
		return nil, []string{err.Error()}, nil
	}
	loaded, reasons := loadTrustFiles(o, cfg.Repository, minter)
	if loaded == nil {
		return nil, reasons, nil
	}
	rec, err := readSerial(filepath.Join(o.DataDir, serialFile))
	if err != nil {
		_ = loaded.Close()
		return nil, []string{err.Error()}, nil
	}
	if out, reason := serialVerdict(rec, loaded.Policy.Serial, loaded.PolicyAt.SHA256); out == serialRefused {
		_ = loaded.Close()
		return nil, []string{reason}, nil
	}
	return loaded, nil, nil
}
