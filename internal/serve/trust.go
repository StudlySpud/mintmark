package serve

import (
	"bytes"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/StudlySpud/mintmark/internal/policy"
	"github.com/StudlySpud/mintmark/internal/sshsig"
)

// operatorSignersFile holds the operator keys the minter trusts, in the data directory (F40).
const operatorSignersFile = "operator_signers"

// loadTrust is startup step 7: the operator keys, the signed policy and .sops.yaml, and the
// serial record. On success the server is ready and logs it; otherwise it logs every reason
// and stays up, not ready (contract mintmark-config.md).
func (s *Server) loadTrust() {
	reasons := s.tryLoadTrust()
	if len(reasons) > 0 {
		s.notReady = reasons
		s.log.Warn("not_ready", F("reasons", reasons), F("action", "fix each reason, then restart the minter"))
		return
	}
	t := s.trust
	s.log.Info("ready", F("policy", t.PolicyAt.Path), F("serial", t.Policy.Serial), F("policy_sha256", t.PolicyAt.SHA256),
		F("sops_config", t.SopsAt.Path), F("sops_config_sha256", t.SopsAt.SHA256),
		F("policy_signer", t.PolicyAt.Signer), F("sops_config_signer", t.SopsAt.Signer), F("warnings", nonNil(t.Warnings)))
}

func (s *Server) tryLoadTrust() []string {
	var reasons []string
	ops, err := s.operatorSigners()
	if err != nil {
		reasons = append(reasons, err.Error())
	}
	// Invariant 7: the minter's key never stands in for an operator key.
	for _, op := range ops {
		if bytes.Equal(op.PublicKey.Marshal(), s.key.Public.Marshal()) {
			reasons = append(reasons, fmt.Sprintf("the minter's own signing key (%s) is listed in %s: an operator key must be the operator's, never the minter's (invariant 7); remove it with mintmark operator-key remove",
				s.key.Fingerprint(), filepath.Join(s.opts.DataDir, operatorSignersFile)))
			ops = nil
			break
		}
	}
	if len(reasons) > 0 {
		ops = nil
	}
	loaded, lr := policy.Load(s.opts.Policy, s.opts.SopsConfig, s.cfg.Repository, ops)
	reasons = append(reasons, lr...)
	if loaded == nil || len(reasons) > 0 {
		if loaded != nil {
			_ = loaded.Close()
		}
		return reasons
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
		return []string{reason}
	}
	s.trust = loaded
	return nil
}

// operatorSigners reads the data directory's operator keys. None is not an error here:
// policy.Load reports it as the reason to add one.
func (s *Server) operatorSigners() ([]sshsig.Signer, error) {
	path := filepath.Join(s.opts.DataDir, operatorSignersFile)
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
