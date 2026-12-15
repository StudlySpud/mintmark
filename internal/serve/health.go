package serve

import (
	"net/http"
	"sort"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/StudlySpud/mintmark/internal/policy"
)

// Warning codes of /readyz (contract health-and-status.md): fixed, sorted, never details.
const (
	warnAuditFileLarge   = "audit_file_large"
	warnAuditWriteFailed = "audit_write_failing"
)

// readiness is the /readyz body (contract health-and-status.md, data-model.md Readiness
// report). Everything in it is public: names, hashes, signers, a size and fixed codes.
type readiness struct {
	Ready          bool              `json:"ready"`
	Name           string            `json:"name"`
	Checks         map[string]string `json:"checks"`
	Policy         *policyStatus     `json:"policy"`
	SopsConfig     *sopsStatus       `json:"sops_config"`
	TLS            *tlsStatus        `json:"tls"`
	AuditFileBytes int64             `json:"audit_file_bytes"`
	Warnings       []string          `json:"warnings"`
}

type policyStatus struct {
	Path   string `json:"path"`
	Serial uint64 `json:"serial"`
	SHA256 string `json:"sha256"`
	Signer string `json:"signer"`
}

type sopsStatus struct {
	Path   string `json:"path"`
	SHA256 string `json:"sha256"`
	Signer string `json:"signer"`
}

// tlsStatus is the serving certificate's public summary; null without native TLS.
type tlsStatus struct {
	Subject  string `json:"subject"`
	SHA256   string `json:"sha256"`
	NotAfter string `json:"not_after"`
}

const (
	checkOK      = "ok"
	checkFailing = "failing"
)

// The /readyz checks (contract health-and-status.md). checkNames lists them all, so the
// healthcheck command names only these (re-review R3).
const (
	checkConfig       = "config"
	checkSigningKey   = "signing_key"
	checkTokenStore   = "token_store"
	checkOperatorKeys = "operator_keys"
	checkPolicy       = "policy"
	checkRecipients   = "recipients"
)

var checkNames = []string{checkConfig, checkOperatorKeys, checkPolicy, checkRecipients, checkSigningKey, checkTokenStore}

func check(ok bool) string {
	if ok {
		return checkOK
	}
	return checkFailing
}

// healthz answers GET /healthz: 200 "ok" whenever the process serves, checking nothing else, so
// the platform never restarts the minter for a problem a restart cannot fix (N13).
func (s *Server) healthz(w http.ResponseWriter) {
	w.Header().Set("Content-Type", "text/plain; charset=utf-8")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write([]byte("ok\n"))
}

// readyz answers GET /readyz from in-memory state only, so a monitor can poll it as often as it
// likes (N14, N16): 200 when every check is ok, else 503, with the loaded policy's and
// .sops.yaml's hashes and signers (F82) and the warnings list. Why a check fails is in the log
// only. It takes no request slot and counts against no limit.
func (s *Server) readyz(w http.ResponseWriter) {
	cfg := s.config()
	st := s.storeStatus()
	body := readiness{Name: cfg.Name, Checks: map[string]string{
		// The configuration and signing key are fatal at startup, and a bad reload keeps the
		// last good configuration, so while the minter serves both are in place.
		checkConfig:     checkOK,
		checkSigningKey: checkOK,
		checkTokenStore: check(st),
	}, AuditFileBytes: s.auditBytes.Load(), Warnings: []string{}}
	if held := s.acquireTrust(); held != nil {
		t := held.loaded
		body.Policy = &policyStatus{Path: t.PolicyAt.Path, Serial: t.Policy.Serial, SHA256: t.PolicyAt.SHA256, Signer: t.PolicyAt.Signer}
		if usesSopsConfig(t.Policy.Hosts) {
			body.SopsConfig = &sopsStatus{Path: t.SopsAt.Path, SHA256: t.SopsAt.SHA256, Signer: t.SopsAt.Signer}
		}
		held.release()
		body.Checks[checkOperatorKeys], body.Checks[checkPolicy], body.Checks[checkRecipients] = checkOK, checkOK, checkOK
	} else {
		// Recipients are checked only as part of loading a valid policy, so with none in force
		// neither can be vouched for.
		body.Checks[checkOperatorKeys] = check(!s.opKeysFailing.Load())
		body.Checks[checkPolicy], body.Checks[checkRecipients] = checkFailing, checkFailing
	}
	body.Ready = true
	for _, v := range body.Checks {
		body.Ready = body.Ready && v == checkOK
	}
	if body.AuditFileBytes >= auditLargeAt {
		body.Warnings = append(body.Warnings, warnAuditFileLarge)
	}
	if s.log.AuditFailing() {
		body.Warnings = append(body.Warnings, warnAuditWriteFailed)
	}
	if p := s.pair.Load(); p != nil {
		body.TLS = &tlsStatus{Subject: p.Summary.Subject, SHA256: p.Summary.SHA256, NotAfter: p.Summary.NotAfter.Format(time.RFC3339)}
		if s.tlsExpiring(s.clock.Now()) {
			body.Warnings = append(body.Warnings, warnTLSExpiring)
		}
	}
	sort.Strings(body.Warnings)
	status := http.StatusOK
	if !body.Ready {
		status = http.StatusServiceUnavailable
	}
	writeJSON(w, status, body)
}

// usesSopsConfig reports whether any host takes its recipients from .sops.yaml.
func usesSopsConfig(hosts []policy.Host) bool {
	for _, h := range hosts {
		if h.SopsConfig {
			return true
		}
	}
	return false
}

// storeStatus reports whether the token store was readable when last read (by a request, or by
// the reload loop's pass at most 30 s ago).
func (s *Server) storeStatus() bool {
	s.storeMu.Lock()
	defer s.storeMu.Unlock()
	return s.storeErr == ""
}

// notReady records why no trust is in force, and whether the operator keys themselves are the
// trouble, for /readyz's operator_keys check.
func (s *Server) notReady(reasons []string) {
	var minter ssh.PublicKey
	if s.key != nil {
		minter = s.key.Public
	}
	ops, bad := trustedOperators(s.opts, minter)
	s.opKeysFailing.Store(len(bad) > 0 || len(ops) == 0)
	s.setNotReady(reasons)
}
