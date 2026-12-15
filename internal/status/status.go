// Package status compares what a minter reports it has loaded with the operator's local policy
// and .sops.yaml (F82), for mintmark minter-status and mintmark rekey --server. It holds no
// network code: internal/serve fetches the report (serve.FetchReadiness), since only that
// package may use net/http.
package status

import (
	"errors"
	"fmt"
	"io"
	"net/netip"
	"net/url"
	"strings"
)

// Readiness is the minter's /readyz body (contract health-and-status.md), every field required.
type Readiness struct {
	Ready          bool              `json:"ready"`
	Name           string            `json:"name"`
	Checks         map[string]string `json:"checks"`
	Policy         *Loaded           `json:"policy"`
	SopsConfig     *Loaded           `json:"sops_config"`
	TLS            *TLS              `json:"tls"`
	AuditFileBytes int64             `json:"audit_file_bytes"`
	Warnings       []string          `json:"warnings"`
}

// Loaded is a trust file the minter has loaded. Serial is the policy's only.
type Loaded struct {
	Path   string  `json:"path"`
	Serial *uint64 `json:"serial,omitempty"`
	SHA256 string  `json:"sha256"`
	Signer string  `json:"signer"`
}

// TLS is the serving certificate's public summary.
type TLS struct {
	Subject  string `json:"subject"`
	SHA256   string `json:"sha256"`
	NotAfter string `json:"not_after"`
}

// Local is the operator's copy of the two files.
type Local struct {
	PolicySHA256 string
	PolicySerial uint64 // 0 when the policy does not parse
	SopsSHA256   string
}

// Report is the comparison's outcome: one line per file and the minter, then what to do.
type Report struct {
	Lines      []string
	Verdict    []string
	UpToDate   bool // both files match what the minter has loaded
	Ready      bool
	SopsBehind bool // the minter has not loaded the local .sops.yaml
}

// OK is the exit-0 case: both files up to date and the minter ready.
func (r Report) OK() bool { return r.UpToDate && r.Ready }

// Write prints the report.
func (r Report) Write(w io.Writer) {
	for _, l := range append(append([]string{}, r.Lines...), r.Verdict...) {
		fmt.Fprintln(w, l)
	}
}

// Runbook is the operator guide section the verdict points to.
const Runbook = `See the operator guide, "Updating the minter after a re-key".`

// short is a hash's first 12 characters, enough to tell two apart at a glance.
func short(h string) string {
	if len(h) > 12 {
		return h[:12] + "…"
	}
	return h
}

// Compare compares the minter's report with the local files (F82).
func Compare(r *Readiness, l Local) Report {
	var rep Report
	rep.Ready = r.Ready
	policyOK, sopsOK := false, false
	switch p := r.Policy; {
	case p == nil:
		rep.Lines = append(rep.Lines, "policy:      the minter has none loaded")
	case p.SHA256 == l.PolicySHA256:
		policyOK = true
		rep.Lines = append(rep.Lines, fmt.Sprintf("policy:      up to date (serial %d, sha256 %s)", serial(p), short(p.SHA256)))
	default:
		rep.Lines = append(rep.Lines, fmt.Sprintf("policy:      OUT OF DATE: minter has serial %d, sha256 %s; local is serial %d, sha256 %s",
			serial(p), short(p.SHA256), l.PolicySerial, short(l.PolicySHA256)))
	}
	switch s := r.SopsConfig; {
	case s == nil && r.Policy != nil:
		sopsOK = true
		rep.Lines = append(rep.Lines, ".sops.yaml:  not used: no host in the minter's policy takes its recipients from it")
	case s == nil:
		rep.Lines = append(rep.Lines, ".sops.yaml:  the minter has none loaded")
	case s.SHA256 == l.SopsSHA256:
		sopsOK = true
		rep.Lines = append(rep.Lines, fmt.Sprintf(".sops.yaml:  up to date (sha256 %s)", short(s.SHA256)))
	default:
		rep.Lines = append(rep.Lines, fmt.Sprintf(".sops.yaml:  OUT OF DATE: minter has %s, local is %s", short(s.SHA256), short(l.SopsSHA256)))
	}
	rep.SopsBehind = r.SopsConfig != nil && !sopsOK
	rep.UpToDate = policyOK && sopsOK
	if !r.Ready {
		var failing []string
		for _, k := range sortedChecks(r.Checks) {
			if r.Checks[k] != "ok" {
				failing = append(failing, k)
			}
		}
		rep.Lines = append(rep.Lines, "minter:      NOT READY: failing "+strings.Join(failing, ", ")+"; its log says why")
	}
	switch {
	case rep.OK():
		rep.Verdict = []string{"The minter " + r.Name + " is ready and has loaded the local policy and .sops.yaml."}
	case rep.SopsBehind:
		rep.Verdict = []string{"The minter has not loaded the new .sops.yaml: it still encrypts to the old recipients.", Runbook}
	case !policyOK && r.Policy != nil:
		rep.Verdict = []string{"The minter has not loaded the new policy.", Runbook}
	case !r.Ready:
		rep.Verdict = []string{"The minter is not ready, so it mints nothing until the reason in its log is fixed."}
	}
	return rep
}

func serial(p *Loaded) uint64 {
	if p.Serial == nil {
		return 0
	}
	return *p.Serial
}

func sortedChecks(m map[string]string) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	for i := 1; i < len(out); i++ {
		for j := i; j > 0 && out[j] < out[j-1]; j-- {
			out[j], out[j-1] = out[j-1], out[j]
		}
	}
	return out
}

// CheckServerURL accepts an https URL, or an http one whose host is a loopback address or
// localhost, or any http one with allowHTTP (FR-024, N12). The URL has a host and no user
// information, query or fragment; a path (a proxy's prefix) is kept, without a trailing slash.
func CheckServerURL(raw string, allowHTTP bool) (*url.URL, error) {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" || u.Opaque != "" {
		return nil, errors.New("--server must be a URL such as https://mint.example.com")
	}
	if u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		return nil, errors.New("--server must have no user name, query or fragment")
	}
	switch u.Scheme {
	case "https":
	case "http":
		if !allowHTTP && !loopback(u.Hostname()) {
			return nil, errors.New("--server is plain http:// to a host that is not this machine: use https://, or --allow-http if you mean it")
		}
	default:
		return nil, errors.New("--server must start with https:// (or http:// with --allow-http)")
	}
	u.Path = strings.TrimSuffix(u.Path, "/")
	return u, nil
}

// HTTPWarning is the one line printed on every call that --allow-http lets go to another
// machine over plain http:// (as F63's client does), or "" when there is nothing to warn of.
func HTTPWarning(u *url.URL) string {
	if u.Scheme != "http" || loopback(u.Hostname()) {
		return ""
	}
	return "warning: --allow-http: checking " + u.Host + " over plain http://, so the answer is not authenticated and could be forged"
}

func loopback(host string) bool {
	if host == "localhost" {
		return true
	}
	a, err := netip.ParseAddr(host)
	return err == nil && a.IsLoopback()
}
