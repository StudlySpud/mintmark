package policy

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/StudlySpud/mintmark/internal/sopsrules"
)

// HostRecipients returns the sorted set of recipients the policy check approved for host: its
// inline list, or for a sops_config host the recipients .sops.yaml gives its sample path
// (research R5). A file for the host is encrypted to exactly these, whatever its service and
// name, so a request cannot steer its file to another rule's recipients by the path it chooses
// (phase 6 review H1).
func HostRecipients(p *Policy, rules *sopsrules.Rules, host string) ([]string, error) {
	h := p.Host(host)
	if h == nil {
		return nil, errors.New("host not in the policy")
	}
	if h.SopsConfig {
		return rules.RecipientsFor(p.SamplePath(host))
	}
	out := make([]string, 0, len(h.Inline))
	for _, r := range h.Inline {
		if !slices.Contains(out, r.Value) {
			out = append(out, r.Value)
		}
	}
	slices.Sort(out)
	return out, nil
}

// PathRecipients returns the recipients a file of host at path must have: the host's approved
// set (HostRecipients), and only when .sops.yaml gives path that same set. Anything else is an
// error that names both, for the log; the path is the minter's own, from the template, and the
// recipients are public keys.
func PathRecipients(p *Policy, rules *sopsrules.Rules, host, path string) ([]string, error) {
	approved, err := HostRecipients(p, rules, host)
	if err != nil {
		return nil, err
	}
	actual, err := rules.RecipientsFor(path)
	if err != nil {
		return nil, fmt.Errorf("%s: %v", path, err)
	}
	if !slices.Equal(approved, actual) {
		return nil, fmt.Errorf(".sops.yaml gives %s other recipients than host %s's (those of %s)", path, host, p.SamplePath(host))
	}
	return approved, nil
}

// HostOfPath returns the host whose files the path template places at path, when path has the
// template's form: every fixed segment as written, {host} and {service} one non-empty segment
// each, and a last segment {name}.env.sops with a non-empty name. ok is false otherwise.
func (p *Policy) HostOfPath(path string) (host string, ok bool) {
	tsegs, psegs := strings.Split(p.PathTemplate, "/"), strings.Split(path, "/")
	if len(tsegs) != len(psegs) {
		return "", false
	}
	for i, t := range tsegs {
		s := psegs[i]
		switch {
		case t == "{host}":
			if s == "" {
				return "", false
			}
			host = s
		case t == "{service}":
			if s == "" {
				return "", false
			}
		case t == "{name}.env.sops":
			if name, found := strings.CutSuffix(s, ".env.sops"); !found || name == "" {
				return "", false
			}
		case t != s:
			return "", false
		}
	}
	return host, host != ""
}
