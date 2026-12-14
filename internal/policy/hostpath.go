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

// HostOfDir returns the host whose directory holds path: the path template up to and including
// its {host} segment ("hosts/{host}/" for the usual template), with at least one segment after
// it, whatever the depth or name below. Fixed segments before {host} must match as written; a
// {service} segment before it matches any one non-empty segment. ok is false otherwise.
func (p *Policy) HostOfDir(path string) (host string, ok bool) {
	tsegs, psegs := strings.Split(p.PathTemplate, "/"), strings.Split(path, "/")
	for i, t := range tsegs {
		if i >= len(psegs)-1 { // the host's segment must have something below it
			return "", false
		}
		s := psegs[i]
		switch {
		case s == "":
			return "", false
		case t == "{host}":
			return s, true
		case t == "{service}":
		case t != s:
			return "", false
		}
	}
	return "", false
}
