package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/StudlySpud/mintmark/internal/recipient"
	"github.com/StudlySpud/mintmark/internal/sopsrules"
)

// Severities of a Finding.
const (
	SeverityError   = "error"
	SeverityWarning = "warning"
)

// checkRef names what each check is about, by number (docs/reference/policy-format.md).
var checkRef = map[int]string{1: "age recipients", 2: "host recipients", 3: "inline matches .sops.yaml",
	4: "classic recipients", 5: "operator recipients", 6: "separate hosts", 7: "shared recipients", 8: ".sops.yaml rules"}

// Finding is one problem the checks found (data-model.md Findings). Message names the hosts and
// recipients concerned; Fix says what to do (SC-007).
type Finding struct {
	Severity  string
	Check     int
	Hosts     []string
	Recipient string
	Message   string
	Fix       string
}

func (f Finding) String() string {
	return fmt.Sprintf("%s: check %d (%s): %s. %s", f.Severity, f.Check, checkRef[f.Check], f.Message, f.Fix)
}

// Findings are every problem in a policy, in check order.
type Findings []Finding

// HasErrors reports whether any finding is an error: the policy is valid only without one.
func (fs Findings) HasErrors() bool {
	return slices.ContainsFunc(fs, func(f Finding) bool { return f.Severity == SeverityError })
}

// Count returns the number of errors and of warnings.
func (fs Findings) Count() (errors, warnings int) {
	for _, f := range fs {
		if f.Severity == SeverityError {
			errors++
		} else {
			warnings++
		}
	}
	return errors, warnings
}

// hostSet is a host's recipients as the checks see them, sorted.
type hostSet struct {
	name string
	set  []string
}

// Check applies checks 1 to 8 of policy-format.md to p against the repository's .sops.yaml,
// reporting every problem, not only the first (F62, research R5). The minter will run the same
// code on every policy load.
func Check(p *Policy, rules *sopsrules.Rules) Findings {
	by := map[int]Findings{}
	add := func(f Finding) { by[f.Check] = append(by[f.Check], f) }

	operator := map[string]bool{}
	for _, r := range p.OperatorRecipients {
		operator[r.Value] = true
		if _, err := recipient.Parse(r.Value); err != nil {
			add(Finding{Severity: SeverityError, Check: 1, Recipient: r.Value,
				Message: fmt.Sprintf("operator_recipients (policy line %d) lists %s: %v", r.Line, recipient.Short(r.Value), err),
				Fix:     "List the operator's native age public keys (age1pq1...) there."})
		}
	}

	native := func(host, from string, rs []string) bool {
		ok := true
		for _, r := range rs {
			if _, err := recipient.Parse(r); err != nil {
				ok = false
				add(Finding{Severity: SeverityError, Check: 1, Hosts: []string{host}, Recipient: r,
					Message: fmt.Sprintf("host %s has the recipient %s (%s): %v", host, recipient.Short(r), from, err),
					Fix:     "Use a native age recipient there; plugin recipients and SSH keys cannot be checked or re-keyed."})
			}
		}
		return ok
	}

	used := map[int]bool{}
	var hosts []hostSet
	for _, h := range p.Hosts {
		sample := p.SamplePath(h.Name)
		idx := rules.RuleIndex(sample)
		if idx >= 0 {
			used[idx] = true
		}
		fromSops, sopsErr := rules.RecipientsFor(sample)
		if !h.SopsConfig {
			inline := make([]string, len(h.Inline))
			for i, r := range h.Inline {
				inline[i] = r.Value
			}
			slices.Sort(inline)
			if !native(h.Name, fmt.Sprintf("inline, policy line %d", h.Line), inline) {
				continue
			}
			switch {
			case sopsErr != nil:
				add(Finding{Severity: SeverityError, Check: 3, Hosts: []string{h.Name},
					Message: fmt.Sprintf("inline host %s: .sops.yaml gives its sample path %s no recipients (%v)", h.Name, sample, sopsErr),
					Fix:     "Add a .sops.yaml rule for the host's paths with exactly the policy's recipients, so sops and the minter agree."})
			case !slices.Equal(inline, fromSops):
				add(Finding{Severity: SeverityError, Check: 3, Hosts: []string{h.Name},
					Message: fmt.Sprintf("inline host %s: the policy and .sops.yaml (for %s) differ:%s", h.Name, sample, diff(inline, fromSops)),
					Fix:     "Make the host's recipients in the policy and its .sops.yaml rule the same."})
			}
			hosts = append(hosts, hostSet{h.Name, inline})
			continue
		}
		if sopsErr != nil {
			add(Finding{Severity: SeverityError, Check: 2, Hosts: []string{h.Name},
				Message: fmt.Sprintf("host %s uses sops_config, but .sops.yaml gives its sample path %s no recipients (%v)", h.Name, sample, sopsErr),
				Fix:     "Add a .sops.yaml creation rule whose path_regex matches the host's paths, or list the host's recipients inline."})
			continue
		}
		if !native(h.Name, fmt.Sprintf(".sops.yaml rule %d", idx+1), fromSops) {
			continue
		}
		hosts = append(hosts, hostSet{h.Name, fromSops})
	}

	for _, h := range hosts {
		if p.AllowClassic {
			break
		}
		for _, r := range h.set {
			if k, _ := recipient.Parse(r); k == recipient.Classic {
				add(Finding{Severity: SeverityError, Check: 4, Hosts: []string{h.name}, Recipient: r,
					Message: fmt.Sprintf("host %s has the classic X25519 recipient %s", h.name, recipient.Short(r)),
					Fix:     "Replace it with a post-quantum key (age-keygen -pq), or set allow_classic_recipients: true to accept classic keys."})
			}
		}
	}

	severity5 := SeverityError
	if p.OperatorRecipientCheck == CheckWarn {
		severity5 = SeverityWarning
	}
	if len(p.OperatorRecipients) == 0 {
		add(Finding{Severity: severity5, Check: 5,
			Message: "operator_recipients is empty, so no operator key can open any host's files",
			Fix:     "List your own age public keys under operator_recipients and add them to each host's recipients; re-keying and moving files need one."})
	} else {
		for _, h := range hosts {
			if !slices.ContainsFunc(h.set, func(r string) bool { return operator[r] }) {
				add(Finding{Severity: severity5, Check: 5, Hosts: []string{h.name},
					Message: fmt.Sprintf("host %s has none of operator_recipients, so no operator key can open its files", h.name),
					Fix:     "Add one of operator_recipients to the host's recipients; re-keying and moving its files need one."})
			}
		}
	}

	for i := range hosts {
		for j := i + 1; j < len(hosts); j++ {
			if slices.Equal(hosts[i].set, hosts[j].set) {
				add(Finding{Severity: SeverityError, Check: 6, Hosts: []string{hosts[i].name, hosts[j].name},
					Message: fmt.Sprintf("hosts %s and %s have identical recipients, so a copy of one's file at the other's path would pass every check", hosts[i].name, hosts[j].name),
					Fix:     "Give each host its own age key."})
			}
		}
	}

	var shared []string
	owners := map[string][]string{}
	for _, h := range hosts {
		for _, r := range h.set {
			if operator[r] {
				continue
			}
			if len(owners[r]) == 1 {
				shared = append(shared, r)
			}
			owners[r] = append(owners[r], h.name)
		}
	}
	for _, r := range shared {
		add(Finding{Severity: SeverityWarning, Check: 7, Hosts: owners[r], Recipient: r,
			Message: fmt.Sprintf("the recipient %s is on hosts %s, so each can decrypt the others' files", recipient.Short(r), strings.Join(owners[r], ", ")),
			Fix:     "Give each host its own key unless that is intended."})
	}

	// A rule that catches another host's paths: for each pair of hosts A and B, A's path with B's
	// name as the service, as a request could ask for, must get A's recipients (phase 6
	// re-review R2). The minter and verify refuse such files anyway; this says so at check time.
	caught := map[int]bool{}
	for _, a := range p.Hosts {
		home := rules.RuleIndex(p.SamplePath(a.Name))
		approved, err := HostRecipients(p, rules, a.Name)
		if home < 0 || err != nil {
			continue
		}
		for _, b := range p.Hosts {
			if b.Name == a.Name {
				continue
			}
			path := strings.NewReplacer("{host}", a.Name, "{service}", b.Name, "{name}", SampleName).Replace(p.PathTemplate)
			idx := rules.RuleIndex(path)
			if idx == home || caught[idx] {
				continue
			}
			if got, err := rules.RecipientsFor(path); err == nil && slices.Equal(got, approved) {
				continue
			}
			caught[idx] = true
			re := "(none)"
			if idx >= 0 {
				re = fmt.Sprintf("rule %d (path_regex %q)", idx+1, rules.PathRegexes()[idx])
			}
			add(Finding{Severity: SeverityWarning, Check: 8, Hosts: []string{a.Name, b.Name},
				Message: fmt.Sprintf(".sops.yaml %s gives host %s's path %s other recipients than the host's own, so the minter refuses such requests", re, a.Name, path),
				Fix:     "Anchor each host's rule at the start and end of its directory, such as ^hosts/app-host-02/, so it matches only that host's paths."})
		}
	}
	for i, re := range rules.PathRegexes() {
		if !strings.HasPrefix(re, "^") && !caught[i] {
			add(Finding{Severity: SeverityWarning, Check: 8,
				Message: fmt.Sprintf(".sops.yaml rule %d (path_regex %q) is not anchored at ^, so it can match inside another host's paths", i+1, re),
				Fix:     "Start the path_regex with ^, such as ^hosts/app-host-01/. The minter and verify refuse a file whose path gets other recipients than its host's, but an anchored rule says what it means."})
		}
		if !used[i] {
			add(Finding{Severity: SeverityWarning, Check: 8,
				Message: fmt.Sprintf(".sops.yaml rule %d (path_regex %q) matches no host's sample path", i+1, re),
				Fix:     "Nothing to do if it is for hand-written files outside the path template; otherwise fix its path_regex."})
		}
	}

	var out Findings
	for n := 1; n <= 8; n++ {
		out = append(out, by[n]...)
	}
	return out
}

// diff lists what the policy has that .sops.yaml lacks, and the reverse.
func diff(policy, sops []string) string {
	var b strings.Builder
	for _, r := range policy {
		if !slices.Contains(sops, r) {
			b.WriteString(" only in the policy: " + recipient.Short(r) + ";")
		}
	}
	for _, r := range sops {
		if !slices.Contains(policy, r) {
			b.WriteString(" only in .sops.yaml: " + recipient.Short(r) + ";")
		}
	}
	return strings.TrimSuffix(b.String(), ";")
}

// Describe returns one line per host saying where its recipients come from and how many there
// are, for policy check's report (US1 scenario 1).
func Describe(p *Policy, rules *sopsrules.Rules) []string {
	var out []string
	for _, h := range p.Hosts {
		if !h.SopsConfig {
			out = append(out, fmt.Sprintf("%s: %d recipients inline", h.Name, len(h.Inline)))
			continue
		}
		sample := p.SamplePath(h.Name)
		rs, err := rules.RecipientsFor(sample)
		if err != nil {
			out = append(out, fmt.Sprintf("%s: no recipients (.sops.yaml has no rule for %s)", h.Name, sample))
			continue
		}
		out = append(out, fmt.Sprintf("%s: %d recipients from .sops.yaml rule %d", h.Name, len(rs), rules.RuleIndex(sample)+1))
	}
	return out
}

// SHA256 is the lowercase hex SHA-256 of data: how F86 names a .sops.yaml or a policy.
func SHA256(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

// CheckSopsConfig applies F86's binding: sopsData, the .sops.yaml read beside the policy, must
// be the exact bytes whose SHA-256 the policy names in sops_config_sha256. Every reader of the
// policy runs it (policy check, verify, token create, serve).
func CheckSopsConfig(p *Policy, sopsData []byte) error {
	if p.SopsConfigSHA256 == "" {
		return errors.New("the policy has no sops_config_sha256: sign the policy again with mintmark sign, which sets it")
	}
	if SHA256(sopsData) != p.SopsConfigSHA256 {
		return errors.New(".sops.yaml does not match the policy's sops_config_sha256: sign them together (mintmark sign .mintmark/policy.yaml .sops.yaml)")
	}
	return nil
}
