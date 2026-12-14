// Package policy parses the operator-signed policy (policy.yaml) and applies its checks (F38,
// F62), exactly as specs/002-operator-signed-policy/contracts/policy-format.md fixes them.
// `mintmark policy check`, `sign`, `rekey`, `move`, `verify` and, from milestone 4, the minter all
// use this package, so they always agree.
package policy

import (
	"errors"
	"fmt"
	"path"
	"regexp"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/StudlySpud/mintmark/internal/yamlstrict"
)

// MaxSize bounds a policy file.
const MaxSize = 1 << 20

// Bounds from the contract.
const (
	MaxHosts              = 256
	MaxHostRecipients     = 64
	MaxOperatorRecipients = 16
	MaxSuffixes           = 8
	MaxRecipientLen       = 4096
	MaxTemplateLen        = 512
	MaxSopsConfigFileLen  = 4096
	MaxSerial             = 1<<53 - 1
)

// Values of operator_recipient_check.
const (
	CheckError = "error"
	CheckWarn  = "warn"
)

// SopsConfig is the value of recipients for a host whose recipients come from .sops.yaml.
const SopsConfig = "sops_config"

// Sample values used to fill the path template for a host's sample path (research R5).
const (
	SampleService = "sample"
	SampleName    = "SAMPLE_NAME"
)

// Recipient is an age recipient as written, with its line.
type Recipient struct {
	Value string
	Line  int
}

// Host is one entry of hosts, in file order (data-model.md `Policy.Hosts`): either SopsConfig,
// or Inline recipients.
type Host struct {
	Name       string
	Line       int
	SopsConfig bool
	Inline     []Recipient
}

// Policy is a parsed policy.yaml (data-model.md Policy).
//
// Serial, SopsConfigSHA256 and Repository order signed policies, bind .sops.yaml to the policy
// and bind the policy to its repository (F86): see CheckOrder, CheckSopsConfig and
// CheckRepository. All three are required.
type Policy struct {
	Serial                 uint64
	SopsConfigSHA256       string
	Repository             string
	PathTemplate           string
	UnencryptedSuffixes    []string
	RequireServicePrefix   bool
	SopsConfigFile         string
	AllowClassic           bool
	OperatorRecipients     []Recipient
	OperatorRecipientCheck string
	Hosts                  []Host
}

// Host returns the host named name, or nil.
func (p *Policy) Host(name string) *Host {
	for i := range p.Hosts {
		if p.Hosts[i].Name == name {
			return &p.Hosts[i]
		}
	}
	return nil
}

// SamplePath is the path template filled in for host with the sample service and name: the path
// whose .sops.yaml rule gives the host's recipients (research R5).
func (p *Policy) SamplePath(host string) string {
	r := strings.NewReplacer("{host}", host, "{service}", SampleService, "{name}", SampleName)
	return r.Replace(p.PathTemplate)
}

// Error is a policy that breaks the grammar, with the line (0 when not on one line).
type Error struct {
	Line int
	Msg  string
}

func (e *Error) Error() string {
	if e.Line > 0 {
		return fmt.Sprintf("policy line %d: %s", e.Line, e.Msg)
	}
	return "policy: " + e.Msg
}

func errAt(n *yaml.Node, format string, a ...any) error {
	line := 0
	if n != nil {
		line = n.Line
	}
	return &Error{Line: line, Msg: fmt.Sprintf(format, a...)}
}

var (
	hostName   = regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{0,62}$`)
	suffixRule = regexp.MustCompile(`^[A-Za-z0-9_]{1,64}$`)
	tmplSeg    = regexp.MustCompile(`^[a-z0-9._-]+$`)
	sha256Hex  = regexp.MustCompile(`^[0-9a-f]{64}$`)
	repoSeg    = regexp.MustCompile(`^[A-Za-z0-9_.][A-Za-z0-9._-]{0,99}$`)
)

// MaxRepositoryLen bounds the repository key.
const MaxRepositoryLen = 255

// ValidRepository reports whether s is a repository name the policy accepts: two to eight
// '/'-separated segments of A-Z, a-z, 0-9, '.', '_' and '-', none starting with '-' and none
// "." or "..", at most 255 bytes ("acme/app", "group/subgroup/app", "acme/.github"). Compared
// exactly, never normalised.
func ValidRepository(s string) bool {
	if len(s) > MaxRepositoryLen {
		return false
	}
	segs := strings.Split(s, "/")
	if len(segs) < 2 || len(segs) > 8 {
		return false
	}
	for _, seg := range segs {
		if !repoSeg.MatchString(seg) || seg == "." || seg == ".." {
			return false
		}
	}
	return true
}

// Parse parses policy.yaml strictly: anything outside the contract fails, naming the line. The
// recipients' validity is not checked here; Check does that, against .sops.yaml.
func Parse(data []byte) (*Policy, error) {
	root, err := yamlstrict.Root(data, MaxSize, "1 MiB")
	if err != nil {
		var e *yamlstrict.Error
		if errors.As(err, &e) {
			return nil, &Error{Line: e.Line, Msg: e.Msg}
		}
		return nil, &Error{Msg: err.Error()}
	}
	return parseTop(root)
}

// asError gives a yamlstrict error the policy's own type, so messages say "policy line N".
func asError(err error) error {
	var e *yamlstrict.Error
	if errors.As(err, &e) {
		return &Error{Line: e.Line, Msg: e.Msg}
	}
	return err
}

// mapping returns n's keys and values in order, refusing anything but a mapping with string keys
// and refusing duplicate keys.
func mapping(n *yaml.Node, what string) ([]string, []*yaml.Node, error) {
	if n.Kind != yaml.MappingNode {
		return nil, nil, errAt(n, "%s must be a mapping", what)
	}
	var keys []string
	var vals []*yaml.Node
	seen := map[string]bool{}
	for i := 0; i+1 < len(n.Content); i += 2 {
		k := n.Content[i]
		if k.Kind != yaml.ScalarNode || k.Tag == "!!null" {
			return nil, nil, errAt(k, "keys of %s must be plain names", what)
		}
		if seen[k.Value] {
			return nil, nil, errAt(k, "key %q appears twice in %s", k.Value, what)
		}
		seen[k.Value] = true
		keys = append(keys, k.Value)
		vals = append(vals, n.Content[i+1])
	}
	return keys, vals, nil
}

// str returns a scalar string as written (plain, single- or double-quoted).
func str(n *yaml.Node, what string) (string, error) {
	if n.Kind != yaml.ScalarNode || n.Tag == "!!null" {
		return "", errAt(n, "%s must be a string", what)
	}
	return n.Value, nil
}

// boolean accepts exactly the plain scalars true and false.
func boolean(n *yaml.Node, what string) (bool, error) {
	if n.Kind == yaml.ScalarNode && n.Style == 0 && (n.Value == "true" || n.Value == "false") {
		return n.Value == "true", nil
	}
	return false, errAt(n, "%s must be true or false", what)
}

// strList returns a sequence of strings, bounded, with no duplicates.
func strList(n *yaml.Node, what string, min, max int) ([]string, []int, error) {
	if n.Kind != yaml.SequenceNode {
		return nil, nil, errAt(n, "%s must be a list", what)
	}
	if len(n.Content) < min || len(n.Content) > max {
		return nil, nil, errAt(n, "%s must have %d to %d entries", what, min, max)
	}
	out := []string{}
	var lines []int
	seen := map[string]bool{}
	for _, c := range n.Content {
		v, err := str(c, "each entry of "+what)
		if err != nil {
			return nil, nil, err
		}
		if seen[v] {
			return nil, nil, errAt(c, "%s lists %q twice", what, short(v))
		}
		seen[v] = true
		out = append(out, v)
		lines = append(lines, c.Line)
	}
	return out, lines, nil
}

// short abbreviates a long value for a message.
func short(v string) string {
	if len(v) > 24 {
		return v[:20] + "…"
	}
	return v
}

// recipients parses a list of age recipients as strings; whether each is a valid recipient is
// check 1's business.
func recipients(n *yaml.Node, what string, min, max int) ([]Recipient, error) {
	vals, lines, err := strList(n, what, min, max)
	if err != nil {
		return nil, err
	}
	out := []Recipient{}
	for i, v := range vals {
		switch {
		case v == "":
			return nil, &Error{Line: lines[i], Msg: what + " has an empty recipient"}
		case len(v) > MaxRecipientLen:
			return nil, &Error{Line: lines[i], Msg: what + " has a recipient longer than 4096 characters"}
		}
		out = append(out, Recipient{Value: v, Line: lines[i]})
	}
	return out, nil
}

func parseTop(root *yaml.Node) (*Policy, error) {
	keys, vals, err := mapping(root, "the policy")
	if err != nil {
		return nil, err
	}
	p := &Policy{
		UnencryptedSuffixes:    []string{"_unencrypted"},
		RequireServicePrefix:   true,
		OperatorRecipients:     []Recipient{},
		OperatorRecipientCheck: CheckError,
	}
	var haveOutput, haveHosts, haveSopsFile bool
	resign := "sign the policy again with mintmark sign, which sets it"
	for i, k := range keys {
		v := vals[i]
		switch k {
		case "output":
			haveOutput = true
			if err := parseOutput(v, p); err != nil {
				return nil, err
			}
		case "require_service_prefix":
			if p.RequireServicePrefix, err = boolean(v, k); err != nil {
				return nil, err
			}
		case "sops_config_file":
			haveSopsFile = true
			s, err := str(v, k)
			if err != nil {
				return nil, err
			}
			if !path.IsAbs(s) || len(s) > MaxSopsConfigFileLen || strings.ContainsRune(s, 0) {
				return nil, errAt(v, "sops_config_file must be an absolute path (inside the minter's container), at most 4096 bytes")
			}
			p.SopsConfigFile = s
		case "allow_classic_recipients":
			if p.AllowClassic, err = boolean(v, k); err != nil {
				return nil, err
			}
		case "operator_recipients":
			if p.OperatorRecipients, err = recipients(v, k, 0, MaxOperatorRecipients); err != nil {
				return nil, err
			}
		case "operator_recipient_check":
			s, err := str(v, k)
			if err != nil || (s != CheckError && s != CheckWarn) {
				return nil, errAt(v, "operator_recipient_check must be error or warn")
			}
			p.OperatorRecipientCheck = s
		case "serial":
			if p.Serial, err = yamlstrict.Uint(v, k, MaxSerial); err != nil {
				return nil, asError(err)
			}
		case "sops_config_sha256":
			s, err := str(v, k)
			if err != nil || !sha256Hex.MatchString(s) {
				return nil, errAt(v, "sops_config_sha256 must be 64 lowercase hexadecimal characters, the SHA-256 of .sops.yaml")
			}
			p.SopsConfigSHA256 = s
		case "repository":
			s, err := str(v, k)
			if err != nil || !ValidRepository(s) {
				return nil, errAt(v, "repository must name the repository this policy belongs to, such as acme/app: 2 to 8 segments separated by '/', each of A-Z, a-z, 0-9, '.', '_' and '-'")
			}
			p.Repository = s
		case "hosts":
			haveHosts = true
			if err := parseHosts(v, p); err != nil {
				return nil, err
			}
		default:
			return nil, errAt(root.Content[2*i], "unknown key %q", k)
		}
	}
	switch {
	case !haveOutput:
		return nil, errAt(root, "output is missing")
	case !haveHosts:
		return nil, errAt(root, "hosts is missing")
	case p.Repository == "":
		return nil, errAt(root, "repository is missing: name the repository this policy belongs to, such as repository: acme/app, then sign it with mintmark sign")
	case p.Serial == 0:
		return nil, errAt(root, "serial is missing: %s", resign)
	case p.SopsConfigSHA256 == "":
		return nil, errAt(root, "sops_config_sha256 is missing: %s", resign)
	}
	for _, h := range p.Hosts {
		if h.SopsConfig && !haveSopsFile {
			return nil, &Error{Line: h.Line, Msg: "host " + h.Name + " uses sops_config, but sops_config_file is not set"}
		}
	}
	return p, nil
}

func parseOutput(n *yaml.Node, p *Policy) error {
	keys, vals, err := mapping(n, "output")
	if err != nil {
		return err
	}
	haveTemplate := false
	for i, k := range keys {
		v := vals[i]
		switch k {
		case "path_template":
			haveTemplate = true
			s, err := str(v, "path_template")
			if err != nil {
				return err
			}
			if err := checkTemplate(s); err != nil {
				return errAt(v, "path_template %v", err)
			}
			p.PathTemplate = s
		case "unencrypted_suffixes":
			vals, _, err := strList(v, k, 0, MaxSuffixes)
			if err != nil {
				return err
			}
			for _, s := range vals {
				if !suffixRule.MatchString(s) {
					return errAt(v, "unencrypted_suffixes entries must be 1 to 64 of A-Z, a-z, 0-9 and _")
				}
			}
			p.UnencryptedSuffixes = vals
		default:
			return errAt(n.Content[2*i], "unknown key %q in output", k)
		}
	}
	if !haveTemplate {
		return errAt(n, "output.path_template is missing")
	}
	return nil
}

// checkTemplate applies the path_template rule.
func checkTemplate(s string) error {
	if len(s) > MaxTemplateLen {
		return errors.New("is longer than 512 bytes")
	}
	for _, ph := range []string{"{host}", "{service}", "{name}"} {
		if strings.Count(s, ph) != 1 {
			return fmt.Errorf("must contain %s exactly once", ph)
		}
	}
	if !strings.HasSuffix(s, "/{name}.env.sops") {
		return errors.New("must end with /{name}.env.sops")
	}
	segs := strings.Split(s, "/")
	for i, seg := range segs {
		switch {
		case seg == "" || seg == "." || seg == "..":
			return errors.New("has an empty, '.' or '..' segment, or a leading or trailing '/'")
		case seg == "{host}" || seg == "{service}" || (i == len(segs)-1 && seg == "{name}.env.sops"):
		case strings.Contains(seg, "{host}") || strings.Contains(seg, "{service}"):
			return errors.New("must have {host} and {service} each fill a whole segment")
		case !tmplSeg.MatchString(seg):
			return errors.New("may contain only a-z0-9 . _ - and / besides the placeholders")
		}
	}
	return nil
}

func parseHosts(n *yaml.Node, p *Policy) error {
	keys, vals, err := mapping(n, "hosts")
	if err != nil {
		return err
	}
	if len(keys) < 1 || len(keys) > MaxHosts {
		return errAt(n, "hosts must have 1 to 256 hosts")
	}
	for i, name := range keys {
		kn, v := n.Content[2*i], vals[i]
		if !hostName.MatchString(name) {
			return errAt(kn, "%q is not a valid host name (lowercase letters, digits, '.' and '-')", short(name))
		}
		hk, hv, err := mapping(v, "host "+name)
		if err != nil {
			return err
		}
		h := Host{Name: name, Line: kn.Line}
		haveRecipients := false
		for j, k := range hk {
			if k != "recipients" {
				return errAt(v.Content[2*j], "unknown key %q in host %s: only recipients", k, name)
			}
			haveRecipients = true
			r := hv[j]
			if r.Kind == yaml.ScalarNode {
				if r.Value != SopsConfig || r.Tag == "!!null" {
					return errAt(r, "recipients of host %s must be sops_config or a list of age recipients", name)
				}
				h.SopsConfig = true
				continue
			}
			if h.Inline, err = recipients(r, "recipients of host "+name, 1, MaxHostRecipients); err != nil {
				return err
			}
		}
		if !haveRecipients {
			return errAt(v, "host %s has no recipients", name)
		}
		p.Hosts = append(p.Hosts, h)
	}
	return nil
}

// CheckPathTemplate applies the policy's path_template rule to a template given some other way,
// such as move's --path-template.
func CheckPathTemplate(s string) error { return checkTemplate(s) }

// ValidHostName reports whether s is a host name the policy would accept.
func ValidHostName(s string) bool { return hostName.MatchString(s) }
