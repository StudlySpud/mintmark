// Package sopsrules answers which age recipients a repository's .sops.yaml assigns to a path,
// using SOPS's own rule matching (F28, research R6).
package sopsrules

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	sopsage "github.com/getsops/sops/v3/age"
	"github.com/getsops/sops/v3/config"
	"go.yaml.in/yaml/v3"
)

// MaxSize bounds a .sops.yaml file (research R10).
const MaxSize = 1 << 20

// Rules is a loaded .sops.yaml. Close removes its private copy.
type Rules struct {
	dir     string
	path    string
	regexes []string // each creation rule's path_regex, in order; "" matches every path
	res     []*regexp.Regexp
}

// Load writes the .sops.yaml bytes to a private temporary directory (mode 0700), since SOPS
// reads rules from a path, and checks that they load.
func Load(data []byte) (*Rules, error) {
	if len(data) > MaxSize {
		return nil, errors.New(".sops.yaml is larger than 1 MiB")
	}
	dir, err := os.MkdirTemp("", "mintmark-sops-")
	if err != nil {
		return nil, err
	}
	var doc struct {
		CreationRules []struct {
			PathRegex string `yaml:"path_regex"`
		} `yaml:"creation_rules"`
	}
	if err := yaml.Unmarshal(data, &doc); err != nil {
		os.RemoveAll(dir)
		return nil, fmt.Errorf(".sops.yaml: %v", err)
	}
	r := &Rules{dir: dir, path: filepath.Join(dir, ".sops.yaml")}
	for _, cr := range doc.CreationRules {
		re, err := regexp.Compile(cr.PathRegex)
		if err != nil {
			r.Close()
			return nil, fmt.Errorf(".sops.yaml: path_regex %q: %v", cr.PathRegex, err)
		}
		r.regexes = append(r.regexes, cr.PathRegex)
		r.res = append(r.res, re)
	}
	if err := os.WriteFile(r.path, data, 0o600); err != nil {
		r.Close()
		return nil, err
	}
	// SOPS parses the whole file when a rule is looked up; parsing it once here means a broken
	// .sops.yaml stops verify as "could not run", even when no secret file is in scope.
	if _, err := config.LoadStoresConfig(r.path); err != nil {
		r.Close()
		return nil, fmt.Errorf(".sops.yaml: %s", r.scrub(err))
	}
	return r, nil
}

// scrub is SOPS's error text with the private copy's folder, which is random and new on every
// load, replaced by a fixed name: the same failure reads the same each time, so a reload logs it
// once (milestone 5 phase 3 review N1).
func (r *Rules) scrub(err error) string {
	return strings.ReplaceAll(err.Error(), r.dir, "(the private copy's folder)")
}

// Close removes the private copy.
func (r *Rules) Close() error {
	return os.RemoveAll(r.dir)
}

// RecipientsFor returns the sorted set of age recipients of the first creation rule matching
// relPath, a repository-relative path with forward slashes. A path no rule matches, and a rule
// that names anything other than age recipients in one group, is an error.
func (r *Rules) RecipientsFor(relPath string) ([]string, error) {
	conf, err := config.LoadCreationRuleForFile(r.path, relPath, nil)
	if err != nil {
		return nil, fmt.Errorf(".sops.yaml: %v", err)
	}
	if conf == nil {
		return nil, errors.New(".sops.yaml has no creation_rules")
	}
	if len(conf.KeyGroups) != 1 {
		return nil, errors.New(".sops.yaml rule uses key groups, which are not supported")
	}
	set := map[string]bool{}
	for _, k := range conf.KeyGroups[0] {
		ak, ok := k.(*sopsage.MasterKey)
		if !ok {
			return nil, fmt.Errorf(".sops.yaml rule names a %s key: only age recipients are supported", k.TypeToIdentifier())
		}
		set[ak.Recipient] = true
	}
	if len(set) == 0 {
		return nil, errors.New(".sops.yaml rule names no age recipients")
	}
	out := make([]string, 0, len(set))
	for rc := range set {
		out = append(out, rc)
	}
	sort.Strings(out)
	return out, nil
}

// PathRegexes returns each creation rule's path_regex, in file order ("" for a rule without one).
func (r *Rules) PathRegexes() []string {
	return append([]string(nil), r.regexes...)
}

// RuleIndex returns the index of the creation rule SOPS uses for relPath, the first whose
// path_regex matches it (a rule without one matches every path), or -1 when none does.
func (r *Rules) RuleIndex(relPath string) int {
	for i, re := range r.regexes {
		if re == "" || r.res[i].MatchString(relPath) {
			return i
		}
	}
	return -1
}
