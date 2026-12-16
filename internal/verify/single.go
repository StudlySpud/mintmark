package verify

import (
	"sort"

	"github.com/StudlySpud/mintmark/internal/gitread"
	"github.com/StudlySpud/mintmark/internal/sopsrules"
	"github.com/StudlySpud/mintmark/internal/sshsig"
)

// FilesOptions are the inputs of CheckFiles: minted files held in memory, as they would stand at
// their paths in a checkout, with that checkout's .sops.yaml.
type FilesOptions struct {
	// Files maps a repository path to its bytes: each secret file and its receipt.
	Files map[string][]byte
	// SopsYAML is the checkout's .sops.yaml, for check 4. Its signature is not checked here:
	// CI and the host check it (milestone 6 research R4).
	SopsYAML []byte
	// AllowedSigners is an allowed_signers file's content; nil skips the receipt signature
	// check (check 2), which the caller then reports as not done.
	AllowedSigners []byte
	AllowClassic   bool
}

// CheckFiles applies verify's single-file checks to files not yet written (F51, research R4):
// line endings (check 10), pairing and the receipt's grammar (check 1), the receipt signature
// when signers are given (check 2), parsing (check 5), the content hash (check 3), recipients
// against .sops.yaml (check 4) and names (check 6). It returns the first failure, or nil. Only
// these files are looked at; the rest of the checkout is CI's and the host's to check.
func CheckFiles(o FilesOptions) *Failure {
	rules, err := sopsrules.Load(o.SopsYAML)
	if err != nil {
		return fail(CheckUsage, ".sops.yaml", "%v", err)
	}
	defer rules.Close()
	var signers []sshsig.Signer
	if o.AllowedSigners != nil {
		if signers, err = sshsig.ParseAllowedSigners(o.AllowedSigners); err != nil {
			return fail(CheckUsage, DefaultAllowedSigners, "%v", err)
		}
	}
	t := newTree()
	paths := make([]string, 0, len(o.Files))
	for p := range o.Files {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		data := o.Files[p]
		t.add(&entry{path: p}, gitread.Content{Head: data})
	}
	t.sort()
	c := &checker{tree: t, rules: rules, signers: signers, opCheck: OperatorCheckSkipped, allowClassic: o.AllowClassic}
	checks := []func() *Failure{c.checkLineEndings, c.checkPairing, c.checkReceipts}
	if signers != nil {
		checks = append(checks, c.checkReceiptSignatures)
	}
	checks = append(checks, c.checkParse, c.checkContentHash, c.checkRecipients, c.checkNames)
	for _, check := range checks {
		if f := check(); f != nil {
			return f
		}
	}
	return nil
}
