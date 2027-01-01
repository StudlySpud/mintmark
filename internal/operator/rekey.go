package operator

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/StudlySpud/mintmark/internal/gitread"
	"github.com/StudlySpud/mintmark/internal/policy"
	"github.com/StudlySpud/mintmark/internal/recipient"
	"github.com/StudlySpud/mintmark/internal/repopath"
	"github.com/StudlySpud/mintmark/internal/sopsfile"
	"github.com/StudlySpud/mintmark/internal/sopsrules"
	"github.com/StudlySpud/mintmark/internal/status"
)

// RekeyOptions are mintmark rekey's flags.
type RekeyOptions struct {
	Repo, Policy, Key, OperatorSigners string
	Confirm                            ConfirmOptions
	// CheckMinter, when set (--server), asks the minter what it has loaded, for the closing
	// reminder (F82). Network code stays out of this package: the command supplies it.
	CheckMinter func(policyPath, sopsPath string) (status.Report, error)
}

// rekeyTarget is a file whose recipients differ from its rule, or whose re-key was interrupted
// before its re-seal (research R10).
type rekeyTarget struct {
	*managed
	want    []string
	update  bool // its recipients differ: sops updatekeys
	resume  bool // updatekeys already ran; only the re-seal is left
	group   string
	added   []string
	removed []string
}

// Rekey runs mintmark rekey (F78, FR-025 to FR-027, FR-026a): policy check against the edited
// .sops.yaml; a plan; signing .sops.yaml and the policy where their signatures are stale; sops
// updatekeys on exactly the files whose recipients differ; re-sealing sealed files that are not
// dotenv; verify; the F82 reminder; and, when a recipient was removed, what its key can still open
// (F67, issue #65). A second run with nothing to do changes nothing.
func Rekey(io *IO, o RekeyOptions) int {
	repo, err := Repo(o.Repo)
	if err != nil {
		return report(io, err)
	}
	abs, err := evalAbs(repo)
	if err != nil {
		return report(io, CannotRun("cannot resolve %s", repo))
	}
	policyPath := PolicyPath(io, repo, o.Policy)
	sopsPath := filepath.Join(repo, ".sops.yaml")
	if _, err := policyFileMode(policyPath); err != nil {
		return report(io, CannotRun("%v. Nothing was signed or re-keyed.", err))
	}
	policyData, err := os.ReadFile(policyPath)
	if err != nil {
		return report(io, CannotRun("cannot read the policy: %v", err))
	}
	sopsData, err := os.ReadFile(sopsPath)
	if err != nil {
		return report(io, CannotRun("cannot read .sops.yaml: %v", err))
	}
	// F86: the policy is checked as rekey will sign it, naming the edited .sops.yaml's hash.
	stamped, stamp, err := policy.SetSigned(policyData, policy.SHA256(sopsData))
	if err != nil {
		return report(io, CannotRun("%s: %v", displayPath(repo, policyPath), err))
	}
	ok, err := CheckPolicyData(io, policyPath, stamped, sopsPath, sopsData, "if rekey signs the policy")
	if err != nil {
		return report(io, err)
	}
	if !ok {
		fmt.Fprintln(io.Stderr, "Nothing was signed or re-keyed: fix what policy check reports, then run mintmark rekey again.")
		return ExitFailed
	}
	fmt.Fprintln(io.Stdout)
	op, err := loadOperator(io, repo, o.Key, o.OperatorSigners)
	if err != nil {
		return report(io, err)
	}
	// Exactly the bytes policy check accepted: the stamped policy and the .sops.yaml read above,
	// which are also the bytes signed below.
	pol, rules, err := parsePolicyAndRules(policyPath, stamped, sopsPath, sopsData)
	if err != nil {
		return report(io, err)
	}
	defer rules.Close()
	pending, err := pendingRoot(io, abs)
	if err != nil {
		return report(io, CannotRun("%v", err))
	}

	working, err := gitread.WorkingFiles(repo)
	if err != nil {
		return report(io, CannotRun("cannot list the repository's files: %v", err))
	}
	groups := hostGroups(pol, rules)
	var targets []*rekeyTarget
	var refusals []string
	for _, rel := range working {
		if !isSOPSFile(repo, rel) {
			continue
		}
		m, err := readManaged(repo, rel)
		if err != nil {
			refusals = append(refusals, fmt.Sprintf("%s: %v", rel, err))
			continue
		}
		if m == nil {
			continue // neither a receipt nor a seal: verify reports it, seal it first
		}
		want, err := rules.RecipientsFor(rel)
		if err != nil {
			refusals = append(refusals, fmt.Sprintf("%s: %v", rel, err))
			continue
		}
		t := &rekeyTarget{managed: m, want: want, update: !slices.Equal(m.recipients(), want)}
		if m.needsReseal() && (t.update || m.hash() != m.seal.ContentSHA256) {
			if err := m.untrustedSeal(op.signers, false); err != nil {
				refusals = append(refusals, fmt.Sprintf("%s: %v", rel, err))
				continue
			}
		}
		if m.needsReseal() && m.hash() != m.seal.ContentSHA256 {
			copy, err := loadPending(pending, rel)
			if err != nil || copy == nil || sha256Hex(copy) != m.seal.ContentSHA256 || !sopsfile.SameExceptRecipients(rel, copy, m.data) {
				refusals = append(refusals, fmt.Sprintf("%s: its seal does not match it, and there is no pending re-key copy showing it is the\n"+
					"  sealed file with new recipients. Inspect it; if it is right, seal it again with mintmark seal %s", rel, repopath.ShellQuote(rel)))
				continue
			}
			t.resume = true
		}
		if !t.update && !t.resume {
			continue
		}
		t.group = rel
		if g := groups[rules.RuleIndex(rel)]; g != "" {
			t.group = g
		}
		for _, r := range want {
			if !slices.Contains(m.recipients(), r) {
				t.added = append(t.added, r)
			}
		}
		for _, r := range m.recipients() {
			if !slices.Contains(want, r) {
				t.removed = append(t.removed, r)
			}
		}
		targets = append(targets, t)
	}
	if len(refusals) > 0 {
		for _, r := range refusals {
			fmt.Fprintf(io.Stderr, "refused: %s\n", r)
		}
		fmt.Fprintln(io.Stderr, "Nothing was signed or re-keyed.")
		return ExitFailed
	}

	var plan Plan
	// F86: whenever either file needs signing, both are signed, the policy with the next serial
	// and .sops.yaml's hash.
	signSops := !signedNow(sopsPath, NSSops, op.signers)
	signPolicy := signSops || !signedNow(policyPath, NSPolicy, op.signers) || !bindsSops(policyData, sopsData)
	signSops = signSops || signPolicy
	if signSops {
		plan.Add("sign", ".sops.yaml", NSSops)
	}
	if signPolicy {
		from := "none"
		if stamp.OldSerial > 0 {
			from = fmt.Sprint(stamp.OldSerial)
		}
		plan.Add("update", displayPath(repo, policyPath), fmt.Sprintf("serial %s -> %d; sops_config_sha256 %s", from, stamp.NewSerial, stamp.SopsConfigSHA256))
		plan.Add("sign", displayPath(repo, policyPath), NSPolicy)
	}
	printGroups(io, targets)
	for _, t := range targets {
		kind := "minted"
		if t.sealed() {
			kind = "sealed"
		}
		if t.update {
			plan.Add("updatekeys", t.rel, kind)
		}
		if t.needsReseal() {
			detail := "whole-file hash changes when re-keyed"
			if t.resume {
				detail = "finishing an interrupted re-key: the pending copy matches"
			}
			plan.Add("reseal", t.rel, detail)
		}
	}
	if plan.Empty() {
		fmt.Fprintln(io.Stdout, "nothing to re-key: every file's recipients match .sops.yaml, and .sops.yaml and the policy are signed.")
		if o.CheckMinter != nil {
			minterReminder(io, o.CheckMinter, policyPath, sopsPath)
		}
		return ExitOK
	}
	if proceed, code := Confirm(io, &plan, o.Confirm); !proceed {
		return code
	}

	for _, s := range []struct {
		do       bool
		path, ns string
		data     []byte
	}{{signSops, sopsPath, NSSops, sopsData}, {signPolicy, policyPath, NSPolicy, stamped}} {
		if !s.do {
			continue
		}
		if s.ns == NSPolicy {
			if err := writePolicyFile(policyPath, stamped); err != nil {
				return report(io, Failed("writing %s: %v; nothing was re-keyed", policyPath, err))
			}
		}
		if err := op.signData(s.path, s.ns, s.data); err != nil {
			return report(io, Failed("signing %s: %v; nothing was re-keyed", s.path, err))
		}
		fmt.Fprintf(io.Stdout, "signed %s\n", displayPath(repo, s.path))
	}
	// A run that stops halfway still says what the removed keys can open: the next run finds the
	// files done so far already without them, and would not.
	lostSealed, lostMinted := lostRecipients(targets)
	for _, t := range targets {
		if err := rekeyOne(repo, pending, op, t); err != nil {
			removedNote(io, lostSealed, lostMinted)
			return report(io, Failed("%s: %v. Run mintmark rekey again to finish; it carries on from here.", t.rel, err))
		}
		if err := stepDone(t.rel); err != nil {
			removedNote(io, lostSealed, lostMinted)
			return report(io, Failed("%s: %v. Run mintmark rekey again to finish; it carries on from here.", t.rel, err))
		}
	}
	rekeyed := make([]string, 0, len(targets))
	for _, t := range targets {
		rekeyed = append(rekeyed, t.rel)
	}
	if err := refreshIndexes(io, repo, rekeyed, nil); err != nil {
		removedNote(io, lostSealed, lostMinted)
		return report(io, Failed("the files were re-keyed, but the secrets index was not updated: %v. Run mintmark index to rewrite it.", err))
	}
	code := ClosingVerify(io, repo, true)
	minterReminder(io, o.CheckMinter, policyPath, sopsPath)
	removedNote(io, lostSealed, lostMinted)
	return code
}

// minterReminder is the closing F82 reminder (F78 step 6). With check (--server), it asks the
// minter what it has loaded and prints the result inside the reminder; the reminder stands
// unless the minter already has the local files. A minter that cannot be asked is a warning:
// the re-key's own outcome does not depend on it.
func minterReminder(io *IO, check func(policyPath, sopsPath string) (status.Report, error), policyPath, sopsPath string) {
	remind := "\nThe minter still encrypts to the old recipients until it loads the new .sops.yaml:\n" +
		"deploy the merged files to the minter, which loads them within 30 seconds (or at once on\n" +
		"SIGHUP), and check new receipts' recipients.\n" + status.Runbook
	if check == nil {
		fmt.Fprintln(io.Stdout, remind)
		return
	}
	fmt.Fprintln(io.Stdout, "\nThe minter (--server):")
	rep, err := check(policyPath, sopsPath)
	if err != nil {
		fmt.Fprintf(io.Stdout, "warning: could not check the minter: %v\n", err)
		fmt.Fprintln(io.Stdout, remind)
		return
	}
	if rep.UpToDate {
		rep.Write(io.Stdout)
		return
	}
	// The reminder says what the report's verdict would, so print only the file lines (review N1).
	for _, l := range rep.Lines {
		fmt.Fprintln(io.Stdout, l)
	}
	fmt.Fprintln(io.Stdout, remind)
}

// rekeyOne re-keys one file, saving a pending copy first when it must be re-sealed after.
func rekeyOne(repo, pending string, op *operator, t *rekeyTarget) error {
	if t.needsReseal() && !t.resume {
		if err := savePending(pending, t.rel, t.data); err != nil {
			return fmt.Errorf("saving its pending re-key copy: %v", err)
		}
	}
	if t.update {
		if err := sopsUpdateKeys(repo, t.rel); err != nil {
			return err
		}
	}
	if t.needsReseal() {
		if err := op.reseal(repo, t.rel); err != nil {
			return fmt.Errorf("re-sealing: %v", err)
		}
		if err := removePending(pending, t.rel); err != nil {
			return fmt.Errorf("removing its pending re-key copy: %v", err)
		}
		fmt.Fprintf(op.ui.Stdout, "re-keyed and re-sealed %s\n", t.rel)
		return nil
	}
	fmt.Fprintf(op.ui.Stdout, "re-keyed %s\n", t.rel)
	return nil
}

// bindsSops reports whether the policy text as it is parses and names sopsData's hash (F86):
// whether it can stay as signed.
func bindsSops(policyData, sopsData []byte) bool {
	p, err := policy.Parse(policyData)
	return err == nil && policy.CheckSopsConfig(p, sopsData) == nil
}

// readPolicyAndRules reads the policy and .sops.yaml for their hosts and rules, the policy as
// mintmark sign would stamp it (F86): a policy edited and not yet signed is still read.
func readPolicyAndRules(policyPath, sopsPath string) (*policy.Policy, *sopsrules.Rules, error) {
	data, err := os.ReadFile(policyPath)
	if err != nil {
		return nil, nil, CannotRun("cannot read the policy: %v", err)
	}
	sopsData, err := os.ReadFile(sopsPath)
	if err != nil {
		return nil, nil, CannotRun("cannot read .sops.yaml: %v", err)
	}
	stamped, _, err := policy.SetSigned(data, policy.SHA256(sopsData))
	if err != nil {
		return nil, nil, CannotRun("%s: %v", policyPath, err)
	}
	return parsePolicyAndRules(policyPath, stamped, sopsPath, sopsData)
}

// parsePolicyAndRules parses policy and .sops.yaml text that policy check has just accepted.
func parsePolicyAndRules(policyPath string, data []byte, sopsPath string, sopsData []byte) (*policy.Policy, *sopsrules.Rules, error) {
	pol, err := policy.Parse(data)
	if err != nil {
		return nil, nil, CannotRun("%s: %v", policyPath, err)
	}
	rules, err := sopsrules.Load(sopsData)
	if err != nil {
		return nil, nil, CannotRun("%s: %v", sopsPath, err)
	}
	return pol, rules, nil
}

// hostGroups names each .sops.yaml rule by the policy's hosts whose sample path it gives
// (research R11).
func hostGroups(pol *policy.Policy, rules *sopsrules.Rules) map[int]string {
	names := map[int][]string{}
	for _, h := range pol.Hosts {
		if i := rules.RuleIndex(pol.SamplePath(h.Name)); i >= 0 {
			names[i] = append(names[i], h.Name)
		}
	}
	out := map[int]string{}
	for i, n := range names {
		out[i] = strings.Join(n, ", ")
	}
	return out
}

// printGroups shows, per host, the recipients added and removed and the files affected.
func printGroups(io *IO, targets []*rekeyTarget) {
	type group struct {
		added, removed []string
		minted, sealed int
	}
	var order []string
	gs := map[string]*group{}
	for _, t := range targets {
		g := gs[t.group]
		if g == nil {
			g = &group{}
			gs[t.group] = g
			order = append(order, t.group)
		}
		for _, r := range t.added {
			if !slices.Contains(g.added, r) {
				g.added = append(g.added, r)
			}
		}
		for _, r := range t.removed {
			if !slices.Contains(g.removed, r) {
				g.removed = append(g.removed, r)
			}
		}
		if t.sealed() {
			g.sealed++
		} else {
			g.minted++
		}
	}
	if len(order) == 0 {
		return
	}
	fmt.Fprintln(io.Stdout, "recipients per host:")
	for _, name := range order {
		g := gs[name]
		fmt.Fprintf(io.Stdout, "  %s: %s minted, %s sealed\n", name, plural(g.minted, "file"), plural(g.sealed, "file"))
		for _, r := range g.added {
			fmt.Fprintf(io.Stdout, "    + %s\n", recipient.Short(r))
		}
		for _, r := range g.removed {
			fmt.Fprintf(io.Stdout, "    - %s\n", recipient.Short(r))
		}
	}
	fmt.Fprintln(io.Stdout)
}

// displayPath shows p relative to the repository when it is inside it.
func displayPath(repo, p string) string {
	if rel, err := filepath.Rel(repo, p); err == nil && !strings.HasPrefix(rel, "..") {
		return filepath.ToSlash(rel)
	}
	return p
}

func sopsUpdateKeys(repo, rel string) error {
	return sopsrunUpdateKeys(context.Background(), repo, rel)
}
