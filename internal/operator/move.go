package operator

import (
	"bytes"
	"fmt"
	"os"
	"path"
	"path/filepath"
	"slices"
	"strings"

	"github.com/StudlySpud/mintmark/internal/gitread"
	"github.com/StudlySpud/mintmark/internal/index"
	"github.com/StudlySpud/mintmark/internal/policy"
	"github.com/StudlySpud/mintmark/internal/sopsfile"
	"github.com/StudlySpud/mintmark/internal/sopsrules"
)

// MoveOptions are mintmark move's flags and arguments.
type MoveOptions struct {
	Repo, Policy, PathTemplate, Key, OperatorSigners string
	Confirm                                          ConfirmOptions
	Source, To                                       string
}

// companions are the files that move with a secret file, unchanged (F79).
var companions = []string{".mint", ".seal", ".accept"}

// moveItem is one secret file to move.
type moveItem struct {
	src, dst *managed // dst is nil until it exists (a second run finds it)
	dstRel   string
}

// Move runs mintmark move (F79, FR-025, FR-026): each file under source goes to the path the
// destination host gives it, with its receipt, seal or approval unchanged, re-keyed for the
// destination; sealed files that are not dotenv are re-sealed. Order per file, so a second run
// can finish (research R10): copy, re-key, re-seal, remove the source.
func Move(io *IO, o MoveOptions) int {
	repo, err := Repo(o.Repo)
	if err != nil {
		return report(io, err)
	}
	abs, err := evalAbs(repo)
	if err != nil {
		return report(io, CannotRun("cannot resolve %s", repo))
	}
	sopsData, err := os.ReadFile(filepath.Join(repo, ".sops.yaml"))
	if err != nil {
		return report(io, CannotRun("cannot read .sops.yaml: %v", err))
	}
	rules, err := sopsrules.Load(sopsData)
	if err != nil {
		return report(io, CannotRun("%v", err))
	}
	defer rules.Close()

	if !policy.ValidHostName(o.To) {
		return report(io, CannotRun("--to %q is not a valid host name (lowercase letters, digits, '.' and '-'). Nothing was moved.", clip(o.To)))
	}
	template := o.PathTemplate
	if template != "" {
		if err := policy.CheckPathTemplate(template); err != nil {
			return report(io, CannotRun("--path-template %v. Nothing was moved.", err))
		}
	} else {
		policyPath := PolicyPath(io, repo, o.Policy)
		pol, prules, err := readPolicyAndRules(policyPath, filepath.Join(repo, ".sops.yaml"))
		if err != nil {
			return report(io, err)
		}
		prules.Close()
		if pol.Host(o.To) == nil {
			return report(io, Failed("%s is not a host in the policy %s: add it (and its .sops.yaml rule) first. Nothing was moved.", o.To, policyPath))
		}
		template = pol.PathTemplate
	}
	destSet, err := rules.RecipientsFor(strings.NewReplacer("{host}", o.To, "{service}", "sample", "{name}", "SAMPLE_NAME").Replace(template))
	if err != nil {
		return report(io, Failed("%s has no .sops.yaml rule for its paths (%v): add one first. Nothing was moved.", o.To, err))
	}

	srcRel, err := repoRel(abs, o.Source)
	if err != nil {
		return report(io, err)
	}
	working, err := gitread.WorkingFiles(repo)
	if err != nil {
		return report(io, CannotRun("cannot list the repository's files: %v", err))
	}
	var srcs []string
	for _, rel := range working {
		if (rel == srcRel || strings.HasPrefix(rel, srcRel+"/")) && isSOPSFile(repo, rel) {
			srcs = append(srcs, rel)
		}
	}
	if len(srcs) == 0 {
		return report(io, CannotRun("%s holds no SOPS-encrypted file. Nothing was moved.", srcRel))
	}

	pending, err := pendingRoot(io, abs)
	if err != nil {
		return report(io, CannotRun("%v", err))
	}
	op, err := loadOperator(io, repo, o.Key, o.OperatorSigners)
	if err != nil {
		return report(io, err)
	}
	var items []*moveItem
	var refusals []string
	refuse := func(rel, format string, a ...any) {
		refusals = append(refusals, rel+": "+fmt.Sprintf(format, a...))
	}
	for _, rel := range srcs {
		m, err := readManaged(repo, rel)
		switch {
		case err != nil:
			refuse(rel, "%v", err)
			continue
		case m == nil:
			refuse(rel, "it has neither a receipt nor a seal: seal it first with mintmark seal")
			continue
		case m.sealed() && m.dotenv != nil:
			refuse(rel, "it is a hand-written .env.sops file: its variables belong to its host, so move them by\n  editing the destination's file with mintmark edit, not with move")
			continue
		}
		if m.needsReseal() {
			if err := m.untrustedSeal(op.signers, true); err != nil {
				refuse(rel, "%v", err)
				continue
			}
		}
		var dst string
		if m.rc != nil {
			dst = strings.NewReplacer("{host}", o.To, "{service}", m.rc.Service, "{name}", m.rc.Name).Replace(template)
		} else if dst, err = swapHost(template, rel, o.To); err != nil {
			refuse(rel, "%v", err)
			continue
		}
		if !cleanRel(dst) {
			refuse(rel, "its destination %q is not a path inside the repository", clip(dst))
			continue
		}
		it := &moveItem{src: m, dstRel: dst}
		if dst == rel {
			refuse(rel, "it is already at %s's path", o.To)
			continue
		}
		if exists(repo, dst) {
			d, err := readBounded(filepath.Join(repo, filepath.FromSlash(dst)))
			if err != nil || !sameSecret(rel, m, d) {
				refuse(rel, "%s already exists and is a different file: move or remove it first", dst)
				continue
			}
			it.dst = &managed{rel: dst, data: d}
		}
		items = append(items, it)
	}
	checkMoveNames(repo, working, items, destSet, refuse)
	// The secrets indexes after the move, checked before anything moves (F81): a destination
	// index to create must not nest with another, and each index must be able to list its file.
	indexes := indexesIn(working)
	var touched, create []string
	for _, it := range items {
		touched = append(touched, it.src.rel, it.dstRel)
		if index.Owner(it.dstRel, indexes) == "" {
			if ix := mirrorIndex(index.Owner(it.src.rel, indexes), it.src.rel, it.dstRel); ix != "" && !slices.Contains(create, ix) {
				create = append(create, ix)
			}
		}
	}
	after := append(slices.Clone(indexes), create...)
	if inner, outer := index.Nested(after); inner != "" {
		refusals = append(refusals, fmt.Sprintf("the move would leave the secrets index %s inside the folder of %s, and an index's\n  folder holds no other index: remove or move one of them first", inner, outer))
	}
	for _, it := range items {
		if ix := index.Owner(it.dstRel, after); ix != "" && !index.Listable(it.dstRel, ix) {
			refuse(it.src.rel, "its destination %s has a path the secrets index %s cannot list (a space, a backslash,\n  a control or non-ASCII character)", clip(it.dstRel), ix)
		}
	}
	if len(refusals) > 0 {
		for _, r := range refusals {
			fmt.Fprintf(io.Stderr, "refused: %s\n", r)
		}
		fmt.Fprintln(io.Stderr, "Nothing was moved.")
		return ExitFailed
	}

	var plan Plan
	for _, it := range items {
		if it.dst == nil {
			plan.Add("copy", it.src.rel, "to "+it.dstRel)
		}
		plan.Add("updatekeys", it.dstRel, "for "+o.To)
		if it.src.needsReseal() {
			plan.Add("reseal", it.dstRel, "whole-file hash changes when re-keyed (F72)")
		}
		plan.Add("remove", it.src.rel, "and its "+strings.Join(present(repo, it.src.rel), ", "))
	}
	for _, it := range items {
		if rc := it.src.rc; rc != nil {
			fmt.Fprintf(io.Stdout, "  %s (minted for %s, rotation: %s) -> %s\n", rc.Name, rc.MintedFor, rc.Rotation, it.dstRel)
		} else {
			fmt.Fprintf(io.Stdout, "  %s (sealed) -> %s\n", it.src.rel, it.dstRel)
		}
	}
	if proceed, code := Confirm(io, &plan, o.Confirm); !proceed {
		return code
	}
	for _, it := range items {
		if err := moveOne(repo, pending, op, it); err != nil {
			return report(io, Failed("%s: %v. Run mintmark move again to finish; it carries on from here.", it.src.rel, err))
		}
		if err := stepDone(it.src.rel); err != nil {
			return report(io, Failed("%s: %v. Run mintmark move again to finish; it carries on from here.", it.src.rel, err))
		}
	}
	if err := refreshIndexes(io, repo, touched, create); err != nil {
		return report(io, Failed("the files were moved, but the secrets index was not updated: %v. Run mintmark index to rewrite it.", err))
	}
	return ClosingVerify(io, repo, true)
}

// moveOne copies, re-keys, re-seals and removes, in that order (research R10).
func moveOne(repo, pending string, op *operator, it *moveItem) error {
	src := filepath.Join(repo, filepath.FromSlash(it.src.rel))
	dst := filepath.Join(repo, filepath.FromSlash(it.dstRel))
	// The companions go first and the secret file last, so a destination file found by a later
	// run has its companions beside it. A later run (it.dst set) still copies any companion
	// missing at the destination, and never overwrites one it already wrote or re-sealed.
	if err := os.MkdirAll(filepath.Dir(dst), 0o755); err != nil {
		return err
	}
	for _, suffix := range append(slices.Clone(companions), "") {
		if it.dst != nil && (suffix == "" || exists(repo, it.dstRel+suffix)) {
			continue
		}
		data, err := os.ReadFile(src + suffix)
		if os.IsNotExist(err) && suffix != "" {
			continue
		}
		if err != nil {
			return err
		}
		if err := writeLike(src+suffix, dst+suffix, data); err != nil {
			return err
		}
	}
	if it.src.needsReseal() {
		if err := savePending(pending, it.dstRel, it.src.data); err != nil {
			return fmt.Errorf("saving its pending re-key copy: %v", err)
		}
	}
	if err := sopsUpdateKeys(repo, it.dstRel); err != nil {
		return err
	}
	if it.src.needsReseal() {
		if err := op.reseal(repo, it.dstRel); err != nil {
			return fmt.Errorf("re-sealing %s: %v", it.dstRel, err)
		}
		if err := removePending(pending, it.dstRel); err != nil {
			return err
		}
	}
	for _, suffix := range append([]string{""}, companions...) {
		if err := os.Remove(src + suffix); err != nil && !os.IsNotExist(err) {
			return err
		}
	}
	fmt.Fprintf(op.ui.Stdout, "moved %s to %s\n", it.src.rel, it.dstRel)
	return nil
}

// writeLike writes data to dst with src's permissions.
func writeLike(src, dst string, data []byte) error {
	mode := os.FileMode(0o644)
	if fi, err := os.Stat(src); err == nil {
		mode = fi.Mode().Perm()
	}
	return os.WriteFile(dst, data, mode)
}

// present lists the companions rel has.
func present(repo, rel string) []string {
	var out []string
	for _, s := range companions {
		if exists(repo, rel+s) {
			out = append(out, path.Base(rel)+s)
		}
	}
	return out
}

// sameSecret reports whether dst, found at the destination by a second run, is src copied there,
// re-keyed or not: for dotenv the same content hash, for other formats the same file in every
// part but its recipients (research R10).
func sameSecret(rel string, src *managed, dst []byte) bool {
	if bytes.Equal(src.data, dst) {
		return true
	}
	if src.dotenv != nil {
		d, err := sopsfile.Parse(rel, dst)
		return err == nil && d.ContentHash == src.dotenv.ContentHash
	}
	return sopsfile.SameExceptRecipients(rel, src.data, dst)
}

// swapHost puts host in place of the host segment of rel, where the path template has {host}.
func swapHost(template, rel, host string) (string, error) {
	prefix, _, ok := strings.Cut(template, "{host}")
	if !ok || strings.ContainsAny(prefix, "{}") || !strings.HasPrefix(rel, prefix) {
		return "", fmt.Errorf("it is not under the path template's host directory (%s{host}/...), so its destination is not known", prefix)
	}
	_, rest, ok := strings.Cut(strings.TrimPrefix(rel, prefix), "/")
	if !ok {
		return "", fmt.Errorf("it is not under a host directory")
	}
	return prefix + host + "/" + rest, nil
}

// checkMoveNames refuses a move that would put a variable name on the destination host twice
// (F14 check 9): among the files already encrypted to the destination's recipients, and the
// files moved.
func checkMoveNames(repo string, working []string, items []*moveItem, destSet []string, refuse func(string, string, ...any)) {
	moving := map[string]bool{}
	for _, it := range items {
		moving[it.src.rel], moving[it.dstRel] = true, true
	}
	owner := map[string]string{}
	for _, rel := range working {
		if moving[rel] || sopsfile.FormatFor(rel) != sopsfile.FormatDotenv {
			continue
		}
		data, err := readBounded(filepath.Join(repo, filepath.FromSlash(rel)))
		if err != nil || sopsfile.Detect(data) != sopsfile.Dotenv {
			continue
		}
		f, err := sopsfile.Parse(rel, data)
		if err != nil {
			if f, err = sopsfile.ParseSealed(rel, data); err != nil {
				continue
			}
		}
		if !slices.Equal(f.RecipientSet, destSet) {
			continue
		}
		for _, v := range f.Variables {
			owner[v] = rel
		}
	}
	for _, it := range items {
		if it.src.dotenv == nil {
			continue
		}
		for _, v := range it.src.dotenv.Variables {
			if prev, ok := owner[v]; ok {
				refuse(it.src.rel, "the destination host already has %s, in %s: a host's secrets must not define a name twice", v, prev)
				continue
			}
			owner[v] = it.src.rel
		}
	}
}

// cleanRel reports whether rel is a clean relative path that stays inside the repository.
func cleanRel(rel string) bool {
	return rel != "" && path.Clean(rel) == rel && !path.IsAbs(rel) && rel != ".." && !strings.HasPrefix(rel, "../")
}

// clip shortens a value quoted in a refusal.
func clip(v string) string {
	if len(v) > 64 {
		return v[:60] + "…"
	}
	return v
}
