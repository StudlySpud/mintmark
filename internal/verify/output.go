package verify

import (
	"fmt"
	"io"
	"strings"
)

// WriteText writes the verdict as the text output of the verify-cli contract. A verdict that
// could not run goes to stderr; everything else to stdout.
func (v *Verdict) WriteText(stdout, stderr io.Writer) {
	switch v.Result {
	case ResultError:
		fmt.Fprintf(stderr, "mintmark verify: %s\n", v.Failure.Message)
		if v.Failure.Hint != "" {
			fmt.Fprintf(stderr, "  hint: %s\n", v.Failure.Hint)
		}
	case ResultFailed:
		f := v.Failure
		fmt.Fprintf(stdout, "FAILED %s: %s\n", f.Check, f.Path)
		fmt.Fprint(stdout, indent(f.Message))
		if f.Hint != "" {
			fmt.Fprint(stdout, indent("hint: "+f.Hint))
		}
		if f.Check == CheckRotation {
			v.writeSummary(stdout) // it shows what the failure is part of
		}
	default:
		v.writeSummary(stdout)
		if len(v.TrustChanges) > 0 {
			fmt.Fprintln(stdout, "TRUST FILES CHANGED, accepted because an operator key from the base signed them. Review them: a")
			fmt.Fprintln(stdout, "signed file can also be an older version restored from history (F59):")
			for _, p := range v.TrustChanges {
				fmt.Fprintf(stdout, "  %s\n", p)
			}
		}
		switch v.OperatorCheck {
		case OperatorCheckSkipped:
			fmt.Fprintln(stdout, "operator check skipped: no operator signers (.mintmark/operator_signers), so no seal or approval can be trusted")
		case OperatorCheckDone:
			fmt.Fprintln(stdout, "operator check done: seals checked against the operator signers")
			for _, sb := range v.Signatures {
				fmt.Fprintf(stdout, "  %s signed by %s (%s)\n", sb.File, sb.Name, sb.Fingerprint)
			}
		}
		for _, w := range v.Warnings {
			fmt.Fprintln(stdout, w)
		}
		seals := ""
		if v.Counts.Seals > 0 {
			seals = ", " + plural(v.Counts.Seals, "seal")
		}
		if v.Counts.Approvals > 0 {
			seals += ", " + plural(v.Counts.Approvals, "approval")
		}
		fmt.Fprintf(stdout, "verified: %s, %s%s\n",
			plural(v.Counts.SecretFiles, "secret file"), plural(v.Counts.Receipts, "receipt"), seals)
		if v.RotationCheck == "skipped" {
			fmt.Fprintln(stdout, "rotation check skipped: no --base given, so history was not compared (F48)")
		}
	}
}

func indent(s string) string {
	var b strings.Builder
	for _, l := range strings.Split(s, "\n") {
		b.WriteString("  " + l + "\n")
	}
	return b.String()
}

func plural(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

// kindLabels are the summary's words for each kind of change.
var kindLabels = map[string]string{
	KindAdded: "added", KindRotated: "rotated", KindRekeyed: "re-keyed", KindMoved: "moved", KindDeleted: "deleted",
	KindChanged: "changed", KindDeletedApproved: "deleted", KindVouched: "vouched",
}

// writeSummary prints the change summary of a --base run (FR-014, verify-cli contract). Each line
// names the kind, the host the secret was minted for and its name, then where it is.
func (v *Verdict) writeSummary(w io.Writer) {
	if v.Base == nil || v.Changes == nil {
		return
	}
	fmt.Fprintf(w, "changes since %s (%s):\n", v.Base.Ref, v.Base.Commit[:min(7, len(v.Base.Commit))])
	if len(v.Changes) == 0 {
		fmt.Fprintln(w, "  no changes to secret files")
		return
	}
	rows := make([][4]string, len(v.Changes))
	var width [3]int
	for i, c := range v.Changes {
		label, detail := kindLabels[c.Kind], ""
		if c.Sealed {
			switch c.Kind {
			case KindDeleted:
				detail = "was " + c.FromPath
			case KindMoved:
				detail = c.Path + ", moved from " + c.FromPath
			default:
				detail = c.Path
			}
			rows[i] = [4]string{label, "sealed", "", detail}
			for j := range width {
				width[j] = max(width[j], len(rows[i][j]))
			}
			continue
		}
		switch c.Kind {
		case KindDeleted:
			if c.Rotation == "forbidden" {
				label = "DELETED (rotation: forbidden)"
			}
			detail = "was " + c.FromPath
		case KindDeletedApproved:
			label = "APPROVED DELETION (rotation: forbidden, by " + c.Approval.AcceptedBy + ": " + c.Approval.Reason + ")"
			detail = "was " + c.FromPath
		case KindAdded:
			detail = c.Path
		case KindVouched:
			label = "VOUCHED FOR BY THE OPERATOR (receipt replaced, by " + c.Approval.AcceptedBy + ")"
			detail = c.Path
		case KindRotated:
			switch {
			case c.Approval != nil:
				rot := c.Rotation // the secret's own: an approved rollback of an allowed one says allowed (final M6 review L2)
				if rot == "" {
					rot = "forbidden"
				}
				label = "ROTATED (rotation: " + rot + ", approved: " + c.Approval.Reason + ")"
			case c.Rotation == "forbidden": // only ever beside a rotation failure
				label = "ROTATED (rotation: forbidden)"
			}
			if c.FromPath != c.Path {
				detail = c.Path + ", was " + c.FromPath
			}
		case KindMoved:
			detail = c.Path + ", moved from " + c.FromPath + "; minted for " + c.MintedFor
		}
		rows[i] = [4]string{label, c.MintedFor, c.Name, detail}
		for j := range width {
			width[j] = max(width[j], len(rows[i][j]))
		}
	}
	for _, r := range rows {
		line := fmt.Sprintf("  %-*s  %-*s  %-*s  %s", width[0], r[0], width[1], r[1], width[2], r[2], r[3])
		fmt.Fprintln(w, strings.TrimRight(line, " "))
	}
}
