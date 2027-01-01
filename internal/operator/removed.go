package operator

import (
	"fmt"

	"github.com/StudlySpud/mintmark/internal/repopath"
	"github.com/StudlySpud/mintmark/internal/runbook"
	"github.com/StudlySpud/mintmark/internal/sopsfile"
)

// newDataKeyCommand is the line that gives one sealed file a new data key and seals it again, run
// from the repository's root. sops updatekeys, and so rekey and move, keep the data key.
func newDataKeyCommand(rel string) string {
	q, format := repopath.ShellQuote(rel), sopsfile.FormatFor(rel)
	return fmt.Sprintf("sops rotate -i --input-type %s --output-type %s %s && mintmark seal %s", format, format, q, q)
}

// removedNote says what a removed recipient's key can still open, and the order of steps that
// shuts out one that may have leaked (issue #65). sealed and minted are the files that lost a
// recipient; with none, it prints nothing. The operator runs the steps: a new data key changes
// every encrypted value, so rekey doing it could no longer show that only recipients changed.
func removedNote(io *IO, sealed, minted []string) {
	if len(sealed)+len(minted) == 0 {
		return
	}
	p := func(format string, a ...any) { fmt.Fprintf(io.Stdout, format+"\n", a...) }
	p("\nRecipients were removed. A removed key can still open the old copies in Git history and,")
	p("because re-keying keeps each file's data key, through them these files as they are now, and")
	p("any value added to them later. If a removed key may have leaked, commit this change, then, in")
	p("this order:")
	n := 1
	if len(sealed) > 0 {
		p("%d. Give each sealed file a new data key, and seal it (from the repository's root):", n)
		for _, rel := range sealed {
			p("     %s", newDataKeyCommand(rel))
		}
		p("%d. Only then change every value in them, with mintmark edit. A value changed before step %d", n+1, n)
		p("   can still be read with the removed key.")
		n += 2
	}
	if len(minted) > 0 {
		p("%d. Replace each minted secret, with mintmark mint --replace: its new file has its own data", n)
		p("   key. For a rotation: forbidden one, first see %s:", runbook.Ref(runbook.ApprovingRotation))
		for _, rel := range minted {
			p("     %s", rel)
		}
	}
	p("%s", runbook.See(runbook.RebuildingAHost))
}

// lostRecipients are the targets that lose a recipient, sealed and minted apart.
func lostRecipients(targets []*rekeyTarget) (sealed, minted []string) {
	for _, t := range targets {
		switch {
		case len(t.removed) == 0:
		case t.sealed():
			sealed = append(sealed, t.rel)
		default:
			minted = append(minted, t.rel)
		}
	}
	return sealed, minted
}
