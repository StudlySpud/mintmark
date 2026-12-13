package operator

import (
	"bufio"
	"fmt"
	"strings"
)

// Action is one step of a plan: sign, updatekeys, reseal, copy, remove or seal, on a path, with
// an optional detail (for example the recipients a re-key adds and removes).
type Action struct {
	Kind   string
	Path   string
	Detail string
}

// Plan is what a command will do, shown before it asks (data-model.md Plan). Every action is safe
// to repeat, so a plan recomputed after an interruption holds only what is left.
type Plan struct {
	Actions []Action
	Notes   []string // lines printed after the actions, such as touches needed
}

// Add appends an action.
func (p *Plan) Add(kind, path, detail string) {
	p.Actions = append(p.Actions, Action{Kind: kind, Path: path, Detail: detail})
}

// Note appends a note.
func (p *Plan) Note(format string, a ...any) {
	p.Notes = append(p.Notes, fmt.Sprintf(format, a...))
}

// Empty reports whether there is nothing to do.
func (p *Plan) Empty() bool { return len(p.Actions) == 0 }

// Print writes the plan, one action per line, kinds aligned.
func (p *Plan) Print(io *IO) {
	if p.Empty() {
		fmt.Fprintln(io.Stdout, "Nothing to do.")
		return
	}
	width := 0
	for _, a := range p.Actions {
		width = max(width, len(a.Kind))
	}
	fmt.Fprintln(io.Stdout, "Plan:")
	for _, a := range p.Actions {
		line := fmt.Sprintf("  %-*s  %s", width, a.Kind, a.Path)
		if a.Detail != "" {
			line += "  " + a.Detail
		}
		fmt.Fprintln(io.Stdout, line)
	}
	for _, n := range p.Notes {
		fmt.Fprintln(io.Stdout, n)
	}
}

// ConfirmOptions are the --yes and --dry-run flags.
type ConfirmOptions struct {
	Yes, DryRun bool
}

// Confirm shows the plan and decides whether to carry it out (research R15). It returns proceed
// and, when not proceeding, the exit status: 0 for an empty plan or --dry-run, 1 when the
// operator declines, 2 when there is no terminal to ask on and no --yes.
func Confirm(io *IO, p *Plan, o ConfirmOptions) (proceed bool, code int) {
	p.Print(io)
	switch {
	case p.Empty():
		return false, ExitOK
	case o.DryRun:
		fmt.Fprintln(io.Stdout, "Dry run: nothing was changed.")
		return false, ExitOK
	case o.Yes:
		return true, ExitOK
	case !io.IsTerminal():
		fmt.Fprintln(io.Stderr, "No terminal to ask on: give --yes to proceed, or --dry-run to see the plan only. Nothing was changed.")
		return false, ExitCannotRun
	}
	fmt.Fprint(io.Stdout, "Proceed? [y/N] ")
	answer, _ := bufio.NewReader(io.Stdin).ReadString('\n')
	switch strings.ToLower(strings.TrimSpace(answer)) {
	case "y", "yes":
		return true, ExitOK
	}
	fmt.Fprintln(io.Stdout, "Declined: nothing was changed.")
	return false, ExitFailed
}
