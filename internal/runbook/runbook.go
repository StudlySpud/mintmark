// Package runbook names the operator guide's runbooks in messages, the same way everywhere:
// `docs/operator-guide.md, "<heading>"`. A refusal or error that has a runbook names it, so the
// reader goes from the message straight to the steps that answer it. Every heading here is a
// "## " heading of the guide; this package's test fails when one is not.
package runbook

import "strings"

// Guide is the operator guide's path in the repository.
const Guide = "docs/operator-guide.md"

// The runbooks messages name. Each is a heading of the guide, word for word.
const (
	FirstSetup               = "First setup"
	AddingAHost              = "Adding a host"
	DeployingWithRender      = "Deploying with render"
	ADeployWasRefused        = "A deploy was refused"
	RebuildingAHost          = "Rebuilding a host"
	UpdatingTheMinter        = "Updating the minter after a re-key"
	EditingHandWritten       = "Editing a hand-written secret"
	AddingOrRetiringOperator = "Adding or retiring an operator key"
	ReplacingOperatorKey     = "Replacing an operator key"
	IssuingAToken            = "Issuing a token"
	RotatingAToken           = "Rotating a token"
	RevokingAToken           = "Revoking a token"
	ReplacingSigningKey      = "Replacing the minter's signing key"
	RecoveringTokenStore     = "Recovering an unreadable token store"
	MovingAService           = "Moving a service"
	ApprovingRotation        = "Approving a forbidden rotation"
	DeletingForbidden        = "Deleting a forbidden secret or retiring a service"
	ReusingAMovedName        = "Reusing a name a secret moved away from"
)

// All lists every heading above, for the test that checks them against the guide.
var All = []string{FirstSetup, AddingAHost, DeployingWithRender, ADeployWasRefused, RebuildingAHost,
	UpdatingTheMinter, EditingHandWritten, AddingOrRetiringOperator, ReplacingOperatorKey,
	IssuingAToken, RotatingAToken, RevokingAToken, ReplacingSigningKey, RecoveringTokenStore,
	MovingAService, ApprovingRotation, DeletingForbidden, ReusingAMovedName}

// Ref names runbooks without a label: `docs/operator-guide.md, "A"` or
// `docs/operator-guide.md, "A" and "B"`.
func Ref(headings ...string) string {
	q := make([]string, len(headings))
	for i, h := range headings {
		q[i] = `"` + h + `"`
	}
	var list string
	switch len(q) {
	case 0:
		return Guide
	case 1:
		list = q[0]
	default:
		list = strings.Join(q[:len(q)-1], ", ") + " and " + q[len(q)-1]
	}
	return Guide + ", " + list
}

// See is the sentence a message ends with: `Runbook: docs/operator-guide.md, "A".`, or
// `Runbooks: ...` for more than one.
func See(headings ...string) string {
	label := "Runbook: "
	if len(headings) > 1 {
		label = "Runbooks: "
	}
	return label + Ref(headings...) + "."
}
