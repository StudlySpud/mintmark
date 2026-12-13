package verify

import (
	"encoding/json"
	"io"
)

// JSONFormat names the JSON output's format. Fields may be added within it; none is removed or
// changes meaning (verify-cli contract).
const JSONFormat = "mintmark-verify/v1"

type jsonVerdict struct {
	Format        string       `json:"format"`
	Result        string       `json:"result"`
	Base          *Base        `json:"base"`
	RotationCheck string       `json:"rotation_check"`
	OperatorCheck string       `json:"operator_check"`
	Counts        Counts       `json:"counts"`
	Changes       []jsonChange `json:"changes"`
	Failure       *Failure     `json:"failure"`
	TrustChanges  []string     `json:"trust_changes"` // null without --base
}

// jsonChange is a Change with null for the path a deletion or an addition does not have.
type jsonChange struct {
	Kind      string       `json:"kind"`
	MintedFor *string      `json:"minted_for"` // null for a sealed file, as are the four below
	Name      *string      `json:"name"`
	Service   *string      `json:"service"`
	Rotation  *string      `json:"rotation"`
	MintedBy  *string      `json:"minted_by"`
	Path      *string      `json:"path"`
	FromPath  *string      `json:"from_path"`
	Sealed    bool         `json:"sealed"`
	Approval  *ApprovalRef `json:"approval"`
}

func nullable(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

// WriteJSON writes the verdict as one JSON object, in every outcome (FR-014, verify-cli
// contract). changes is null when history was not compared: without --base, or when a check
// before rotation failed.
func (v *Verdict) WriteJSON(stdout io.Writer) error {
	out := jsonVerdict{Format: JSONFormat, Result: v.Result, Base: v.Base, RotationCheck: v.RotationCheck,
		OperatorCheck: v.OperatorCheck, Counts: v.Counts, Failure: v.Failure, TrustChanges: v.TrustChanges}
	if v.Changes != nil {
		out.Changes = make([]jsonChange, 0, len(v.Changes))
		for _, c := range v.Changes {
			out.Changes = append(out.Changes, jsonChange{Kind: c.Kind, MintedFor: nullable(c.MintedFor), Name: nullable(c.Name),
				Service: nullable(c.Service), Rotation: nullable(c.Rotation), MintedBy: nullable(c.MintedBy),
				Path: nullable(c.Path), FromPath: nullable(c.FromPath), Sealed: c.Sealed, Approval: c.Approval})
		}
	}
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(out)
}
