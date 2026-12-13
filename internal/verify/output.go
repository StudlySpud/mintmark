package verify

import (
	"encoding/json"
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
	default:
		fmt.Fprintf(stdout, "verified: %s, %s\n",
			plural(v.Counts.SecretFiles, "secret file"), plural(v.Counts.Receipts, "receipt"))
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

// JSONFormat names the JSON output's format.
const JSONFormat = "mintmark-verify/v1"

type jsonVerdict struct {
	Format        string   `json:"format"`
	Result        string   `json:"result"`
	Base          any      `json:"base"`
	RotationCheck string   `json:"rotation_check"`
	Counts        Counts   `json:"counts"`
	Changes       any      `json:"changes"`
	Failure       *Failure `json:"failure"`
}

// WriteJSON writes the verdict as one JSON object (verify-cli contract).
func (v *Verdict) WriteJSON(stdout io.Writer) error {
	enc := json.NewEncoder(stdout)
	enc.SetIndent("", "  ")
	return enc.Encode(jsonVerdict{
		Format: JSONFormat, Result: v.Result, RotationCheck: v.RotationCheck,
		Counts: v.Counts, Failure: v.Failure, Base: v.Base,
	})
}
