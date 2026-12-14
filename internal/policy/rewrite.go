package policy

import (
	"bytes"
	"errors"
	"fmt"
	"strconv"

	"go.yaml.in/yaml/v3"

	"github.com/StudlySpud/mintmark/internal/yamlstrict"
)

// Stamp is what SetSigned set: the serial before (0 when the policy had none) and after.
type Stamp struct {
	OldSerial, NewSerial uint64
	SopsConfigSHA256     string
}

// SetSigned returns the policy text as mintmark sign signs it (F86, research R12): serial set to
// its current value plus one (1 when it has none) and sops_config_sha256 set to sopsHash. Only
// those two lines change; every other byte, comments included, is kept. A missing key is added
// at the end of the file. Each key, when present, must be a top-level key on a line of its own
// with its value; anything else is refused, never rewritten.
func SetSigned(data []byte, sopsHash string) ([]byte, Stamp, error) {
	var st Stamp
	if !sha256Hex.MatchString(sopsHash) {
		return nil, st, errors.New("not a SHA-256")
	}
	root, err := yamlstrict.Root(data, MaxSize, "1 MiB")
	if err != nil {
		return nil, st, asError(err)
	}
	keys, keyNodes, vals, err := yamlstrict.Mapping(root, "the policy")
	if err != nil {
		return nil, st, asError(err)
	}
	lines := bytes.SplitAfter(data, []byte("\n"))
	set := map[string]string{}
	at := map[string]int{} // key -> 0-based line index
	for i, k := range keys {
		if k != "serial" && k != "sops_config_sha256" {
			continue
		}
		kn, v := keyNodes[i], vals[i]
		if kn.Column != 1 || v.Kind != yaml.ScalarNode || v.Line != kn.Line || root.Style&yaml.FlowStyle != 0 {
			return nil, st, asError(yamlstrict.At(kn, "%s must be a top-level key with its value on the same line, so mintmark sign can set it", k))
		}
		at[k] = kn.Line - 1
		// The line is replaced whole, so its value must be all on it: a plain hash, never a
		// quoted or multi-line value whose other lines would be left behind.
		if k == "sops_config_sha256" && (v.Style != 0 || !sha256Hex.MatchString(v.Value)) {
			return nil, st, asError(yamlstrict.At(v, "sops_config_sha256 must be 64 lowercase hex digits, unquoted, so mintmark sign can replace it"))
		}
		if k == "serial" {
			if st.OldSerial, err = yamlstrict.Uint(v, k, MaxSerial); err != nil {
				return nil, st, asError(err)
			}
		}
	}
	if st.OldSerial == MaxSerial {
		return nil, st, fmt.Errorf("serial is %d, the largest allowed: it cannot be increased", MaxSerial)
	}
	st.NewSerial, st.SopsConfigSHA256 = st.OldSerial+1, sopsHash
	set["serial"] = "serial: " + strconv.FormatUint(st.NewSerial, 10)
	set["sops_config_sha256"] = "sops_config_sha256: " + sopsHash

	var out bytes.Buffer
	for i, l := range lines {
		replaced := false
		for _, k := range []string{"serial", "sops_config_sha256"} {
			if n, ok := at[k]; ok && n == i {
				out.WriteString(set[k] + keepComment(l) + "\n")
				replaced = true
			}
		}
		if !replaced {
			out.Write(l)
		}
	}
	for _, k := range []string{"serial", "sops_config_sha256"} {
		if _, ok := at[k]; !ok {
			if out.Len() > 0 && !bytes.HasSuffix(out.Bytes(), []byte("\n")) {
				out.WriteByte('\n')
			}
			out.WriteString(set[k] + "\n")
		}
	}
	return out.Bytes(), st, nil
}

// keepComment returns a trailing " # comment" of a one-line "key: value" line, or "". The value
// is a serial or a hash, which hold no '#', so the first " #" starts the comment.
func keepComment(line []byte) string {
	line = bytes.TrimRight(line, "\n")
	if i := bytes.Index(line, []byte(" #")); i >= 0 {
		return string(line[i:])
	}
	return ""
}
