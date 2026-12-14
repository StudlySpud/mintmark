package serve

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"

	"github.com/StudlySpud/mintmark/internal/signers"
)

// serialFile is the policy serial record in the data directory (F86, research R4).
const serialFile = "policy-state.json"

// serialRecord is the greatest policy serial the minter has loaded, with that policy's hash
// (data-model.md Policy serial record.serial, Policy serial record.policy_sha256).
type serialRecord struct {
	Serial       uint64 `json:"serial"`
	PolicySHA256 string `json:"policy_sha256"`
}

// serialOutcome is what checkSerial decided.
type serialOutcome int

const (
	serialFirst   serialOutcome = iota // no record: accepted and written
	serialNewer                        // greater: accepted and written
	serialSame                         // equal, same hash: accepted, unchanged
	serialRefused                      // lower, or equal with another hash: not ready
)

// checkSerial applies the record to a policy that has passed every other check, writing the
// record when the policy is accepted with a new serial. reason explains a refusal; err is a
// record that cannot be read or written, which also leaves the minter not ready.
func checkSerial(dataDir string, serial uint64, hash string) (out serialOutcome, reason string, err error) {
	path := filepath.Join(dataDir, serialFile)
	rec, err := readSerial(path)
	if err != nil {
		return serialRefused, "", err
	}
	next := &serialRecord{Serial: serial, PolicySHA256: hash}
	out, reason = serialVerdict(rec, serial, hash)
	if out == serialSame || out == serialRefused {
		return out, reason, nil
	}
	data, _ := json.Marshal(next)
	if err := signers.WriteAtomic(path, append(data, '\n'), 0o600); err != nil {
		return serialRefused, "", fmt.Errorf("cannot write %s: %v", path, err)
	}
	return out, "", nil
}

// serialVerdict compares a policy's serial and hash with the record (nil: none), changing
// nothing.
func serialVerdict(rec *serialRecord, serial uint64, hash string) (serialOutcome, string) {
	switch {
	case rec == nil:
		return serialFirst, ""
	case serial > rec.Serial:
		return serialNewer, ""
	case serial == rec.Serial && hash == rec.PolicySHA256:
		return serialSame, ""
	case serial == rec.Serial:
		return serialRefused, fmt.Sprintf("the policy has serial %d, as the last policy this minter loaded, but other content (F86): "+
			"two policies were signed with one serial; sign the policy again with mintmark sign, which sets the next serial", serial)
	default:
		return serialRefused, fmt.Sprintf("the policy has serial %d, lower than %d, the greatest this minter has loaded (F86): "+
			"an older policy may have been restored; deploy the current one", serial, rec.Serial)
	}
}

// readSerial reads the record strictly: one object with exactly its two fields. A missing file
// is no record; anything else unreadable is an error, never a fresh start.
func readSerial(path string) (*serialRecord, error) {
	f, err := os.Open(path)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("cannot read %s: %v", path, err)
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, 4097))
	if err != nil || len(data) > 4096 {
		return nil, fmt.Errorf("cannot read %s: too large or unreadable", path)
	}
	bad := func() (*serialRecord, error) {
		return nil, fmt.Errorf("%s is not a valid serial record: restore it from a backup, or, only if the policy in use is the one meant, remove it (F86)", path)
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil || len(raw) != 2 {
		return bad()
	}
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	var rec serialRecord
	if err := dec.Decode(&rec); err != nil || dec.More() || rec.Serial == 0 || !isHex64(rec.PolicySHA256) {
		return bad()
	}
	return &rec, nil
}

func isHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}
