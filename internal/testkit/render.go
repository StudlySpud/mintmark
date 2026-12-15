package testkit

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// HostKeys is a throwaway deploy host: its age key (which sops finds through SOPS_AGE_KEY_FILE),
// the recipient files are encrypted to, and its pinned key files and ledger in a folder of its
// own, outside any repository.
type HostKeys struct {
	Dir             string
	AgeKeyFile      string
	Recipient       string // post-quantum
	AllowedSigners  string // the pinned minter keys
	OperatorSigners string // the pinned operator keys
	Ledger          string
	Env             []string // more environment for render, such as a PATH with a stand-in tool
}

// NewHostKeys makes a host with empty pinned files; Pin fills them.
func NewHostKeys(t testing.TB) *HostKeys {
	t.Helper()
	key, rcpt := NewAgeKey(t, true)
	d := t.TempDir()
	h := &HostKeys{Dir: d, AgeKeyFile: key, Recipient: rcpt, AllowedSigners: filepath.Join(d, "allowed_signers"),
		OperatorSigners: filepath.Join(d, "operator_signers"), Ledger: filepath.Join(d, "ledger.json")}
	h.Pin(nil, nil)
	return h
}

// Pin writes the pinned files: minter allowed_signers lines and operator signer entries.
func (h *HostKeys) Pin(minters, operators []string) {
	for f, lines := range map[string][]string{h.AllowedSigners: minters, h.OperatorSigners: operators} {
		data := strings.Join(lines, "\n")
		if data != "" {
			data += "\n"
		}
		if err := os.WriteFile(f, []byte(data), 0o644); err != nil {
			panic(err)
		}
	}
}

// Render runs mintmark render in dir with the host's key and pinned files, then scans its
// output, the ledger and every file under the host's folder and under dir for values, except
// the .env named by --out, the one file allowed to hold them.
func (h *HostKeys) Render(t testing.TB, dir string, args ...string) Result {
	t.Helper()
	full := append([]string{"render", "--allowed-signers", h.AllowedSigners, "--operator-signers", h.OperatorSigners,
		"--ledger", h.Ledger}, args...)
	res := RunEnv(t, dir, append([]string{"SOPS_AGE_KEY_FILE=" + h.AgeKeyFile}, h.Env...), full...)
	out := ""
	for i, a := range args {
		if a == "--out" && i+1 < len(args) {
			out = args[i+1]
			if !filepath.IsAbs(out) {
				out = filepath.Join(dir, out)
			}
		}
	}
	for _, root := range []string{h.Dir, dir} {
		filepath.WalkDir(root, func(p string, d os.DirEntry, err error) error {
			if err != nil || d.IsDir() || p == out || strings.Contains(p, string(filepath.Separator)+".git"+string(filepath.Separator)) {
				return nil
			}
			if b, err := os.ReadFile(p); err == nil {
				CheckNoLeak(t, b)
			}
			return nil
		})
	}
	return res
}
