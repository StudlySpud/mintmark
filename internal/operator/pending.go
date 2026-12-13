package operator

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
)

// Pending re-key copies (research R10, data-model.md Pending re-key copy): the ciphertext of a
// sealed file that is not dotenv, saved outside the repository before sops updatekeys rewrites
// it, and removed once its new seal is written. A run interrupted in between finds the copy, and
// re-seals the file only if it is that copy with new recipients. Copies are ciphertext, so they
// disclose nothing the repository does not.

// pendingRoot is the directory for one repository's copies, from its absolute path
// (Pending re-key copy.Location).
func pendingRoot(io *IO, repoAbs string) (string, error) {
	state := io.Getenv("XDG_STATE_HOME")
	if state == "" {
		home := io.Getenv("HOME")
		if home == "" {
			return "", errors.New("neither XDG_STATE_HOME nor HOME is set, so there is nowhere to keep a pending re-key copy")
		}
		state = filepath.Join(home, ".local", "state")
	}
	sum := sha256.Sum256([]byte(repoAbs))
	return filepath.Join(state, "mintmark", "pending", hex.EncodeToString(sum[:])), nil
}

func pendingFile(root, rel string) string {
	sum := sha256.Sum256([]byte(rel))
	return filepath.Join(root, hex.EncodeToString(sum[:]))
}

// savePending writes the copy of rel's ciphertext (Pending re-key copy.Content), mode 0600 in a
// 0700 directory.
func savePending(root, rel string, data []byte) error {
	if err := os.MkdirAll(root, 0o700); err != nil {
		return err
	}
	if err := os.Chmod(root, 0o700); err != nil {
		return err
	}
	tmp := pendingFile(root, rel) + ".tmp"
	if err := os.WriteFile(tmp, data, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, pendingFile(root, rel))
}

// loadPending reads rel's copy; nil when there is none.
func loadPending(root, rel string) ([]byte, error) {
	data, err := readBounded(pendingFile(root, rel))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	return data, err
}

// removePending removes rel's copy, and the directory once it is empty (Pending re-key
// copy.Lifetime).
func removePending(root, rel string) error {
	if err := os.Remove(pendingFile(root, rel)); err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	_ = os.Remove(root) // only succeeds when empty
	return nil
}

// afterFile, when set by a test, runs after each file a command changes; an error stops the
// command there, as an interruption would (research R10).
var afterFile func(rel string) error

func stepDone(rel string) error {
	if afterFile != nil {
		return afterFile(rel)
	}
	return nil
}
