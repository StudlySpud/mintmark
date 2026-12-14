package operator

import (
	"fmt"
	"io/fs"
	"os"

	"github.com/StudlySpud/mintmark/internal/signers"
)

// policyFileMode is the mode mintmark sign and rekey keep when they rewrite the policy (F86). A
// policy that is a symbolic link is refused rather than replaced by a regular file: the operator
// signs the file it points to.
func policyFileMode(path string) (fs.FileMode, error) {
	fi, err := os.Lstat(path)
	if err != nil {
		return 0, err
	}
	if fi.Mode()&fs.ModeSymlink != 0 {
		target, _ := os.Readlink(path)
		return 0, fmt.Errorf("%s is a symbolic link (to %s): mintmark sets its serial and hash, so give the file itself", path, target)
	}
	if !fi.Mode().IsRegular() {
		return 0, fmt.Errorf("%s is not a regular file", path)
	}
	return fi.Mode().Perm(), nil
}

// writePolicyFile replaces the policy with data, atomically, keeping its mode.
func writePolicyFile(path string, data []byte) error {
	mode, err := policyFileMode(path)
	if err != nil {
		return err
	}
	return signers.WriteAtomic(path, data, mode)
}
