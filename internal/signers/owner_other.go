//go:build !unix

package signers

import (
	"io/fs"
	"os"
)

// keepOwner does nothing where files have no Unix owner.
func keepOwner(*os.File, fs.FileInfo, fs.FileMode) error { return nil }
