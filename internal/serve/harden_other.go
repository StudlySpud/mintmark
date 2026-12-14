//go:build !linux

package serve

import "errors"

// harden is supported on Linux only, where the minter runs (N8).
func harden() error {
	return errors.New("mintmark serve runs on Linux only: it cannot protect its memory here (N8)")
}
