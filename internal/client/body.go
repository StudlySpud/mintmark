package client

import (
	"fmt"
	"io"
)

// readBounded reads all of r, or fails when it holds more than max bytes (phase 1 review L2).
// Every read of a server's answer, and of any file a client takes, goes through it: the minter
// may be reached across the internet, so an answer is untrusted and may be any size.
// TestClient_L2_ReadsAreBounded keeps io.ReadAll out of the rest of the package.
func readBounded(r io.Reader, max int64) ([]byte, error) {
	b, err := io.ReadAll(io.LimitReader(r, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, fmt.Errorf("larger than %d bytes", max)
	}
	return b, nil
}
