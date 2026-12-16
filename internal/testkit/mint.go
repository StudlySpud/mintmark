package testkit

import "testing"

// MintClient runs the mint client, mintmark mint, in dir with env added to the tool
// environment, through RunEnv's leak scan. (Mint, in receipt.go, writes a receipt for a file
// by hand; this one asks a minter.)
func MintClient(t testing.TB, dir string, env []string, args ...string) Result {
	t.Helper()
	return RunEnv(t, dir, env, append([]string{"mint"}, args...)...)
}
