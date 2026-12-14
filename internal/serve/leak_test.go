package serve_test

import (
	"io/fs"
	"os"
	"path/filepath"
	"testing"

	"github.com/StudlySpud/mintmark/internal/testkit"
)

// TestMint_F8_NoValueAnywhere: US1 scenario 7. At the most verbose log level, after mints that
// succeed, a dry run and refusals, no generated value is in the log, in any response other than
// inside the encrypted file, or in any file of the data directory. Every value is learned by
// decrypting (testkit.DecryptValues registers it), and the minter's whole output and every
// response body are checked when the test ends.
func TestMint_F8_NoValueAnywhere(t *testing.T) {
	f := newFixture(t)
	f.config += "log:\n  level: debug\n"
	m := f.start()
	tok := f.createToken("agent-cloud", "--hosts", "app-host-01")
	var files [][]byte
	for i := 0; i < 3; i++ {
		out := mintOK(t, m, tok, twoSecrets)
		for _, fl := range out.Files {
			testkit.DecryptValues(t, []byte(fl.File), f.hostKey)
			files = append(files, []byte(fl.Receipt))
		}
	}
	m.Mint(tok, []byte(`{"host":"app-host-01","service":"myapp","dry_run":true,"secrets":[{"name":"MYAPP_X","type":"hex","bytes":16,"rotation":"allowed"}]}`))
	m.Mint(tok, []byte(`{"host":"app-host-01","service":"myapp","secrets":[{"name":"bad","type":"hex","bytes":16,"rotation":"allowed"}]}`))
	m.Mint(tok, []byte(`{"host":"app-host-09","service":"myapp","secrets":[{"name":"MYAPP_X","type":"hex","bytes":16,"rotation":"allowed"}]}`))
	m.Stop()
	testkit.CheckNoLeak(t, append(files, m.Output())...)
	err := filepath.WalkDir(f.data, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(p)
		if err != nil {
			return err
		}
		testkit.CheckNoLeak(t, b)
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if len(logLines(t, m, "mint")) != 6 {
		t.Errorf("%d mint lines for 6 requests (N18):\n%s", len(logLines(t, m, "mint")), testkit.Redact(m.Output()))
	}
}
