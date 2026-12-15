package verify

import (
	"strings"
	"testing"

	"github.com/StudlySpud/mintmark/internal/testkit"
)

const indexPath = "hosts/app-host-01/secrets/mintmark.index"

// writeIndex writes the host's index for the files given, each as "path-under-secrets hash".
func (f *fixture) writeIndex(lines ...string) {
	f.t.Helper()
	body := ""
	if len(lines) > 0 {
		body = strings.Join(lines, "\n") + "\n"
	}
	f.r.WriteFile(indexPath, []byte(body))
}

func (f *fixture) indexLine(name string) string {
	f.t.Helper()
	return "myapp/" + name + ".env.sops " + testkit.ContentHash(f.r.ReadFile(host1+name+".env.sops"))
}

// TestVerify_FR026_Check11_Index: check 11. A matching index passes; each kind of mismatch
// fails, naming it and the mintmark index fix (US5 AC3); a folder with no index passes.
func TestVerify_FR026_Check11_Index(t *testing.T) {
	t.Run("no index", func(t *testing.T) {
		f := newFixture(t)
		f.mint("MYAPP_A", testkit.Fields{})
		expectOK(t, f.verify(), 1)
	})
	t.Run("matching", func(t *testing.T) {
		f := newFixture(t)
		f.mint("MYAPP_A", testkit.Fields{})
		f.mint("MYAPP_B", testkit.Fields{})
		f.writeIndex(f.indexLine("MYAPP_A"), f.indexLine("MYAPP_B"))
		expectOK(t, f.verify(), 2)
		expectOK(t, f.verify(host1+"MYAPP_A.env.sops"), 1)
	})
	t.Run("empty index for an empty folder", func(t *testing.T) {
		f := newFixture(t)
		f.r.WriteFile("hosts/app-host-02/secrets/mintmark.index", nil)
		f.mint("MYAPP_A", testkit.Fields{})
		expectOK(t, f.verify(), 1)
	})
	for name, c := range map[string]struct {
		lines   func(f *fixture) []string
		mention string
	}{
		"missing": {func(f *fixture) []string { return []string{f.indexLine("MYAPP_A")} }, "myapp/MYAPP_B.env.sops: missing from the index"},
		"extra": {func(f *fixture) []string {
			return []string{f.indexLine("MYAPP_A"), f.indexLine("MYAPP_B"), "myapp/MYAPP_C.env.sops " + strings.Repeat("ab", 32)}
		}, "myapp/MYAPP_C.env.sops: listed, but no such secret file"},
		"stale": {func(f *fixture) []string {
			return []string{"myapp/MYAPP_A.env.sops " + strings.Repeat("ab", 32), f.indexLine("MYAPP_B")}
		}, "myapp/MYAPP_A.env.sops: the index has an old content hash"},
		"unsorted":  {func(f *fixture) []string { return []string{f.indexLine("MYAPP_B"), f.indexLine("MYAPP_A")} }, "out of order"},
		"malformed": {func(f *fixture) []string { return []string{f.indexLine("MYAPP_A") + " extra", f.indexLine("MYAPP_B")} }, "line 1"},
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			f.mint("MYAPP_A", testkit.Fields{})
			f.mint("MYAPP_B", testkit.Fields{})
			f.writeIndex(c.lines(f)...)
			res := f.verify()
			expectFail(t, res, CheckIndex, indexPath, c.mention, "mintmark index hosts/app-host-01/secrets")
			// Naming one file under the index's folder checks the index too.
			expectFail(t, f.verify(host1+"MYAPP_A.env.sops"), CheckIndex, indexPath)
		})
	}
	t.Run("nested", func(t *testing.T) {
		f := newFixture(t)
		f.mint("MYAPP_A", testkit.Fields{})
		f.writeIndex(f.indexLine("MYAPP_A"))
		f.r.WriteFile(host1+"mintmark.index", []byte("MYAPP_A.env.sops "+testkit.ContentHash(f.r.ReadFile(host1+"MYAPP_A.env.sops"))+"\n"))
		expectFail(t, f.verify(), CheckIndex, host1+"mintmark.index", "inside the folder of "+indexPath)
	})
	t.Run("CRLF", func(t *testing.T) {
		f := newFixture(t)
		f.mint("MYAPP_A", testkit.Fields{})
		f.r.WriteFile(indexPath, []byte(f.indexLine("MYAPP_A")+"\r\n"))
		expectFail(t, f.verify(), CheckLineEndings, indexPath, "mintmark.index -text")
	})
	t.Run("sealed and other formats are listed", func(t *testing.T) {
		f := newFixture(t)
		f.mint("MYAPP_A", testkit.Fields{})
		testkit.EncryptAs(t, f.r, "hosts/app-host-01/secrets/myapp/config.sops.yaml", "yaml", []byte("k: "+testkit.Canary("y")+"\n"))
		f.writeIndex(f.indexLine("MYAPP_A"))
		// Unsealed, it fails pairing first; the index check is reached only for a sound tree, so
		// here it is enough that the index does not hide the missing seal.
		expectFail(t, f.verify(), CheckPairing, "hosts/app-host-01/secrets/myapp/config.sops.yaml")
	})
	t.Run("index outside scope is not read", func(t *testing.T) {
		f := newFixture(t)
		f.mint("MYAPP_A", testkit.Fields{})
		f.r.WriteFile("hosts/app-host-02/secrets/mintmark.index", []byte("bad\n"))
		expectOK(t, f.verify(host1+"MYAPP_A.env.sops"), 1)
		expectFail(t, f.verify(), CheckIndex, "hosts/app-host-02/secrets/mintmark.index")
	})
}
