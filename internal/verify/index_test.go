package verify

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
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
		f := newSealFixture(t)
		f.mint("MYAPP_A", testkit.Fields{})
		yml := "hosts/app-host-01/secrets/myapp/config.sops.yaml"
		testkit.EncryptAs(t, f.r, yml, "yaml", []byte("k: "+testkit.Canary("y")+"\n"))
		f.seal(yml, testkit.SealFields{})
		f.writeIndex(f.indexLine("MYAPP_A"))
		expectFail(t, f.verify(), CheckIndex, indexPath, "myapp/config.sops.yaml: missing from the index", "mintmark index hosts/app-host-01/secrets")
		sum := sha256.Sum256(f.r.ReadFile(yml))
		f.writeIndex(f.indexLine("MYAPP_A"), "myapp/config.sops.yaml "+hex.EncodeToString(sum[:]))
		if res := f.verify(); res.Code != 0 || !strings.Contains(string(res.Stdout), "verified: 2 secret files, 1 receipt, 1 seal") {
			t.Errorf("exit %d:\n%s", res.Code, res.Stdout)
		}
	})
	t.Run("a path the index cannot list", func(t *testing.T) {
		f := newSealFixture(t)
		f.mint("MYAPP_A", testkit.Fields{})
		odd := "hosts/app-host-01/secrets/my app/config.sops.yaml"
		testkit.EncryptAs(t, f.r, odd, "yaml", []byte("k: "+testkit.Canary("y")+"\n"))
		f.seal(odd, testkit.SealFields{})
		f.writeIndex(f.indexLine("MYAPP_A"))
		res := f.verify()
		expectFail(t, res, CheckIndex, odd, "Rename it", "then run mintmark index hosts/app-host-01/secrets")
		if strings.Contains(string(res.Stdout), "hint: Run mintmark index") {
			t.Errorf("the hint offers mintmark index alone, which cannot fix this:\n%s", res.Stdout)
		}
	})
	t.Run("index outside scope is not read", func(t *testing.T) {
		f := newFixture(t)
		f.mint("MYAPP_A", testkit.Fields{})
		f.r.WriteFile("hosts/app-host-02/secrets/mintmark.index", []byte("bad\n"))
		expectOK(t, f.verify(host1+"MYAPP_A.env.sops"), 1)
		expectFail(t, f.verify(), CheckIndex, "hosts/app-host-02/secrets/mintmark.index")
	})
}

// TestVerify_Review_M2_DeletedIndex: with --base, a change that deletes an index while its
// folder still holds secret files fails check 11, naming the fix; deleting the index with every
// secret file under it passes; without --base nothing is compared.
func TestVerify_Review_M2_DeletedIndex(t *testing.T) {
	setup := func(t *testing.T) *fixture {
		f := newFixture(t)
		f.mint("MYAPP_A", testkit.Fields{Rotation: "allowed"})
		f.mint("MYAPP_B", testkit.Fields{Rotation: "allowed"})
		f.writeIndex(f.indexLine("MYAPP_A"), f.indexLine("MYAPP_B"))
		f.commitBase()
		return f
	}
	rm := func(f *fixture, rels ...string) {
		for _, p := range rels {
			if err := os.Remove(f.r.Path(p)); err != nil {
				f.t.Fatal(err)
			}
		}
	}
	t.Run("deleted while secrets remain", func(t *testing.T) {
		f := setup(t)
		rm(f, indexPath)
		expectFail(t, f.verify("--base", "main"), CheckIndex, indexPath, "this change deletes it", "mintmark index hosts/app-host-01/secrets", "F81")
		expectOK(t, f.verify(), 2)
	})
	t.Run("moved up a level in the same change", func(t *testing.T) {
		f := setup(t)
		rm(f, indexPath)
		up := "hosts/app-host-01/mintmark.index"
		lines := "secrets/" + f.indexLine("MYAPP_A") + "\nsecrets/" + f.indexLine("MYAPP_B") + "\n"
		f.r.WriteFile(up, []byte(lines))
		if res := f.verify("--base", "main"); res.Code != 0 {
			t.Errorf("exit %d:\n%s", res.Code, res.Stdout)
		}
		// The new index must still be right: a wrong one fails as any index would.
		f.r.WriteFile(up, []byte("secrets/"+f.indexLine("MYAPP_A")+"\n"))
		expectFail(t, f.verify("--base", "main"), CheckIndex, up, "myapp/MYAPP_B.env.sops: missing from the index")
	})
	t.Run("moved down, but one file left unlisted", func(t *testing.T) {
		f := setup(t)
		rm(f, indexPath)
		f.r.WriteFile("hosts/app-host-01/secrets/myapp/mintmark.index", []byte("MYAPP_A.env.sops "+strings.Fields(f.indexLine("MYAPP_A"))[1]+"\nMYAPP_B.env.sops "+strings.Fields(f.indexLine("MYAPP_B"))[1]+"\n"))
		testkit.Encrypt(t, f.r, "hosts/app-host-01/secrets/other/MYAPP_C.env.sops", "MYAPP_C", testkit.Canary("c"))
		f.receipt("hosts/app-host-01/secrets/other/MYAPP_C.env.sops", testkit.Fields{})
		expectFail(t, f.verify("--base", "main"), CheckIndex, indexPath, "this change deletes it", "other/MYAPP_C.env.sops")
	})
	t.Run("deleted with every secret under it", func(t *testing.T) {
		f := setup(t)
		rm(f, indexPath, host1+"MYAPP_A.env.sops", host1+"MYAPP_A.env.sops.mint", host1+"MYAPP_B.env.sops", host1+"MYAPP_B.env.sops.mint")
		if res := f.verify("--base", "main"); res.Code != 0 {
			t.Errorf("exit %d:\n%s", res.Code, res.Stdout)
		}
	})
}
