package verify

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/StudlySpud/mintmark/internal/testkit"
)

func TestVerify_FR016_CannotRun(t *testing.T) {
	f := newFixture(t)
	f.mint("MYAPP_JWT_SECRET", testkit.Fields{})
	dir := t.TempDir()
	for name, c := range map[string]struct {
		args []string
		msg  string
	}{
		"unknown flag":               {[]string{"--frobnicate"}, "frobnicate"},
		"flag of a later milestone":  {[]string{"--signed-by", "x"}, "signed-by"},
		"repeated flag":              {[]string{"--json", "--json"}, "more than once"},
		"repeated value flag":        {[]string{"--repo", ".", "--repo", "."}, "more than once"},
		"flag after a path":          {[]string{"hosts", "--json"}, "flags must come first"},
		"missing path":               {[]string{"nowhere"}, "does not exist"},
		"path outside":               {[]string{"../x"}, "outside the repository"},
		"absolute path":              {[]string{"/etc"}, "relative"},
		"unreadable allowed_signers": {[]string{"--allowed-signers", dir}, "--allowed-signers"},
		"missing allowed_signers":    {[]string{"--allowed-signers", filepath.Join(dir, "none")}, "--allowed-signers"},
		"repo not a Git checkout":    {[]string{"--repo", dir}, "not a Git checkout"},
		"repo without .sops.yaml":    {[]string{"--repo", testkit.NewRepo(t).Dir}, "no .sops.yaml"},
		"repo below the top":         {[]string{"--repo", f.r.Path("hosts")}, "not its top"},
		"broken .sops.yaml":          {[]string{"--repo", brokenRules(t)}, ".sops.yaml"},
		"repo not a directory":       {[]string{"--repo", filepath.Join(dir, "none")}, "not a directory"},
	} {
		t.Run(name, func(t *testing.T) {
			expectCannotRun(t, f.verify(c.args...), c.msg)
		})
	}
}

func TestVerify_FR016_BadTrustFiles(t *testing.T) {
	t.Run("no allowed_signers", func(t *testing.T) {
		f := newFixture(t)
		f.mint("MYAPP_JWT_SECRET", testkit.Fields{})
		f.remove(DefaultAllowedSigners)
		expectCannotRun(t, f.verify(), "no .mintmark/allowed_signers")
	})
	t.Run("no allowed_signers, only sealed files", func(t *testing.T) {
		// Before the minter's first start: the operator's seals are checked, no minter key is trusted.
		f := newFixture(t)
		op := testkit.NewOperatorKey(t)
		f.r.WriteOperatorSigners(testkit.OperatorSigner(op.PublicKey))
		testkit.SignFile(t, f.r, ".sops.yaml", op.Signer(), testkit.NSSops)
		f.remove(DefaultAllowedSigners)
		res := f.verify()
		if res.Code != 0 || !strings.Contains(string(res.Stderr), "no .mintmark/allowed_signers yet") {
			t.Fatalf("exit %d\n%s%s", res.Code, res.Stdout, res.Stderr)
		}
		// One receipt is enough to need the minter's key: never verified without it.
		f.mint("MYAPP_JWT_SECRET", testkit.Fields{})
		expectCannotRun(t, f.verify(), "there are receipts to check")
	})
	t.Run("malformed allowed_signers", func(t *testing.T) {
		f := newFixture(t)
		f.mint("MYAPP_JWT_SECRET", testkit.Fields{})
		f.r.WriteAllowedSigners("# ok", "mint-01 cert-authority "+f.pub)
		expectCannotRun(t, f.verify(), "allowed_signers line 2")
	})
	t.Run("symlinked .sops.yaml", func(t *testing.T) {
		f := newFixture(t)
		f.mint("MYAPP_JWT_SECRET", testkit.Fields{})
		if err := os.Rename(f.r.Path(".sops.yaml"), f.r.Path("rules.yaml")); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("rules.yaml", f.r.Path(".sops.yaml")); err != nil {
			t.Fatal(err)
		}
		expectCannotRun(t, f.verify(), "symbolic link")
	})
}

func TestVerify_FR016_NotAGitCheckout(t *testing.T) {
	f := newFixture(t)
	f.mint("MYAPP_JWT_SECRET", testkit.Fields{})
	if err := os.RemoveAll(f.r.Path(".git")); err != nil {
		t.Fatal(err)
	}
	expectCannotRun(t, f.verify(), "not a Git checkout")
}

func TestVerify_FR010a_AllowedSignersFlag(t *testing.T) {
	f := newFixture(t)
	f.mint("MYAPP_JWT_SECRET", testkit.Fields{})
	pinned := filepath.Join(t.TempDir(), "allowed_signers")
	if err := os.WriteFile(pinned, f.r.ReadFile(DefaultAllowedSigners), 0o644); err != nil {
		t.Fatal(err)
	}
	// The repository's copy now trusts someone else; the pinned file decides.
	_, other := testkit.NewSigningKey(t)
	f.r.WriteAllowedSigners(testkit.AllowedSigner("mint-01", other))
	expectFail(t, f.verify(), CheckSignature, host1+"MYAPP_JWT_SECRET.env.sops.mint")
	expectOK(t, f.verify("--allowed-signers", pinned), 1)
	f.remove(DefaultAllowedSigners)
	expectOK(t, f.verify("--allowed-signers", pinned), 1)
}

func TestVerify_RepoFlag(t *testing.T) {
	f := newFixture(t)
	f.mint("MYAPP_JWT_SECRET", testkit.Fields{})
	expectOK(t, testkit.Verify(t, t.TempDir(), "--repo", f.r.Dir), 1)
}

func TestVerify_R9_PathArguments(t *testing.T) {
	f := newFixture(t)
	f.r.WriteSopsYAML(testkit.Rule{PathRegex: `^hosts/`, Age: f.rcpts})
	f.mint("MYAPP_JWT_SECRET", testkit.Fields{})
	bad := "hosts/app-host-02/secrets/myapp/MYAPP_JWT_SECRET.env.sops"
	testkit.Encrypt(t, f.r, bad, "OTHER_KEY", testkit.Canary("bad")) // no receipt
	expectFail(t, f.verify(), CheckPairing, bad)

	// Checks 1 to 6 and 10 are narrowed to the paths given.
	expectOK(t, f.verify("hosts/app-host-01"), 1)
	expectOK(t, f.verify("--", "hosts/app-host-01/"), 1)
	expectFail(t, f.verify("hosts/app-host-02"), CheckPairing, bad)

	// Naming one secret file, or its receipt, checks the file against its receipt.
	good := host1 + "MYAPP_JWT_SECRET.env.sops"
	expectOK(t, f.verify(good), 1)
	expectOK(t, f.verify(good+".mint"), 1)
	saved := f.r.ReadFile(good)
	testkit.Encrypt(t, f.r, good, "MYAPP_JWT_SECRET", testkit.Canary("other")) // no new receipt
	expectFail(t, f.verify(good), CheckContentHash, good)
	expectFail(t, f.verify(good+".mint"), CheckContentHash, good)
	f.r.WriteFile(good, saved)

	// Duplicates (check 9) always considers the whole repository.
	dup := "hosts/app-host-02/secrets/other/MYAPP_JWT_SECRET.env.sops"
	f.remove(bad)
	testkit.Encrypt(t, f.r, dup, "MYAPP_JWT_SECRET", testkit.Canary("dup"))
	f.receipt(dup, testkit.Fields{})
	res := f.verify("hosts/app-host-01")
	if res.Code != 1 || !strings.HasPrefix(string(res.Stdout), "FAILED duplicates: ") {
		t.Errorf("duplicates outside the path arguments were not found:\n%s", res.Stdout)
	}
}

// brokenRules returns a Git checkout whose .sops.yaml does not parse and which holds no secret
// file: a broken trust file is "could not run", not a pass for want of files to check.
func brokenRules(t *testing.T) string {
	r := testkit.NewRepo(t)
	r.WriteFile(".sops.yaml", []byte("creation_rules: [\n"))
	r.WriteFile(".mintmark/allowed_signers", []byte(""))
	return r.Dir
}
