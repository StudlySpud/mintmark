package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"github.com/StudlySpud/mintmark/internal/testkit"
)

// TestLeak_M6_Mint: N2, T052. Every exit path of mintmark mint, in text and --json, prints no
// value, and neither does the secrets index it writes: the values the minter generated are read
// back with the operator's age key and registered, then every output so far is scanned again.
func TestLeak_M6_Mint(t *testing.T) {
	e := newMintEnv(t)
	var outs []string
	keep := func(r result) { outs = append(outs, r.stdout, r.stderr) }
	keep(e.mint(t, append([]string{"--dry-run"}, twoSecrets...)...))
	keep(e.mint(t, append([]string{"--json"}, twoSecrets...)...))
	keep(e.mint(t, twoSecrets...))                                             // refused: files exist
	keep(e.mint(t, append([]string{"--json"}, twoSecrets...)...))              // refused, as JSON
	keep(e.mint(t, append([]string{"--replace", "--json"}, twoSecrets...)...)) // forbidden: refused by the minter
	keep(e.mint(t, "--host", "app-host-02", "--service", "myapp", "--secret", "MYAPP_JWT_SECRET:base64",
		"--rotation", "allowed", "--replace")) // a rotation
	keep(e.mint(t, "--list-hosts"))
	keep(e.mint(t, "--list-types", "--json"))
	keep(e.mint(t, "--host", "app-host-02", "--service", "myapp", "--secret", "bad name:base64", "--rotation", "allowed"))
	t.Setenv(mintTokenEnv, "mmk_tok_notavalidtokenatallxx")
	keep(e.mint(t, append([]string{"--json"}, twoSecrets...)...)) // unauthorized

	// The minted values, read back with the operator's age key.
	for _, n := range []string{"MYAPP_DATA_KEY", "MYAPP_JWT_SECRET"} {
		cmd := exec.Command("sops", "--disable-version-check", "decrypt", "--input-type", "dotenv", "--output-type", "dotenv",
			e.repo.Path(svc2+n+".env.sops"))
		cmd.Env = append(os.Environ(), "SOPS_AGE_KEY_FILE="+e.repo.opAge)
		out, err := cmd.Output()
		if err != nil {
			t.Fatalf("decrypting %s: %v", n, err)
		}
		_, v, _ := strings.Cut(strings.TrimSpace(string(out)), "=")
		testkit.RegisterValue(t, v)
	}
	for _, o := range outs {
		testkit.CheckNoLeak(t, []byte(o))
	}
	testkit.CheckNoLeak(t, e.repo.ReadFile("hosts/app-host-02/secrets/mintmark.index"))
	for _, n := range []string{"MYAPP_DATA_KEY", "MYAPP_JWT_SECRET"} {
		testkit.CheckNoLeak(t, e.repo.ReadFile(svc2+n+".env.sops.mint"))
	}
}

// TestLeak_M6_HostSide: N2, T052. render (passing, refused, could not run, --json), ledger accept
// (dry run, refused, accepted), ledger show (text and --json), index, and accept's deletion form
// print no value, and the ledger and the index hold none. HostKeys.Render also scans the ledger
// and every file under the host's folder and the repository except the .env; the ledger commands
// and index run through testkit.RunEnv, which scans their output.
func TestLeak_M6_HostSide(t *testing.T) {
	const name = "MYAPP_DATA_KEY"
	e := newRenderHost(t)
	p := e.mint(t, "myapp", name, "forbidden")
	e.mint(t, "myapp", "MYAPP_JWT_SECRET", "allowed")
	e.sealed(t, renderDir+"/.env.sops", "SMTP_PASSWORD")
	e.r.Commit("base")

	e.render(t, "--init-ledger")
	e.render(t, "--json")
	e.render(t, "--service", "myapp", "--include", renderDir+"/.env.sops")
	e.mint(t, "myapp", name, "forbidden") // a forbidden rotation: refused by the ledger
	e.render(t)
	e.render(t, "--json")
	e.ledgerCmd(t, "accept", "--dry-run", name)
	e.ledgerCmd(t, "accept", "--yes", "NO_SUCH_NAME")
	e.ledgerCmd(t, "accept", "--yes", name)
	e.ledgerCmd(t, "show", "--ledger", e.h.Ledger)
	e.ledgerCmd(t, "show", "--json", "--ledger", e.h.Ledger)
	e.render(t)

	// Could not run: no key for sops.
	h := *e.h
	h.AgeKeyFile = filepath.Join(t.TempDir(), "missing.age")
	h.Render(t, e.r.Dir, "--dir", renderDir, "--out", e.out)

	// index, and accept's deletion form on a forbidden secret this change deletes.
	testkit.RunEnv(t, e.r.Dir, nil, "index", renderDir)
	testkit.CheckNoLeak(t, e.r.ReadFile(renderDir+"/mintmark.index"))
	e.r.Commit("rotated")
	e.r.Branch("delete")
	os.Remove(e.r.Path(p))
	os.Remove(e.r.Path(p + ".mint"))
	testkit.RunEnv(t, e.r.Dir, nil, "accept", "--key", e.op.Private, "--yes", "--reason", "retired", e.r.Path(p))
	testkit.RunEnv(t, e.r.Dir, nil, "accept", "--key", e.op.Private, "--dry-run", "--reason", "retired", e.r.Path(p))

	if l, err := os.ReadFile(e.h.Ledger); err != nil {
		t.Fatal(err)
	} else {
		testkit.CheckNoLeak(t, l)
	}
}

// TestLeak_M6_SealMinted: N2, T052. seal --minted's refusals and success, and the minted-file
// seal it writes, hold no value.
func TestLeak_M6_SealMinted(t *testing.T) {
	r := newSealRepo(t)
	hash := r.mintData(t, "forbidden", "2026-12-03T04:05:06Z")
	r.Commit("base")
	r.sealMintedSince(t, "2026-12-09T00:00:00Z", "--confirm-sha256", hash)
	r.sealMinted(t, "--confirm-sha256", strings.Repeat("0", 64))
	r.sealMinted(t, "--dry-run")
	r.sealMinted(t, "--confirm-sha256", hash)
	testkit.CheckNoLeak(t, r.ReadFile(acceptSecret+".seal"))
}
