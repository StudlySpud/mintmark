package main

import (
	"os"
	"strings"
	"testing"

	"github.com/StudlySpud/mintmark/internal/ledger"
	"github.com/StudlySpud/mintmark/internal/testkit"
)

// sealMinted runs mintmark seal --minted on acceptSecret with the operator key, the key copied
// (--since) long after anything in the test was committed.
func (r *sealRepo) sealMinted(t *testing.T, args ...string) result {
	t.Helper()
	return r.sealMintedSince(t, "2099-01-01", args...)
}

func (r *sealRepo) sealMintedSince(t *testing.T, since string, args ...string) result {
	t.Helper()
	full := append([]string{"seal", "--minted", "--since", since, "--repo", r.Dir, "--key", r.opKey.Private}, args...)
	res := mm(t, append(full, r.Path(acceptSecret))...)
	testkit.CheckNoLeak(t, []byte(res.stdout), []byte(res.stderr))
	return res
}

// TestSeal_US7_AC1_Minted: seal --minted shows both hashes and where to find a record from
// before the copy, writes only when the hash is confirmed, replaces the receipt with a seal that
// keeps its fields, leaves the index alone, and verify --base reports it as vouched for.
func TestSeal_US7_AC1_Minted(t *testing.T) {
	r := newSealRepo(t)
	hash := r.mintData(t, "forbidden", "2026-12-03T04:05:06Z")
	r.Commit("base")
	r.Branch("change")
	idx := ""
	ixPath := "hosts/app-host-01/mintmark.index"
	if r.exists(ixPath) {
		idx = string(r.ReadFile(ixPath))
	}

	for name, c := range map[string]struct {
		args []string
		code int
		want string
	}{
		"wrong hash":           {[]string{"--confirm-sha256", strings.Repeat("0", 64)}, 1, "is not the file's content hash"},
		"no hash, no terminal": {nil, 2, "give --confirm-sha256"},
		"yes without hash":     {[]string{"--yes"}, 2, "--yes needs --confirm-sha256"},
		"dry run":              {[]string{"--dry-run"}, 0, "Dry run"},
	} {
		t.Run(name, func(t *testing.T) {
			res := r.sealMinted(t, c.args...)
			if res.code != c.code || !strings.Contains(res.stdout+res.stderr, c.want) || !r.exists(acceptSecret+".mint") || r.exists(acceptSecret+".seal") {
				t.Errorf("exit %d (want %d), receipt kept %v:\n%s%s", res.code, c.code, r.exists(acceptSecret+".mint"), res.stdout, res.stderr)
			}
		})
	}

	res := r.sealMinted(t, "--confirm-sha256", hash)
	if res.code != 0 {
		t.Fatalf("exit %d:\n%s%s", res.code, res.stdout, res.stderr)
	}
	for _, want := range []string{"the file's content hash:       " + hash, "its receipt's content_sha256:  " + hash,
		"git log -p -- " + acceptSecret + ".mint", "mintmark ledger show", "rotation: forbidden", "wrote " + acceptSecret + ".seal",
		"removed " + acceptSecret + ".mint", "verified:"} {
		if !strings.Contains(res.stdout, want) {
			t.Errorf("output lacks %q:\n%s", want, res.stdout)
		}
	}
	if r.exists(acceptSecret + ".mint") {
		t.Error("the receipt is still there")
	}
	s := string(r.ReadFile(acceptSecret + ".seal"))
	if !strings.HasPrefix(s, "mintmark-seal-minted/v1\ncontent_sha256: "+hash+"\nname: MYAPP_DATA_KEY\nservice: myapp\nminted_for: app-host-01\nrotation: forbidden\nminted_by: mint-01\nminted_at: 2026-12-03T04:05:06Z\nreceipt_sha256: ") ||
		!strings.Contains(s, "\nsealed_by: alice\n") {
		t.Errorf("seal:\n%s", s)
	}
	if r.exists(ixPath) && string(r.ReadFile(ixPath)) != idx {
		t.Error("the index changed")
	}
	if v := testkit.Verify(t, r.Dir, "--base", "main"); v.Code != 0 || !strings.Contains(string(v.Stdout), "VOUCHED FOR BY THE OPERATOR") {
		t.Errorf("verify --base: exit %d\n%s", v.Code, v.Stdout)
	}

	// Once vouched for, it is minted still: plain seal and edit refuse it; sign re-signs it.
	if res := r.seal(t, r.Path(acceptSecret)); res.code != 1 || !strings.Contains(res.stderr, "minted-file seal") {
		t.Errorf("seal: exit %d\n%s%s", res.code, res.stdout, res.stderr)
	}
	if res := mm(t, "edit", "--repo", r.Dir, "--key", r.opKey.Private, "--dry-run", r.Path(acceptSecret)); res.code != 1 ||
		!strings.Contains(res.stderr, "never edited") {
		t.Errorf("edit: exit %d\n%s%s", res.code, res.stdout, res.stderr)
	}
	before := string(r.ReadFile(acceptSecret + ".seal"))
	sg := mm(t, "sign", "--repo", r.Dir, "--key", r.opKey.Private, "--yes", "--all-seals")
	if sg.code != 0 || !strings.Contains(sg.stdout, "wrote "+acceptSecret+".seal") {
		t.Fatalf("sign --all-seals: exit %d\n%s%s", sg.code, sg.stdout, sg.stderr)
	}
	bm, _, _ := strings.Cut(before, "\n\n")
	am, _, _ := strings.Cut(string(r.ReadFile(acceptSecret+".seal")), "\n\n")
	if bm != am {
		t.Errorf("re-signing changed the fields:\n%s\n---\n%s", bm, am)
	}
	if v := testkit.Verify(t, r.Dir, "--base", "main"); v.Code != 0 {
		t.Errorf("verify --base after re-signing: exit %d\n%s", v.Code, v.Stdout)
	}
	// A tampered minted-file seal is not re-signed.
	r.WriteFile(acceptSecret+".seal", []byte(strings.Replace(string(r.ReadFile(acceptSecret+".seal")), "rotation: forbidden", "rotation: allowed", 1)))
	if sg := mm(t, "sign", "--repo", r.Dir, "--key", r.opKey.Private, "--yes", "--all-seals"); sg.code == 0 ||
		!strings.Contains(sg.stderr, "its signature is not valid") {
		t.Errorf("sign re-signed a tampered minted-file seal: exit %d\n%s%s", sg.code, sg.stdout, sg.stderr)
	}
}

// TestSeal_US7_Refusals: a file changed after it was minted, a file without a receipt, and a
// terminal answer.
func TestSeal_US7_Refusals(t *testing.T) {
	t.Run("content differs from the receipt", func(t *testing.T) {
		r := newSealRepo(t)
		r.mintData(t, "forbidden", "2026-12-03T04:05:06Z")
		r.Commit("base")
		testkit.Encrypt(t, r.Repo, acceptSecret, "MYAPP_DATA_KEY", testkit.Canary("swapped"))
		hash := testkit.ContentHash(r.ReadFile(acceptSecret))
		if res := r.sealMinted(t, "--confirm-sha256", hash); res.code != 1 || !strings.Contains(res.stderr, "does not match its receipt") ||
			r.exists(acceptSecret+".seal") {
			t.Errorf("exit %d\n%s%s", res.code, res.stdout, res.stderr)
		}
	})
	t.Run("no receipt", func(t *testing.T) {
		r := newSealRepo(t)
		r.mintData(t, "forbidden", "2026-12-03T04:05:06Z")
		os.Remove(r.Path(acceptSecret + ".mint"))
		if res := r.sealMinted(t, "--confirm-sha256", strings.Repeat("0", 64)); res.code != 1 || !strings.Contains(res.stderr, "has no receipt") {
			t.Errorf("exit %d\n%s%s", res.code, res.stdout, res.stderr)
		}
	})
	t.Run("a receipt no committed minter key signed", func(t *testing.T) {
		// Phase 8 review M2: a forged receipt is never vouched for, whatever its hash says.
		r := newSealRepo(t)
		r.Commit("base")
		stranger, _ := testkit.NewSigningKey(t)
		testkit.Encrypt(t, r.Repo, acceptSecret, "MYAPP_DATA_KEY", testkit.Canary("forged"))
		testkit.Mint(t, r.Repo, acceptSecret, stranger, testkit.Fields{Rotation: "forbidden"})
		hash := testkit.ContentHash(r.ReadFile(acceptSecret))
		res := r.sealMinted(t, "--confirm-sha256", hash)
		if res.code != 1 || !strings.Contains(res.stderr, "not signed by a minter key in .mintmark/allowed_signers as committed at HEAD") ||
			r.exists(acceptSecret+".seal") || !r.exists(acceptSecret+".mint") {
			t.Errorf("exit %d\n%s%s", res.code, res.stdout, res.stderr)
		}
	})
	t.Run("the minter key removed in the working tree only", func(t *testing.T) {
		// The operator may remove the copied key's line first; HEAD still names it.
		r := newSealRepo(t)
		hash := r.mintData(t, "forbidden", "2026-12-03T04:05:06Z")
		r.Commit("base")
		r.WriteFile(".mintmark/allowed_signers", nil)
		res := r.sealMinted(t, "--confirm-sha256", hash)
		if !strings.Contains(res.stdout, "wrote "+acceptSecret+".seal") || !r.exists(acceptSecret+".seal") {
			t.Errorf("exit %d\n%s%s", res.code, res.stdout, res.stderr)
		}
		if !strings.Contains(res.stdout, "receipt signed by mint-01, key SHA256:") {
			t.Errorf("the signing key is not named:\n%s", res.stdout)
		}
	})
	t.Run("the minter key given a valid-before at HEAD", func(t *testing.T) {
		// An earlier way to retire a copied key: the receipts it signed before still count here.
		r := newSealRepo(t)
		hash := r.mintData(t, "forbidden", "2026-12-03T04:05:06Z")
		r.WriteAllowedSigners(strings.Replace(testkit.AllowedSigner("mint-01", r.mintPubK), `namespaces=`, `valid-before="20261201Z",namespaces=`, 1))
		r.Commit("base")
		if res := r.sealMinted(t, "--confirm-sha256", hash); !r.exists(acceptSecret + ".seal") {
			t.Errorf("exit %d\n%s%s", res.code, res.stdout, res.stderr)
		}
	})
	t.Run("terminal", func(t *testing.T) {
		r := newSealRepo(t)
		r.mintData(t, "forbidden", "2026-12-03T04:05:06Z")
		r.Commit("base")
		args := []string{"seal", "--minted", "--since", "2099-01-01", "--key", r.opKey.Private, acceptSecret}
		no := testkit.RunPTY(t, r.Dir, nil, "n\n", testkit.Binary(t), args...)
		if no.ExitCode != 1 || !r.exists(acceptSecret+".mint") || r.exists(acceptSecret+".seal") {
			t.Fatalf("declined: exit %d\n%s", no.ExitCode, no.Transcript)
		}
		yes := testkit.RunPTY(t, r.Dir, nil, "y\n", testkit.Binary(t), args...)
		if yes.ExitCode != 0 || r.exists(acceptSecret+".mint") || !r.exists(acceptSecret+".seal") ||
			!strings.Contains(string(yes.Transcript), "Proceed? [y/N]") {
			t.Fatalf("answered yes: exit %d\n%s", yes.ExitCode, yes.Transcript)
		}
	})
}

// TestMoveRekey_US7: move carries a minted-file seal with the file, unchanged, as it carries a
// receipt; rekey leaves it alone.
func TestMoveRekey_US7(t *testing.T) {
	r := moveRepo(t)
	p := svc1 + "MYAPP_DATA_KEY.env.sops"
	testkit.SealMinted(t, r.Repo, p, r.opKey.Signer(), testkit.MintedSealFields{Override: map[string]string{"sealed_by": "alice"}})
	r.Commit("vouched")
	r.Git("branch", "-f", "main")
	sealBytes := string(r.ReadFile(p + ".seal"))
	res := r.move(t, "--yes", r.Path(p), "--to", "app-host-02")
	if res.code != 0 || !strings.Contains(res.stdout, "MYAPP_DATA_KEY (minted for app-host-01, rotation: forbidden)") {
		t.Fatalf("move: exit %d:\n%s%s", res.code, res.stdout, res.stderr)
	}
	q := "hosts/app-host-02/secrets/myapp/MYAPP_DATA_KEY.env.sops"
	if r.exists(p+".seal") || string(r.ReadFile(q+".seal")) != sealBytes || r.exists(q+".mint") {
		t.Error("the minted-file seal did not move unchanged")
	}
	if v := testkit.Verify(t, r.Dir, "--base", "main"); v.Code != 0 || !strings.Contains(string(v.Stdout), "moved from "+p) {
		t.Errorf("verify --base: exit %d\n%s", v.Code, v.Stdout)
	}

	_, b2 := testkit.NewAgeKey(t, true)
	r.WriteSopsYAML(
		testkit.Rule{PathRegex: `^hosts/app-host-01/`, Age: []string{r.a, r.op}},
		testkit.Rule{PathRegex: `^hosts/app-host-02/`, Age: []string{b2, r.op}},
		testkit.Rule{PathRegex: `^hosts/lab-host/`, Age: []string{r.lab, r.op}},
	)
	if res := r.rekey(t, "--yes"); res.code != 0 || !strings.Contains(res.stdout, "updatekeys  "+q) {
		t.Fatalf("rekey: exit %d\n%s%s", res.code, res.stdout, res.stderr)
	}
	if string(r.ReadFile(q+".seal")) != sealBytes {
		t.Error("rekey changed the minted-file seal")
	}
}

// TestRender_US7_AC3_Vouched: on a host, a vouched-for file keeps its ledger entry unchanged and
// forbidden, and a later rotation without an approval is still refused (phase 6 review I2).
func TestRender_US7_AC3_Vouched(t *testing.T) {
	e := newRenderHost(t)
	p := e.mint(t, "myapp", "MYAPP_DATA_KEY", "forbidden")
	if res := e.render(t, "--init-ledger"); res.Code != 0 {
		t.Fatalf("first render: exit %d\n%s", res.Code, res.Stderr)
	}
	before := e.entry(t, "MYAPP_DATA_KEY")
	testkit.SealMinted(t, e.r, p, e.op.Signer(), testkit.MintedSealFields{})
	res := e.render(t)
	if res.Code != 0 || !strings.Contains(string(res.Stdout), "MYAPP_DATA_KEY  unchanged") {
		t.Fatalf("vouched render: exit %d\n%s%s", res.Code, res.Stdout, res.Stderr)
	}
	after := e.entry(t, "MYAPP_DATA_KEY")
	if after.Rotation != "forbidden" || after.ContentSHA256 != before.ContentSHA256 || !after.NewestSignedAt.Equal(before.NewestSignedAt) ||
		after.Status != ledger.StatusPresent {
		t.Errorf("entry %+v, was %+v", after, before)
	}
	os.Remove(e.r.Path(p + ".seal"))
	e.mint(t, "myapp", "MYAPP_DATA_KEY", "forbidden")
	if res := e.render(t); res.Code != 1 || !strings.Contains(string(res.Stderr), "rotation: forbidden") {
		t.Errorf("a later rotation: exit %d\n%s", res.Code, res.Stderr)
	}
}

// TestAccept_US7_AC4_Vouched: accept finds a vouched-for secret at the base as it finds a
// receipt: a later rotation, and a deletion, are approved as for any minted forbidden secret.
func TestAccept_US7_AC4_Vouched(t *testing.T) {
	setup := func(t *testing.T) *sealRepo {
		r := newSealRepo(t)
		r.mintData(t, "forbidden", "2026-12-03T04:05:06Z")
		testkit.SealMinted(t, r.Repo, acceptSecret, r.opKey.Signer(), testkit.MintedSealFields{Override: map[string]string{"sealed_by": "alice"}})
		r.Commit("base")
		r.Branch("change")
		return r
	}
	t.Run("rotation", func(t *testing.T) {
		r := setup(t)
		os.Remove(r.Path(acceptSecret + ".seal"))
		r.mintData(t, "forbidden", "2026-12-20T00:00:00Z")
		if v := testkit.Verify(t, r.Dir, "--base", "main"); v.Code != 1 {
			t.Fatalf("verify --base before the approval: exit %d\n%s", v.Code, v.Stdout)
		}
		if res := r.accept(t, "--reason", "rotated", "--yes", acceptSecret); res.code != 0 {
			t.Fatalf("accept: exit %d\n%s%s", res.code, res.stdout, res.stderr)
		}
		if v := testkit.Verify(t, r.Dir, "--base", "main"); v.Code != 0 {
			t.Errorf("verify --base: exit %d\n%s", v.Code, v.Stdout)
		}
	})
	t.Run("deletion", func(t *testing.T) {
		r := setup(t)
		os.Remove(r.Path(acceptSecret + ".seal"))
		os.Remove(r.Path(acceptSecret))
		if res := r.accept(t, "--reason", "retired", "--yes", acceptSecret); res.code != 0 {
			t.Fatalf("accept: exit %d\n%s%s", res.code, res.stdout, res.stderr)
		}
		if v := testkit.Verify(t, r.Dir, "--base", "main"); v.Code != 0 || !strings.Contains(string(v.Stdout), "APPROVED DELETION") {
			t.Errorf("verify --base: exit %d\n%s", v.Code, v.Stdout)
		}
	})
}

// TestSeal_Review8_J1_Since: seal --minted names the commit that first added the receipt and
// refuses one first committed on or after --since, naming the ways forward; --since is required.
func TestSeal_Review8_J1_Since(t *testing.T) {
	r := newSealRepo(t)
	hash := r.mintData(t, "forbidden", "2026-12-03T04:05:06Z")
	r.Commit("base")
	first := r.Git("rev-parse", "HEAD")

	if res := mm(t, "seal", "--minted", "--repo", r.Dir, "--key", r.opKey.Private, "--confirm-sha256", hash, r.Path(acceptSecret)); res.code != 2 ||
		!strings.Contains(res.stderr, "--minted needs --since") {
		t.Errorf("no --since: exit %d\n%s", res.code, res.stderr)
	}
	if res := r.sealMintedSince(t, "last tuesday", "--confirm-sha256", hash); res.code != 2 || !strings.Contains(res.stderr, "is not a date") {
		t.Errorf("bad --since: exit %d\n%s", res.code, res.stderr)
	}
	res := r.sealMintedSince(t, "2000-01-01", "--confirm-sha256", hash)
	if res.code != 1 || r.exists(acceptSecret+".seal") || !r.exists(acceptSecret+".mint") {
		t.Fatalf("receipt committed after --since: exit %d\n%s%s", res.code, res.stdout, res.stderr)
	}
	for _, want := range []string{"first appeared in commit " + first[:12], "on or after 2000-01-01T00:00:00Z",
		"1. Find a version from before", "approval for the rollback", "mintmark ledger show", "3. Last resort: rotate",
		"Replacing the minter's signing key"} {
		if !strings.Contains(res.stderr, want) {
			t.Errorf("refusal lacks %q:\n%s", want, res.stderr)
		}
	}

	// Not in history at all: a receipt only in the working tree.
	r2 := newSealRepo(t)
	r2.Commit("trust")
	h2 := r2.mintData(t, "forbidden", "2026-12-03T04:05:06Z")
	if res := r2.sealMinted(t, "--confirm-sha256", h2); res.code != 1 || !strings.Contains(res.stderr, "is not in Git history at HEAD") ||
		r2.exists(acceptSecret+".seal") {
		t.Errorf("uncommitted receipt: exit %d\n%s%s", res.code, res.stdout, res.stderr)
	}

	// Removed and added back later: the first commit that added it is the one that counts.
	r3 := newSealRepo(t)
	h3 := r3.mintData(t, "forbidden", "2026-12-03T04:05:06Z")
	r3.Commit("first")
	firstAdd := r3.Git("rev-parse", "HEAD")
	receipt := r3.ReadFile(acceptSecret + ".mint")
	os.Remove(r3.Path(acceptSecret + ".mint"))
	r3.Commit("removed")
	r3.WriteFile(acceptSecret+".mint", receipt)
	r3.Commit("back")
	if res := r3.sealMintedSince(t, "2000-01-01", "--confirm-sha256", h3); !strings.Contains(res.stderr, "first appeared in commit "+firstAdd[:12]) {
		t.Errorf("not the first commit:\n%s", res.stderr)
	}

	ok := r.sealMintedSince(t, "2099-01-01T00:00:00Z", "--confirm-sha256", hash)
	if ok.code != 0 || !strings.Contains(ok.stdout, "receipt first committed in "+first[:12]) {
		t.Errorf("receipt committed before --since: exit %d\n%s%s", ok.code, ok.stdout, ok.stderr)
	}
}
