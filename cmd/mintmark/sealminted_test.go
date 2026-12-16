package main

import (
	"os"
	"strings"
	"testing"
	"time"

	"github.com/StudlySpud/mintmark/internal/ledger"
	"github.com/StudlySpud/mintmark/internal/testkit"
)

// sealMinted runs mintmark seal --minted on acceptSecret with the operator key, the key copied
// (--since) a day after every commit in the test (sealCommitted).
func (r *sealRepo) sealMinted(t *testing.T, args ...string) result {
	t.Helper()
	return r.sealMintedSince(t, "2026-12-11T00:00:00Z", args...)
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
		if res.code != 1 || !strings.Contains(res.stderr, "not signed by a minter key in .mintmark/allowed_signers as committed at refs/heads/main") ||
			r.exists(acceptSecret+".seal") || !r.exists(acceptSecret+".mint") {
			t.Errorf("exit %d\n%s%s", res.code, res.stdout, res.stderr)
		}
	})
	t.Run("the minter key removed in the working tree only", func(t *testing.T) {
		// The operator may remove the copied key's line first; main still names it.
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
	t.Run("the minter key given a valid-before at main", func(t *testing.T) {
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
		args := []string{"seal", "--minted", "--since", "2026-12-11T00:00:00Z", "--key", r.opKey.Private, acceptSecret}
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

// TestSeal_Review8_J1_Since: seal --minted names the commit where the receipt first reached the
// base and refuses one that reached it on or after --since, naming the ways forward; --since is
// required, and may not be in the future (re-review L1).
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
	if res := r.sealMintedSince(t, time.Now().Add(time.Hour).UTC().Format(time.RFC3339), "--confirm-sha256", hash); res.code != 2 ||
		!strings.Contains(res.stderr, "is in the future") || r.exists(acceptSecret+".seal") {
		t.Errorf("future --since: exit %d\n%s", res.code, res.stderr)
	}
	res := r.sealMintedSince(t, "2026-12-10T00:00:00Z", "--confirm-sha256", hash) // the commit's own second: refused
	if res.code != 1 || r.exists(acceptSecret+".seal") || !r.exists(acceptSecret+".mint") {
		t.Fatalf("receipt committed at --since: exit %d\n%s%s", res.code, res.stdout, res.stderr)
	}
	for _, want := range []string{"first reached refs/heads/main in commit " + first[:12], "(committed as Mintmark Test, unverified)",
		"on\nor after 2026-12-10T00:00:00Z", "1. Find a version from before", "approval for the rollback", "mintmark ledger show",
		"3. Last resort: rotate", "Replacing the minter's signing key"} {
		if !strings.Contains(res.stderr, want) {
			t.Errorf("refusal lacks %q:\n%s", want, res.stderr)
		}
	}

	// Not in history at all: a receipt only in the working tree.
	r2 := newSealRepo(t)
	r2.Commit("trust")
	h2 := r2.mintData(t, "forbidden", "2026-12-03T04:05:06Z")
	if res := r2.sealMinted(t, "--confirm-sha256", h2); res.code != 1 || !strings.Contains(res.stderr, "is not in the history of refs/heads/main") ||
		r2.exists(acceptSecret+".seal") {
		t.Errorf("uncommitted receipt: exit %d\n%s%s", res.code, res.stdout, res.stderr)
	}

	// Removed and added back later: the first commit that added it is the one that counts.
	r3 := newSealRepo(t)
	h3 := r3.mintData(t, "forbidden", "2026-12-03T04:05:06Z")
	r3.Date = "2026-12-01T00:00:00Z"
	r3.Commit("first")
	firstAdd := r3.Git("rev-parse", "HEAD")
	receipt := r3.ReadFile(acceptSecret + ".mint")
	os.Remove(r3.Path(acceptSecret + ".mint"))
	r3.Date = sealCommitted
	r3.Commit("removed")
	r3.WriteFile(acceptSecret+".mint", receipt)
	r3.Commit("back")
	if res := r3.sealMintedSince(t, "2026-12-05T00:00:00Z", "--confirm-sha256", h3); res.code != 0 ||
		!strings.Contains(res.stdout, "first reached refs/heads/main in "+firstAdd[:12]) {
		t.Errorf("not the first commit: exit %d\n%s%s", res.code, res.stdout, res.stderr)
	}

	ok := r.sealMinted(t, "--confirm-sha256", hash)
	if ok.code != 0 || !strings.Contains(ok.stdout, "receipt first reached refs/heads/main in "+first[:12]+" on 2026-12-10T00:00:00Z (committed as Mintmark Test, unverified)") {
		t.Errorf("receipt committed before --since: exit %d\n%s%s", ok.code, ok.stdout, ok.stderr)
	}
}

// TestSeal_Rereview8_R1_Base: seal --minted reads the minter keys and the history from the base
// (--base, default refs/heads/main), never from the checked-out change, and dates a receipt by when it
// reached the base on its first-parent chain, not by the dates a side branch's commits claim.
func TestSeal_Rereview8_R1_Base(t *testing.T) {
	t.Run("backdated side branch merged after --since", func(t *testing.T) {
		r := newSealRepo(t)
		r.Commit("trust")
		r.Branch("side")
		hash := r.mintData(t, "forbidden", "2026-12-03T04:05:06Z")
		r.Date = "2025-01-01T00:00:00Z" // the copied key's holder sets any date they like
		r.Commit("backdated receipt")
		r.Checkout("main")
		r.Date = "2026-12-12T00:00:00Z"
		r.Git("merge", "-q", "--no-ff", "-m", "merge side", "side")
		merge := r.Git("rev-parse", "HEAD")
		res := r.sealMintedSince(t, "2026-12-11T00:00:00Z", "--confirm-sha256", hash)
		if res.code != 1 || r.exists(acceptSecret+".seal") ||
			!strings.Contains(res.stderr, "first reached refs/heads/main in commit "+merge[:12]+" on 2026-12-12T00:00:00Z") {
			t.Errorf("exit %d\n%s%s", res.code, res.stdout, res.stderr)
		}
		// The same merge, dated before --since, passes: the merge's date is what counts.
		ok := r.sealMintedSince(t, "2026-12-13T00:00:00Z", "--dry-run")
		if ok.code != 0 || !strings.Contains(ok.stdout, "first reached refs/heads/main in "+merge[:12]) {
			t.Errorf("before --since: exit %d\n%s%s", ok.code, ok.stdout, ok.stderr)
		}
	})
	t.Run("a minter key added only on the checked-out branch", func(t *testing.T) {
		r := newSealRepo(t)
		r.Commit("trust")
		r.Branch("change")
		stranger, strangerPub := testkit.NewSigningKey(t)
		r.WriteAllowedSigners(testkit.AllowedSigner("mint-01", r.mintPubK), testkit.AllowedSigner("mint-02", strangerPub))
		testkit.Encrypt(t, r.Repo, acceptSecret, "MYAPP_DATA_KEY", testkit.Canary("forged"))
		testkit.Mint(t, r.Repo, acceptSecret, stranger, testkit.Fields{Rotation: "forbidden", MintedBy: "mint-02"})
		hash := testkit.ContentHash(r.ReadFile(acceptSecret))
		r.Commit("the change's own key and receipt")
		res := r.sealMinted(t, "--confirm-sha256", hash)
		if res.code != 1 || r.exists(acceptSecret+".seal") ||
			!strings.Contains(res.stderr, "not signed by a minter key in .mintmark/allowed_signers as committed at refs/heads/main") {
			t.Errorf("exit %d\n%s%s", res.code, res.stdout, res.stderr)
		}
		// Naming the change as the base is the operator's own choice, and then it counts.
		if res := r.sealMinted(t, "--base", "change", "--dry-run"); res.code != 0 || !strings.Contains(res.stdout, "first reached change in") {
			t.Errorf("--base change: exit %d\n%s%s", res.code, res.stdout, res.stderr)
		}
	})
	t.Run("a receipt on the branch but not on the base", func(t *testing.T) {
		r := newSealRepo(t)
		r.Commit("trust")
		r.Branch("change")
		hash := r.mintData(t, "forbidden", "2026-12-03T04:05:06Z")
		r.Commit("receipt on the branch")
		res := r.sealMinted(t, "--confirm-sha256", hash)
		if res.code != 1 || r.exists(acceptSecret+".seal") || !strings.Contains(res.stderr, "is not in the history of refs/heads/main") {
			t.Errorf("exit %d\n%s%s", res.code, res.stdout, res.stderr)
		}
	})
	t.Run("an empty --base", func(t *testing.T) {
		r := newSealRepo(t)
		if res := r.sealMinted(t, "--base", ""); res.code != 2 || !strings.Contains(res.stderr, "--base needs a ref") {
			t.Errorf("exit %d\n%s", res.code, res.stderr)
		}
		if res := mm(t, "seal", "--base", "main", "--repo", r.Dir, r.Path(acceptSecret)); res.code != 2 || !strings.Contains(res.stderr, "go with --minted") {
			t.Errorf("--base without --minted: exit %d\n%s", res.code, res.stderr)
		}
	})
}

// TestSeal_Rereview8_R2_LocalDate: a bare --since date is the start of that day in local time,
// so east of UTC it begins hours before midnight UTC (the safe direction); a time needs a zone.
func TestSeal_Rereview8_R2_LocalDate(t *testing.T) {
	nz, err := time.LoadLocation("Pacific/Auckland")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2026, 12, 16, 0, 0, 0, 0, time.UTC)
	for _, c := range []struct {
		in   string
		loc  *time.Location
		want string
	}{
		{"2026-12-14", nz, "2026-12-13T11:00:00Z"},
		{"2026-12-14", time.UTC, "2026-12-14T00:00:00Z"},
		{"2026-12-14T09:00:00+13:00", time.UTC, "2026-12-13T20:00:00Z"},
		{"2026-12-14T09:00:00Z", nz, "2026-12-14T09:00:00Z"},
	} {
		got, err := parseSince(c.in, now, c.loc)
		if err != nil || got.UTC().Format(time.RFC3339) != c.want {
			t.Errorf("parseSince(%q, %s) = %v, %v; want %s", c.in, c.loc, got.UTC(), err, c.want)
		}
	}
	for _, bad := range []string{"2026-12-14T09:00:00", "2026-12-16T00:00:01Z", "2026-12-17"} {
		if _, err := parseSince(bad, now, nz); err == nil {
			t.Errorf("parseSince(%q) accepted", bad)
		}
	}

	// End to end, the binary in New Zealand: a receipt merged at 2026-12-13T12:00Z (01:00 on the
	// 14th there) is refused by --since 2026-12-14, which UTC midnight would have let through.
	r := newSealRepo(t)
	hash := r.mintData(t, "forbidden", "2026-12-03T04:05:06Z")
	r.Date = "2026-12-13T12:00:00Z"
	r.Commit("receipt")
	res := testkit.RunEnv(t, r.Dir, []string{"TZ=Pacific/Auckland"}, "seal", "--minted", "--since", "2026-12-14", "--key", r.opKey.Private,
		"--confirm-sha256", hash, acceptSecret)
	if res.Code != 1 || r.exists(acceptSecret+".seal") || !strings.Contains(string(res.Stderr), "or after 2026-12-13T11:00:00Z") {
		t.Errorf("exit %d\n%s%s", res.Code, res.Stdout, res.Stderr)
	}
}

// TestBase_Rereview8b_N1_TagNamedMain: a tag named main beside the branch main would make Git
// pick the tag as the base, so whoever can push a tag would choose the keys that are trusted.
// The default base is the full name refs/heads/main, which no tag can shadow; a short --base main
// is refused as ambiguous by seal --minted, accept and verify --base, by Git's own lookup (re-review
// 3, P1), which also catches a file .git/main; the refusal suggests names that exist (P2); and a
// name with @ in it is checked whole (P3).
func TestBase_Rereview8b_N1_TagNamedMain(t *testing.T) {
	r := newSealRepo(t)
	r.Commit("trust")
	r.Branch("change")
	stranger, strangerPub := testkit.NewSigningKey(t)
	r.WriteAllowedSigners(testkit.AllowedSigner("mint-01", r.mintPubK), testkit.AllowedSigner("mint-02", strangerPub))
	testkit.Encrypt(t, r.Repo, acceptSecret, "MYAPP_DATA_KEY", testkit.Canary("forged"))
	testkit.Mint(t, r.Repo, acceptSecret, stranger, testkit.Fields{Rotation: "forbidden", MintedBy: "mint-02"})
	hash := testkit.ContentHash(r.ReadFile(acceptSecret))
	r.Commit("the change's own key and receipt")
	r.Git("tag", "main")

	// The default base is the branch, whatever tags exist: main's keys never signed this.
	def := r.sealMinted(t, "--confirm-sha256", hash)
	if def.code != 1 || r.exists(acceptSecret+".seal") ||
		!strings.Contains(def.stderr, "as committed at refs/heads/main") {
		t.Errorf("seal --minted, default base: exit %d\n%s%s", def.code, def.stdout, def.stderr)
	}
	res := r.sealMinted(t, "--base", "main", "--confirm-sha256", hash)
	if res.code != 2 || r.exists(acceptSecret+".seal") ||
		!strings.Contains(res.stderr, "--base main is ambiguous: it names refs/heads/main and refs/tags/main") ||
		!strings.Contains(res.stderr, "Name the base in full:\nrefs/heads/main\n") {
		t.Errorf("seal --minted --base main: exit %d\n%s%s", res.code, res.stdout, res.stderr)
	}
	if res := r.accept(t, "--base", "main", "--reason", "x", "--yes", acceptSecret); res.code != 2 || !strings.Contains(res.stderr, "--base main is ambiguous") {
		t.Errorf("accept --base main: exit %d\n%s%s", res.code, res.stdout, res.stderr)
	}
	if v := testkit.Verify(t, r.Dir, "--base", "main"); v.Code != 2 || !strings.Contains(string(v.Stderr), "--base main is ambiguous") {
		t.Errorf("verify --base main: exit %d\n%s%s", v.Code, v.Stdout, v.Stderr)
	}
	if v := testkit.Verify(t, r.Dir, "--base", "refs/heads/main"); v.Code != 1 || strings.Contains(string(v.Stderr), "ambiguous") {
		t.Errorf("verify --base refs/heads/main: exit %d\n%s%s", v.Code, v.Stdout, v.Stderr)
	}
	// A suffix does not hide the ambiguity.
	if v := testkit.Verify(t, r.Dir, "--base", "main~0"); v.Code != 2 || !strings.Contains(string(v.Stderr), "ambiguous") {
		t.Errorf("verify --base main~0: exit %d\n%s%s", v.Code, v.Stdout, v.Stderr)
	}
	r.Git("tag", "-d", "main")

	// Git's first lookup rule, a file .git/main, beats the branch: caught because Git judges.
	r.WriteFile(".git/main", []byte(r.Git("rev-parse", "change")+"\n"))
	if v := testkit.Verify(t, r.Dir, "--base", "main"); v.Code != 2 || !strings.Contains(string(v.Stderr), "--base main is ambiguous") {
		t.Errorf("verify --base main with .git/main: exit %d\n%s%s", v.Code, v.Stdout, v.Stderr)
	}
	os.Remove(r.Path(".git/main"))

	// P2: a base with a slash: the suggestion is the remote-tracking ref that exists.
	r.Git("update-ref", "refs/remotes/origin/main", "main")
	r.Git("tag", "origin/main")
	if v := testkit.Verify(t, r.Dir, "--base", "origin/main"); v.Code != 2 ||
		!strings.Contains(string(v.Stderr), "Name the base in full:\nrefs/remotes/origin/main\n") ||
		strings.Contains(string(v.Stderr), "refs/remotes/origin/origin/main") {
		t.Errorf("verify --base origin/main: exit %d\n%s%s", v.Code, v.Stdout, v.Stderr)
	}

	// P3: a name with @ in it is checked whole.
	r.Git("branch", "rel@2", "main")
	r.Git("tag", "rel@2", "change")
	if v := testkit.Verify(t, r.Dir, "--base", "rel@2"); v.Code != 2 || !strings.Contains(string(v.Stderr), "--base rel@2 is ambiguous") {
		t.Errorf("verify --base rel@2: exit %d\n%s%s", v.Code, v.Stdout, v.Stderr)
	}
}

// TestBase_Rereview8_J1_RemoteDrift: when the local base branch is not the same commit as its
// last-fetched remote copy, seal --minted and accept warn, offline, and go on (the operator's
// choice: warn, never block); with the two the same, or no remote copy, nothing is said.
func TestBase_Rereview8_J1_RemoteDrift(t *testing.T) {
	r := newSealRepo(t)
	hash := r.mintData(t, "forbidden", "2026-12-03T04:05:06Z")
	r.Commit("base")
	if res := r.sealMinted(t, "--dry-run"); res.code != 0 || strings.Contains(res.stderr, "warning") {
		t.Errorf("no remote copy: exit %d\n%s", res.code, res.stderr)
	}
	r.Git("update-ref", "refs/remotes/origin/main", "main")
	if res := r.sealMinted(t, "--dry-run"); res.code != 0 || strings.Contains(res.stderr, "warning") {
		t.Errorf("same commit: exit %d\n%s", res.code, res.stderr)
	}

	// Someone's branch merged into the local main by hand: one commit only here.
	r.WriteFile("notes.txt", []byte("local\n"))
	r.Commit("local only")
	res := r.sealMinted(t, "--confirm-sha256", hash)
	if res.code != 0 || !r.exists(acceptSecret+".seal") {
		t.Fatalf("the warning blocked: exit %d\n%s%s", res.code, res.stdout, res.stderr)
	}
	for _, want := range []string{"warning: the base refs/heads/main is not the same commit as refs/remotes/origin/main",
		"(1 commit(s)\nonly here, 0 only there)", "run git fetch, then git status on main: if main only lacks", "--base refs/remotes/origin/main"} {
		if !strings.Contains(res.stderr, want) {
			t.Errorf("warning lacks %q:\n%s", want, res.stderr)
		}
	}

	// accept warns the same way, and still writes its approval.
	r2 := newSealRepo(t)
	r2.mintData(t, "forbidden", "2026-12-03T04:05:06Z")
	r2.Commit("base")
	r2.Git("update-ref", "refs/remotes/origin/main", "main")
	r2.WriteFile("notes.txt", []byte("newer\n"))
	r2.Commit("newer on the remote")
	r2.Git("update-ref", "refs/remotes/origin/main", "HEAD")
	r2.Git("reset", "-q", "--hard", "HEAD~1")
	r2.Branch("change")
	r2.mintData(t, "forbidden", "2026-12-04T04:05:06Z")
	ac := r2.accept(t, "--reason", "test", "--yes", acceptSecret)
	if ac.code != 0 || !strings.Contains(ac.stderr, "(0 commit(s)\nonly here, 1 only there)") {
		t.Errorf("accept: exit %d\n%s%s", ac.code, ac.stdout, ac.stderr)
	}
}

// TestBase_Rereview8_N2_DriftNamesTheBase: the warning names the branch actually used as the
// base, and says "as last fetched" and "git fetch" only for a remote-tracking copy.
func TestBase_Rereview8_N2_DriftNamesTheBase(t *testing.T) {
	r := newSealRepo(t)
	r.mintData(t, "forbidden", "2026-12-03T04:05:06Z")
	r.Commit("base")
	r.Git("branch", "release")
	r.Git("branch", "upstream-copy")
	r.Git("config", "branch.release.remote", ".")
	r.Git("config", "branch.release.merge", "refs/heads/upstream-copy")
	r.Git("checkout", "-q", "release")
	r.WriteFile("notes.txt", []byte("release only\n"))
	r.Commit("release only")
	r.Git("checkout", "-q", "main")
	res := r.sealMinted(t, "--base", "refs/heads/release", "--dry-run")
	if res.code != 0 || !strings.Contains(res.stderr, "warning: the base refs/heads/release is not the same commit as refs/heads/upstream-copy (1 commit(s)") ||
		!strings.Contains(res.stderr, "run git status on release: if release only lacks") ||
		strings.Contains(res.stderr, "last fetched") || strings.Contains(res.stderr, "main") {
		t.Errorf("exit %d\n%s", res.code, res.stderr)
	}
}
