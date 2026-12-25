package main

import (
	"strings"
	"testing"

	"github.com/StudlySpud/mintmark/internal/testkit"
)

// readableCases are a file of each format with a key SOPS leaves readable by its name, and how to
// add a readable value whose key does not say so.
var readableCases = []struct{ ext, format, plain, named, add, at string }{
	{"yaml", "yaml", "smtp:\n  password: %\n  note_unencrypted: %\n", "smtp.note_unencrypted", "extra: %\n", "extra"},
	{"json", "json", `{"smtp":{"password":"%","note_unencrypted":"%"}}`, "smtp.note_unencrypted", `{"extra": "%",`, "extra"},
	{"ini", "ini", "[smtp]\npassword = %\nnote_unencrypted = %\n", "smtp.note_unencrypted", "[more]\nextra = %\n", "more.extra"},
}

// TestSeal_FR001_FR002_Readable: seal names the readable keys in its plan, before it asks, and the
// file verifies; a readable value whose key does not say so is refused, naming the key; a file
// already sealed is left alone. No value is ever shown.
func TestSeal_FR001_FR002_Readable(t *testing.T) {
	for _, c := range readableCases {
		t.Run(c.ext, func(t *testing.T) {
			r := newSealRepo(t)
			p := sealHost + "config." + c.ext
			v := testkit.Canary("readable")
			testkit.EncryptAs(t, r.Repo, p, c.format, []byte(strings.ReplaceAll(c.plain, "%", v)))
			if !strings.Contains(string(r.ReadFile(p)), v) {
				t.Fatal("sops encrypted the _unencrypted key: this test proves nothing")
			}
			clean := string(r.ReadFile(p))

			dry := mm(t, "seal", "--repo", r.Dir, "--key", r.opKey.Private, "--dry-run", r.Path(p))
			wantCode(t, dry, exitOK, "dry run")
			wantOut(t, dry, "dry run", "format "+c.format+"; readable in Git: "+c.named)
			testkit.CheckNoLeak(t, []byte(dry.stdout), []byte(dry.stderr))
			res := r.seal(t, r.Path(p))
			wantCode(t, res, exitOK, "seal")
			wantOut(t, res, "seal", "readable in Git: "+c.named+"\n", "wrote "+p+".seal")
			r.checkSealByHand(t, p)

			add := strings.ReplaceAll(c.add, "%", testkit.Canary("added"))
			bad := add + clean
			if c.ext == "json" {
				bad = strings.Replace(clean, "{", add, 1)
			}
			r.WriteFile(p, []byte(bad))
			before := string(r.ReadFile(p + ".seal"))
			res = r.seal(t, r.Path(p))
			wantCode(t, res, exitFailed, "a readable value")
			wantOut(t, res, "a readable value", "refused: "+p, "not encrypted: "+c.at+".", "nothing was sealed")
			if string(r.ReadFile(p+".seal")) != before {
				t.Error("the seal was rewritten")
			}

			// A file an earlier version sealed this way: verify still passes it, and seal leaves it.
			testkit.Seal(t, r.Repo, p, r.opKey.Signer(), testkit.SealFields{SealedBy: "alice"})
			if got := testkit.Verify(t, r.Dir); got.Code != 0 {
				t.Errorf("verify now refuses a sealed file it passed before:\n%s", got.Stdout)
			}
			res = r.seal(t, r.Path(p))
			wantCode(t, res, exitOK, "already sealed")
			wantOut(t, res, "already sealed", "already sealed, and its seal matches")
		})
	}
}

// TestEdit_FR001_Readable: edit says which keys stay readable when it seals the file, and never a
// value.
func TestEdit_FR001_Readable(t *testing.T) {
	r := newSealRepo(t)
	p := sealHost + "config.yaml"
	testkit.EncryptAs(t, r.Repo, p, "yaml", []byte("password: "+testkit.Canary("p")+"\n"))
	testkit.Seal(t, r.Repo, p, r.opKey.Signer(), testkit.SealFields{SealedBy: "alice"})

	res := r.editPTY(t, []byte("password: "+testkit.Canary("new")+"\n"), true, p)
	if res.ExitCode != 0 || strings.Contains(string(res.Transcript), "readable in Git") {
		t.Fatalf("nothing readable: exit %d\n%s", res.ExitCode, res.Transcript)
	}
	res = r.editPTY(t, []byte("password: "+testkit.Canary("new")+"\nnote_unencrypted: "+testkit.Canary("note")+"\n"), true, p)
	if res.ExitCode != 0 || !strings.Contains(string(res.Transcript), "readable in Git: note_unencrypted") {
		t.Fatalf("a readable key: exit %d\n%s", res.ExitCode, res.Transcript)
	}
	if v := testkit.Verify(t, r.Dir); v.Code != 0 {
		t.Errorf("verify:\n%s", v.Stdout)
	}
}
