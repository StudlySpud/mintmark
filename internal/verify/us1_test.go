package verify

import (
	"os"
	"strings"
	"testing"

	"github.com/StudlySpud/mintmark/internal/testkit"
)

// User Story 1: a forged or altered secret file is refused. One test per acceptance scenario
// in spec.md, then the edge cases that apply without --base.

func TestVerify_US1_1_GoodTreePasses_F48(t *testing.T) {
	f := newFixture(t)
	f.mint("MYAPP_JWT_SECRET", testkit.Fields{Rotation: "allowed"})
	f.mint("MYAPP_DATA_KEY", testkit.Fields{Rotation: "forbidden", Comment: "Encrypts stored data."})
	f.r.WriteFile("README.md", []byte("not a secret\n"))
	expectOK(t, f.verify(), 2)
}

func TestVerify_US1_2_F14_1_SOPSFileWithoutReceipt(t *testing.T) {
	t.Run("dotenv", func(t *testing.T) {
		f := newFixture(t)
		p := f.mint("MYAPP_JWT_SECRET", testkit.Fields{})
		f.remove(p + ".mint")
		expectFail(t, f.verify(), CheckPairing, p, "neither a receipt nor a seal")
	})
	t.Run("dotenv under another name", func(t *testing.T) {
		f := newFixture(t)
		p := host1 + "notes.txt"
		testkit.Encrypt(t, f.r, p, "MYAPP_JWT_SECRET", testkit.Canary("x"))
		expectFail(t, f.verify(), CheckPairing, p)
	})
	t.Run("YAML", func(t *testing.T) {
		f := newFixture(t)
		p := host1 + "config.yaml"
		testkit.EncryptAs(t, f.r, p, "yaml", []byte("password: "+testkit.Canary("y")+"\n"))
		expectFail(t, f.verify(), CheckPairing, p)
	})
	t.Run("JSON with a receipt", func(t *testing.T) {
		f := newFixture(t)
		p := host1 + "config.json"
		testkit.EncryptAs(t, f.r, p, "json", []byte(`{"password":"`+testkit.Canary("j")+`"}`))
		f.r.WriteFile(p+".mint", []byte("mintmark/v1\n"))
		expectFail(t, f.verify(), CheckPairing, p)
	})
}

func TestVerify_US1_3_F14_2_Signature(t *testing.T) {
	t.Run("key not in allowed_signers", func(t *testing.T) {
		f := newFixture(t)
		other, _ := testkit.NewSigningKey(t)
		p := host1 + "MYAPP_JWT_SECRET.env.sops"
		testkit.Encrypt(t, f.r, p, "MYAPP_JWT_SECRET", testkit.Canary("x"))
		testkit.Mint(t, f.r, p, other, testkit.Fields{})
		expectFail(t, f.verify(), CheckSignature, p+".mint", "not in allowed_signers")
	})
	t.Run("other namespace", func(t *testing.T) {
		f := newFixture(t)
		p := f.mint("MYAPP_JWT_SECRET", testkit.Fields{Namespace: "file"})
		expectFail(t, f.verify(), CheckSignature, p+".mint", "namespace")
	})
	t.Run("receipt edited after signing", func(t *testing.T) {
		f := newFixture(t)
		p := f.mint("MYAPP_JWT_SECRET", testkit.Fields{Rotation: "forbidden"})
		f.edit(p+".mint", func(s string) string { return strings.Replace(s, "rotation: forbidden", "rotation: allowed", 1) })
		expectFail(t, f.verify(), CheckSignature, p+".mint", "does not match")
	})
}

func TestVerify_US1_3a_F84_MinterNameNotListed(t *testing.T) {
	f := newFixture(t)
	p := f.mint("MYAPP_JWT_SECRET", testkit.Fields{MintedBy: "mint-02"})
	expectFail(t, f.verify(), CheckSignature, p+".mint", "mint-02", "mint-01")
}

func TestVerify_US1_4_F14_3_ContentChanged(t *testing.T) {
	for _, key := range []string{"MYAPP_JWT_SECRET", "sops_mac", "sops_lastmodified", "sops_version"} {
		t.Run(key, func(t *testing.T) {
			f := newFixture(t)
			p := f.mint("MYAPP_JWT_SECRET", testkit.Fields{})
			// Take the line from another encryption of the same name: still well formed.
			other := host1 + "other.env.sops"
			testkit.Encrypt(t, f.r, other, "MYAPP_JWT_SECRET", testkit.Canary("other"))
			repl := valueOf(string(f.r.ReadFile(other)), key)
			f.remove(other)
			switch key {
			case "sops_version":
				repl = "3.13.4"
			case "sops_lastmodified":
				repl = "2020-01-01T00:00:00Z" // the other encryption may share the second
			}
			f.edit(p, func(s string) string { return replaceLine(s, key+"=", key+"="+repl) })
			expectFail(t, f.verify(), CheckContentHash, p, "changed after it was minted")
		})
	}
}

func TestVerify_US1_5_F14_4_WrongRecipients(t *testing.T) {
	t.Run("missing recipient", func(t *testing.T) {
		f := newFixture(t)
		p := f.mint("MYAPP_JWT_SECRET", testkit.Fields{})
		_, r3 := testkit.NewAgeKey(t, true)
		f.r.WriteSopsYAML(testkit.Rule{PathRegex: `^hosts/app-host-01/`, Age: append(f.rcpts, r3)})
		expectFail(t, f.verify(), CheckRecipients, p, "missing:")
	})
	t.Run("extra recipient", func(t *testing.T) {
		f := newFixture(t)
		p := f.mint("MYAPP_JWT_SECRET", testkit.Fields{})
		f.r.WriteSopsYAML(testkit.Rule{PathRegex: `^hosts/app-host-01/`, Age: f.rcpts[:1]})
		expectFail(t, f.verify(), CheckRecipients, p, "extra:")
	})
	t.Run("path matches no rule", func(t *testing.T) {
		f := newFixture(t)
		p := f.mint("MYAPP_JWT_SECRET", testkit.Fields{})
		f.r.WriteSopsYAML(testkit.Rule{PathRegex: `^hosts/app-host-02/`, Age: f.rcpts})
		expectFail(t, f.verify(), CheckRecipients, p, "no matching creation rules")
	})
}

func TestVerify_US1_6_F66_ClassicRecipients(t *testing.T) {
	f := newFixture(t)
	_, classic := testkit.NewAgeKey(t, false)
	f.r.WriteSopsYAML(testkit.Rule{PathRegex: `^hosts/app-host-01/`, Age: []string{f.rcpts[0], classic}})
	p := f.mint("MYAPP_JWT_SECRET", testkit.Fields{})
	expectFail(t, f.verify(), CheckRecipients, p, "--allow-classic-recipients")
	expectOK(t, f.verify("--allow-classic-recipients"), 1)
}

func TestVerify_US1_7_F14_5_StrictParsing(t *testing.T) {
	for name, mutate := range map[string]func(string) string{
		"duplicate key": func(s string) string {
			return s + "MYAPP_JWT_SECRET=" + valueOf(s, "MYAPP_JWT_SECRET") + "\n"
		},
		"unknown sops key": func(s string) string { return s + "sops_frobnicate=1\n" },
		"half pair missing": func(s string) string {
			return replaceLine(s, "sops_age__list_1__map_enc=", "MYAPP_PAD="+valueOf(s, "MYAPP_JWT_SECRET"))
		},
		"numbering gap": func(s string) string {
			s = strings.ReplaceAll(s, "sops_age__list_1__", "sops_age__list_2__")
			return s
		},
		"unencrypted value": func(s string) string { return replaceLine(s, "MYAPP_JWT_SECRET=", "MYAPP_JWT_SECRET=plaintext") },
		"plugin recipient": func(s string) string {
			return replaceLine(s, "sops_age__list_0__map_recipient=", "sops_age__list_0__map_recipient=age1yubikey1qwt50d05nh5vutpdzmlg5wn80xq5negm4uj9ghv0snvdd3yysf5yw3rhl3t")
		},
		"comment line": func(s string) string { return "# note\n" + s },
	} {
		t.Run(name, func(t *testing.T) {
			f := newFixture(t)
			p := host1 + "MYAPP_JWT_SECRET.env.sops"
			testkit.Encrypt(t, f.r, p, "MYAPP_JWT_SECRET", testkit.Canary("x"))
			f.edit(p, mutate)
			f.receipt(p, testkit.Fields{Name: "MYAPP_JWT_SECRET"}) // hash of the mutated file
			expectFail(t, f.verify(), CheckParse, p)
		})
	}
}

func TestVerify_US1_8_F14_6_Names(t *testing.T) {
	t.Run("other variable", func(t *testing.T) {
		f := newFixture(t)
		p := host1 + "MYAPP_JWT_SECRET.env.sops"
		testkit.Encrypt(t, f.r, p, "MYAPP_JWT_SECRET", testkit.Canary("x"))
		f.receipt(p, testkit.Fields{Name: "MYAPP_OTHER"})
		expectFail(t, f.verify(), CheckNames, p, "MYAPP_OTHER")
	})
	t.Run("two variables", func(t *testing.T) {
		f := newFixture(t)
		p := host1 + "MYAPP_JWT_SECRET.env.sops"
		testkit.EncryptLines(t, f.r, p, "MYAPP_JWT_SECRET="+testkit.Canary("a"), "MYAPP_EXTRA="+testkit.Canary("b"))
		f.receipt(p, testkit.Fields{Name: "MYAPP_JWT_SECRET"})
		expectFail(t, f.verify(), CheckNames, p, "MYAPP_EXTRA")
	})
}

func TestVerify_US1_9_F14_9_Duplicates(t *testing.T) {
	f := newFixture(t)
	a := f.mint("MYAPP_JWT_SECRET", testkit.Fields{})
	b := host1 + "other/MYAPP_JWT_SECRET.env.sops"
	testkit.Encrypt(t, f.r, b, "MYAPP_JWT_SECRET", testkit.Canary("dup"))
	f.receipt(b, testkit.Fields{})
	expectFail(t, f.verify(), CheckDuplicates, b, a)
}

func TestVerify_US1_10_F60_CarriageReturn(t *testing.T) {
	t.Run("secret file", func(t *testing.T) {
		f := newFixture(t)
		p := f.mint("MYAPP_JWT_SECRET", testkit.Fields{})
		f.edit(p, func(s string) string { return strings.ReplaceAll(s, "\n", "\r\n") })
		expectFail(t, f.verify(), CheckLineEndings, p)
	})
	t.Run("receipt", func(t *testing.T) {
		f := newFixture(t)
		p := f.mint("MYAPP_JWT_SECRET", testkit.Fields{})
		f.edit(p+".mint", func(s string) string { return strings.ReplaceAll(s, "\n", "\r\n") })
		expectFail(t, f.verify(), CheckLineEndings, p+".mint")
	})
}

func TestVerify_US1_Edge_SealBeside(t *testing.T) {
	f := newFixture(t)
	p := f.mint("MYAPP_JWT_SECRET", testkit.Fields{})
	f.r.WriteFile(p+".seal", []byte("x\n"))
	expectFail(t, f.verify(), CheckPairing, p, "both a receipt and a seal")
}

func TestVerify_US1_Edge_OrphanReceipt(t *testing.T) {
	f := newFixture(t)
	p := f.mint("MYAPP_JWT_SECRET", testkit.Fields{})
	f.remove(p)
	expectFail(t, f.verify(), CheckPairing, p+".mint", "no SOPS-encrypted file")
}

func TestVerify_US1_Edge_PlaintextNamedSops(t *testing.T) {
	f := newFixture(t)
	p := host1 + "MYAPP_JWT_SECRET.env.sops"
	f.r.WriteFile(p, []byte("MYAPP_JWT_SECRET=hunter2\n"))
	expectFail(t, f.verify(), CheckPairing, p, "not SOPS-encrypted")
}

func TestVerify_US1_Edge_F61_UnknownReceiptVersion(t *testing.T) {
	f := newFixture(t)
	p := f.mint("MYAPP_JWT_SECRET", testkit.Fields{Rewrite: func(m []byte) []byte {
		return []byte(strings.Replace(string(m), "mintmark/v1", "mintmark/v2", 1))
	}})
	expectFail(t, f.verify(), CheckReceipt, p+".mint", "unsupported receipt version")
}

func TestVerify_US1_Edge_F44_RotationMaybe(t *testing.T) {
	f := newFixture(t)
	p := f.mint("MYAPP_JWT_SECRET", testkit.Fields{Rotation: "maybe"})
	expectFail(t, f.verify(), CheckReceipt, p+".mint", "rotation")
}

func TestVerify_US1_Edge_SymlinkedSecretFile(t *testing.T) {
	f := newFixture(t)
	p := f.mint("MYAPP_JWT_SECRET", testkit.Fields{})
	real := host1 + "real.bin"
	if err := os.Rename(f.r.Path(p), f.r.Path(real)); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("real.bin", f.r.Path(p)); err != nil {
		t.Fatal(err)
	}
	res := f.verify()
	if res.Code != 1 || !strings.HasPrefix(string(res.Stdout), "FAILED pairing: ") {
		t.Fatalf("exit %d:\n%s", res.Code, res.Stdout)
	}
}

func TestVerify_US1_FR014a_EnvFile(t *testing.T) {
	t.Run("plaintext .env fails", func(t *testing.T) {
		f := newFixture(t)
		f.mint("MYAPP_JWT_SECRET", testkit.Fields{})
		f.r.WriteFile("apps/myapp/.env", []byte("DB_PASSWORD=hunter2\n"))
		expectFail(t, f.verify(), CheckEnvPlaintext, "apps/myapp/.env", "plain-text")
	})
	t.Run("plaintext .env outside the path arguments still fails", func(t *testing.T) {
		f := newFixture(t)
		f.mint("MYAPP_JWT_SECRET", testkit.Fields{})
		f.r.WriteFile("apps/myapp/.env", []byte("DB_PASSWORD=hunter2\n"))
		expectFail(t, f.verify("hosts"), CheckEnvPlaintext, "apps/myapp/.env")
	})
	t.Run("ignored .env is not part of the repository", func(t *testing.T) {
		f := newFixture(t)
		f.mint("MYAPP_JWT_SECRET", testkit.Fields{})
		f.r.WriteFile(".gitignore", []byte(".env\n"))
		f.r.WriteFile("hosts/app-host-01/.env", []byte("MYAPP_JWT_SECRET=rendered\n"))
		f.r.WriteFile(".env", []byte("LOCAL=1\n"))
		expectOK(t, f.verify(), 1)
	})
	t.Run("force-added ignored .env fails", func(t *testing.T) {
		f := newFixture(t)
		f.mint("MYAPP_JWT_SECRET", testkit.Fields{})
		f.r.WriteFile(".gitignore", []byte(".env\n"))
		f.r.WriteFile("hosts/app-host-01/.env", []byte("MYAPP_JWT_SECRET=rendered\n"))
		f.r.Git("add", "-f", "hosts/app-host-01/.env")
		expectFail(t, f.verify(), CheckEnvPlaintext, "hosts/app-host-01/.env")
	})
	t.Run("SOPS-encrypted .env is not plaintext", func(t *testing.T) {
		f := newFixture(t)
		p := "hosts/app-host-01/.env"
		testkit.Encrypt(t, f.r, p, "MYAPP_JWT_SECRET", testkit.Canary("env"))
		res := f.verify()
		if strings.HasPrefix(string(res.Stdout), "FAILED env-plaintext") {
			t.Errorf("an encrypted .env failed env-plaintext:\n%s", res.Stdout)
		}
	})
}

func TestVerify_F14_OnlyFilesGitWouldCommit(t *testing.T) {
	f := newFixture(t)
	p := f.mint("MYAPP_JWT_SECRET", testkit.Fields{})
	f.r.WriteFile(".gitignore", []byte("build/\n")) // at any depth
	// Ignored output, even a SOPS file without a receipt, is not part of the repository.
	testkit.Encrypt(t, f.r, host1+"build/X.env.sops", "X", testkit.Canary("build"))
	expectOK(t, f.verify(), 1)
	// Committed, untracked-but-not-ignored and staged files all count.
	f.r.Commit("minted")
	expectOK(t, f.verify(), 1)
	untracked := host1 + "NEW.env.sops"
	testkit.Encrypt(t, f.r, untracked, "NEW", testkit.Canary("new"))
	expectFail(t, f.verify(), CheckPairing, untracked)
	f.remove(untracked)
	// A tracked file deleted from the working tree is not read.
	f.remove(p)
	f.remove(p + ".mint")
	expectOK(t, f.verify(), 0)
}
