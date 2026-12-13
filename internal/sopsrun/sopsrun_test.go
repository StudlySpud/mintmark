package sopsrun

import (
	"context"
	"fmt"
	"os"
	"strings"
	"testing"

	"github.com/StudlySpud/mintmark/internal/sopsfile"
	"github.com/StudlySpud/mintmark/internal/testkit"
)

// TestMain lets a test run Edit in a child process under a pseudo-terminal: with
// SOPSRUN_HELPER_EDIT set, the test binary runs Edit on that path and exits with a code saying
// what happened (0 changed, 10 unchanged, 11 failed).
func TestMain(m *testing.M) {
	if rel := os.Getenv("SOPSRUN_HELPER_EDIT"); rel != "" {
		dir, _ := os.Getwd()
		res, err := Edit(context.Background(), dir, rel)
		switch {
		case err != nil:
			fmt.Fprintln(os.Stderr, "helper:", err)
			os.Exit(11)
		case res == Unchanged:
			os.Exit(10)
		}
		os.Exit(0)
	}
	os.Exit(m.Run())
}

func editUnderPTY(t *testing.T, r *testkit.Repo, rel string, content []byte, env ...string) testkit.PTYResult {
	t.Helper()
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	env = append(env, "SOPSRUN_HELPER_EDIT="+rel, "EDITOR="+testkit.EditorScript(t, content))
	return testkit.RunPTY(t, r.Dir, env, "", exe)
}

// TestEdit_R9_ChangedUnchangedFailed: Edit creates a file (and its directory) with sops edit,
// reports an edit that changes nothing as unchanged (sops exit 200) leaving the file byte for
// byte, and reports a failing sops as failed. No value reaches the terminal through Mintmark.
func TestEdit_R9_ChangedUnchangedFailed(t *testing.T) {
	r := testkit.NewRepo(t)
	keyFile, rcpt := testkit.NewAgeKey(t, true)
	r.WriteSopsYAML(testkit.Rule{PathRegex: ".*", Age: []string{rcpt}})
	rel := "hosts/app-host-02/.env.sops"
	v := testkit.Canary("edit")

	res := editUnderPTY(t, r, rel, []byte("VENDOR_API_TOKEN="+v+"\n"))
	if res.ExitCode != 0 {
		t.Fatalf("create: exit %d\n%s", res.ExitCode, res.Transcript)
	}
	data := r.ReadFile(rel)
	f, err := sopsfile.ParseSealed(rel, data)
	if err != nil || strings.Join(f.Variables, ",") != "VENDOR_API_TOKEN" {
		t.Fatalf("created file: %v %v", f, err)
	}

	res = editUnderPTY(t, r, rel, nil, "SOPS_AGE_KEY_FILE="+keyFile)
	if res.ExitCode != 10 {
		t.Errorf("unchanged edit: exit %d, want 10 (unchanged)\n%s", res.ExitCode, res.Transcript)
	}
	if string(r.ReadFile(rel)) != string(data) {
		t.Error("an unchanged edit changed the file")
	}

	// Without the age key sops cannot decrypt the existing file: a failure.
	res = editUnderPTY(t, r, rel, nil)
	if res.ExitCode != 11 {
		t.Errorf("edit without a key: exit %d, want 11 (failed)\n%s", res.ExitCode, res.Transcript)
	}
}

// TestUpdateKeys_R9: UpdateKeys re-keys a dotenv and a YAML file to a changed .sops.yaml; the
// environment (the age key) reaches sops unchanged.
func TestUpdateKeys_R9(t *testing.T) {
	r := testkit.NewRepo(t)
	keyFile, a := testkit.NewAgeKey(t, true)
	_, b := testkit.NewAgeKey(t, true)
	r.WriteSopsYAML(testkit.Rule{PathRegex: ".*", Age: []string{a}})
	testkit.Encrypt(t, r, "hosts/h/.env.sops", "A_TOKEN", testkit.Canary("dotenv"))
	testkit.EncryptAs(t, r, "hosts/h/config.yaml", "yaml", []byte("password: "+testkit.Canary("yaml")+"\n"))
	r.WriteSopsYAML(testkit.Rule{PathRegex: ".*", Age: []string{a, b}})

	t.Setenv("SOPS_AGE_KEY_FILE", keyFile)
	for _, rel := range []string{"hosts/h/.env.sops", "hosts/h/config.yaml"} {
		before := r.ReadFile(rel)
		if err := UpdateKeys(context.Background(), r.Dir, rel); err != nil {
			t.Fatalf("%s: %v", rel, err)
		}
		after := r.ReadFile(rel)
		var set []string
		if sopsfile.FormatFor(rel) == sopsfile.FormatDotenv {
			f, err := sopsfile.Parse(rel, after)
			if err != nil {
				t.Fatal(err)
			}
			old, _ := sopsfile.Parse(rel, before)
			if f.ContentHash != old.ContentHash {
				t.Errorf("%s: content hash changed on re-key", rel)
			}
			set = f.RecipientSet
		} else {
			m, err := sopsfile.Metadata(rel, after)
			if err != nil {
				t.Fatal(err)
			}
			set = m.RecipientSet
		}
		if len(set) != 2 {
			t.Errorf("%s: recipients %v, want both", rel, set)
		}
		testkit.CheckNoLeak(t, after)
	}

	t.Setenv("SOPS_AGE_KEY_FILE", "")
	t.Setenv("HOME", t.TempDir())
	r.WriteSopsYAML(testkit.Rule{PathRegex: ".*", Age: []string{b}})
	err := UpdateKeys(context.Background(), r.Dir, "hosts/h/.env.sops")
	if err == nil || !strings.Contains(err.Error(), "exit status") {
		t.Errorf("updatekeys without a key: %v", err)
	}
	if err != nil {
		testkit.CheckNoLeak(t, []byte(err.Error()))
	}
}
