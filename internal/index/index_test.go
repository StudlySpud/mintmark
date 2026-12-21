package index

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/StudlySpud/mintmark/internal/testkit"
)

const h1 = "1111111111111111111111111111111111111111111111111111111111111111"
const h2 = "2222222222222222222222222222222222222222222222222222222222222222"

// TestParse_FR024_Grammar: index-format.md. Good indexes parse; every malformed one is refused.
func TestParse_FR024_Grammar(t *testing.T) {
	good := map[string]int{
		"":                              0,
		"myapp/A.env.sops " + h1 + "\n": 1,
		"myapp/A.env.sops " + h1 + "\nmyapp/B.env.sops " + h2 + "\n":   2,
		"a/config.sops.yaml " + h1 + "\nmyapp/A.env.sops " + h2 + "\n": 2,
	}
	for in, n := range good {
		lines, err := Parse([]byte(in))
		if err != nil || len(lines) != n {
			t.Errorf("%q: %d lines, %v", in, len(lines), err)
		}
		if string(Format(lines)) != in {
			t.Errorf("%q does not format back to itself", in)
		}
	}
	for name, in := range map[string]string{
		"no final LF":    "a " + h1,
		"CRLF":           "a " + h1 + "\r\n",
		"two spaces":     "a  " + h1 + "\n",
		"upper hex":      "a " + strings.Repeat("AB", 32) + "\n",
		"short hash":     "a " + h1[:63] + "\n",
		"unsorted":       "b " + h1 + "\na " + h2 + "\n",
		"repeated":       "a " + h1 + "\na " + h2 + "\n",
		"blank line":     "a " + h1 + "\n\n",
		"leading slash":  "/a " + h1 + "\n",
		"dot dot":        "x/../a " + h1 + "\n",
		"dot segment":    "./a " + h1 + "\n",
		"empty segment":  "x//a " + h1 + "\n",
		"backslash":      "x\\a " + h1 + "\n",
		"comment":        "# index\n",
		"trailing space": "a " + h1 + " \n",
		"control":        "a\x1b " + h1 + "\n",
		"too large":      strings.Repeat("x", MaxSize+1),
		"only LF":        "\n",
	} {
		if _, err := Parse([]byte(in)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

// FuzzParse: Parse never panics, and what it accepts formats back to the same bytes.
func FuzzParse(f *testing.F) {
	f.Add([]byte("myapp/A.env.sops " + h1 + "\n"))
	f.Add([]byte(""))
	f.Fuzz(func(t *testing.T, data []byte) {
		lines, err := Parse(data)
		if err == nil && string(Format(lines)) != string(data) {
			t.Errorf("%q parsed but formats as %q", data, Format(lines))
		}
	})
}

// TestOwner_R6_NearestAncestor: a file belongs to the index in its nearest ancestor folder.
func TestOwner_R6_NearestAncestor(t *testing.T) {
	ixs := []string{"hosts/a/secrets/mintmark.index", "hosts/b/mintmark.index"}
	for p, want := range map[string]string{
		"hosts/a/secrets/myapp/X.env.sops": "hosts/a/secrets/mintmark.index",
		"hosts/a/.env.sops":                "",
		"hosts/b/secrets/myapp/X.env.sops": "hosts/b/mintmark.index",
		"hosts/bb/X.env.sops":              "",
	} {
		if got := Owner(p, ixs); got != want {
			t.Errorf("%s: owner %q, want %q", p, got, want)
		}
	}
	if got := Owner("x.env.sops", []string{"mintmark.index"}); got != "mintmark.index" {
		t.Errorf("root index: %q", got)
	}
}

// TestNested_R6: an index inside another's folder is found.
func TestNested_R6(t *testing.T) {
	if in, out := Nested([]string{"hosts/a/mintmark.index", "hosts/a/secrets/mintmark.index"}); in != "hosts/a/secrets/mintmark.index" || out != "hosts/a/mintmark.index" {
		t.Errorf("nested: %q in %q", in, out)
	}
	if in, _ := Nested([]string{"hosts/a/mintmark.index", "hosts/ab/mintmark.index"}); in != "" {
		t.Errorf("siblings called nested: %q", in)
	}
}

// TestHash_FR024: dotenv files hash as their receipt (F65, recipient lines left out); other
// SOPS files by their whole bytes. A re-key leaves a dotenv file's hash unchanged.
func TestHash_FR024(t *testing.T) {
	r := testkit.NewRepo(t)
	key1, rcpt1 := testkit.NewAgeKey(t, true)
	_, rcpt2 := testkit.NewAgeKey(t, true)
	r.WriteSopsYAML(testkit.Rule{PathRegex: ".*", Age: []string{rcpt1}})
	testkit.Encrypt(t, r, "hosts/a/secrets/myapp/MYAPP_X.env.sops", "MYAPP_X", testkit.Canary("v"))
	testkit.EncryptAs(t, r, "hosts/a/secrets/myapp/config.sops.yaml", "yaml", []byte("k: "+testkit.Canary("v")+"\n"))
	dot := r.ReadFile("hosts/a/secrets/myapp/MYAPP_X.env.sops")
	yml := r.ReadFile("hosts/a/secrets/myapp/config.sops.yaml")
	h, err := Hash("hosts/a/secrets/myapp/MYAPP_X.env.sops", dot)
	if err != nil || h != testkit.ContentHash(dot) {
		t.Errorf("dotenv hash %q %v, want %q", h, err, testkit.ContentHash(dot))
	}
	sum := sha256.Sum256(yml)
	if h, err := Hash("hosts/a/secrets/myapp/config.sops.yaml", yml); err != nil || h != hex.EncodeToString(sum[:]) {
		t.Errorf("yaml hash %q %v", h, err)
	}
	r.WriteSopsYAML(testkit.Rule{PathRegex: ".*", Age: []string{rcpt1, rcpt2}})
	testkit.Rekey(t, r, "hosts/a/secrets/myapp/MYAPP_X.env.sops", key1)
	if h2, _ := Hash("hosts/a/secrets/myapp/MYAPP_X.env.sops", r.ReadFile("hosts/a/secrets/myapp/MYAPP_X.env.sops")); h2 != h {
		t.Error("a re-key changed a dotenv file's index hash")
	}
}

// TestRepo_FR025_WriteAndRefresh: Write builds an index from the files Git would commit under
// its folder; Refresh rewrites the owners of the paths given; Diff names each difference.
func TestRepo_FR025_WriteAndRefresh(t *testing.T) {
	r := testkit.NewRepo(t)
	_, rcpt := testkit.NewAgeKey(t, true)
	r.WriteSopsYAML(testkit.Rule{PathRegex: ".*", Age: []string{rcpt}})
	testkit.Encrypt(t, r, "hosts/a/secrets/myapp/MYAPP_X.env.sops", "MYAPP_X", testkit.Canary("v"))
	testkit.Encrypt(t, r, "hosts/a/secrets/myapp/MYAPP_Y.env.sops", "MYAPP_Y", testkit.Canary("v"))
	testkit.Encrypt(t, r, "hosts/b/secrets/other/OTHER_X.env.sops", "OTHER_X", testkit.Canary("v"))
	r.WriteFile(".gitignore", []byte(".env\nignored.env.sops\n"))
	testkit.Encrypt(t, r, "hosts/a/secrets/ignored.env.sops", "IGNORED", testkit.Canary("v"))
	repo, err := Load(r.Dir)
	if err != nil {
		t.Fatal(err)
	}
	changed, err := repo.Write("hosts/a/secrets/mintmark.index")
	if err != nil || !changed {
		t.Fatalf("write: %v %v", changed, err)
	}
	lines, err := Parse(r.ReadFile("hosts/a/secrets/mintmark.index"))
	if err != nil || len(lines) != 2 || lines[0].Path != "myapp/MYAPP_X.env.sops" || lines[1].Path != "myapp/MYAPP_Y.env.sops" {
		t.Fatalf("index: %+v %v", lines, err)
	}
	if changed, _ := repo.Write("hosts/a/secrets/mintmark.index"); changed {
		t.Error("rewriting an up-to-date index reported a change")
	}
	// A new file: Refresh rewrites its owner only.
	testkit.Encrypt(t, r, "hosts/a/secrets/myapp/MYAPP_Z.env.sops", "MYAPP_Z", testkit.Canary("v"))
	repo, _ = Load(r.Dir)
	got, err := repo.Refresh([]string{"hosts/a/secrets/myapp/MYAPP_Z.env.sops", "hosts/b/secrets/other/OTHER_X.env.sops"})
	if err != nil || len(got) != 1 || got[0] != "hosts/a/secrets/mintmark.index" {
		t.Errorf("refresh: %v %v", got, err)
	}
	if _, err := os.Stat(r.Path("hosts/b/secrets/mintmark.index")); err == nil {
		t.Error("refresh created an index")
	}
	// Diff names each kind of difference.
	want, _ := Build("hosts/a/secrets", repo.Files)
	have := []Line{{"myapp/MYAPP_X.env.sops", h1}, {"myapp/NOPE.env.sops", h2}}
	d := strings.Join(Diff(want, have), "\n")
	for _, s := range []string{"MYAPP_X.env.sops: the index has an old content hash", "MYAPP_Y.env.sops: missing", "NOPE.env.sops: listed, but no such secret file"} {
		if !strings.Contains(d, s) {
			t.Errorf("diff does not say %q:\n%s", s, d)
		}
	}
	// Nesting refused.
	if _, err := repo.Write("hosts/a/secrets/myapp/mintmark.index"); err == nil || !strings.Contains(err.Error(), "inside the folder") {
		t.Errorf("nested index: %v", err)
	}
}

// TestBuild_Review_M1_UnlistablePath: a secret file whose path an index cannot hold (a space, a
// non-ASCII letter) is refused by name, so nothing writes a line Parse would reject; every path
// Build does accept round-trips through Format and Parse.
func TestBuild_Review_M1_UnlistablePath(t *testing.T) {
	for _, p := range []string{"hosts/a/secrets/my app/config.sops.yaml", "hosts/a/secrets/café/X.env.sops", "hosts/a/secrets/x\\y.sops.yaml"} {
		_, err := Build("hosts/a/secrets", []File{{Path: p, Data: []byte("x")}})
		pe, ok := err.(*PathError)
		if !ok || pe.Path != p || !strings.Contains(err.Error(), "Rename it") {
			t.Errorf("%q: %v", p, err)
		}
		if Listable(p, "hosts/a/secrets/mintmark.index") {
			t.Errorf("%q is listable", p)
		}
	}
	ok := "hosts/a/secrets/my-app_1/config.sops.yaml"
	lines, err := Build("hosts/a/secrets", []File{{Path: ok, Data: []byte("x")}})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Parse(Format(lines)); err != nil || !Listable(ok, "hosts/a/secrets/mintmark.index") {
		t.Errorf("a valid path does not round-trip: %v", err)
	}
}

// TestWrite_Review_L1_NotRegular: an existing index that is a symlink (here to an endless device)
// is refused without being read.
func TestWrite_Review_L1_NotRegular(t *testing.T) {
	r := testkit.NewRepo(t)
	if err := os.MkdirAll(r.Path("hosts/a/secrets"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/dev/zero", r.Path("hosts/a/secrets/mintmark.index")); err != nil {
		t.Fatal(err)
	}
	repo, err := Load(r.Dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := repo.Write("hosts/a/secrets/mintmark.index"); err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Errorf("symlinked index: %v", err)
	}
	// An oversized regular index is read only up to the bound, then rewritten.
	big := r.Path("hosts/b/mintmark.index")
	if err := os.MkdirAll(r.Path("hosts/b"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(big, make([]byte, 3*MaxSize), 0o644); err != nil {
		t.Fatal(err)
	}
	if d, err := readExisting(big); err != nil || len(d) != MaxSize+1 {
		t.Errorf("bounded read: %d bytes, %v", len(d), err)
	}
}

// TestRepo_FR016_TooLarge: an index that could not be read again is not written.
func TestRepo_FR016_TooLarge(t *testing.T) {
	r := &Repo{Root: t.TempDir()}
	add := func(n int) {
		for i := range n {
			r.Files = append(r.Files, File{Path: fmt.Sprintf("myapp/%05d-%s.yaml", i, strings.Repeat("a", 100)), Data: []byte("x")})
		}
	}
	add(1)
	if ch, err := r.Write(FileName); err != nil || !ch {
		t.Fatalf("%v %v", ch, err)
	}
	p := filepath.Join(r.Root, FileName)
	before, _ := os.ReadFile(p)
	r.Files = nil
	add(7000)
	if ch, err := r.Write(FileName); err == nil || ch || !strings.Contains(err.Error(), "larger than 1 MiB") {
		t.Errorf("Write: %v %v", ch, err)
	}
	if after, _ := os.ReadFile(p); string(after) != string(before) {
		t.Error("the index changed")
	}
}
