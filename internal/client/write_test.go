package client

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/StudlySpud/mintmark/internal/testkit"
)

func listDir(t *testing.T, dir string) []string {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		t.Fatal(err)
	}
	var out []string
	for _, e := range ents {
		out = append(out, e.Name())
	}
	return out
}

// TestWriteMinted_R5_Interrupted: a failure after some temporary files are written leaves no file
// at all; a crash's leftover temporary files are removed by the next write in that folder; a
// leftover, or a set left half-renamed, fails verify, so it cannot be committed by accident.
func TestWriteMinted_R5_Interrupted(t *testing.T) {
	f := newMintFixture(t)
	dir := f.checkout.Path(fxPath)
	injectAfterTemp = func(i int) error {
		if i == 3 {
			return errors.New("disk full")
		}
		return nil
	}
	_, err := WriteMinted(f.co.Root, f.resp.Files, false)
	injectAfterTemp = nil
	if err == nil || !strings.Contains(err.Error(), "disk full") {
		t.Fatalf("injected failure: %v", err)
	}
	if got := listDir(t, dir); len(got) != 0 {
		t.Fatalf("a failed write left %v", got)
	}

	// A crash leaves temporary files: the next write removes them.
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	left := filepath.Join(dir, ".MYAPP_A.env.sops"+tmpMark+"123")
	if err := os.WriteFile(left, []byte(f.resp.Files[0].File), 0o644); err != nil {
		t.Fatal(err)
	}
	// Only a leftover older than a minute is removed: a fresh one may be another mint's, running
	// in the same folder at the same moment (phase 3 review L4).
	if err := checkFreshKept(t, f, dir, left); err != nil {
		t.Fatal(err)
	}
	old := time.Now().Add(-2 * leftoverAge)
	if err := os.Chtimes(left, old, old); err != nil {
		t.Fatal(err)
	}
	if v := testkit.Verify(t, f.checkout.Dir); v.Code != 1 || !strings.Contains(string(v.Stdout), "pairing") {
		t.Errorf("verify passed a leftover temporary file:\n%s", v.Stdout)
	}
	written, err := WriteMinted(f.co.Root, f.resp.Files, false)
	if err != nil || len(written) != 2 {
		t.Fatalf("write: %v", err)
	}
	got := strings.Join(listDir(t, dir), " ")
	if strings.Contains(got, tmpMark) || got != "MYAPP_A.env.sops MYAPP_A.env.sops.mint MYAPP_B.env.sops MYAPP_B.env.sops.mint" {
		t.Errorf("folder after write: %s", got)
	}
	for _, mf := range f.resp.Files {
		if string(f.checkout.ReadFile(mf.Path)) != mf.File || string(f.checkout.ReadFile(mf.ReceiptPath)) != mf.Receipt {
			t.Errorf("%s not written as answered", mf.Path)
		}
		if fi, _ := os.Stat(f.checkout.Path(mf.Path)); fi.Mode().Perm() != 0o644 {
			t.Errorf("%s mode %v", mf.Path, fi.Mode())
		}
	}
	if v := testkit.Verify(t, f.checkout.Dir); v.Code != 0 {
		t.Errorf("verify:\n%s", v.Stdout)
	}

	// Without replace, existing files are refused and nothing is touched.
	_, err = WriteMinted(f.co.Root, f.resp.Files, false)
	var ex *Exists
	if !errors.As(err, &ex) || len(ex.Paths) != 2 {
		t.Errorf("existing: %v", err)
	}

	// Half renamed: a receipt without its new file fails verify.
	if err := os.Remove(f.checkout.Path(f.resp.Files[1].Path)); err != nil {
		t.Fatal(err)
	}
	if v := testkit.Verify(t, f.checkout.Dir); v.Code != 1 || !strings.Contains(string(v.Stdout), "pairing") {
		t.Errorf("verify passed a half-renamed set:\n%s", v.Stdout)
	}
}

// TestUpdateIndex_R6: a mint into a folder with no index creates one where the template says;
// a mint under an existing index rewrites it; the template is read only when needed.
func TestUpdateIndex_R6(t *testing.T) {
	f := newMintFixture(t)
	if _, err := WriteMinted(f.co.Root, f.resp.Files[:1], false); err != nil {
		t.Fatal(err)
	}
	calls := 0
	folder := func() (string, error) {
		calls++
		return TemplateFolder("hosts/app-host-02/secrets/{service}/{name}.env.sops", "app-host-02", "myapp")
	}
	got, err := UpdateIndex(f.co.Root, []string{f.resp.Files[0].Path}, folder)
	if err != nil || len(got) != 1 || got[0] != "hosts/app-host-02/secrets/mintmark.index" || calls != 1 {
		t.Fatalf("create: %v %v, %d template reads", got, err, calls)
	}
	if _, err := WriteMinted(f.co.Root, f.resp.Files[1:], false); err != nil {
		t.Fatal(err)
	}
	got, err = UpdateIndex(f.co.Root, []string{f.resp.Files[1].Path}, folder)
	if err != nil || len(got) != 1 || calls != 1 {
		t.Fatalf("update: %v %v, %d template reads", got, err, calls)
	}
	if v := testkit.Verify(t, f.checkout.Dir); v.Code != 0 {
		t.Errorf("verify:\n%s", v.Stdout)
	}
}

// checkFreshKept checks that a fresh temporary file in dir survives a write there,
// then removes the written files again so the caller's checks start from the same folder.
func checkFreshKept(t *testing.T, f *mintFixture, dir, fresh string) error {
	t.Helper()
	if _, err := WriteMinted(f.co.Root, f.resp.Files, false); err != nil {
		return err
	}
	if _, err := os.Stat(fresh); err != nil {
		t.Errorf("a fresh temporary file (another mint's) was removed")
	}
	for _, mf := range f.resp.Files {
		os.Remove(f.checkout.Path(mf.Path))
		os.Remove(f.checkout.Path(mf.ReceiptPath))
	}
	return nil
}

// TestWriteMinted_M2_RenameFails: a rename failing after others succeeded is an *Incomplete that
// names what is in place, and leaves no temporary file behind (phase 3 review M2).
func TestWriteMinted_M2_RenameFails(t *testing.T) {
	f := newMintFixture(t)
	dir := f.checkout.Path(fxPath)
	// Renames run receipt A, receipt B, file A, file B: fail the fourth.
	injectBeforeRename = func(i int) error {
		if i == 4 {
			return errors.New("injected")
		}
		return nil
	}
	_, err := WriteMinted(f.co.Root, f.resp.Files, false)
	injectBeforeRename = nil
	var inc *Incomplete
	if !errors.As(err, &inc) {
		t.Fatalf("got %v (%T), want *Incomplete", err, err)
	}
	a, b := f.resp.Files[0], f.resp.Files[1]
	if got, want := strings.Join(inc.Placed, " "), strings.Join([]string{a.ReceiptPath, a.Path, b.ReceiptPath}, " "); got != want {
		t.Errorf("placed %q, want %q", got, want)
	}
	if len(inc.Files) != 2 || inc.Files[0].Name != a.Name || inc.Files[1].Name != b.Name {
		t.Errorf("files %+v", inc.Files)
	}
	if got := strings.Join(listDir(t, dir), " "); strings.Contains(got, tmpMark) || got != "MYAPP_A.env.sops MYAPP_A.env.sops.mint MYAPP_B.env.sops.mint" {
		t.Errorf("folder after a failed rename: %s", got)
	}
}

// TestWriteMinted_L5_FirstRenameFails: when the first rename fails nothing is in place, so the
// error is a plain one (the command's exit 2, nothing written), naming the checkout-relative path.
func TestWriteMinted_L5_FirstRenameFails(t *testing.T) {
	f := newMintFixture(t)
	injectBeforeRename = func(i int) error { return errors.New("injected") }
	_, err := WriteMinted(f.co.Root, f.resp.Files, false)
	injectBeforeRename = nil
	var inc *Incomplete
	if err == nil || errors.As(err, &inc) {
		t.Fatalf("got %v (%T), want a plain error", err, err)
	}
	if want := "cannot rename into " + f.resp.Files[0].ReceiptPath + ":"; !strings.Contains(err.Error(), want) {
		t.Errorf("error %q does not name %s", err, f.resp.Files[0].ReceiptPath)
	}
	if got := listDir(t, f.checkout.Path(fxPath)); len(got) != 0 {
		t.Errorf("a failed first rename left %v", got)
	}
}

// TestWriteMinted_US7_ReplaceVouched: replacing a file the operator vouched for removes its
// minted-file seal, so the new receipt stands alone (check 1); a hand-written file's seal is never
// touched.
func TestWriteMinted_US7_ReplaceVouched(t *testing.T) {
	f := newMintFixture(t)
	if _, err := WriteMinted(f.co.Root, f.resp.Files, false); err != nil {
		t.Fatal(err)
	}
	vouched := filepath.Join(f.co.Root, filepath.FromSlash(f.resp.Files[0].Path)) + ".seal"
	other := filepath.Join(f.co.Root, filepath.FromSlash(f.resp.Files[1].Path)) + ".seal"
	if err := os.WriteFile(vouched, []byte("mintmark-seal-minted/v1\ncontent_sha256: x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(other, []byte("mintmark-seal/v1\ncontent_sha256: x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := WriteMinted(f.co.Root, f.resp.Files, true); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(vouched); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("the minted-file seal is still there: %v", err)
	}
	if _, err := os.Stat(other); err != nil {
		t.Errorf("a hand-written file's seal was removed: %v", err)
	}
}
