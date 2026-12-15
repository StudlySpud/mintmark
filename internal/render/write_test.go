package render

import (
	"os"
	"path/filepath"
	"testing"
)

// TestWriteEnv_Review5_L2_Failure: a write that fails at the rename leaves no temporary file
// beside the destination and the destination as it was.
func TestWriteEnv_Review5_L2_Failure(t *testing.T) {
	dir := t.TempDir()
	out := filepath.Join(dir, "app.env")
	// A non-empty folder at the destination: the rename onto it fails.
	if err := os.MkdirAll(filepath.Join(out, "keep"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := writeEnv(out, []byte("A=1\n")); err == nil {
		t.Fatal("writing over a non-empty folder succeeded")
	}
	ents, _ := os.ReadDir(dir)
	if len(ents) != 1 || ents[0].Name() != "app.env" {
		t.Fatalf("left behind: %v", ents)
	}
	if _, err := os.Stat(filepath.Join(out, "keep")); err != nil {
		t.Fatal("the destination changed")
	}
	if err := writeEnv(filepath.Join(dir, "ok.env"), []byte("A=1\n")); err != nil {
		t.Fatal(err)
	}
	if fi, _ := os.Stat(filepath.Join(dir, "ok.env")); fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode())
	}
}
