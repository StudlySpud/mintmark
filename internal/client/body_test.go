package client

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TestReadBounded_L2: at most max bytes; one more is an error.
func TestReadBounded_L2(t *testing.T) {
	if b, err := readBounded(strings.NewReader("abcd"), 4); err != nil || string(b) != "abcd" {
		t.Errorf("4 of 4: %q %v", b, err)
	}
	if _, err := readBounded(strings.NewReader("abcde"), 4); err == nil {
		t.Error("5 of 4 accepted")
	}
}

// TestClient_L2_ReadsAreBounded: no file of the package but body.go calls io.ReadAll, so every
// answer is read through readBounded (phase 1 review L2).
func TestClient_L2_ReadsAreBounded(t *testing.T) {
	files, err := filepath.Glob("*.go")
	if err != nil {
		t.Fatal(err)
	}
	for _, f := range files {
		if f == "body.go" || strings.HasSuffix(f, "_test.go") {
			continue
		}
		b, err := os.ReadFile(f)
		if err != nil {
			t.Fatal(err)
		}
		if strings.Contains(string(b), "io.ReadAll") || strings.Contains(string(b), "ioutil.ReadAll") {
			t.Errorf("%s reads with io.ReadAll: use readBounded", f)
		}
	}
}
