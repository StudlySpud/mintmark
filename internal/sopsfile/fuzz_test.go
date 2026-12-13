package sopsfile

import (
	"testing"

	"github.com/StudlySpud/mintmark/internal/testkit"
)

// FuzzParse checks that Parse never panics, and that any file it accepts hashes to the F16
// definition as implemented independently in testkit.
func FuzzParse(f *testing.F) {
	f.Add([]byte("A=1\n"))
	f.Add([]byte("sops_mac=ENC[AES256_GCM,data:,iv:,tag:,type:str]\n"))
	f.Add([]byte(""))
	f.Add([]byte("\r\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		got, err := Parse(testPath, data)
		if err != nil {
			return
		}
		if want := testkit.ContentHash(data); got.ContentHash != want {
			t.Errorf("accepted file hashes to %s, F16 definition gives %s", got.ContentHash, want)
		}
	})
}

// TestFuzzSeeds_ValidFiles runs the fuzz property on real files too, so the accepting path is
// exercised on every go test run, not only under -fuzz.
func TestFuzzSeeds_ValidFiles(t *testing.T) {
	for _, data := range [][]byte{newFile(t, 1), newFile(t, 3)} {
		f, err := Parse(testPath, data)
		if err != nil {
			t.Fatal(err)
		}
		if f.ContentHash != testkit.ContentHash(data) {
			t.Error("valid file: hash differs from the F16 definition")
		}
	}
}
