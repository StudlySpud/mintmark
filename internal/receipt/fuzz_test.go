package receipt

import (
	"bytes"
	"strings"
	"testing"
	"time"
)

// FuzzParse checks that Parse never panics and that every receipt it accepts re-emits byte for
// byte: there is exactly one way to write a given receipt.
func FuzzParse(f *testing.F) {
	f.Add([]byte("mintmark/v1\n"))
	f.Add([]byte("mintmark/v1\ncontent_sha256: " + string(bytes.Repeat([]byte("a"), 64)) + "\n\n-----BEGIN SSH SIGNATURE-----\nAA==\n-----END SSH SIGNATURE-----\n"))
	valid := Emit(Fields{
		ContentSHA256: strings.Repeat("0f", 32), Name: "MYAPP_JWT_SECRET", Service: "myapp",
		MintedFor: "app-host-01", Rotation: RotationAllowed, Requester: "agent-cloud", MintedBy: "mint-01",
		RequestID: "0b7d6c1e-5a4f-4c2e-9d1b-7e3f2a9c3f2a", MintedAt: time.Date(2026, 12, 3, 4, 5, 6, 0, time.UTC),
		Comment: "Signs login sessions.",
	})
	f.Add(append(valid, "\n-----BEGIN SSH SIGNATURE-----\nU1NIU0lH\n-----END SSH SIGNATURE-----\n"...))
	f.Fuzz(func(t *testing.T, data []byte) {
		rc, err := Parse(data)
		if err != nil {
			return
		}
		if !bytes.Equal(Emit(rc.Fields), rc.Manifest) {
			t.Errorf("accepted receipt does not re-emit identically:\n%q\n%q", rc.Manifest, Emit(rc.Fields))
		}
	})
}
