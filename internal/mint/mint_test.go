package mint

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/StudlySpud/mintmark/internal/policy"
	"github.com/StudlySpud/mintmark/internal/testkit"
)

// minting is a Minting for one sops_config host whose rule gives its paths recipients rs, signed
// by sign.
func minting(t *testing.T, rs []string, sign Signer) Minting {
	t.Helper()
	l := loaded(t, "creation_rules:\n  - path_regex: '^hosts/app-host-01/'\n    age: '"+strings.Join(rs, ",")+"'\n",
		policy.Host{Name: "app-host-01", SopsConfig: true}, false)
	return Minting{Trust: l, Requester: "agent-cloud", RequesterID: "tok_7Q2mX4pLr9WcK3vN8sYd1B", MintedBy: "mint-01",
		RequestID: "5b0c8e8f-e70d-49fa-9b2c-4b6ae4c95be5", Now: time.Now(), Sign: sign}
}

func twoSecretsRequest() *Request {
	return &Request{Host: "app-host-01", Service: "myapp", Secrets: []Secret{
		{Name: "MYAPP_A", Type: TypeHex, Size: 16, Rotation: "allowed"},
		{Name: "MYAPP_B", Type: TypeHex, Size: 16, Rotation: "allowed"},
	}}
}

// realSigner signs with a throwaway minter key, failing from call failFrom on (0: never).
func realSigner(t *testing.T, failFrom int) Signer {
	key, _ := testkit.NewSigningKey(t)
	calls := 0
	return func(_ context.Context, m []byte) ([]byte, error) {
		calls++
		if failFrom > 0 && calls >= failFrom {
			return nil, errors.New("signing failed")
		}
		return testkit.Sign(t, key, m, "", ""), nil
	}
}

// TestMint_F65_SelfCheckRefusesWrongFile: phase 6 review L2. The minter never signs a file its
// own verifier would refuse: an encryption step that adds a recipient, or a variable, makes the
// mint fail with no file and no signing.
func TestMint_F65_SelfCheckRefusesWrongFile(t *testing.T) {
	_, r1 := testkit.NewAgeKey(t, true)
	_, extra := testkit.NewAgeKey(t, true)
	for _, c := range []struct {
		name string
		enc  func(name, value string, rs []string) ([]byte, error)
	}{
		{"extra recipient", func(name, value string, rs []string) ([]byte, error) {
			return Encrypt(name, value, append(append([]string{}, rs...), extra))
		}},
		{"extra variable", func(name, value string, rs []string) ([]byte, error) {
			return Encrypt(name, value+"\nOTHER_VAR=x", rs)
		}},
	} {
		t.Run(c.name, func(t *testing.T) {
			encrypt = c.enc
			t.Cleanup(func() { encrypt = Encrypt })
			signed := 0
			m := minting(t, []string{r1}, func(context.Context, []byte) ([]byte, error) {
				signed++
				return nil, errors.New("must not be reached")
			})
			files, err := Mint(context.Background(), m, twoSecretsRequest())
			if err == nil || files != nil || signed != 0 || !strings.Contains(err.Error(), "exactly the secret and its recipients") {
				t.Fatalf("files %v, err %v, signed %d", files, err, signed)
			}
		})
	}
}

// TestMint_AllOrNothing: phase 6 review L2. When the second secret's signing fails after the
// first succeeded, Mint returns an error and no file at all.
func TestMint_AllOrNothing(t *testing.T) {
	_, r1 := testkit.NewAgeKey(t, true)
	if files, err := Mint(context.Background(), minting(t, []string{r1}, realSigner(t, 0)), twoSecretsRequest()); err != nil || len(files) != 2 {
		t.Fatalf("control: %d files, %v", len(files), err)
	}
	files, err := Mint(context.Background(), minting(t, []string{r1}, realSigner(t, 2)), twoSecretsRequest())
	if err == nil || files != nil || !strings.Contains(err.Error(), "secrets[1]") {
		t.Fatalf("second signing failed, yet: %d files, %v", len(files), err)
	}
}
