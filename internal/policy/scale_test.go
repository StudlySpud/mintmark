package policy

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"filippo.io/age"
	"github.com/StudlySpud/mintmark/internal/sopsrules"
)

// SC-006: a policy of 50 hosts, each with its own .sops.yaml rule, parses and checks in under 2
// seconds.
func TestPolicy_SC006_FiftyHosts(t *testing.T) {
	if testing.Short() {
		t.Skip("generates 52 post-quantum keys; run without -short (CI does)")
	}
	recipient := func() string {
		id, err := age.GenerateHybridIdentity()
		if err != nil {
			t.Fatal(err)
		}
		return id.Recipient().String()
	}
	op, master := recipient(), recipient()
	var pol, sops strings.Builder
	pol.WriteString(f86Keys + "output:\n  path_template: \"hosts/{host}/secrets/{service}/{name}.env.sops\"\nsops_config_file: /repo/.sops.yaml\noperator_recipients:\n  - " + op + "\n  - " + master + "\nhosts:\n")
	sops.WriteString("creation_rules:\n")
	for i := range 50 {
		h := fmt.Sprintf("app-host-%02d", i)
		pol.WriteString("  " + h + ":\n    recipients: sops_config\n")
		sops.WriteString("  - path_regex: '^hosts/" + h + "/.*'\n    age: '" + recipient() + "," + op + "," + master + "'\n")
	}
	start := time.Now()
	p, err := Parse([]byte(pol.String()))
	if err != nil {
		t.Fatal(err)
	}
	rules, err := sopsrules.Load([]byte(sops.String()))
	if err != nil {
		t.Fatal(err)
	}
	defer rules.Close()
	f := Check(p, rules)
	elapsed := time.Since(start)
	if len(f) != 0 {
		t.Fatalf("findings: %+v", f)
	}
	t.Logf("policy check on 50 hosts: %v", elapsed)
	if elapsed > 2*time.Second && !raceEnabled {
		t.Errorf("policy check took %v on 50 hosts, over SC-006's 2 s", elapsed)
	}
}
