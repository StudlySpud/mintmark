package policy

import (
	"errors"
	"strings"
	"testing"

	"github.com/StudlySpud/mintmark/internal/testkit"
)

// example is product spec section 6.2's policy, with its shortened recipients ("...") written out
// as the placeholder strings the grammar accepts: whether a recipient is a real age recipient is
// check 1's business, not the grammar's.
const example = f86Keys + `output:
  path_template: "hosts/{host}/secrets/{service}/{name}.env.sops"
  unencrypted_suffixes: ["_unencrypted"]     # names ending with these are refused

require_service_prefix: true                # names must start with SERVICE_ (F64)

sops_config_file: /repo/.sops.yaml          # needed only by hosts using sops_config

allow_classic_recipients: false            # classic X25519 keys refused (F66)

operator_recipients:                       # the operator's own age public keys (F68)
  - age1pq1examplepcxxxxxxxx               # workstation
  - age1pq1examplemasterxxxx               # offline master key
operator_recipient_check: error            # or warn

hosts:                                     # no two may have identical recipients (F74)
  app-host-01:
    recipients: sops_config
  app-host-02:
    recipients: sops_config
  lab-host:
    recipients:
      - age1pq1examplepublickeyxxxxxxxx      # a real one is ~1,960 characters
`

// f86Keys are the three keys F86 requires, first in every fixture: three lines.
const f86Keys = "serial: 1\nsops_config_sha256: " + zeroHash + "\nrepository: acme/app\n"

const zeroHash = "0000000000000000000000000000000000000000000000000000000000000000"

// minimal is the smallest valid policy: the required keys.
const minimal = f86Keys + `output:
  path_template: "hosts/{host}/{service}/{name}.env.sops"
hosts:
  lab-host:
    recipients: [age1one]
`

// TestParse_F38_Example: section 6.2's example parses into its fields, hosts in file order.
func TestParse_F38_Example(t *testing.T) {
	p, err := Parse([]byte(example))
	if err != nil {
		t.Fatal(err)
	}
	if p.PathTemplate != "hosts/{host}/secrets/{service}/{name}.env.sops" ||
		strings.Join(p.UnencryptedSuffixes, ",") != "_unencrypted" || !p.RequireServicePrefix ||
		p.SopsConfigFile != "/repo/.sops.yaml" || p.AllowClassic || p.OperatorRecipientCheck != CheckError {
		t.Errorf("policy %+v", p)
	}
	if len(p.OperatorRecipients) != 2 || p.OperatorRecipients[1].Value != "age1pq1examplemasterxxxx" || p.OperatorRecipients[1].Line != 16 {
		t.Errorf("operator_recipients %+v", p.OperatorRecipients)
	}
	var names []string
	for _, h := range p.Hosts {
		names = append(names, h.Name)
	}
	if strings.Join(names, ",") != "app-host-01,app-host-02,lab-host" {
		t.Errorf("hosts %v", names)
	}
	if !p.Hosts[0].SopsConfig || p.Hosts[2].SopsConfig || len(p.Hosts[2].Inline) != 1 || p.Hosts[2].Inline[0].Line != 26 {
		t.Errorf("host sources %+v", p.Hosts)
	}
	if got := p.SamplePath("app-host-02"); got != "hosts/app-host-02/secrets/sample/SAMPLE_NAME.env.sops" {
		t.Errorf("SamplePath = %q", got)
	}
}

// TestParse_F38_Defaults: optional keys take the contract's defaults.
func TestParse_F38_Defaults(t *testing.T) {
	p, err := Parse([]byte(minimal))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Join(p.UnencryptedSuffixes, ",") != "_unencrypted" || !p.RequireServicePrefix || p.AllowClassic ||
		len(p.OperatorRecipients) != 0 || p.OperatorRecipientCheck != CheckError || p.SopsConfigFile != "" {
		t.Errorf("defaults %+v", p)
	}
	// An explicit empty list is not the default.
	p, err = Parse([]byte(strings.Replace(minimal, "hosts:", "  unencrypted_suffixes: []\nhosts:", 1)))
	if err != nil {
		t.Fatal(err)
	}
	if p.UnencryptedSuffixes == nil || len(p.UnencryptedSuffixes) != 0 {
		t.Errorf("unencrypted_suffixes %q, want an empty list", p.UnencryptedSuffixes)
	}
}

// TestParse_F38_Refused: every grammar rule fails its counterexamples, naming the line.
func TestParse_F38_Refused(t *testing.T) {
	r := func(old, new string) string {
		if !strings.Contains(minimal, old) {
			t.Fatalf("fixture has no %q", old)
		}
		return strings.Replace(minimal, old, new, 1)
	}
	tmpl := func(v string) string { return r(`"hosts/{host}/{service}/{name}.env.sops"`, `"`+v+`"`) }
	cases := map[string]struct {
		doc  string
		line int
		msg  string
	}{
		"anchor":                {r("  lab-host:\n", "  lab-host: &h\n"), 7, "anchor"},
		"alias":                 {minimal + "  other:\n    recipients: *x\n", 0, ""},
		"merge key":             {r("    recipients: [age1one]\n", "    <<: {recipients: [age1two]}\n    recipients: [age1one]\n"), 8, "merge"},
		"explicit tag":          {r("[age1one]", "[!!str age1one]"), 8, "tag"},
		"custom tag":            {r("  lab-host:\n", "  lab-host: !host\n"), 7, "tag"},
		"second document":       {minimal + "---\nhosts: {}\n", 9, "one YAML document"},
		"CR":                    {strings.ReplaceAll(minimal, "\n", "\r\n"), 1, "carriage return"},
		"duplicate top key":     {minimal + "hosts:\n  b:\n    recipients: [age1x]\n", 9, "hosts"},
		"duplicate host":        {minimal + "  lab-host:\n    recipients: [age1two]\n", 9, "lab-host"},
		"unknown top key":       {minimal + "colour: blue\n", 9, `"colour"`},
		"unknown output key":    {r("hosts:", "  path: x\nhosts:"), 6, `"path"`},
		"unknown host key":      {r("    recipients: [age1one]\n", "    recipients: [age1one]\n    rotation: allowed\n"), 9, `"rotation"`},
		"missing output":        {"hosts:\n  lab-host:\n    recipients: [age1one]\n", 1, "output"},
		"missing hosts":         {"output:\n  path_template: \"hosts/{host}/{service}/{name}.env.sops\"\n", 1, "hosts"},
		"missing path_template": {r(`  path_template: "hosts/{host}/{service}/{name}.env.sops"`, "  unencrypted_suffixes: []"), 5, "path_template"},
		"missing recipients":    {r("    recipients: [age1one]\n", "    {}\n"), 0, ""},
		"output not a mapping": {r(`output:
  path_template: "hosts/{host}/{service}/{name}.env.sops"`, "output: hosts"), 4, "mapping"},
		"hosts a sequence":        {r("hosts:\n  lab-host:\n    recipients: [age1one]\n", "hosts:\n  - lab-host\n"), 7, "mapping"},
		"recipients a number":     {r("[age1one]", "42"), 8, "sops_config"},
		"recipients other string": {r("[age1one]", "sops-config"), 8, "sops_config"},
		"recipients empty list":   {r("[age1one]", "[]"), 8, "1 to 64"},
		"recipients duplicate":    {r("[age1one]", "[age1one, age1one]"), 8, "twice"},
		"recipient not a string":  {r("[age1one]", "[[age1one]]"), 8, "string"},
		"recipient empty":         {r("[age1one]", `[""]`), 8, "empty"},
		"recipient too long":      {r("[age1one]", "[age1"+strings.Repeat("q", 4096)+"]"), 8, "4096"},
		"block scalar":            {r("    recipients: [age1one]\n", "    recipients: |\n      sops_config\n"), 8, "block"},
		"bool quoted":             {minimal + "allow_classic_recipients: \"false\"\n", 9, "true or false"},
		"bool yes":                {minimal + "require_service_prefix: yes\n", 9, "true or false"},
		"bool True":               {minimal + "require_service_prefix: True\n", 9, "true or false"},
		"check other":             {minimal + "operator_recipient_check: fatal\n", 9, "error or warn"},
		"operator recipients 17":  {minimal + "operator_recipients: [" + strings.Repeat("age1x, ", 16) + "age1y]\n", 9, "0 to 16"},
		"operator recipients dup": {minimal + "operator_recipients: [age1x, age1x]\n", 9, "twice"},
		"suffix pattern":          {r("hosts:", "  unencrypted_suffixes: [\"-plain\"]\nhosts:"), 6, "unencrypted_suffixes"},
		"suffix duplicate":        {r("hosts:", "  unencrypted_suffixes: [_a, _a]\nhosts:"), 6, "twice"},
		"suffixes 9":              {r("hosts:", "  unencrypted_suffixes: [a,b,c,d,e,f,g,h,i]\nhosts:"), 6, "0 to 8"},
		"host name upper":         {r("lab-host:", "Lab-host:"), 7, "host name"},
		"host name leading dash":  {r("lab-host:", "-lab-host:"), 0, ""},
		"no hosts":                {r("  lab-host:\n    recipients: [age1one]\n", "  {}\n"), 0, "1 to 256"},
		"sops_config no file":     {r("[age1one]", "sops_config"), 0, "sops_config_file"},
		"sops_config_file rel":    {minimal + "sops_config_file: repo/.sops.yaml\n", 9, "absolute"},
		"sops_config_file empty":  {minimal + "sops_config_file: \"\"\n", 9, "absolute"},
		"sops_config_file null":   {minimal + "sops_config_file:\n", 9, ""},
		"template no host":        {tmpl("hosts/x/{service}/{name}.env.sops"), 5, "{host}"},
		"template two names":      {tmpl("hosts/{host}/{name}/{service}/{name}.env.sops"), 5, "{name}"},
		"template wrong ending":   {tmpl("hosts/{host}/{service}/{name}.env"), 5, "{name}.env.sops"},
		"template absolute":       {tmpl("/hosts/{host}/{service}/{name}.env.sops"), 5, "segment"},
		"template dot-dot":        {tmpl("../{host}/{service}/{name}.env.sops"), 5, "segment"},
		"template empty segment":  {tmpl("hosts//{host}/{service}/{name}.env.sops"), 5, "segment"},
		"template partial host":   {tmpl("hosts/h-{host}/{service}/{name}.env.sops"), 5, "whole segment"},
		"template upper":          {tmpl("Hosts/{host}/{service}/{name}.env.sops"), 5, "a-z0-9"},
		"template too long":       {tmpl(strings.Repeat("a/", 260) + "{host}/{service}/{name}.env.sops"), 5, "512"},
		"template a number":       {r(`"hosts/{host}/{service}/{name}.env.sops"`, "42"), 5, ""},
		"top level a sequence":    {"- output\n", 1, "mapping"},
		"empty file":              {"", 0, ""},
		"not UTF-8":               {minimal + "# \xff\n", 0, "UTF-8"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := Parse([]byte(c.doc))
			var e *Error
			if !errors.As(err, &e) {
				t.Fatalf("Parse accepted it, or returned %v", err)
			}
			if c.line != 0 && e.Line != c.line {
				t.Errorf("line %d, want %d: %v", e.Line, c.line, e)
			}
			if !strings.Contains(e.Msg, c.msg) {
				t.Errorf("got %q, want it to contain %q", e.Error(), c.msg)
			}
		})
	}
}

// TestParse_F29_LongRecipientAndBounds: a post-quantum-length recipient is accepted; 256 hosts
// and 64 recipients are; 257 hosts and 65 recipients are not; a file over 1 MiB is not.
func TestParse_F29_LongRecipientAndBounds(t *testing.T) {
	long := "age1pq1" + strings.Repeat("q", 1953)
	if _, err := Parse([]byte(strings.Replace(minimal, "age1one", long, 1))); err != nil {
		t.Errorf("1,960-character recipient: %v", err)
	}
	hosts := func(n int) string {
		var b strings.Builder
		b.WriteString(f86Keys + "output:\n  path_template: \"hosts/{host}/{service}/{name}.env.sops\"\nhosts:\n")
		for i := range n {
			b.WriteString("  h" + itoa(i) + ":\n    recipients: [age1r" + itoa(i) + "]\n")
		}
		return b.String()
	}
	if _, err := Parse([]byte(hosts(256))); err != nil {
		t.Errorf("256 hosts: %v", err)
	}
	if _, err := Parse([]byte(hosts(257))); err == nil || !strings.Contains(err.Error(), "1 to 256") {
		t.Errorf("257 hosts: %v", err)
	}
	recips := func(n int) string {
		var rs []string
		for i := range n {
			rs = append(rs, "age1r"+itoa(i))
		}
		return strings.Replace(minimal, "[age1one]", "["+strings.Join(rs, ", ")+"]", 1)
	}
	if _, err := Parse([]byte(recips(64))); err != nil {
		t.Errorf("64 recipients: %v", err)
	}
	if _, err := Parse([]byte(recips(65))); err == nil || !strings.Contains(err.Error(), "1 to 64") {
		t.Errorf("65 recipients: %v", err)
	}
	if _, err := Parse([]byte(minimal + "#" + strings.Repeat("x", MaxSize) + "\n")); err == nil || !strings.Contains(err.Error(), "1 MiB") {
		t.Errorf("over 1 MiB: %v", err)
	}
}

func itoa(i int) string {
	if i == 0 {
		return "0"
	}
	var b []byte
	for ; i > 0; i /= 10 {
		b = append([]byte{byte('0' + i%10)}, b...)
	}
	return string(b)
}

// TestParse_NoValueInErrors: a policy holds no secret, but an error about a value that breaks its
// rule does not repeat the value: it can be 4 KiB long, and a mistyped one may be something
// pasted by mistake.
func TestParse_NoValueInErrors(t *testing.T) {
	v := testkit.Canary("policy")
	for _, doc := range []string{
		strings.Replace(minimal, "[age1one]", "[age1one, age1one, "+v+"]", 1),
		minimal + "require_service_prefix: " + v + "\n",
		minimal + "operator_recipient_check: " + v + "\n",
	} {
		_, err := Parse([]byte(doc))
		if err == nil {
			t.Fatal("accepted")
		}
		testkit.CheckNoLeak(t, []byte(err.Error()))
	}
}

// FuzzParse: Parse never panics.
func FuzzParse(f *testing.F) {
	f.Add([]byte(example))
	f.Add([]byte(minimal))
	f.Add([]byte("hosts: &a\n  x: *a\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = Parse(data)
	})
}
