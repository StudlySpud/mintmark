package receipt

import (
	"bytes"
	"errors"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/StudlySpud/mintmark/internal/testkit"
)

var (
	armorOnce sync.Once
	armor     []byte
)

// signature returns a real armored signature. Parse checks grammar, not the signature, so one
// is enough for every case here.
func signature(t *testing.T) []byte {
	t.Helper()
	armorOnce.Do(func() {
		key, _ := testkit.NewSigningKey(t)
		armor = testkit.Sign(t, key, []byte("x"), Version, "")
	})
	return armor
}

func withSig(t *testing.T, manifest []byte) []byte {
	return append(append(append([]byte{}, manifest...), '\n'), signature(t)...)
}

var file = []byte("MYAPP_JWT_SECRET=ENC[...]\nsops_version=3.13.3\n")

func validFields() testkit.Fields {
	return testkit.Fields{RequestID: "0b7d6c1e-5a4f-4c2e-9d1b-7e3f2a9c3f2a", Comment: "Signs login sessions. Changing it logs everyone out."}
}

func TestParse_F11_ValidReceipt(t *testing.T) {
	manifest := testkit.Manifest(validFields(), file)
	rc, err := Parse(withSig(t, manifest))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(rc.Manifest, manifest) {
		t.Errorf("Manifest = %q, want %q", rc.Manifest, manifest)
	}
	want := Fields{
		ContentSHA256: testkit.ContentHash(file), Name: "MYAPP_JWT_SECRET", Service: "myapp",
		MintedFor: "app-host-01", Rotation: "allowed", Requester: "agent-cloud",
		RequesterID: "tok_7Q2mX4pLr9WcK3vN8sYd1B", MintedBy: "mint-01",
		RequestID: "0b7d6c1e-5a4f-4c2e-9d1b-7e3f2a9c3f2a", MintedAt: time.Date(2026, 12, 3, 4, 5, 6, 0, time.UTC),
		Comment: "Signs login sessions. Changing it logs everyone out.",
	}
	if rc.Fields != want {
		t.Errorf("Fields = %+v\nwant %+v", rc.Fields, want)
	}
	if len(rc.Signature) == 0 {
		t.Error("no signature")
	}
	// Emit and the independent builder in testkit agree byte for byte.
	if got := Emit(rc.Fields); !bytes.Equal(got, manifest) {
		t.Errorf("Emit = %q, want %q", got, manifest)
	}
}

func TestEmit_RoundTrip(t *testing.T) {
	for _, comment := range []string{"", "Café ✓ — 日本語", strings.Repeat("x", 200)} {
		f := Fields{
			ContentSHA256: strings.Repeat("ab", 32), Name: "A", Service: "s", MintedFor: "h.example",
			Rotation: RotationForbidden, Requester: "r", RequesterID: "tok_aaaaaaaaaaaaaaaaaaaaaa", MintedBy: "m", RequestID: testkit.NewRequestID(),
			MintedAt: time.Date(2027, 2, 28, 23, 59, 59, 0, time.UTC), Comment: comment,
		}
		manifest := Emit(f)
		rc, err := Parse(withSig(t, manifest))
		if err != nil {
			t.Fatalf("comment %q: %v", comment, err)
		}
		if rc.Fields != f || !bytes.Equal(Emit(rc.Fields), manifest) {
			t.Errorf("comment %q: round trip changed the receipt", comment)
		}
	}
}

func TestParse_F13_Rejects(t *testing.T) {
	set := func(key, value string) func([]byte) []byte {
		return func(m []byte) []byte {
			var out []string
			for _, l := range strings.SplitAfter(string(m), "\n") {
				if strings.HasPrefix(l, key+": ") {
					l = key + ": " + value + "\n"
				}
				out = append(out, l)
			}
			return []byte(strings.Join(out, ""))
		}
	}
	replace := func(old, new string) func([]byte) []byte {
		return func(m []byte) []byte { return []byte(strings.Replace(string(m), old, new, 1)) }
	}
	cases := map[string]struct {
		rewrite func([]byte) []byte
		msg     string
	}{
		"content_sha256 upper case": {set("content_sha256", strings.Repeat("AB", 32)), "content_sha256 is not"},
		"content_sha256 short":      {set("content_sha256", strings.Repeat("a", 63)), "content_sha256 is not"},
		"name lower case":           {set("name", "myapp_secret"), "name is not"},
		"name starts with digit":    {set("name", "1SECRET"), "name is not"},
		"name too long":             {set("name", "A"+strings.Repeat("B", 64)), "name is not"},
		"name SOPS_":                {set("name", "SOPS_THING"), "SOPS_"},
		"service upper case":        {set("service", "MyApp"), "service is not"},
		"service leading dash":      {set("service", "-myapp"), "service is not"},
		"service with dot":          {set("service", "my.app"), "service is not"},
		"minted_for underscore":     {set("minted_for", "app_host"), "minted_for is not"},
		"minted_for too long":       {set("minted_for", strings.Repeat("a", 64)), "minted_for is not"},
		"rotation other":            {set("rotation", "sometimes"), "rotation is not"},
		"requester with dot":        {set("requester", "agent.cloud"), "requester is not"},
		"requester_id short":        {set("requester_id", "tok_7Q2mX4"), "requester_id is not"},
		"requester_id no prefix":    {set("requester_id", "7Q2mX4pLr9WcK3vN8sYd1Bxx"), "requester_id is not"},
		"requester_id with dash":    {set("requester_id", "tok_7Q2mX4pLr9WcK3vN8sYd-B"), "requester_id is not"},
		"missing requester_id":      {replace("requester_id: tok_7Q2mX4pLr9WcK3vN8sYd1B\n", ""), "requester_id is missing"},
		"minted_by underscore":      {set("minted_by", "mint_01"), "minted_by is not"},
		"request_id upper case":     {set("request_id", "0B7D6C1E-5A4F-4C2E-9D1B-7E3F2A9C3F2A"), "request_id is not"},
		"request_id version 1":      {set("request_id", "0b7d6c1e-5a4f-1c2e-9d1b-7e3f2a9c3f2a"), "request_id is not"},
		"request_id bad variant":    {set("request_id", "0b7d6c1e-5a4f-4c2e-7d1b-7e3f2a9c3f2a"), "request_id is not"},
		"minted_at fraction":        {set("minted_at", "2026-12-03T04:05:06.5Z"), "minted_at is not"},
		"minted_at offset":          {set("minted_at", "2026-12-03T04:05:06+00:00"), "minted_at is not"},
		"minted_at impossible date": {set("minted_at", "2026-02-30T04:05:06Z"), "minted_at is not"},
		"minted_at hour 24":         {set("minted_at", "2026-12-03T24:00:00Z"), "minted_at is not"},
		"minted_at lower case":      {set("minted_at", "2026-12-03t04:05:06z"), "minted_at is not"},
		"comment too long":          {set("comment", strings.Repeat("x", 201)), "1 to 200"},
		"comment leading space":     {set("comment", " leading"), "more than one space"},
		"comment trailing space":    {set("comment", "trailing "), "starts or ends"},
		"comment trailing nbsp":     {set("comment", "trailing "), "starts or ends"},
		"comment bidi override":     {set("comment", "abc‮def"), "U+202E"},
		"comment zero-width space":  {set("comment", "abc​def"), "U+200B"},
		"comment bell":              {set("comment", "abc\adef"), "control character"},
		"tab":                       {set("service", "my\tapp"), "control character"},
		"CR":                        {replace("\n", "\r\n"), "control character"},
		"DEL":                       {set("service", "my\x7fapp"), "control character"},
		"C1 control":                {set("comment", "abc\u0085def"), "control character"},
		"unknown field":             {replace("rotation:", "colour: blue\nrotation:"), `unknown field "colour"`},
		"missing field":             {replace("requester: agent-cloud\n", ""), "requester is missing"},
		"missing last field": {func(m []byte) []byte {
			return regexp.MustCompile(`(?m)^minted_at: .*\n`).ReplaceAll(m, nil)
		}, "minted_at is missing"},
		"repeated field":             {replace("service: myapp\n", "service: myapp\nservice: myapp\n"), "service repeats"},
		"repeated comment":           {replace("comment: Signs", "comment: x\ncomment: Signs"), "comment repeats"},
		"reordered fields":           {replace("service: myapp\nminted_for: app-host-01\n", "minted_for: app-host-01\nservice: myapp\n"), "out of order"},
		"version 2":                  {replace("mintmark/v1", "mintmark/v2"), "unsupported receipt version"},
		"other header":               {replace("mintmark/v1", "Mintmark/v1"), "first line"},
		"two spaces after colon":     {replace("service: ", "service:  "), "more than one space"},
		"no space after colon":       {replace("service: ", "service:"), "not a 'key: value'"},
		"space before colon":         {replace("service: ", "service : "), "unknown field"},
		"empty value":                {set("service", ""), "service is not"},
		"empty line inside manifest": {replace("service:", "\nservice:"), "service is missing"},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			f := validFields()
			f.Rewrite = c.rewrite
			_, err := Parse(withSig(t, testkit.Manifest(f, file)))
			var e *Error
			if !errors.As(err, &e) {
				t.Fatalf("Parse accepted it, or returned %v", err)
			}
			if !strings.Contains(e.Msg, c.msg) {
				t.Errorf("got %q, want it to contain %q", e.Error(), c.msg)
			}
		})
	}
}

func TestParse_F13_Structure(t *testing.T) {
	manifest := testkit.Manifest(validFields(), file)
	good := withSig(t, manifest)
	sig := string(signature(t))
	sigLines := strings.Split(strings.TrimSuffix(sig, "\n"), "\n")
	rewrapped := sigLines[0] + "\n" + sigLines[1][:69] + "\n" + sigLines[1][69:] + strings.Join(sigLines[2:], "\n") + "\n"
	for name, data := range map[string][]byte{
		"empty":                   nil,
		"missing blank line":      append(append([]byte{}, manifest...), sig...),
		"two blank lines":         append(append(append([]byte{}, manifest...), '\n', '\n'), sig...),
		"no signature":            append(append([]byte{}, manifest...), '\n'),
		"manifest only":           manifest,
		"armor line not 70":       append(append(append([]byte{}, manifest...), '\n'), rewrapped...),
		"content after the armor": append(append([]byte{}, good...), "trailer\n"...),
		"no final LF":             good[:len(good)-1],
		"not UTF-8":               bytes.Replace(good, []byte("myapp"), []byte("my\xffapp"), 1),
		"over 8 KiB":              append(append([]byte{}, good...), bytes.Repeat([]byte("x"), MaxSize)...),
	} {
		if _, err := Parse(data); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestParse_ErrorNamesLine(t *testing.T) {
	f := validFields()
	f.Rewrite = func(m []byte) []byte {
		return bytes.Replace(m, []byte("rotation: allowed"), []byte("rotation: maybe"), 1)
	}
	_, err := Parse(withSig(t, testkit.Manifest(f, file)))
	var e *Error
	if !errors.As(err, &e) || e.Line != 6 {
		t.Errorf("got %v, want an error on line 6", err)
	}
}

// TestMaxSize_64_HybridSignatureFits: the largest receipt the grammar allows, signed by a real
// ssh-keygen with a post-quantum key (issue #64), is within MaxSize and parses.
func TestMaxSize_64_HybridSignatureFits(t *testing.T) {
	label := strings.Repeat("h", 63)
	manifest := testkit.Manifest(testkit.Fields{Name: strings.Repeat("N", 64), Service: label, MintedFor: label,
		Rotation: "forbidden", Requester: label, MintedBy: label, RequestID: "0b7d6c1e-5a4f-4c2e-9d1b-7e3f2a9c3f2a",
		Comment: strings.Repeat("\U0001F511", 200)}, file)
	data := append(append(manifest, '\n'), testkit.Sign(t, testkit.NewHybridKey(t, label).Private, manifest, Version, "")...)
	if _, err := Parse(data); err != nil {
		t.Errorf("the largest receipt, %d bytes: %v", len(data), err)
	}
	t.Logf("the largest receipt: %d of %d bytes", len(data), MaxSize)
}
