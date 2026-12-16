package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"github.com/StudlySpud/mintmark/internal/runbook"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/StudlySpud/mintmark/internal/client"
	"github.com/StudlySpud/mintmark/internal/mint"
	"github.com/StudlySpud/mintmark/internal/operator"
	"github.com/StudlySpud/mintmark/internal/policy"
	"github.com/StudlySpud/mintmark/internal/sopsrules"
	"github.com/StudlySpud/mintmark/internal/sshsig"
	"github.com/StudlySpud/mintmark/internal/tokens"
	"github.com/StudlySpud/mintmark/internal/verify"
)

func init() {
	subcommands["mint"] = runMint
}

// The mint client's own exit statuses besides 0, 1 and 2 (contract mint-client.md, F54).
const (
	exitBadResponse = 3
	exitUnreachable = 4
	// exitIncomplete: some files were written into the checkout but the run did not finish
	// (a rename or the secrets index failed); --json lists what was written.
	exitIncomplete = 5
)

// defaultSize is a secret's size when --secret gives none: 32 bytes for the byte types (256
// bits), 32 characters for alphanumeric.
const defaultSize = 32

const (
	mintURLEnv   = "MINTMARK_URL"
	mintTokenEnv = "MINTMARK_TOKEN"
)

const mintUsage = `usage: mintmark mint [--server <url>] [--token-file <file>] [--repo <dir>]
                    [--allowed-signers <file>] [--ca-file <file>] [--allow-http]
                    [--replace] [--dry-run] [--json]
                    --host <host> --service <service>
                    --secret NAME:TYPE[:SIZE] ... [--comment NAME=text ...]
                    --rotation allowed|forbidden | --rotation NAME=allowed|forbidden ...
       mintmark mint [--server <url>] [--token-file <file>] [--json] --list-hosts | --list-types

Asks the minter for new random secrets, encrypted to <host>'s keys, each with a signed receipt,
and writes them into the Git checkout (--repo, default the current directory) at the paths the
minter's policy gives. You never see a value, and neither does anyone reading the output.

  --server       the minter's URL, else MINTMARK_URL. https:// always; http:// only to this
                 machine, or with --allow-http (or MINTMARK_ALLOW_HTTP=1), warned of every call.
  token          MINTMARK_TOKEN, else --token-file (a file holding the token on one line). Never
                 a flag. With neither, no Authorization header is sent, for a platform that
                 adds it on the way out.
  --secret       NAME:TYPE[:SIZE], once per secret (1 to 32). TYPE is base64, base64url or hex
                 (SIZE in bytes), alphanumeric (SIZE in characters), or uuid (no SIZE); SIZE is
                 16 to 128, default 32. NAME is A-Z, 0-9 and _, starting with a letter.
  --comment      NAME=text, at most one per secret: 1 to 200 printable characters, recorded in
                 the receipt.
  --rotation     allowed or forbidden for every secret, or NAME=allowed|forbidden for one.
                 Every secret needs one; there is no default. forbidden means the value may
                 never change once deployed (data encryption keys).
  --replace      replace secrets that already exist (a rotation). Without it an existing file
                 is refused, and nothing is written.
  --dry-run      ask the minter to check the request and say which paths it would write;
                 nothing is minted or written.
  --allowed-signers  the minter's key to check receipt signatures with; default the checkout's
                 .mintmark/allowed_signers, if it has one.
  --ca-file      extra CA certificates to trust, PEM (or MINTMARK_CA_FILE). HTTPS_PROXY and
                 NO_PROXY are honoured.
  --json         one JSON document on stdout, also on failure.
  --list-hosts   the hosts this token may mint for, their path templates, and the policy and
                 .sops.yaml the minter has loaded (hashes and signers).
  --list-types   the secret types and their sizes.

The minter's answer is checked before anything is written: paths inside the checkout, receipts
saying what was asked, signatures when allowed_signers is known, and verify's checks on each
file. Any failure writes nothing. The secrets index (mintmark.index) is updated, or created.
Then run mintmark verify and commit the files exactly as written; mint never runs Git.

Exit status: 0 minted (or the dry run passed, or the list printed); 1 refused by the minter;
2 invalid input, nothing sent (or an existing file, nothing written); 3 the answer failed a
check, nothing written; 4 the minter could not be reached or did not answer as a minter;
5 files were written but the run did not finish (a rename or the secrets index failed): the
error names what is in place and what to run next.
Reference: docs/reference/mint-client.md.`

// listFlag collects every value of a repeatable flag.
type listFlag []string

func (l *listFlag) String() string     { return strings.Join(*l, ",") }
func (l *listFlag) Set(v string) error { *l = append(*l, v); return nil }

// mintArgs are the request's parts as given on the command line.
type mintArgs struct {
	host, service                string
	secrets, comments, rotations []string
	dryRun                       bool
}

var nameShape = regexp.MustCompile(mint.NamePattern)

// shownName is a name for a message: itself when it is shaped like a name, else a stand-in, so
// a mistyped argument (which might be a value) is never echoed.
func shownName(n string) string {
	if nameShape.MatchString(n) {
		return n
	}
	return "(a malformed name, not shown)"
}

// buildRequest turns the arguments into a request and checks it against section 5.2's rules,
// as the minter will (F49). The service prefix (F64) and the policy's suffix rules are the
// minter's to judge: it knows the policy.
func buildRequest(a mintArgs) (*client.MintRequest, error) {
	if a.host == "" || a.service == "" {
		return nil, errors.New("give --host and --service")
	}
	if len(a.secrets) == 0 {
		return nil, errors.New("give at least one --secret NAME:TYPE[:SIZE]")
	}
	var secrets []mint.Secret
	index := map[string]int{}
	for i, s := range a.secrets {
		parts := strings.Split(s, ":")
		if len(parts) < 2 || len(parts) > 3 {
			return nil, fmt.Errorf("--secret number %d is not NAME:TYPE or NAME:TYPE:SIZE", i+1)
		}
		name, typ := parts[0], parts[1]
		if !nameShape.MatchString(name) {
			return nil, fmt.Errorf("--secret number %d: the name must match %s", i+1, mint.NamePattern)
		}
		if _, dup := index[name]; dup {
			return nil, fmt.Errorf("--secret %s is given twice", name)
		}
		var ti *mint.TypeInfo
		for j := range mint.Types {
			if mint.Types[j].Type == typ {
				ti = &mint.Types[j]
			}
		}
		if ti == nil {
			return nil, fmt.Errorf("--secret %s: the type must be one of base64, base64url, hex, alphanumeric, uuid", name)
		}
		size := 0
		switch {
		case len(parts) == 3 && ti.Parameter == "":
			return nil, fmt.Errorf("--secret %s: type %s takes no size", name, typ)
		case len(parts) == 3:
			n, err := strconv.Atoi(parts[2])
			if err != nil || n < ti.Min || n > ti.Max || parts[2] != strconv.Itoa(n) {
				return nil, fmt.Errorf("--secret %s: the size must be a number from %d to %d", name, ti.Min, ti.Max)
			}
			size = n
		case ti.Parameter != "":
			size = defaultSize
		}
		index[name] = len(secrets)
		secrets = append(secrets, mint.Secret{Name: name, Type: typ, Size: size})
	}
	for _, c := range a.comments {
		name, text, ok := strings.Cut(c, "=")
		i, known := index[name]
		switch {
		case !ok:
			return nil, errors.New("--comment must be NAME=text")
		case !known:
			return nil, fmt.Errorf("--comment names %s, which is not one of the --secret names", shownName(name))
		case secrets[i].Comment != "":
			return nil, fmt.Errorf("--comment for %s is given twice", name)
		case text == "":
			return nil, fmt.Errorf("--comment for %s is empty", name)
		}
		secrets[i].Comment = text
	}
	global := ""
	for _, r := range a.rotations {
		name, v, perName := strings.Cut(r, "=")
		if !perName {
			v = name
		}
		if v != "allowed" && v != "forbidden" {
			return nil, errors.New("--rotation must be allowed, forbidden, or NAME=allowed|forbidden")
		}
		if !perName {
			if global != "" && global != v {
				return nil, errors.New("--rotation is given for every secret twice, with different values")
			}
			global = v
			continue
		}
		i, known := index[name]
		switch {
		case !known:
			return nil, fmt.Errorf("--rotation names %s, which is not one of the --secret names", shownName(name))
		case secrets[i].Rotation != "" && secrets[i].Rotation != v:
			return nil, fmt.Errorf("--rotation for %s is given twice, with different values", name)
		}
		secrets[i].Rotation = v
	}
	var missing []string
	for i := range secrets {
		s := &secrets[i]
		switch {
		case s.Rotation == "" && global == "":
			missing = append(missing, s.Name)
		case s.Rotation == "":
			s.Rotation = global
		case global != "" && s.Rotation != global:
			return nil, fmt.Errorf("--rotation for %s conflicts with --rotation %s for every secret", s.Name, global)
		}
	}
	if len(missing) > 0 {
		return nil, fmt.Errorf("no rotation for %s: give --rotation allowed|forbidden, or --rotation NAME=..., for each. There is\nno default: forbidden means the value never changes once deployed (data keys); allowed, that it may\nbe rotated", strings.Join(missing, ", "))
	}
	req := &client.MintRequest{Host: a.host, Service: a.service, DryRun: a.dryRun}
	for _, s := range secrets {
		req.Secrets = append(req.Secrets, client.NewSecret(s))
	}
	// The same rules the minter applies, from the same code.
	if _, err := mint.ParseRequest(req.Body(), &policy.Policy{}); err != nil {
		var fe *mint.FieldError
		if errors.As(err, &fe) {
			return nil, fmt.Errorf("%s %s", argOf(fe.Path, secrets), fe.Rule)
		}
		return nil, err
	}
	return req, nil
}

var secretPath = regexp.MustCompile(`^secrets\[([0-9]+)\]\.(name|type|bytes|length|rotation|comment)$`)

// argOf names the command-line argument a request field came from.
func argOf(p string, secrets []mint.Secret) string {
	switch p {
	case "host", "service":
		return "--" + p
	}
	if m := secretPath.FindStringSubmatch(p); m != nil {
		i, _ := strconv.Atoi(m[1])
		if i < len(secrets) {
			switch m[2] {
			case "comment":
				return "--comment for " + secrets[i].Name
			case "rotation":
				return "--rotation for " + secrets[i].Name
			}
			return "--secret " + secrets[i].Name + " (" + m[2] + ")"
		}
	}
	return p
}

// readToken is the token from MINTMARK_TOKEN or --token-file, "" for none. A token that is not
// in the token grammar is refused without being shown.
func readToken(file string, getenv func(string) string) (string, error) {
	env := getenv(mintTokenEnv)
	switch {
	case env != "" && file != "":
		return "", errors.New("MINTMARK_TOKEN and --token-file are both set: use one")
	case env != "":
		if !tokens.Grammar.MatchString(env) {
			return "", errors.New("MINTMARK_TOKEN is not a Mintmark token (mmk_tok_...); its content is not shown")
		}
		return env, nil
	case file == "":
		return "", nil
	}
	f, err := os.Open(file)
	if err != nil {
		return "", fmt.Errorf("cannot read --token-file %s", file)
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, 4097))
	if err != nil {
		return "", fmt.Errorf("cannot read --token-file %s", file)
	}
	tok := strings.TrimSuffix(string(b), "\n")
	if len(b) > 4096 || !tokens.Grammar.MatchString(tok) {
		return "", fmt.Errorf("--token-file %s must hold one line, a Mintmark token (mmk_tok_...); its content is not shown", file)
	}
	return tok, nil
}

// mintOutput is the --json document (contract mint-client.md).
type mintOutput struct {
	Result            string       `json:"result"`
	RequestID         string       `json:"request_id,omitempty"`
	Host              string       `json:"host,omitempty"`
	Service           string       `json:"service,omitempty"`
	DryRun            bool         `json:"dry_run"`
	Files             []outputFile `json:"files"`
	Index             []string     `json:"index"`
	SignaturesChecked bool         `json:"signatures_checked"`
	Error             *outputError `json:"error"`
}

type outputFile struct {
	Name        string `json:"name"`
	Rotation    string `json:"rotation"`
	Path        string `json:"path"`
	ReceiptPath string `json:"receipt_path"`
	Replaced    bool   `json:"replaced"`
}

type outputError struct {
	Code   string `json:"code"`
	Detail string `json:"detail"`
	Hint   string `json:"hint"`
	// Path and Name are the existing secret file and its name, for identity_exists only.
	Path string `json:"path,omitempty"`
	Name string `json:"name,omitempty"`
}

// mintRun is one run's output state.
type mintRun struct {
	stdout, stderr io.Writer
	json           bool
	out            mintOutput
	// errPath and errName go into the JSON error of an identity_exists refusal.
	errPath, errName string
}

// fail ends a run: the error and its hint on stderr, or the JSON document with them.
func (m *mintRun) fail(code int, result, errCode, detail, hint string) int {
	if m.json {
		m.out.Result = result
		if m.out.Files == nil {
			m.out.Files = []outputFile{}
		}
		if m.out.Index == nil {
			m.out.Index = []string{}
		}
		m.out.Error = &outputError{Code: errCode, Detail: detail, Hint: hint, Path: m.errPath, Name: m.errName}
		writeJSON(m.stdout, m.out)
		return code
	}
	fmt.Fprintf(m.stderr, "mintmark mint: %s\n", detail)
	if hint != "" {
		fmt.Fprintf(m.stderr, "  hint: %s\n", strings.ReplaceAll(hint, "\n", "\n  "))
	}
	return code
}

func writeJSON(w io.Writer, v any) {
	b, err := json.Marshal(v)
	if err != nil {
		panic(err)
	}
	fmt.Fprintf(w, "%s\n", b)
}

func runMint(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("mintmark mint", flag.ContinueOnError)
	var server, tokenFile, repo, signersFile, caFile, host, service onceString
	var allowHTTP, replace, dryRun, asJSON, listHosts, listTypes onceBool
	var secrets, comments, rotations listFlag
	fs.Var(&server, "server", "the minter's URL (or MINTMARK_URL)")
	fs.Var(&tokenFile, "token-file", "a file holding the token (or MINTMARK_TOKEN)")
	fs.Var(&repo, "repo", "the Git checkout to write into; default the current directory")
	fs.Var(&signersFile, "allowed-signers", "the minter's allowed_signers, to check receipt signatures")
	fs.Var(&caFile, "ca-file", "extra CA certificates to trust, PEM (or MINTMARK_CA_FILE)")
	fs.Var(&allowHTTP, "allow-http", "allow plain http:// to another machine (or MINTMARK_ALLOW_HTTP=1)")
	fs.Var(&replace, "replace", "replace secrets that already exist")
	fs.Var(&dryRun, "dry-run", "check the request and show the paths; mint and write nothing")
	fs.Var(&asJSON, "json", "one JSON document on stdout")
	fs.Var(&listHosts, "list-hosts", "list the hosts this token may mint for")
	fs.Var(&listTypes, "list-types", "list the secret types")
	fs.Var(&host, "host", "the host the secrets are for")
	fs.Var(&service, "service", "the service the secrets are for")
	fs.Var(&secrets, "secret", "NAME:TYPE[:SIZE], once per secret")
	fs.Var(&comments, "comment", "NAME=text, recorded in the receipt")
	fs.Var(&rotations, "rotation", "allowed|forbidden, or NAME=allowed|forbidden")
	rest, code, ok := parseFlags(fs, args, mintUsage, stdout, stderr)
	if !ok {
		return code
	}
	m := &mintRun{stdout: stdout, stderr: stderr, json: asJSON.value}
	m.out.DryRun = dryRun.value
	invalid := func(format string, a ...any) int {
		return m.fail(exitCannotRun, "invalid", "invalid", fmt.Sprintf(format, a...), "run mintmark mint --help")
	}
	if len(rest) > 0 {
		return invalid("mint takes no arguments, only flags")
	}

	serverURL := server.value
	if serverURL == "" {
		serverURL = os.Getenv(mintURLEnv)
	}
	if serverURL == "" {
		return invalid("give the minter's address with --server or MINTMARK_URL")
	}
	u, err := client.ServerURL(serverURL, allowHTTP.value, os.Getenv)
	if err != nil {
		return invalid("%v", err)
	}
	ca := client.CAFileFrom(caFile.value, os.Getenv)
	if err := client.CheckCAFile(ca); err != nil {
		return invalid("%v", err)
	}
	tok, err := readToken(tokenFile.value, os.Getenv)
	if err != nil {
		return invalid("%v", err)
	}
	caller, err := client.NewCaller(u, ca, tok)
	if err != nil {
		return invalid("%v", err)
	}
	warn := func() {
		if w := u.Warning("minting at", "the token and the request cross the network unencrypted"); w != "" {
			fmt.Fprintln(stderr, w)
		}
	}

	if listHosts.value || listTypes.value {
		switch {
		case listHosts.value && listTypes.value:
			return invalid("give --list-hosts or --list-types, not both")
		case host.set || service.set || len(secrets) > 0 || len(comments) > 0 || len(rotations) > 0 || replace.value || dryRun.value:
			return invalid("--list-hosts and --list-types take no request flags")
		}
		warn()
		if listHosts.value {
			return m.listHosts(caller)
		}
		return m.listTypes(caller)
	}

	req, err := buildRequest(mintArgs{host: host.value, service: service.value, secrets: secrets,
		comments: comments, rotations: rotations, dryRun: dryRun.value})
	if err != nil {
		return invalid("%v", err)
	}
	m.out.Host, m.out.Service = req.Host, req.Service
	co, code := m.checkout(repo.value, signersFile.value)
	if code != exitOK {
		return code
	}
	if !replace.value && !req.DryRun {
		if existing := existingTargets(co.Root, co.Policy, req); len(existing) > 0 {
			return m.fail(exitCannotRun, "invalid", "exists", "already exists: "+strings.Join(existing, ", "),
				"replacing a secret is a rotation: give --replace to do it deliberately. Nothing was sent")
		}
	}
	if code := m.identityExists(co, req, replace.value); code != exitOK {
		return code
	}

	warn()
	resp, err := caller.Mint(context.Background(), req)
	if err != nil {
		return m.callFailed(err)
	}
	m.out.RequestID = resp.RequestID
	if err := client.CheckMint(co, req, resp); err != nil {
		return m.badResponse(err)
	}
	if req.DryRun {
		return m.done(resp, nil, nil, co)
	}
	written, err := client.WriteMinted(co.Root, resp.Files, replace.value)
	if err != nil {
		var ex *client.Exists
		if errors.As(err, &ex) {
			return m.fail(exitCannotRun, "invalid", "exists", "already exists: "+strings.Join(ex.Paths, ", "),
				"replacing a secret is a rotation: give --replace to do it deliberately. Nothing was written; the\nminted values are discarded")
		}
		var inc *client.Incomplete
		if errors.As(err, &inc) {
			m.listWritten(inc.Files)
			return m.fail(exitIncomplete, "written_incomplete", "rename", inc.Error(),
				"some files are in place and some are not: run mintmark mint again with --replace for these\nsecrets, then mintmark verify")
		}
		return m.fail(exitCannotRun, "invalid", "write", err.Error()+"; nothing was written", "check the checkout can be written to, then run mintmark mint again")
	}
	var paths []string
	for _, w := range written {
		paths = append(paths, w.Path)
	}
	idx, err := client.UpdateIndex(co.Root, paths, func() (string, error) {
		hosts, err := mintHosts(caller)
		if err != nil {
			return "", fmt.Errorf("the files were written, but the template to place a new secrets index could not be read: %v", err)
		}
		for _, h := range hosts.Hosts {
			if h.Name == req.Host {
				return client.TemplateFolder(h.PathTemplate, req.Host, req.Service)
			}
		}
		return "", errors.New("the files were written, but the minter's host list does not name this host, so no secrets index was made")
	})
	if err != nil {
		m.listWritten(written)
		return m.fail(exitIncomplete, "written_incomplete", "index", err.Error(),
			"the files are written but the secrets index is not current: run mintmark index <the host's\nsecrets folder>, then mintmark verify, before committing")
	}
	return m.done(resp, written, idx, co)
}

// identityExists refuses, before anything is sent, a secret whose identity (this host and name)
// a receipt in the checkout already has, unless the request is --replace of that very file (#41).
// Another secret with the same identity, such as one moved to another host's folder, would be a
// second receipt for one secret, which verify refuses after the values were minted.
func (m *mintRun) identityExists(co client.Checkout, req *client.MintRequest, replace bool) int {
	var names []string
	for _, s := range req.Secrets {
		names = append(names, s.Name)
	}
	holders, err := client.Holders(co.Root, req.Host, names)
	if err != nil {
		return m.fail(exitCannotRun, "invalid", "invalid", fmt.Sprintf("cannot list the checkout's files: %v", err), "give --repo the top of the Git checkout the secrets belong in")
	}
	for _, h := range holders {
		target := ""
		if co.Policy != nil {
			target = mint.Path(co.Policy, req.Host, req.Service, h.Name)
		}
		// The file the request would write is the existing check's to judge: refused without
		// --replace, rotated with it, "would replace" in a dry run. Without a checkout policy its
		// place is the minter's to say: only a plain mint is refused here, and verify judges the
		// rest.
		if target == h.Path || (target == "" && (replace || req.DryRun)) {
			continue
		}
		detail := fmt.Sprintf("%s already exists for %s in %s", h.Name, req.Host, h.Path)
		hint := "choose a new name and map it in compose: see " + runbook.Ref(runbook.ReusingAMovedName)
		if target != "" {
			detail += " (moved there)"
		} else {
			hint = "to rotate it, give --replace; to keep it and add another, " + hint
		}
		m.errPath, m.errName = h.Path, h.Name
		return m.fail(exitCannotRun, "invalid", "identity_exists", detail, hint+"\nnothing was sent to the minter")
	}
	return exitOK
}

// mintHosts reads the minter's host list for a new index's place; tests replace it.
var mintHosts = func(c *client.Caller) (*client.HostsResponse, error) { return c.Hosts(context.Background()) }

// listWritten puts the files a run wrote into its output, for a run that did not finish.
func (m *mintRun) listWritten(written []client.Written) {
	m.out.Files = []outputFile{}
	for _, w := range written {
		m.out.Files = append(m.out.Files, outputFile{Name: w.Name, Rotation: w.Rotation, Path: w.Path, ReceiptPath: w.ReceiptPath, Replaced: w.Replaced})
	}
}

// checkout reads what the checks need from the checkout: its top, its .sops.yaml, and an
// allowed_signers file if there is one.
func (m *mintRun) checkout(repo, signersFile string) (client.Checkout, int) {
	invalid := func(format string, a ...any) (client.Checkout, int) {
		return client.Checkout{}, m.fail(exitCannotRun, "invalid", "invalid", fmt.Sprintf(format, a...), "give --repo the top of the Git checkout the secrets belong in")
	}
	dir, err := operator.Repo(repo)
	if err != nil {
		return invalid("%v", err)
	}
	root, err := filepath.Abs(dir)
	if err == nil {
		root, err = filepath.EvalSymlinks(root)
	}
	if err != nil {
		return invalid("cannot resolve %s", dir)
	}
	sops, err := readFileBounded(filepath.Join(root, ".sops.yaml"), sopsrules.MaxSize)
	if err != nil {
		return invalid("the checkout has no readable .sops.yaml (%v): the minted files' recipients are checked against it", err)
	}
	co := client.Checkout{Root: root, SopsYAML: sops, Policy: checkoutPolicy(root)}
	sf := signersFile
	if sf == "" {
		p := filepath.Join(root, filepath.FromSlash(verify.DefaultAllowedSigners))
		if _, err := os.Stat(p); err == nil {
			sf = p
		}
	}
	if sf != "" {
		if co.AllowedSigners, err = readFileBounded(sf, sshsig.MaxAllowedSignersSize); err != nil {
			return invalid("cannot read the allowed_signers file %s: %v", sf, err)
		}
		if _, err := sshsig.ParseAllowedSigners(co.AllowedSigners); err != nil {
			return invalid("%s: %v", sf, err)
		}
		m.out.SignaturesChecked = true
	}
	return co, exitOK
}

func readFileBounded(p string, max int64) ([]byte, error) {
	f, err := os.Open(p)
	if err != nil {
		return nil, errors.New("cannot be opened")
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, errors.New("cannot be read")
	}
	if int64(len(b)) > max {
		return nil, fmt.Errorf("is larger than %d KiB", max>>10)
	}
	return b, nil
}

// checkoutPolicy is the checkout's own policy, or nil when it has none that parses. It is not
// checked for a signature: it only gives an early refusal and a clearer error, and the
// minter's answer is checked again before anything is written.
func checkoutPolicy(root string) *policy.Policy {
	data, err := readFileBounded(filepath.Join(root, filepath.FromSlash(operator.DefaultPolicy)), policy.MaxSize)
	if err != nil {
		return nil
	}
	pol, err := policy.Parse(data)
	if err != nil {
		return nil
	}
	return pol
}

// existingTargets lists the secret files a request would overwrite, by the path template of the
// checkout's own policy, when it has one; the minter's answer is checked again before writing.
func existingTargets(root string, pol *policy.Policy, req *client.MintRequest) []string {
	if pol == nil {
		return nil
	}
	var out []string
	for _, s := range req.Secrets {
		p := mint.Path(pol, req.Host, req.Service, s.Name)
		if _, err := os.Lstat(filepath.Join(root, filepath.FromSlash(p))); err == nil {
			out = append(out, p)
		}
	}
	return out
}

// callFailed reports a refusal (exit 1) or an unreachable minter (exit 4).
func (m *mintRun) callFailed(err error) int {
	var rf *client.Refused
	var bad *client.BadResponse
	switch {
	case errors.As(err, &rf):
		m.out.RequestID = rf.RequestID
		detail := fmt.Sprintf("the minter refused the request: %d %s: %s", rf.Status, rf.Code, rf.Detail)
		if rf.RequestID != "" {
			detail += " (request " + rf.RequestID + ")"
		}
		return m.fail(exitFailed, "refused", rf.Code, detail, refusalHint(rf))
	case errors.As(err, &bad):
		return m.badResponse(err)
	}
	return m.fail(exitUnreachable, "unreachable", "unreachable", err.Error(),
		"check --server (or MINTMARK_URL), the network and any proxy (HTTPS_PROXY), and for a private CA --ca-file")
}

func refusalHint(rf *client.Refused) string {
	switch rf.Status {
	case 400:
		return "fix the field the minter names, then run again; mintmark mint --list-types shows the types and sizes"
	case 401:
		if rf.NoToken {
			return "no token was sent: set MINTMARK_TOKEN or --token-file, or have your platform add the\nAuthorization header"
		}
		return "the token is missing, malformed, unknown, expired or revoked: ask the minter's operator for a\nworking one. For the operator: " + runbook.See(runbook.IssuingAToken, runbook.RotatingAToken)
	case 403:
		return "this token may not mint for that host: mintmark mint --list-hosts shows the hosts it may.\nFor the operator: " + runbook.See(runbook.IssuingAToken, runbook.AddingAHost)
	case 413, 415:
		return "the request was not what the minter accepts: mint fewer secrets per call"
	case 429:
		return "too many requests: wait a minute, then run again"
	case 503:
		return "the minter is not ready: its operator can see why in its log (or mintmark minter-status)"
	case 500:
		return "the minter failed while minting; nothing was written. Give its operator the request id"
	}
	return "see the minter's documentation for this error"
}

func (m *mintRun) badResponse(err error) int {
	var bad *client.BadResponse
	check, detail := "response", err.Error()
	if errors.As(err, &bad) {
		check = bad.Check
	}
	return m.fail(exitBadResponse, "bad_response", check, "the minter's answer failed the "+check+" check, so nothing was written: "+detail,
		"do not retry blindly: this can mean the minter has not loaded the current .sops.yaml or policy,\nor that something between you and it changed the answer. Tell the minter's operator. "+runbook.See(runbook.UpdatingTheMinter))
}

// done prints the summary or the JSON document.
func (m *mintRun) done(resp *client.MintResponse, written []client.Written, idx []string, co client.Checkout) int {
	m.out.Result = "minted"
	if resp.DryRun {
		m.out.Result = "dry_run"
	}
	m.out.Files = []outputFile{}
	m.out.Index = append([]string{}, idx...)
	if written == nil {
		// A dry run: say which secrets a real run would replace (it needs --replace for them).
		for _, f := range resp.Files {
			_, err := os.Lstat(filepath.Join(co.Root, filepath.FromSlash(f.Path)))
			written = append(written, client.Written{MintedFile: f, Replaced: err == nil})
		}
	}
	for _, w := range written {
		m.out.Files = append(m.out.Files, outputFile{Name: w.Name, Rotation: w.Rotation, Path: w.Path, ReceiptPath: w.ReceiptPath, Replaced: w.Replaced})
	}
	if m.json {
		writeJSON(m.stdout, m.out)
		return exitOK
	}
	w := m.stdout
	verb := "minted"
	if resp.DryRun {
		verb = "dry run: the minter would mint"
	}
	n := "secrets"
	if len(written) == 1 {
		n = "secret"
	}
	fmt.Fprintf(w, "%s %d %s for %s/%s (request %s):\n", verb, len(written), n, m.out.Host, m.out.Service, resp.RequestID)
	for _, f := range written {
		extra := ""
		switch {
		case f.Replaced && resp.DryRun:
			extra = "  (would replace)"
		case f.Replaced:
			extra = "  (replaced)"
		}
		fmt.Fprintf(w, "  %s  rotation: %s%s\n", f.Path, f.Rotation, extra)
	}
	if resp.DryRun {
		fmt.Fprintln(w, "nothing was minted or written")
		return exitOK
	}
	for _, ix := range idx {
		fmt.Fprintf(w, "index updated: %s\n", ix)
	}
	if m.out.SignaturesChecked {
		fmt.Fprintln(w, "receipt signatures: checked against allowed_signers")
	} else {
		fmt.Fprintln(w, "receipt signatures: not checked (no allowed_signers: give --allowed-signers, or CI checks them)")
	}
	fmt.Fprintln(w, "next: run mintmark verify, then commit these files exactly as written")
	return exitOK
}

func (m *mintRun) listHosts(c *client.Caller) int {
	r, err := c.Hosts(context.Background())
	if err != nil {
		return m.callFailed(err)
	}
	if m.json {
		writeJSON(m.stdout, struct {
			Result string `json:"result"`
			*client.HostsResponse
		}{"hosts", r})
		return exitOK
	}
	for _, h := range r.Hosts {
		fmt.Fprintf(m.stdout, "%s  %s\n", h.Name, h.PathTemplate)
	}
	if len(r.Hosts) == 0 {
		fmt.Fprintln(m.stdout, "(no host: this token may mint for none the loaded policy names)")
	}
	serial := ""
	if r.Policy.Serial != nil {
		serial = fmt.Sprintf("serial %d, ", *r.Policy.Serial)
	}
	fmt.Fprintf(m.stdout, "policy loaded: %ssha256 %s, signed by %s\n", serial, r.Policy.SHA256, r.Policy.Signer)
	if r.SopsConfig != nil {
		fmt.Fprintf(m.stdout, ".sops.yaml loaded: sha256 %s, signed by %s\n", r.SopsConfig.SHA256, r.SopsConfig.Signer)
	} else {
		fmt.Fprintln(m.stdout, ".sops.yaml loaded: none (no host takes its recipients from it)")
	}
	return exitOK
}

func (m *mintRun) listTypes(c *client.Caller) int {
	r, err := c.Types(context.Background())
	if err != nil {
		return m.callFailed(err)
	}
	if m.json {
		writeJSON(m.stdout, struct {
			Result      string `json:"result"`
			DefaultSize int    `json:"default_size"`
			*client.TypesResponse
		}{"types", defaultSize, r})
		return exitOK
	}
	for _, t := range r.Types {
		size := "no size"
		if t.Parameter != nil && t.Min != nil && t.Max != nil {
			size = fmt.Sprintf("%s %d to %d, default %d", *t.Parameter, *t.Min, *t.Max, defaultSize)
		}
		fmt.Fprintf(m.stdout, "%-13s %-30s %s\n", t.Type, size, t.Output)
	}
	return exitOK
}
