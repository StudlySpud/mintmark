package client

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/StudlySpud/mintmark/internal/mint"
)

// MintTimeout bounds one call to the minter: its own mint deadline is 25 s (milestone 5).
const MintTimeout = 60 * time.Second

// maxResponse bounds a response body: 32 files and receipts, each well under 1 MiB in practice.
const maxResponse = 8 << 20

// SecretRequest is one secret of a mint request, as section 5.2 writes it.
type SecretRequest struct {
	Name     string `json:"name"`
	Type     string `json:"type"`
	Bytes    *int   `json:"bytes,omitempty"`
	Length   *int   `json:"length,omitempty"`
	Rotation string `json:"rotation"`
	Comment  string `json:"comment,omitempty"`
}

// MintRequest is the body of POST /v1/mint (section 5.2).
type MintRequest struct {
	Host    string          `json:"host"`
	Service string          `json:"service"`
	Secrets []SecretRequest `json:"secrets"`
	DryRun  bool            `json:"dry_run,omitempty"`
}

// NewSecret is the request entry for s, its size under the parameter F3 gives its type.
func NewSecret(s mint.Secret) SecretRequest {
	out := SecretRequest{Name: s.Name, Type: s.Type, Rotation: s.Rotation, Comment: s.Comment}
	for _, ti := range mint.Types {
		if ti.Type != s.Type {
			continue
		}
		size := s.Size
		switch ti.Parameter {
		case "bytes":
			out.Bytes = &size
		case "length":
			out.Length = &size
		}
	}
	return out
}

// Body is the request's JSON.
func (r *MintRequest) Body() []byte {
	b, err := json.Marshal(r)
	if err != nil {
		panic(err) // only strings, ints and bools
	}
	return b
}

// MintedFile is one file of a mint response (section 5.3); File and Receipt are empty in a
// dry run's.
type MintedFile struct {
	Name        string `json:"name"`
	Rotation    string `json:"rotation"`
	Path        string `json:"path"`
	File        string `json:"file,omitempty"`
	ReceiptPath string `json:"receipt_path"`
	Receipt     string `json:"receipt,omitempty"`
}

// MintResponse is a successful mint's, or a dry run's, answer.
type MintResponse struct {
	RequestID   string       `json:"request_id"`
	Fingerprint string       `json:"signing_key_fingerprint,omitempty"`
	DryRun      bool         `json:"dry_run,omitempty"`
	Files       []MintedFile `json:"files"`
}

// HostEntry, TrustFile and HostsResponse are GET /v1/hosts's answer.
type HostEntry struct {
	Name         string `json:"name"`
	PathTemplate string `json:"path_template"`
}

type TrustFile struct {
	Serial *uint64 `json:"serial,omitempty"`
	SHA256 string  `json:"sha256"`
	Signer string  `json:"signer"`
}

type HostsResponse struct {
	Hosts      []HostEntry `json:"hosts"`
	Policy     TrustFile   `json:"policy"`
	SopsConfig *TrustFile  `json:"sops_config"`
}

// TypeEntry and TypesResponse are GET /v1/types's answer.
type TypeEntry struct {
	Type      string  `json:"type"`
	Parameter *string `json:"parameter"`
	Min       *int    `json:"min"`
	Max       *int    `json:"max"`
	Output    string  `json:"output"`
}

type TypesResponse struct {
	Types []TypeEntry `json:"types"`
}

// Refused is the minter's refusal: a 4xx or 5xx with the API's error body (section 5.4). Its
// strings are filtered to printable characters.
type Refused struct {
	Status    int
	Code      string
	Detail    string
	RequestID string
	NoToken   bool // the request carried no Authorization header
}

func (e *Refused) Error() string {
	return fmt.Sprintf("the minter refused the request (%d %s): %s", e.Status, e.Code, e.Detail)
}

// Unreachable is a call that got no answer from a minter: a network or TLS failure, a
// redirect, or an answer that is not the API's.
type Unreachable struct{ Msg string }

func (e *Unreachable) Error() string { return e.Msg }

// BadResponse is a minter's answer that failed a check (F51): nothing was written.
type BadResponse struct {
	Check string // which check: "response", "path", "receipt", or one of verify's
	Path  string
	Msg   string
}

func (e *BadResponse) Error() string {
	if e.Path == "" {
		return e.Msg
	}
	return e.Path + ": " + e.Msg
}

func badResponse(check, path, format string, a ...any) *BadResponse {
	return &BadResponse{Check: check, Path: path, Msg: fmt.Sprintf(format, a...)}
}

// Caller calls one minter's API with a token, or with none (F50: an agent platform may add the
// Authorization header on the way out). It honours the proxy variables and a CA file.
type Caller struct {
	server *Server
	http   *http.Client
	token  string
}

// NewCaller makes a Caller. token is "" to send no Authorization header.
func NewCaller(server *Server, caFile, token string) (*Caller, error) {
	c, err := New(Options{Proxy: true, CAFile: caFile, Timeout: MintTimeout})
	if err != nil {
		return nil, err
	}
	return &Caller{server: server, http: c, token: token}, nil
}

// Mint sends one mint request; no retry. A 201 (or, for a dry run, 200) answer is parsed
// strictly; its content is the caller's to check (CheckMint) before anything is written.
func (c *Caller) Mint(ctx context.Context, req *MintRequest) (*MintResponse, error) {
	want := http.StatusCreated
	if req.DryRun {
		want = http.StatusOK
	}
	body, err := c.call(ctx, http.MethodPost, "/v1/mint", req.Body(), want)
	if err != nil {
		return nil, err
	}
	var r MintResponse
	if err := strictJSON(body, &r); err != nil {
		return nil, badResponse("response", "", "the minter's answer is not a mint response: %v", err)
	}
	if r.DryRun != req.DryRun {
		return nil, badResponse("response", "", "the minter's answer has dry_run %v, the request %v", r.DryRun, req.DryRun)
	}
	if !printable(r.RequestID) || len(r.RequestID) > 64 || !printable(r.Fingerprint) || len(r.Fingerprint) > 128 {
		return nil, badResponse("response", "", "the minter's answer has a request_id or fingerprint that is not printable")
	}
	return &r, nil
}

// Hosts calls GET /v1/hosts (F35, F82).
func (c *Caller) Hosts(ctx context.Context) (*HostsResponse, error) {
	body, err := c.call(ctx, http.MethodGet, "/v1/hosts", nil, http.StatusOK)
	if err != nil {
		return nil, err
	}
	var r HostsResponse
	if err := strictJSON(body, &r); err != nil {
		return nil, badResponse("response", "", "the minter's answer is not a host list: %v", err)
	}
	text := []string{r.Policy.SHA256, r.Policy.Signer}
	if r.SopsConfig != nil {
		text = append(text, r.SopsConfig.SHA256, r.SopsConfig.Signer)
	}
	for _, h := range r.Hosts {
		text = append(text, h.Name, h.PathTemplate)
	}
	for _, s := range text {
		if !printable(s) || len(s) > 512 {
			return nil, badResponse("response", "", "the minter's host list has a string that is not printable")
		}
	}
	return &r, nil
}

// Types calls GET /v1/types (F36).
func (c *Caller) Types(ctx context.Context) (*TypesResponse, error) {
	body, err := c.call(ctx, http.MethodGet, "/v1/types", nil, http.StatusOK)
	if err != nil {
		return nil, err
	}
	var r TypesResponse
	if err := strictJSON(body, &r); err != nil {
		return nil, badResponse("response", "", "the minter's answer is not a type list: %v", err)
	}
	for _, t := range r.Types {
		if !printable(t.Type) || !printable(t.Output) || len(t.Type)+len(t.Output) > 512 {
			return nil, badResponse("response", "", "the minter's type list has a string that is not printable")
		}
	}
	return &r, nil
}

// errorBody is the API's error answer (section 5.4).
type errorBody struct {
	Error     string `json:"error"`
	Detail    string `json:"detail"`
	RequestID string `json:"request_id"`
}

// call makes one request and returns the body of an answer with status want. Any other answer
// with the API's error body is a *Refused; anything else, or no answer, is *Unreachable.
func (c *Caller) call(ctx context.Context, method, path string, body []byte, want int) ([]byte, error) {
	ctx, cancel := context.WithTimeout(ctx, MintTimeout)
	defer cancel()
	var rd *bytes.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	var req *http.Request
	var err error
	if rd != nil {
		req, err = http.NewRequestWithContext(ctx, method, c.server.Endpoint(path), rd)
	} else {
		req, err = http.NewRequestWithContext(ctx, method, c.server.Endpoint(path), nil)
	}
	if err != nil {
		return nil, &Unreachable{Msg: "cannot make the request"}
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	req.Header.Set("Accept", "application/json")
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	resp, err := c.http.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		if errors.Is(err, ErrRedirect) {
			return nil, &Unreachable{Msg: ErrRedirect.Error()}
		}
		return nil, &Unreachable{Msg: fmt.Sprintf("%s did not answer: %v", c.server.Host, clean(err.Error(), 300))}
	}
	defer resp.Body.Close()
	data, err := readBounded(resp.Body, maxResponse)
	if err != nil {
		return nil, &Unreachable{Msg: "the minter's answer could not be read, or is larger than 8 MiB"}
	}
	isJSON := false
	if mt, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type")); err == nil && mt == "application/json" {
		isJSON = true
	}
	if resp.StatusCode == want && isJSON {
		return data, nil
	}
	if resp.StatusCode >= 400 && isJSON {
		var eb errorBody
		if strictJSON(data, &eb) == nil && eb.Error != "" {
			return nil, &Refused{Status: resp.StatusCode, Code: clean(eb.Error, 64), Detail: clean(eb.Detail, 400),
				RequestID: clean(eb.RequestID, 64), NoToken: c.token == ""}
		}
	}
	return nil, &Unreachable{Msg: fmt.Sprintf("%s answered %d without the API's JSON: is %s a Mintmark minter?", c.server.Host, resp.StatusCode, c.server.URL)}
}

// strictJSON decodes one JSON object into v, refusing unknown fields and trailing data.
func strictJSON(data []byte, v any) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		return errors.New("not the expected JSON")
	}
	if dec.More() {
		return errors.New("data after the JSON object")
	}
	return nil
}

// clean keeps only printable characters of s, at most max bytes, so server text never moves
// the terminal's cursor or writes escape sequences.
func clean(s string, max int) string {
	var b strings.Builder
	for _, c := range s {
		if b.Len() >= max {
			b.WriteString("...")
			break
		}
		if c == '\n' || c == '\t' {
			c = ' '
		}
		if printable(string(c)) {
			b.WriteRune(c)
		}
	}
	return b.String()
}
