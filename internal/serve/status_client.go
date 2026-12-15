package serve

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/StudlySpud/mintmark/internal/status"
)

// StatusTimeout bounds mintmark minter-status's one request.
const StatusTimeout = 10 * time.Second

// FetchReadiness asks the minter at server (checked by status.CheckServerURL) for /readyz and
// parses the answer strictly (research R10): the server's answer is untrusted input, so an
// unknown field, a missing one, a wrong type or trailing data is an error, as is any status
// other than 200 or 503, or one that disagrees with the body's ready. HTTPS is verified against
// the system's trusted certificates; no proxy from the environment is used.
func FetchReadiness(ctx context.Context, server *url.URL) (*status.Readiness, error) {
	ctx, cancel := context.WithTimeout(ctx, StatusTimeout)
	defer cancel()
	u := *server
	u.Path += "/readyz"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u.String(), nil)
	if err != nil {
		return nil, errors.New("cannot make the request")
	}
	client := &http.Client{
		Transport: &http.Transport{Proxy: nil, DisableKeepAlives: true},
		// A redirect could take the check to another server: refuse it.
		CheckRedirect: func(*http.Request, []*http.Request) error { return errors.New("the minter answered with a redirect") },
	}
	resp, err := client.Do(req)
	if err != nil {
		var ue *url.Error
		if errors.As(err, &ue) {
			err = ue.Err
		}
		return nil, fmt.Errorf("%s did not answer: %v", server.Host, err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 64<<10+1))
	if err != nil || len(body) > 64<<10 {
		return nil, errors.New("the answer could not be read, or is larger than 64 KiB")
	}
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusServiceUnavailable {
		return nil, fmt.Errorf("/readyz answered %d: is %s a Mintmark minter?", resp.StatusCode, server)
	}
	r, err := parseReadiness(body)
	if err != nil {
		return nil, fmt.Errorf("/readyz's answer does not parse: %v", err)
	}
	if r.Ready != (resp.StatusCode == http.StatusOK) {
		return nil, fmt.Errorf("/readyz's answer does not parse: status %d with ready %v", resp.StatusCode, r.Ready)
	}
	return r, nil
}

// parseReadiness decodes body as exactly one readiness report with every field present.
func parseReadiness(body []byte) (*status.Readiness, error) {
	dec := json.NewDecoder(bytes.NewReader(body))
	dec.DisallowUnknownFields()
	var r status.Readiness
	if err := dec.Decode(&r); err != nil {
		return nil, errors.New("not the readiness report's shape")
	}
	if dec.More() {
		return nil, errors.New("data after the report")
	}
	var present map[string]json.RawMessage
	if err := json.Unmarshal(body, &present); err != nil {
		return nil, errors.New("not one JSON object")
	}
	for _, k := range []string{"ready", "name", "checks", "policy", "sops_config", "tls", "audit_file_bytes", "warnings"} {
		if _, ok := present[k]; !ok {
			return nil, fmt.Errorf("no %q field", k)
		}
	}
	for _, l := range []*status.Loaded{r.Policy, r.SopsConfig} {
		if l != nil && !hexSHA256(l.SHA256) {
			return nil, errors.New("a sha256 that is not 64 hex digits")
		}
	}
	if r.Policy != nil && r.Policy.Serial == nil {
		return nil, errors.New("the policy has no serial")
	}
	for k, v := range r.Checks {
		if !checkName(k) || (v != checkOK && v != checkFailing) {
			return nil, errors.New("a check that is not a name with ok or failing")
		}
	}
	// Every string the report holds may reach the operator's terminal: refuse control
	// characters, so a forged answer cannot redraw the screen (review L1).
	text := append([]string{r.Name}, r.Warnings...)
	for _, l := range []*status.Loaded{r.Policy, r.SopsConfig} {
		if l != nil {
			text = append(text, l.Path, l.Signer)
		}
	}
	if r.TLS != nil {
		text = append(text, r.TLS.Subject, r.TLS.SHA256, r.TLS.NotAfter)
	}
	for _, t := range text {
		if !printable(t) {
			return nil, errors.New("a string with control or unprintable characters")
		}
	}
	return &r, nil
}

// checkName is a /readyz check's name: lower-case letters and underscores.
func checkName(s string) bool {
	if s == "" || len(s) > 64 {
		return false
	}
	for _, c := range s {
		if !(c >= 'a' && c <= 'z' || c == '_') {
			return false
		}
	}
	return true
}

// printable reports whether s is valid UTF-8 holding only printable characters (no control,
// format or bidirectional-override characters; the only space allowed is U+0020).
func printable(s string) bool {
	if !utf8.ValidString(s) {
		return false
	}
	for _, c := range s {
		if !unicode.IsPrint(c) {
			return false
		}
	}
	return true
}

func hexSHA256(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}
