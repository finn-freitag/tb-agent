package proxmox

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"strings"
	"time"
)

// client is a minimal Proxmox VE REST API client (API tokens only).
//
// API reference: https://pve.proxmox.com/pve-docs/api-viewer/ — every
// call site names the path it uses. Requests are form encoded, responses
// are {"data": ...}; errors come as non-2xx statuses with the reason in
// the status line and/or {"errors": {param: msg}}.
type client struct {
	base   string // https://host:8006/api2/json
	auth   string // "PVEAPIToken=user@realm!id=secret"
	http   *http.Client
	upload *http.Client // without overall timeout (large uploads)
}

// apiError is a non-2xx response.
type apiError struct {
	Method, Path string
	Status       int
	Message      string
}

func (e *apiError) Error() string {
	return fmt.Sprintf("proxmox: %s %s: %d %s", e.Method, e.Path, e.Status, e.Message)
}

func isStatus(err error, code int) bool {
	var e *apiError
	return errors.As(err, &e) && e.Status == code
}

// notFound: PVE answers missing VMs/volumes with 500 "... does not exist"
// (or 404 for unknown paths).
func notFound(err error) bool {
	var e *apiError
	if !errors.As(err, &e) {
		return false
	}
	m := strings.ToLower(e.Message)
	return e.Status == http.StatusNotFound || strings.Contains(m, "does not exist") || strings.Contains(m, "no such")
}

// tlsConfig builds the TLS config: pinned leaf certificate (sha256 of the
// DER certificate, as shown by `pvenode cert info`), a CA file, or the
// system roots.
func tlsConfig(fingerprint, caFile string, insecure bool) (*tls.Config, error) {
	cfg := &tls.Config{MinVersion: tls.VersionTLS12}
	switch {
	case fingerprint != "":
		want, err := hex.DecodeString(strings.ReplaceAll(strings.ToLower(strings.TrimSpace(fingerprint)), ":", ""))
		if err != nil || len(want) != sha256.Size {
			return nil, errors.New("proxmox: tls_fingerprint must be a SHA-256 fingerprint (64 hex digits, colons allowed)")
		}
		// The pin replaces chain and host name verification.
		cfg.InsecureSkipVerify = true
		cfg.VerifyPeerCertificate = func(raw [][]byte, _ [][]*x509.Certificate) error {
			if len(raw) == 0 {
				return errors.New("proxmox: server sent no certificate")
			}
			got := sha256.Sum256(raw[0])
			if subtle.ConstantTimeCompare(got[:], want) != 1 {
				return fmt.Errorf("proxmox: server certificate fingerprint %s does not match tls_fingerprint", hex.EncodeToString(got[:]))
			}
			return nil
		}
	case caFile != "":
		pem, err := os.ReadFile(caFile)
		if err != nil {
			return nil, fmt.Errorf("proxmox: ca_file: %w", err)
		}
		pool := x509.NewCertPool()
		if !pool.AppendCertsFromPEM(pem) {
			return nil, fmt.Errorf("proxmox: ca_file %s contains no PEM certificates", caFile)
		}
		cfg.RootCAs = pool
	case insecure:
		cfg.InsecureSkipVerify = true
	}
	return cfg, nil
}

func newClient(apiURL, tokenID, secret string, tc *tls.Config) (*client, error) {
	u, err := url.Parse(strings.TrimRight(apiURL, "/"))
	if err != nil || u.Scheme != "https" || u.Host == "" {
		return nil, fmt.Errorf("proxmox: api_url must be https://host:8006, got %q", apiURL)
	}
	if !strings.HasSuffix(u.Path, "/api2/json") {
		u.Path = strings.TrimRight(u.Path, "/") + "/api2/json"
	}
	if !strings.Contains(tokenID, "@") || !strings.Contains(tokenID, "!") {
		return nil, fmt.Errorf("proxmox: token_id must look like user@realm!tokenname, got %q", tokenID)
	}
	if secret == "" {
		return nil, errors.New("proxmox: token_secret (or token_secret_file) is required")
	}
	tr := &http.Transport{TLSClientConfig: tc, Proxy: http.ProxyFromEnvironment, MaxIdleConnsPerHost: 4, IdleConnTimeout: time.Minute}
	return &client{
		base:   u.String(),
		auth:   "PVEAPIToken=" + tokenID + "=" + secret,
		http:   &http.Client{Transport: tr, Timeout: 2 * time.Minute},
		upload: &http.Client{Transport: tr},
	}, nil
}

// do performs a request; form values go into the body for POST/PUT and
// into the query otherwise. out receives "data".
func (c *client) do(ctx context.Context, method, path string, form url.Values, out any) error {
	u := c.base + path
	var body io.Reader
	if len(form) > 0 {
		if method == http.MethodPost || method == http.MethodPut {
			body = strings.NewReader(form.Encode())
		} else {
			u += "?" + form.Encode()
		}
	}
	req, err := http.NewRequestWithContext(ctx, method, u, body)
	if err != nil {
		return err
	}
	if body != nil {
		req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	}
	return c.send(c.http, req, method, path, out)
}

func (c *client) send(hc *http.Client, req *http.Request, method, path string, out any) error {
	req.Header.Set("Authorization", c.auth)
	req.Header.Set("Accept", "application/json")
	resp, err := hc.Do(req)
	if err != nil {
		return fmt.Errorf("proxmox: %s %s: %w", method, path, err)
	}
	defer resp.Body.Close()
	b, err := io.ReadAll(io.LimitReader(resp.Body, 32<<20))
	if err != nil {
		return fmt.Errorf("proxmox: %s %s: %w", method, path, err)
	}
	if resp.StatusCode/100 != 2 {
		msg := strings.TrimSpace(strings.TrimPrefix(resp.Status, fmt.Sprint(resp.StatusCode)))
		var e struct {
			Message string            `json:"message"`
			Errors  map[string]string `json:"errors"`
		}
		if json.Unmarshal(b, &e) == nil {
			if e.Message != "" {
				msg = strings.TrimSpace(e.Message)
			}
			for k, v := range e.Errors {
				msg += fmt.Sprintf("; %s: %s", k, strings.TrimSpace(v))
			}
		}
		return &apiError{Method: method, Path: path, Status: resp.StatusCode, Message: msg}
	}
	if out == nil {
		return nil
	}
	var env struct {
		Data json.RawMessage `json:"data"`
	}
	if err := json.Unmarshal(b, &env); err != nil {
		return fmt.Errorf("proxmox: %s %s: decode: %w", method, path, err)
	}
	if len(env.Data) == 0 || string(env.Data) == "null" {
		return nil
	}
	if err := json.Unmarshal(env.Data, out); err != nil {
		return fmt.Errorf("proxmox: %s %s: decode: %w", method, path, err)
	}
	return nil
}

// uploadFile streams r as multipart upload to
// POST /nodes/{node}/storage/{storage}/upload (content iso / import) and
// returns the task UPID. pveproxy (AnyEvent::HTTPD) does not accept chunked
// request bodies (501), so the request carries an exact Content-Length:
// the multipart prefix and suffix are rendered up front and size is the
// exact number of bytes r yields.
func (c *client) uploadFile(ctx context.Context, node, storage, content, filename string, size int64, r io.Reader) (string, error) {
	path := "/nodes/" + url.PathEscape(node) + "/storage/" + url.PathEscape(storage) + "/upload"
	var head, tail bytes.Buffer
	mw := multipart.NewWriter(&head)
	if err := mw.WriteField("content", content); err != nil {
		return "", err
	}
	if _, err := mw.CreateFormFile("filename", filename); err != nil {
		return "", err
	}
	// head now ends right before the file bytes; the trailer follows them.
	tw := multipart.NewWriter(&tail)
	_ = tw.SetBoundary(mw.Boundary())
	if err := tw.Close(); err != nil {
		return "", err
	}
	prefix, suffix := head.Bytes(), tail.Bytes()
	body := io.MultiReader(bytes.NewReader(prefix), io.LimitReader(r, size), bytes.NewReader(suffix))
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.base+path, io.NopCloser(body))
	if err != nil {
		return "", err
	}
	req.ContentLength = int64(len(prefix)) + size + int64(len(suffix))
	req.Header.Set("Content-Type", mw.FormDataContentType())
	var upid string
	err = c.send(c.upload, req, http.MethodPost, path, &upid)
	return upid, err
}

// waitTask waits for a task: GET /nodes/{node}/tasks/{upid}/status.
func (c *client) waitTask(ctx context.Context, node, upid string, progress func()) error {
	if upid == "" {
		return nil // synchronous call
	}
	path := "/nodes/" + url.PathEscape(node) + "/tasks/" + url.PathEscape(upid) + "/status"
	delay := 300 * time.Millisecond
	for {
		var st struct {
			Status     string `json:"status"`
			ExitStatus string `json:"exitstatus"`
		}
		if err := c.do(ctx, http.MethodGet, path, nil, &st); err != nil {
			return err
		}
		if st.Status == "stopped" {
			if st.ExitStatus != "OK" && !strings.HasPrefix(st.ExitStatus, "WARNINGS") {
				return fmt.Errorf("proxmox: task %s failed: %s", taskType(upid), st.ExitStatus)
			}
			return nil
		}
		if progress != nil {
			progress()
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(delay):
		}
		delay = min(delay*2, 3*time.Second)
	}
}

// taskType extracts the type from UPID:node:pid:pstart:starttime:type:id:user:
func taskType(upid string) string {
	f := strings.Split(upid, ":")
	if len(f) > 5 {
		return f[5]
	}
	return upid
}

// pveBool decodes PVE's 0/1 booleans.
func pveBool(b bool) string {
	if b {
		return "1"
	}
	return "0"
}

// encodeSSHKeys encodes sshkeys the way PVE expects it: the value itself
// is percent-encoded (qemu config param "sshkeys", "URL encoded").
func encodeSSHKeys(keys []string) string {
	return strings.ReplaceAll(url.QueryEscape(strings.Join(keys, "\n")), "+", "%20")
}
