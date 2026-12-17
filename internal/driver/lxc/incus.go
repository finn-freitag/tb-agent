package lxc

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"
)

// errNotFound is returned for 404 responses.
var errNotFound = errors.New("incus: not found")

// incusClient is a minimal Incus REST API client (unix socket, standard library only).
type incusClient struct {
	hc      *http.Client
	base    string
	project string
}

func newIncusClient(socket, project string) *incusClient {
	tr := &http.Transport{DialContext: func(ctx context.Context, _, _ string) (net.Conn, error) {
		var d net.Dialer
		return d.DialContext(ctx, "unix", socket)
	}}
	return &incusClient{hc: &http.Client{Transport: tr}, base: "http://incus", project: project}
}

// response is the standard Incus response envelope.
type response struct {
	Type       string          `json:"type"` // sync, async, error
	Status     string          `json:"status"`
	StatusCode int             `json:"status_code"`
	Operation  string          `json:"operation"`
	ErrorCode  int             `json:"error_code"`
	Error      string          `json:"error"`
	Metadata   json.RawMessage `json:"metadata"`
}

func (c *incusClient) do(ctx context.Context, method, path string, query url.Values, in any) (*response, error) {
	var body io.Reader
	if in != nil {
		b, err := json.Marshal(in)
		if err != nil {
			return nil, err
		}
		body = bytes.NewReader(b)
	}
	if query == nil {
		query = url.Values{}
	}
	if c.project != "" && c.project != "default" {
		query.Set("project", c.project)
	}
	u := c.base + path
	if len(query) > 0 {
		u += "?" + query.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, method, u, body)
	if err != nil {
		return nil, err
	}
	if in != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var r response
	if err := json.NewDecoder(resp.Body).Decode(&r); err != nil {
		return nil, fmt.Errorf("incus: %s %s: decode: %w (HTTP %d)", method, path, err, resp.StatusCode)
	}
	if r.Type == "error" || resp.StatusCode >= 400 {
		if r.ErrorCode == http.StatusNotFound || resp.StatusCode == http.StatusNotFound {
			return nil, errNotFound
		}
		return nil, fmt.Errorf("incus: %s %s: %s", method, path, r.Error)
	}
	return &r, nil
}

// wait blocks until an async operation finishes and returns its error.
func (c *incusClient) wait(ctx context.Context, r *response) error {
	if r.Type != "async" || r.Operation == "" {
		return nil
	}
	op := r.Operation
	if i := strings.Index(op, "?"); i >= 0 {
		op = op[:i]
	}
	for {
		wr, err := c.do(ctx, http.MethodGet, op+"/wait", url.Values{"timeout": {"30"}}, nil)
		if waitTimedOut(ctx, err) {
			continue // the operation runs longer (image downloads, VM starts)
		}
		if err != nil {
			return err
		}
		var m struct {
			Status     string `json:"status"`
			StatusCode int    `json:"status_code"`
			Err        string `json:"err"`
		}
		if err := json.Unmarshal(wr.Metadata, &m); err != nil {
			return err
		}
		switch {
		case m.StatusCode >= 400 || m.Status == "Failure" || m.Err != "":
			return fmt.Errorf("incus: operation failed: %s", m.Err)
		case m.Status == "Success" || m.StatusCode == 200:
			return nil
		case m.Status == "Cancelled":
			return errors.New("incus: operation cancelled")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
	}
}

// waitTimedOut reports whether a /wait request merely hit its 30 s timeout
// (Incus answers it with an error "context deadline exceeded") while the
// caller's context is still alive.
func waitTimedOut(ctx context.Context, err error) bool {
	return err != nil && ctx.Err() == nil && strings.Contains(err.Error(), "context deadline exceeded")
}

func (c *incusClient) ping(ctx context.Context) error {
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	_, err := c.do(ctx, http.MethodGet, "/1.0", nil, nil)
	return err
}

// instancesPost is the body of POST /1.0/instances.
type instancesPost struct {
	Name     string                       `json:"name"`
	Type     string                       `json:"type"`
	Source   instanceSource               `json:"source"`
	Profiles []string                     `json:"profiles,omitempty"`
	Config   map[string]string            `json:"config"`
	Devices  map[string]map[string]string `json:"devices,omitempty"`
	Start    bool                         `json:"start"`
}

type instanceSource struct {
	Type     string `json:"type"`
	Protocol string `json:"protocol,omitempty"`
	Server   string `json:"server,omitempty"`
	Alias    string `json:"alias,omitempty"`
	Mode     string `json:"mode,omitempty"`
}

type instance struct {
	Name    string                       `json:"name"`
	Status  string                       `json:"status"`
	Type    string                       `json:"type"`
	Config  map[string]string            `json:"config"`
	Devices map[string]map[string]string `json:"devices,omitempty"`
	// ExpandedDevices include the devices of the profiles.
	ExpandedDevices map[string]map[string]string `json:"expanded_devices,omitempty"`
}

// fileExists reports whether a file exists inside a running instance.
// The files endpoint answers with the raw file, not the JSON envelope, so
// only the status of a HEAD request is used.
func (c *incusClient) fileExists(ctx context.Context, name, path string) (bool, error) {
	q := url.Values{"path": {path}}
	if c.project != "" && c.project != "default" {
		q.Set("project", c.project)
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodHead, c.base+"/1.0/instances/"+url.PathEscape(name)+"/files?"+q.Encode(), nil)
	if err != nil {
		return false, err
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return false, err
	}
	resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusOK:
		return true, nil
	case resp.StatusCode == http.StatusNotFound:
		return false, nil
	default:
		return false, fmt.Errorf("incus: HEAD %s files: HTTP %d", name, resp.StatusCode)
	}
}

// patch updates config keys and devices of an instance (devices given here
// replace the instance's local devices of the same name).
func (c *incusClient) patch(ctx context.Context, name string, config map[string]string, devices map[string]map[string]string) error {
	body := map[string]any{}
	if config != nil {
		body["config"] = config
	}
	if devices != nil {
		body["devices"] = devices
	}
	r, err := c.do(ctx, http.MethodPatch, "/1.0/instances/"+url.PathEscape(name), nil, body)
	if err != nil {
		return err
	}
	return c.wait(ctx, r)
}

type instanceState struct {
	Status  string `json:"status"`
	Network map[string]struct {
		Addresses []struct {
			Family  string `json:"family"`
			Address string `json:"address"`
			Scope   string `json:"scope"`
		} `json:"addresses"`
	} `json:"network"`
	Disk map[string]struct {
		Usage int64 `json:"usage"`
	} `json:"disk"`
	Memory struct {
		Usage int64 `json:"usage"`
	} `json:"memory"`
	CPU struct {
		Usage int64 `json:"usage"` // cumulative CPU time, ns
	} `json:"cpu"`
}

func (c *incusClient) create(ctx context.Context, body instancesPost) error {
	r, err := c.do(ctx, http.MethodPost, "/1.0/instances", nil, body)
	if err != nil {
		return err
	}
	return c.wait(ctx, r)
}

func (c *incusClient) get(ctx context.Context, name string) (*instance, error) {
	r, err := c.do(ctx, http.MethodGet, "/1.0/instances/"+url.PathEscape(name), nil, nil)
	if err != nil {
		return nil, err
	}
	var in instance
	return &in, json.Unmarshal(r.Metadata, &in)
}

// ensureOfflineNetwork creates a managed bridge without NAT and DNS: Docker's
// FORWARD policy (and the node firewall) drop everything it would route, so
// instances on it only reach the host through established connections.
func (c *incusClient) ensureOfflineNetwork(ctx context.Context, name string) error {
	if _, err := c.do(ctx, http.MethodGet, "/1.0/networks/"+url.PathEscape(name), nil, nil); err == nil {
		return nil
	} else if !errors.Is(err, errNotFound) {
		return err
	}
	_, err := c.do(ctx, http.MethodPost, "/1.0/networks", nil, map[string]any{
		"name": name, "type": "bridge", "description": "Tossbox: devices with the offline network policy",
		"config": map[string]string{
			"ipv4.address": "auto", "ipv4.nat": "false", "ipv6.address": "none", "dns.mode": "none",
		},
	})
	return err
}

// profileDevices returns the devices of a profile.
func (c *incusClient) profileDevices(ctx context.Context, name string) (map[string]map[string]string, error) {
	r, err := c.do(ctx, http.MethodGet, "/1.0/profiles/"+url.PathEscape(name), nil, nil)
	if err != nil {
		return nil, err
	}
	var p struct {
		Devices map[string]map[string]string `json:"devices"`
	}
	return p.Devices, json.Unmarshal(r.Metadata, &p)
}

func (c *incusClient) list(ctx context.Context) ([]instance, error) {
	r, err := c.do(ctx, http.MethodGet, "/1.0/instances", url.Values{"recursion": {"1"}}, nil)
	if err != nil {
		return nil, err
	}
	var out []instance
	return out, json.Unmarshal(r.Metadata, &out)
}

func (c *incusClient) state(ctx context.Context, name string) (*instanceState, error) {
	r, err := c.do(ctx, http.MethodGet, "/1.0/instances/"+url.PathEscape(name)+"/state", nil, nil)
	if err != nil {
		return nil, err
	}
	var st instanceState
	return &st, json.Unmarshal(r.Metadata, &st)
}

func (c *incusClient) setState(ctx context.Context, name, action string, timeout int, force bool) error {
	body := map[string]any{"action": action, "timeout": timeout, "force": force}
	r, err := c.do(ctx, http.MethodPut, "/1.0/instances/"+url.PathEscape(name)+"/state", nil, body)
	if err != nil {
		return err
	}
	return c.wait(ctx, r)
}

func (c *incusClient) delete(ctx context.Context, name string) error {
	r, err := c.do(ctx, http.MethodDelete, "/1.0/instances/"+url.PathEscape(name), nil, nil)
	if err != nil {
		return err
	}
	return c.wait(ctx, r)
}

// exec runs a command in a running instance (without stdin/stdout) and
// returns its exit code.
func (c *incusClient) exec(ctx context.Context, name string, command []string, env map[string]string) (int, error) {
	r, err := c.do(ctx, http.MethodPost, "/1.0/instances/"+url.PathEscape(name)+"/exec", nil, map[string]any{
		"command":            command,
		"environment":        env,
		"wait-for-websocket": false,
		"interactive":        false,
		"record-output":      false,
	})
	if err != nil {
		return -1, err
	}
	if r.Type != "async" || r.Operation == "" {
		return -1, errors.New("incus: exec did not return an operation")
	}
	op := r.Operation
	if i := strings.Index(op, "?"); i >= 0 {
		op = op[:i]
	}
	for {
		wr, err := c.do(ctx, http.MethodGet, op+"/wait", url.Values{"timeout": {"30"}}, nil)
		if waitTimedOut(ctx, err) {
			continue
		}
		if err != nil {
			return -1, err
		}
		var m struct {
			Status     string `json:"status"`
			StatusCode int    `json:"status_code"`
			Err        string `json:"err"`
			Metadata   struct {
				Return int `json:"return"`
			} `json:"metadata"`
		}
		if err := json.Unmarshal(wr.Metadata, &m); err != nil {
			return -1, err
		}
		switch {
		case m.StatusCode >= 400 || m.Status == "Failure" || m.Err != "":
			return -1, fmt.Errorf("incus: exec failed: %s", m.Err)
		case m.Status == "Success" || m.StatusCode == 200:
			return m.Metadata.Return, nil
		case m.Status == "Cancelled":
			return -1, errors.New("incus: exec cancelled")
		}
		select {
		case <-ctx.Done():
			return -1, ctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
	}
}

// upload POSTs a raw body (backup or image tarball) and returns the
// (async) response.
func (c *incusClient) upload(ctx context.Context, path string, body io.Reader, headers map[string]string) (*response, error) {
	u := c.base + path
	if c.project != "" && c.project != "default" {
		u += "?" + url.Values{"project": {c.project}}.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/octet-stream")
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	var r response
	if err := json.NewDecoder(resp.Body).Decode(&r); err != nil {
		return nil, fmt.Errorf("incus: POST %s: decode: %w (HTTP %d)", path, err, resp.StatusCode)
	}
	if r.Type == "error" || resp.StatusCode >= 400 {
		return nil, fmt.Errorf("incus: POST %s: %s", path, r.Error)
	}
	return &r, nil
}

// download streams a raw GET response (backup or image export) into w.
func (c *incusClient) download(ctx context.Context, path string, w io.Writer) error {
	u := c.base + path
	if c.project != "" && c.project != "default" {
		u += "?" + url.Values{"project": {c.project}}.Encode()
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
		return fmt.Errorf("incus: GET %s: HTTP %d: %s", path, resp.StatusCode, strings.TrimSpace(string(b)))
	}
	if ct := resp.Header.Get("Content-Type"); strings.HasPrefix(ct, "multipart/") {
		return fmt.Errorf("incus: GET %s: split images are not supported", path)
	}
	_, err = io.Copy(w, resp.Body)
	return err
}

// waitFingerprint waits for an image operation and returns the image
// fingerprint from its metadata.
func (c *incusClient) waitFingerprint(ctx context.Context, r *response) (string, error) {
	if err := c.wait(ctx, r); err != nil {
		return "", err
	}
	op := r.Operation
	if i := strings.Index(op, "?"); i >= 0 {
		op = op[:i]
	}
	or, err := c.do(ctx, http.MethodGet, op, nil, nil)
	if err != nil {
		return "", err
	}
	var m struct {
		Metadata struct {
			Fingerprint string `json:"fingerprint"`
		} `json:"metadata"`
	}
	if err := json.Unmarshal(or.Metadata, &m); err != nil || m.Metadata.Fingerprint == "" {
		return "", errors.New("incus: the image operation returned no fingerprint")
	}
	return m.Metadata.Fingerprint, nil
}

// uploadMultipart POSTs a split image (metadata tarball + rootfs file) to
// /1.0/images, streaming the rootfs, and returns the (async) response. The
// part name rootfs.img (not rootfs) makes it a VM image.
func (c *incusClient) uploadMultipart(ctx context.Context, path string, metadata []byte, rootfs io.Reader) (*response, error) {
	pr, pw := io.Pipe()
	mw := multipart.NewWriter(pw)
	go func() {
		part, err := mw.CreateFormFile("metadata", "metadata.tar.gz")
		if err == nil {
			_, err = part.Write(metadata)
		}
		if err == nil {
			part, err = mw.CreateFormFile("rootfs.img", "rootfs.img")
		}
		if err == nil {
			_, err = io.Copy(part, rootfs)
		}
		if err == nil {
			err = mw.Close()
		}
		pw.CloseWithError(err)
	}()
	return c.upload(ctx, path, pr, map[string]string{"Content-Type": mw.FormDataContentType()})
}

// leases returns the DHCP leases of a managed network.
func (c *incusClient) leases(ctx context.Context, network string) ([]lease, error) {
	r, err := c.do(ctx, http.MethodGet, "/1.0/networks/"+url.PathEscape(network)+"/leases", nil, nil)
	if err != nil {
		return nil, err
	}
	var out []lease
	return out, json.Unmarshal(r.Metadata, &out)
}

type lease struct {
	Hostname string `json:"hostname"`
	Address  string `json:"address"`
	Hwaddr   string `json:"hwaddr"`
	Type     string `json:"type"`
}
