package remotedisktelemetry

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/ShortCipher5/garm-capacity-controller/internal/diskallocation"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"
	"unicode/utf8"

	"github.com/ShortCipher5/garm-capacity-controller/internal/hostinventory"
)

const (
	incusCustodyVersion = "7.0.2"
	incusCustodyBodyMax = 2 << 20
)

type incusRouteSubject struct {
	project, instance, controller, garmPool string
	original                                *diskallocation.Receipt
}

func (s incusRouteSubject) valid() bool {
	return incusCustodyName(s.project) && incusCustodyName(s.instance) && custodyUUID(s.controller) && custodyUUID(s.garmPool)
}

func custodyUUID(s string) bool { return hostinventory.ValidBootID(s) }

func incusCustodyName(s string) bool {
	if len(s) == 0 || len(s) > 63 {
		return false
	}
	for i, r := range s {
		if !(r >= 'a' && r <= 'z') && !(r >= 'A' && r <= 'Z') && !(r >= '0' && r <= '9') && !(r == '-' && i > 0) {
			return false
		}
	}
	return true
}

func incusCustodyObject(raw []byte, critical ...string) (map[string]json.RawMessage, bool) {
	if !utf8.Valid(raw) {
		return nil, false
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	t, err := d.Token()
	if err != nil || t != json.Delim('{') {
		return nil, false
	}
	out := make(map[string]json.RawMessage)
	for d.More() {
		t, err := d.Token()
		k, ok := t.(string)
		if err != nil || !ok {
			return nil, false
		}
		if _, present := out[k]; present {
			return nil, false
		}
		for _, known := range critical {
			if k != known && strings.EqualFold(k, known) {
				return nil, false
			}
		}
		var v json.RawMessage
		if d.Decode(&v) != nil {
			return nil, false
		}
		out[k] = v
	}
	t, err = d.Token()
	if err != nil || t != json.Delim('}') || d.Decode(new(any)) != io.EOF {
		return nil, false
	}
	return out, true
}

func incusCustodyString(fields map[string]json.RawMessage, key string) (string, bool) {
	b := bytes.TrimSpace(fields[key])
	var s string
	if len(b) == 0 || b[0] != '"' || json.Unmarshal(b, &s) != nil {
		return "", false
	}
	return s, true
}

func incusCustodyStringIs(fields map[string]json.RawMessage, key, want string) bool {
	got, ok := incusCustodyString(fields, key)
	return ok && got == want
}

func incusCustodyRoot(raw []byte) bool {
	root, ok := incusCustodyObject(raw, "api_version", "auth", "environment")
	if !ok || !incusCustodyStringIs(root, "api_version", "1.0") || !incusCustodyStringIs(root, "auth", "trusted") {
		return false
	}
	env, ok := incusCustodyObject(root["environment"], "server_clustered", "server_version")
	return ok && bytes.Equal(bytes.TrimSpace(env["server_clustered"]), []byte("false")) &&
		incusCustodyStringIs(env, "server_version", incusCustodyVersion)
}

func incusCustodyInstance(raw []byte, s incusRouteSubject, pool string) bool {
	const controllerKey, poolKey = "user.runner-controller-id", "user.runner-pool-id"
	fields, ok := incusCustodyObject(raw, "name", "project", "type", "expanded_config", "config", "expanded_devices")
	if !s.valid() || !incusCustodyName(pool) || !ok || !incusCustodyStringIs(fields, "name", s.instance) ||
		!incusCustodyStringIs(fields, "project", s.project) || !incusCustodyStringIs(fields, "type", "container") {
		return false
	}
	for _, key := range []string{"config", "expanded_config"} {
		values, ok := incusCustodyObject(fields[key], controllerKey, poolKey)
		if !ok || !incusCustodyStringIs(values, controllerKey, s.controller) || !incusCustodyStringIs(values, poolKey, s.garmPool) {
			return false
		}
	}
	if s.original != nil && !localOriginalInstance(raw, *s.original) {
		return false
	}
	devices, ok := incusCustodyObject(fields["expanded_devices"])
	if !ok || len(devices) == 0 || len(devices) > 64 {
		return false
	}
	found := false
	for _, value := range devices {
		device, ok := incusCustodyObject(value, "path", "type", "pool", "source")
		if !ok {
			return false
		}
		if _, present := device["path"]; !present {
			continue
		}
		where, ok := incusCustodyString(device, "path")
		if !ok {
			return false
		}
		if where != "/" {
			if strings.HasPrefix(where, "/") && filepath.Clean(where) == "/" {
				return false
			}
			continue
		}
		if found || !incusCustodyStringIs(device, "type", "disk") || !incusCustodyStringIs(device, "pool", pool) {
			return false
		}
		if _, present := device["source"]; present && !incusCustodyStringIs(device, "source", "") {
			return false
		}
		found = true
	}
	return found
}

func incusCustodyPoolSource(raw []byte, pool string) (string, bool) {
	fields, ok := incusCustodyObject(raw, "name", "driver", "status", "config")
	if !ok || !incusCustodyStringIs(fields, "name", pool) || !incusCustodyStringIs(fields, "driver", "dir") || !incusCustodyStringIs(fields, "status", "Created") {
		return "", false
	}
	conf, ok := incusCustodyObject(fields["config"], "source")
	if !ok {
		// Incus hides config from identities lacking server-side edit
		// permissions. This is not a reason to widen any remote identity.
		return "", false
	}
	src, ok := incusCustodyString(conf, "source")
	if !ok || !incusDirectoryPath(src) {
		return "", false
	}
	return src, true
}

func incusCustodyMetadata(ctx context.Context, client *http.Client, path, project string) ([]byte, bool) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, (&url.URL{
		Scheme: "http", Host: "localhost", Path: path, RawQuery: url.Values{"project": {project}}.Encode(),
	}).String(), nil)
	if err != nil {
		return nil, false
	}
	req.Header.Set("Accept", "application/json")
	resp, err := client.Do(req)
	if err != nil {
		return nil, false
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, false
	}
	payload, err := io.ReadAll(io.LimitReader(resp.Body, incusCustodyBodyMax+1))
	if err != nil || !localLeaseCurrent(ctx) || len(payload) > incusCustodyBodyMax {
		return nil, false
	}
	fields, ok := incusCustodyObject(payload, "type", "status_code", "metadata")
	if !ok || !incusCustodyStringIs(fields, "type", "sync") ||
		!bytes.Equal(bytes.TrimSpace(fields["status_code"]), []byte("200")) {
		return nil, false
	}
	return fields["metadata"], len(fields["metadata"]) != 0
}

// net/http intentionally detaches dialing from the request cancellation
// and deadline. The exact pool observation is not allowed to do that: one
// immutable, reviewed route lease must bound every new Unix socket as well
// as the request/response. Preserve cancellation from both owners.
func boundedIncusCustodyDial(route context.Context, dial func(context.Context, string, string) (net.Conn, error)) func(context.Context, string, string) (net.Conn, error) {
	return func(transport context.Context, network, address string) (net.Conn, error) {
		if route == nil || transport == nil || dial == nil || !localLeaseCurrent(route) {
			return nil, ErrLocalDaemonCustody
		}
		end, _ := route.Deadline()
		bound, cancel := context.WithDeadline(transport, end)
		defer cancel()
		stop := context.AfterFunc(route, cancel)
		defer stop()
		if !localLeaseCurrent(bound) || !localLeaseCurrent(route) {
			return nil, ErrLocalDaemonCustody
		}
		conn, err := dial(bound, network, address)
		if !localLeaseCurrent(bound) || !localLeaseCurrent(route) {
			if conn != nil {
				_ = conn.Close()
			}
			return nil, ErrLocalDaemonCustody
		}
		return conn, err
	}
}

func (d *localIncusDaemon) liveDirRoute(ctx context.Context, subject incusRouteSubject, pool string) (string, bool) {
	if !subject.valid() || !incusCustodyName(pool) || !d.current(ctx) {
		return "", false
	}
	dial := d.dial
	if d.systemdSocket {
		dial = func(connect context.Context, _, _ string) (net.Conn, error) {
			return d.dialSystemdIncus(connect, ctx)
		}
	}
	transport := &http.Transport{DialContext: boundedIncusCustodyDial(ctx, dial), DisableKeepAlives: true, DisableCompression: true, MaxResponseHeaderBytes: 64 << 10}
	defer transport.CloseIdleConnections()
	client := &http.Client{Transport: transport, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	version, ok := incusCustodyMetadata(ctx, client, "/1.0", subject.project)
	if !ok || !qualifiedLocalRoot(version, subject.original) {
		return "", false
	}
	instancePath := "/1.0/instances/" + subject.instance
	before, ok := incusCustodyMetadata(ctx, client, instancePath, subject.project)
	if !ok || !incusCustodyInstance(before, subject, pool) {
		return "", false
	}
	payload, ok := incusCustodyMetadata(ctx, client, "/1.0/storage-pools/"+pool, subject.project)
	if !ok {
		return "", false
	}
	source, ok := incusCustodyPoolSource(payload, pool)
	if !ok {
		return "", false
	}
	after, ok := incusCustodyMetadata(ctx, client, instancePath, subject.project)
	if !ok || !incusCustodyInstance(after, subject, pool) || !d.current(ctx) {
		return "", false
	}
	return source, true
}

// localIncusDirectoryCustody is owned by the separately authorized local
// Incus observer. It does not live in the HTTPS sampling process. It proves
// one exact current root device against one held mount, not the future
// GARM provider route; the observer still needs independent stock allocation
// provenance before issuing any lease to the sender.
type localIncusDirectoryCustody struct {
	daemon             *localIncusDaemon
	subject            incusRouteSubject
	review             localReview
	daemonRoot, source string
	dir                *os.File
	revoked            atomic.Bool
}

func bindLocalIncusDirectory(ctx context.Context, daemon *localIncusDaemon, subject incusRouteSubject, review localReview, daemonRoot string, dir *os.File) (*localIncusDirectoryCustody, bool) {
	if daemon == nil || !incusDirectoryPath(daemonRoot) || daemon.socketPath != daemonRoot+"/unix.socket" ||
		daemon.ns.inode != review.scope.MountNamespace || !review.scope.Valid() || dir == nil || ctx == nil || !localLeaseCurrent(ctx) {
		return nil, false
	}
	source, ok := daemon.liveDirRoute(ctx, subject, review.scope.StoragePool)
	if !ok {
		return nil, false
	}
	binding := &localIncusDirectoryCustody{daemon: daemon, subject: subject, review: review, daemonRoot: daemonRoot, source: source, dir: dir}
	if !binding.current(ctx) {
		return nil, false
	}
	return binding, true
}

// A changed daemon lifetime, effective project/root/driver, path, identity,
// or kernel mount withdraws this binding; callers never rebind on read.
func (c *localIncusDirectoryCustody) current(ctx context.Context) bool {
	if c == nil || c.revoked.Load() {
		return false
	}
	if !c.verified(ctx) {
		c.revoked.Store(true)
		return false
	}
	return !c.revoked.Load()
}

func (c *localIncusDirectoryCustody) verified(ctx context.Context) bool {
	if c.daemon == nil || ctx == nil || !localLeaseCurrent(ctx) ||
		!time.Now().UTC().Before(c.review.until) || !currentIncusPoolDirectory(ctx, c.dir, c.review, c.daemonRoot, c.source) {
		return false
	}
	source, ok := c.daemon.liveDirRoute(ctx, c.subject, c.review.scope.StoragePool)
	return ok && source == c.source && currentIncusPoolDirectory(ctx, c.dir, c.review, c.daemonRoot, c.source) &&
		c.daemon.current(ctx) && time.Now().UTC().Before(c.review.until)
}
