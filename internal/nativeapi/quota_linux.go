//go:build linux

package nativeapi

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"reflect"
	"strings"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativequota"
)

// StoppedQuota is actual private-native state bracketed around a root ZFS quota
// read. It grants no start permission. The owner still needs the canonical
// one-shot START claim and must preserve sole mutation ownership throughout.
type StoppedQuota struct {
	domain, policy, name, resource string
	disk                           nativequota.Observation
	observed                       time.Time
}

func (q StoppedQuota) Valid() bool {
	return hash(q.domain) && hash(q.policy) && name(q.name) && uuid(q.resource) && q.disk.Valid() && !q.observed.IsZero()
}
func (q StoppedQuota) DomainID() string      { return q.domain }
func (q StoppedQuota) PolicyDigest() string  { return q.policy }
func (q StoppedQuota) Name() string          { return q.name }
func (q StoppedQuota) ResourceID() string    { return q.resource }
func (q StoppedQuota) Dataset() string       { return q.disk.Dataset() }
func (q StoppedQuota) DatasetGUID() string   { return q.disk.GUID() }
func (q StoppedQuota) Bytes() int64          { return q.disk.Bytes() }
func (q StoppedQuota) ObservedAt() time.Time { return q.observed }

// VerifyStoppedQuota deliberately supports only Incus6.0.4 default-project
// filesystem-backed ZFS containers. No snapshot, block-backed or VM inference.
// The caller cannot select the dataset: it comes from the actual private pool
// config and must match the frozen policy's exact ZFS root.
func (c *Client) VerifyStoppedQuota(ctx context.Context, p Prepared, reader *nativequota.Reader) (StoppedQuota, error) {
	fail := func() (StoppedQuota, error) { return StoppedQuota{}, ErrNative }
	if c == nil || reader == nil || p.pool.Type != "container" || p.pool.ZFSDataset == "" || !hash(p.digest) {
		return fail()
	}
	expected, e := c.policy.Compile(p.allocation, preparedUserData(p))
	if e != nil || expected.digest != p.digest {
		return fail()
	}
	if _, e = c.Identity(ctx); e != nil {
		return fail()
	}
	resource, e := c.stopped(ctx, p)
	if e != nil {
		return fail()
	}
	dataset, e := c.dataset(ctx, p)
	if e != nil {
		return fail()
	}
	disk, e := reader.Read(ctx, dataset, p.allocation.Disk*(1<<20))
	if e != nil {
		return fail()
	}
	// A state/config change while reading invalidates the entire observation.
	again, e := c.stopped(ctx, p)
	if e != nil || again != resource {
		return fail()
	}
	after, e := c.dataset(ctx, p)
	if e != nil || after != dataset {
		return fail()
	}
	if _, e = c.Identity(ctx); e != nil {
		return fail()
	}
	return StoppedQuota{c.policy.DomainID(), c.policy.Digest(), p.name, resource, disk, time.Now().UTC()}, nil
}
func preparedUserData(p Prepared) string {
	var b struct {
		Config map[string]string `json:"config"`
	}
	if json.Unmarshal(p.Body(), &b) != nil {
		return ""
	}
	return b.Config["user.user-data"]
}
func syncMetadata(raw []byte) (map[string]json.RawMessage, error) {
	m, e := object(raw)
	if e != nil {
		return nil, e
	}
	t, e := field[string](m, "type")
	if e != nil || t != "sync" {
		return nil, ErrNative
	}
	s, e := field[int](m, "status_code")
	if e != nil || s != 200 {
		return nil, ErrNative
	}
	return object(m["metadata"])
}
func stringMap(raw []byte) (map[string]string, error) {
	m, e := object(raw)
	if e != nil {
		return nil, e
	}
	out := map[string]string{}
	for k := range m {
		v, e := field[string](m, k)
		if e != nil {
			return nil, e
		}
		out[k] = v
	}
	return out, nil
}
func devices(raw []byte) (map[string]map[string]string, error) {
	m, e := object(raw)
	if e != nil {
		return nil, e
	}
	out := map[string]map[string]string{}
	for k, v := range m {
		d, e := stringMap(v)
		if e != nil {
			return nil, e
		}
		out[k] = d
	}
	return out, nil
}
func (c *Client) stopped(ctx context.Context, p Prepared) (string, error) {
	raw, e := c.read(ctx, "/1.0/instances/"+p.name)
	if e != nil {
		return "", e
	}
	return parseStopped(raw, p)
}
func parseStopped(raw []byte, p Prepared) (string, error) { return parseInstance(raw, p, false) }
func parseInstance(raw []byte, p Prepared, running bool) (string, error) {
	id, _, e := parseInstanceFields(raw, p, running)
	return id, e
}

// parseInstanceFields validates the closed compiled instance shape and UUID.
// The unqualified volatile generation is returned separately: legacy callers
// do not use it, and identity receipts require exact valid matches at their
// own held-observation and live storage boundaries.
func parseInstanceFields(raw []byte, p Prepared, running bool) (string, string, error) {
	state, codeWant := "Stopped", 102
	if running {
		state, codeWant = "Running", 103
	}
	m, e := syncMetadata(raw)
	if e != nil {
		return "", "", e
	}
	for k, want := range map[string]string{"name": p.name, "type": "container", "status": state} {
		v, e := field[string](m, k)
		if e != nil || v != want {
			return "", "", ErrNative
		}
	}
	code, e := field[int](m, "status_code")
	if e != nil || code != codeWant {
		return "", "", ErrNative
	}
	profiles, e := field[[]string](m, "profiles")
	if e != nil || len(profiles) != 0 {
		return "", "", ErrNative
	}
	var body struct {
		Config  map[string]string            `json:"config"`
		Devices map[string]map[string]string `json:"devices"`
	}
	if json.Unmarshal(p.Body(), &body) != nil {
		return "", "", ErrNative
	}
	config, e := stringMap(m["config"])
	if e != nil {
		return "", "", e
	}
	expanded, e := stringMap(m["expanded_config"])
	if e != nil || !reflect.DeepEqual(config, expanded) {
		return "", "", ErrNative
	}
	for k, v := range body.Config {
		if config[k] != v {
			return "", "", ErrNative
		}
	}
	for k := range config {
		if _, ok := body.Config[k]; !ok && !strings.HasPrefix(k, "volatile.") && !strings.HasPrefix(k, "image.") {
			return "", "", ErrNative
		}
	}
	for _, k := range []string{"devices", "expanded_devices"} {
		actual, e := devices(m[k])
		if e != nil || !reflect.DeepEqual(actual, body.Devices) {
			return "", "", ErrNative
		}
	}
	if config["volatile.base_image"] != p.allocation.Fingerprint {
		return "", "", ErrNative
	}
	id := config["volatile.uuid"]
	if !uuid(id) {
		return "", "", ErrNative
	}
	return id, config["volatile.uuid.generation"], nil
}
func (c *Client) dataset(ctx context.Context, p Prepared) (string, error) {
	raw, e := c.read(ctx, "/1.0/storage-pools/"+p.pool.StoragePool)
	if e != nil {
		return "", e
	}
	m, e := syncMetadata(raw)
	if e != nil {
		return "", e
	}
	for k, want := range map[string]string{"name": p.pool.StoragePool, "driver": "zfs", "status": "Created"} {
		v, e := field[string](m, k)
		if e != nil || v != want {
			return "", ErrNative
		}
	}
	config, e := stringMap(m["config"])
	if e != nil || config["zfs.pool_name"] != p.pool.ZFSDataset || (config["volume.zfs.block_mode"] != "" && config["volume.zfs.block_mode"] != "false") {
		return "", ErrNative
	}
	raw, e = c.read(ctx, "/1.0/storage-pools/"+p.pool.StoragePool+"/volumes/container/"+p.name)
	if e != nil {
		return "", e
	}
	m, e = syncMetadata(raw)
	if e != nil {
		return "", e
	}
	for k, want := range map[string]string{"name": p.name, "type": "container", "content_type": "filesystem"} {
		v, e := field[string](m, k)
		if e != nil || v != want {
			return "", ErrNative
		}
	}
	config, e = stringMap(m["config"])
	if e != nil || (config["zfs.block_mode"] != "" && config["zfs.block_mode"] != "false") {
		return "", ErrNative
	}
	// Incus6.0.4 driver_zfs_utils.dataset uses zfs.pool_name/containers/name;
	// the default project has no instance-name prefix (project.Instance).
	return p.pool.ZFSDataset + "/containers/" + p.name, nil
}
func uuid(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i, c := range s {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if c != '-' {
				return false
			}
		} else if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return s != "00000000-0000-0000-0000-000000000000"
}

// ObserveResource validates the exact compiled instance state through the private domain.
func (c *Client) ObserveResource(ctx context.Context, p Prepared, running bool) (string, error) {
	if !c.matches(p) {
		return "", ErrNative
	}
	raw, e := c.read(ctx, "/1.0/instances/"+p.name)
	if e != nil {
		return "", e
	}
	return parseInstance(raw, p, running)
}

// observeResourceFields yields the unqualified legacy instance metadata;
// callers that mint versioned identity must qualify the generation separately.
func (c *Client) observeResourceFields(ctx context.Context, p Prepared, running bool) (string, string, error) {
	if !c.matches(p) {
		return "", "", ErrNative
	}
	raw, e := c.read(ctx, "/1.0/instances/"+p.name)
	if e != nil {
		return "", "", e
	}
	return parseInstanceFields(raw, p, running)
}

// ObserveAbsent confirms the exact compiled instance name is absent from the
// private domain immediately before CREATE. Within the fresh private daemon
// this is the confirmed-absence half of the sole-owner fence: the CREATE
// submit that follows succeeds only because the name did not exist, so the
// later held observation binds to this attempt's submission rather than to a
// pre-existing, replaced or restored instance. Any existing instance, listing
// answer or transport failure refuses.
func (c *Client) ObserveAbsent(ctx context.Context, p Prepared) error {
	if !c.matches(p) || c.CheckBoundary(ctx) != nil {
		return ErrNative
	}
	if _, e := c.Identity(ctx); e != nil {
		return ErrNative
	}
	return c.readAbsent(ctx, "/1.0/instances/"+p.name)
}

// readAbsent requires the exact not-found answer from the private domain.
// Anything else - an existing instance, a listing, a server error or a
// transport failure - refuses; absence is never inferred from an empty list.
func (c *Client) readAbsent(ctx context.Context, path string) error {
	if c == nil || c.http == nil {
		return ErrNative
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://native.invalid"+path, nil)
	if err != nil {
		return ErrNative
	}
	response, err := c.http.Do(request)
	if err != nil {
		return ErrNative
	}
	defer response.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(response.Body, 1<<20))
	if response.StatusCode != http.StatusNotFound {
		return ErrNative
	}
	return nil
}

// VerifyRunningStorage rechecks the exact original storage identity of the
// running instance at the versioned identity boundary: the held UUID and valid
// generation must match both live instance reads around the ZFS observation.
// Fresh authenticated running PID reads must also match the live original
// held kernel identity on both sides. Dataset path, root-read GUID and enforced bytes must also match the pre-START
// stopped observation. Neither a stable generation nor a prior GUID is enough.
func (c *Client) VerifyRunningStorage(ctx context.Context, p Prepared, reader *nativequota.Reader, want StoppedQuota, guest GuestIncarnation) error {
	if !c.matches(p) || reader == nil || !want.Valid() || want.domain != c.policy.DomainID() || want.policy != c.policy.Digest() || want.name != p.name ||
		guest.client != c || guest.name != p.name || guest.policy != want.policy || guest.resource != want.ResourceID() || !uuid(guest.generation) ||
		c.CheckBoundary(ctx) != nil || c.CheckReportedPrivateAdminV2(ctx) != nil {
		return ErrNative
	}
	resource, generation, e := c.observeResourceFields(ctx, p, true)
	if e != nil || resource != guest.resource || generation != guest.generation {
		return ErrNative
	}
	pid, e := c.guestPID(ctx, p)
	if e != nil || guest.kernel.VerifyRunning(ctx, pid) != nil {
		return ErrNative
	}
	dataset, e := c.dataset(ctx, p)
	if e != nil || dataset != want.Dataset() {
		return ErrNative
	}
	disk, e := reader.Read(ctx, dataset, p.allocation.Disk*(1<<20))
	if e != nil || !disk.Valid() || disk.Dataset() != want.Dataset() || disk.GUID() != want.DatasetGUID() || disk.Bytes() != want.Bytes() {
		return ErrNative
	}
	again, againGeneration, e := c.observeResourceFields(ctx, p, true)
	if e != nil || again != guest.resource || againGeneration != guest.generation {
		return ErrNative
	}
	pid, e = c.guestPID(ctx, p)
	if e != nil || guest.kernel.VerifyRunning(ctx, pid) != nil || c.CheckBoundary(ctx) != nil {
		return ErrNative
	}
	return nil
}

// LiveIncarnationStorage carries fresh live Incus and ZFS identifiers verified
// against a held GuestIncarnation and StoppedQuota, never copied from history.
type LiveIncarnationStorage struct {
	resource, generation string
	dataset, guid        string
}

func (l LiveIncarnationStorage) ResourceID() string  { return l.resource }
func (l LiveIncarnationStorage) Generation() string  { return l.generation }
func (l LiveIncarnationStorage) Dataset() string     { return l.dataset }
func (l LiveIncarnationStorage) DatasetGUID() string { return l.guid }

// ObserveLiveRunningStorage performs the full VerifyRunningStorage check and
// returns the freshly read live ResourceID, Generation, Dataset, and DatasetGUID.
func (c *Client) ObserveLiveRunningStorage(ctx context.Context, p Prepared, reader *nativequota.Reader, want StoppedQuota, guest GuestIncarnation) (LiveIncarnationStorage, error) {
	if err := c.VerifyRunningStorage(ctx, p, reader, want, guest); err != nil {
		return LiveIncarnationStorage{}, err
	}
	resource, generation, err := c.observeResourceFields(ctx, p, true)
	if err != nil || resource != guest.resource || generation != guest.generation {
		return LiveIncarnationStorage{}, ErrNative
	}
	dataset, err := c.dataset(ctx, p)
	if err != nil || dataset != want.Dataset() {
		return LiveIncarnationStorage{}, ErrNative
	}
	disk, err := reader.Read(ctx, dataset, p.allocation.Disk*(1<<20))
	if err != nil || !disk.Valid() || disk.Dataset() != want.Dataset() || disk.GUID() != want.DatasetGUID() || disk.Bytes() != want.Bytes() {
		return LiveIncarnationStorage{}, ErrNative
	}
	return LiveIncarnationStorage{resource: resource, generation: generation, dataset: disk.Dataset(), guid: disk.GUID()}, nil
}

// ObserveLiveStoppedStorage rechecks a stopped instance whose held PID namespace
// has already terminated, requiring live ResourceID, Generation, Dataset, and
// DatasetGUID equality on both sides of the ZFS read.
func (c *Client) ObserveLiveStoppedStorage(ctx context.Context, p Prepared, reader *nativequota.Reader, want StoppedQuota, guest GuestIncarnation) (LiveIncarnationStorage, error) {
	if !c.matches(p) || reader == nil || !want.Valid() || want.domain != c.policy.DomainID() || want.policy != c.policy.Digest() || want.name != p.name ||
		guest.client != c || guest.name != p.name || guest.policy != want.policy || guest.resource != want.ResourceID() || !uuid(guest.generation) ||
		c.CheckBoundary(ctx) != nil || c.CheckReportedPrivateAdminV2(ctx) != nil {
		return LiveIncarnationStorage{}, ErrNative
	}
	exit, err := c.ObservePIDNamespaceTermination(ctx, p, guest)
	if err != nil || !exit.Terminated() || exit.ResourceID() != guest.resource {
		return LiveIncarnationStorage{}, ErrNative
	}
	resource, generation, err := c.observeResourceFields(ctx, p, false)
	if err != nil || resource != guest.resource || generation != guest.generation {
		return LiveIncarnationStorage{}, ErrNative
	}
	dataset, err := c.dataset(ctx, p)
	if err != nil || dataset != want.Dataset() {
		return LiveIncarnationStorage{}, ErrNative
	}
	disk, err := reader.Read(ctx, dataset, p.allocation.Disk*(1<<20))
	if err != nil || !disk.Valid() || disk.Dataset() != want.Dataset() || disk.GUID() != want.DatasetGUID() || disk.Bytes() != want.Bytes() {
		return LiveIncarnationStorage{}, ErrNative
	}
	again, againGeneration, err := c.observeResourceFields(ctx, p, false)
	if err != nil || again != resource || againGeneration != generation || c.CheckBoundary(ctx) != nil {
		return LiveIncarnationStorage{}, ErrNative
	}
	return LiveIncarnationStorage{resource: again, generation: againGeneration, dataset: disk.Dataset(), guid: disk.GUID()}, nil
}
