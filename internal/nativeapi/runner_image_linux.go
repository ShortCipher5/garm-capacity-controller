//go:build linux

package nativeapi

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"io"
	"net/http"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"time"

	"golang.org/x/sys/unix"
)

type runnerImageFile struct {
	file *os.File
	stat os.FileInfo
}

type RunnerImages struct{ files map[string]runnerImageFile }

func (s PolicySpec) MatchesRunnerImages(images map[string]string) bool {
	expected := make(map[string]string, len(s.Pools))
	for _, pool := range s.Pools {
		if prior, ok := expected[pool.Fingerprint]; ok && prior != pool.Arch {
			return false
		}
		expected[pool.Fingerprint] = pool.Arch
	}
	if len(images) == 0 || len(images) != len(expected) {
		return false
	}
	for fingerprint, path := range images {
		if expected[fingerprint] == "" || !hash(fingerprint) || !filepath.IsAbs(path) || filepath.Clean(path) != path {
			return false
		}
	}
	return true
}

// OpenGuardedDirRunnerImage opens only the image pinned for this allocation.
// The original host policy digest covers all commissioned routes.
func OpenGuardedDirRunnerImage(ctx context.Context, policy Policy, allocation nativeidentity.DirAllocation, path string, limit int64) (*RunnerImages, error) {
	pool, ok := policy.spec.Pools[allocation.GARMPoolID]
	if !ok || !allocation.Valid() || policy.spec.Version != GuardedDirPolicyVersion || allocation.Controller != policy.Controller() || allocation.Host != policy.Host() ||
		allocation.DomainID != policy.DomainID() || allocation.PolicyDigest != policy.Digest() || allocation.NativePool != pool.StoragePool {
		return nil, ErrPolicy
	}
	images := policy.spec
	images.Pools = map[string]Pool{allocation.GARMPoolID: pool}
	return OpenRunnerImages(ctx, images, map[string]string{pool.Fingerprint: path}, limit)
}

// OpenRunnerImages verifies the exact approved local bytes before capsule
// startup. The descriptors stay in the owner. Only unified container images
// matching the pre-enrolled pool fingerprints can be imported.
func OpenRunnerImages(ctx context.Context, spec PolicySpec, images map[string]string, runtimeBytes int64) (*RunnerImages, error) {
	if ctx == nil || ctx.Err() != nil || !spec.MatchesRunnerImages(images) || runtimeBytes <= 0 {
		return nil, ErrPolicy
	}
	out := &RunnerImages{files: make(map[string]runnerImageFile, len(images))}
	ok := false
	defer func() {
		if !ok {
			out.Close()
		}
	}()
	remaining := runtimeBytes
	for fingerprint, path := range images {
		f, err := openRunnerImage(path)
		if err != nil {
			return nil, err
		}
		st, err := f.Stat()
		out.files[fingerprint] = runnerImageFile{f, st}
		if err != nil || st.Size() <= 0 || st.Size() >= remaining {
			return nil, ErrPolicy
		}
		digest := sha256.New()
		n, err := io.Copy(digest, io.LimitReader(f, st.Size()+1))
		if err != nil || ctx.Err() != nil || n != st.Size() || hex.EncodeToString(digest.Sum(nil)) != fingerprint {
			return nil, ErrPolicy
		}
		remaining -= n
	}
	ok = true
	return out, nil
}

func openRunnerImage(path string) (*os.File, error) {
	for dir := filepath.Dir(path); ; dir = filepath.Dir(dir) {
		var st unix.Stat_t
		if unix.Lstat(dir, &st) != nil || st.Uid != 0 || st.Mode&unix.S_IFMT != unix.S_IFDIR || st.Mode&0022 != 0 {
			return nil, ErrPolicy
		}
		if dir == "/" {
			break
		}
	}
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, ErrPolicy
	}
	var st unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Uid != 0 || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&0022 != 0 {
		unix.Close(fd)
		return nil, ErrPolicy
	}
	return os.NewFile(uintptr(fd), path), nil
}

func (s *RunnerImages) Close() {
	for _, f := range s.files {
		f.file.Close()
	}
}

func (c *Client) BootstrapRunnerImages(ctx context.Context, images *RunnerImages) error {
	if c == nil || c.capsule == nil || images == nil || ctx == nil || ctx.Err() != nil {
		return ErrNative
	}
	expected := make(map[string]string, len(c.policy.spec.Pools))
	for _, pool := range c.policy.spec.Pools {
		expected[pool.Fingerprint] = pool.Arch
	}
	if len(expected) == 0 || len(expected) != len(images.files) {
		return ErrPolicy
	}
	ordered := make([]string, 0, len(expected))
	for fingerprint := range expected {
		if images.files[fingerprint].file == nil {
			return ErrPolicy
		}
		ordered = append(ordered, fingerprint)
	}
	slices.Sort(ordered)
	for _, fingerprint := range ordered {
		f := images.files[fingerprint]
		st, err := f.file.Stat()
		if err != nil || !os.SameFile(st, f.stat) || st.Size() != f.stat.Size() ||
			st.Mode() != f.stat.Mode() || st.ModTime() != f.stat.ModTime() {
			return ErrPolicy
		}
		if _, response, err := resourceExchange(ctx, c.http, http.MethodGet, "/1.0/images/"+fingerprint, ""); err != nil || response.StatusCode != http.StatusNotFound {
			return ErrNative
		}
		if c.capsule.PrepareImageUpload(ctx, fingerprint) != nil ||
			bootstrapRunnerImage(ctx, c.http, f.file, st.Size(), fingerprint, expected[fingerprint]) != nil {
			return ErrNative
		}
	}
	return c.capsule.RecordRunnerImages(ctx, ordered)
}

func bootstrapRunnerImage(parent context.Context, client *http.Client, image io.ReaderAt, size int64, fingerprint, arch string) error {
	const importBudget = 10 * time.Minute
	ctx, cancel := context.WithTimeout(parent, importBudget)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, "http://native.invalid/1.0/images", io.NewSectionReader(image, 0, size))
	if err != nil {
		return ErrNative
	}
	req.ContentLength = size
	req.Header.Set("Content-Type", "application/octet-stream")
	req.Header.Set("X-Incus-Fingerprint", fingerprint)
	uploader := *client
	uploader.Timeout = importBudget
	res, err := uploader.Do(req)
	if err != nil {
		return ErrNative
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, 16385))
	res.Body.Close()
	if err != nil || len(raw) > 16384 || res.StatusCode != http.StatusAccepted {
		return ErrNative
	}
	m, err := object(raw)
	kind, ke := field[string](m, "type")
	path, pe := field[string](m, "operation")
	id, _ := strings.CutPrefix(path, "/1.0/operations/")
	if err != nil || ke != nil || pe != nil || kind != "async" || !uuid(id) {
		return ErrNative
	}
	for {
		result, _, err := resourceExchange(ctx, client, http.MethodGet, path, "")
		if err != nil {
			return ErrNative
		}
		op, err := syncMetadata(result)
		gotID, ie := field[string](op, "id")
		class, ce := field[string](op, "class")
		status, se := field[int](op, "status_code")
		if err != nil || ie != nil || ce != nil || se != nil || gotID != id || class != "task" {
			return ErrNative
		}
		if status == 200 {
			result, err := object(op["metadata"])
			got, fe := field[string](result, "fingerprint")
			gotSize, ze := field[string](result, "size")
			if err != nil || fe != nil || ze != nil || got != fingerprint || gotSize != strconv.FormatInt(size, 10) {
				return ErrNative
			}
			break
		}
		if status != 100 && status != 103 && status != 105 {
			return ErrNative
		}
		timer := time.NewTimer(100 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ErrNative
		case <-timer.C:
		}
	}
	raw, _, err = resourceExchange(ctx, client, http.MethodGet, "/1.0/images/"+fingerprint, "")
	imageInfo, ie := syncMetadata(raw)
	actual, fe := field[string](imageInfo, "fingerprint")
	architecture, ae := field[string](imageInfo, "architecture")
	imageType, te := field[string](imageInfo, "type")
	public, pe := field[bool](imageInfo, "public")
	update, ue := field[bool](imageInfo, "auto_update")
	expectedArch := map[string]string{"amd64": "x86_64", "arm64": "aarch64"}[arch]
	if err != nil || ie != nil || fe != nil || ae != nil || te != nil || pe != nil || ue != nil ||
		actual != fingerprint || expectedArch == "" || architecture != expectedArch || imageType != "container" || public || update {
		return ErrNative
	}
	return nil
}
