package nativeretained

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
)

const PhysicalProofVersion = "native-physical-retirement-proof/v1"

var (
	// ErrPhysicalProof indicates missing, stale, unverified or mismatched
	// physical retirement proof; all reservations remain charged.
	ErrPhysicalProof = errors.New("fresh authenticated physical retirement proof unavailable; retain charges")
	// ErrUnqualifiedBackend refuses physical retirement proof for any storage
	// backend other than explicitly supported "zfs".
	ErrUnqualifiedBackend = errors.New("storage backend unqualified for physical retirement proof")
)

// PhysicalProofDescriptor is the challenge-bound physical retirement proof
// served by the pinned owner after terminal DELETE. It joins:
//   - held cgroup removal (before & after DELETE/storage reads, matching CgroupInode),
//   - held PID-namespace termination (before & after DELETE, matching NamespaceInode),
//   - post-DELETE direct instance 404 absence (never inferred from an empty list),
//   - ZFS dataset + GUID identity absence and pool Freeing==0 accounting ("zfs" only),
//   - live owner incarnation & scope continuity.
type PhysicalProofDescriptor struct {
	Version               string                                   `json:"version"`
	Challenge             string                                   `json:"challenge"`
	IssuedAt              time.Time                                `json:"issued_at"`
	OwnerIncarnation      string                                   `json:"owner_incarnation"`
	OwnerScopeSHA256      string                                   `json:"owner_scope_sha256"`
	Owner                 nativeidentity.Descriptor                `json:"owner"`
	Original              nativeidentity.PhysicalIdentityRecord    `json:"original"`
	Delete                nativeidentity.RetirementOperationRecord `json:"delete"`
	StorageBackend        string                                   `json:"storage_backend"`
	CgroupInode           uint64                                   `json:"cgroup_inode"`
	CgroupRemoved         bool                                     `json:"cgroup_removed"`
	CgroupObservedAt      time.Time                                `json:"cgroup_observed_at"`
	NamespaceInode        uint64                                   `json:"namespace_inode"`
	NamespaceTerminated   bool                                     `json:"namespace_terminated"`
	NamespaceObservedAt   time.Time                                `json:"namespace_observed_at"`
	InstanceAbsent        bool                                     `json:"instance_absent"`
	InstanceObservedAt    time.Time                                `json:"instance_observed_at"`
	DatasetIdentityAbsent bool                                     `json:"dataset_identity_absent"`
	DatasetObservedAt     time.Time                                `json:"dataset_observed_at"`
	StorageObservedAt     time.Time                                `json:"storage_observed_at"`
	RootGUID              string                                   `json:"root_guid"`
	RootQuotaBytes        uint64                                   `json:"root_quota_bytes"`
	RootUsedBytes         uint64                                   `json:"root_used_bytes"`
	RootAvailableBytes    uint64                                   `json:"root_available_bytes"`
	PoolGUID              string                                   `json:"pool_guid"`
	PoolLoadGUID          string                                   `json:"pool_load_guid"`
	PoolFreeingBytes      uint64                                   `json:"pool_freeing_bytes"`
	PoolAllocatedBytes    uint64                                   `json:"pool_allocated_bytes"`
	PoolFreeBytes         uint64                                   `json:"pool_free_bytes"`
	PoolSizeBytes         uint64                                   `json:"pool_size_bytes"`
}

type PhysicalProofConfiguration struct {
	Endpoint           string
	TLS                *tls.Config
	Expected           nativeidentity.Descriptor
	ExpectedOwnerEpoch string
	ExpectedOwnerScope string
	Original           nativeidentity.PhysicalIdentityRecord
	Delete             nativeidentity.RetirementOperationRecord
}

type PhysicalProofObservation struct {
	record   PhysicalProofDescriptor
	at       time.Time
	verified bool
}

func (o PhysicalProofObservation) Valid() bool {
	now := time.Now()
	age := time.Since(o.at)
	if !o.verified || o.at.IsZero() || age < 0 || age > 5*time.Second {
		return false
	}
	if ValidatePhysicalProofDescriptor(o.record) != nil {
		return false
	}
	for _, ts := range [...]time.Time{
		o.record.IssuedAt,
		o.record.CgroupObservedAt,
		o.record.NamespaceObservedAt,
		o.record.InstanceObservedAt,
		o.record.DatasetObservedAt,
		o.record.StorageObservedAt,
	} {
		if !fresh(ts, now) {
			return false
		}
	}
	return true
}

func (o PhysicalProofObservation) Record() PhysicalProofDescriptor {
	if !o.Valid() {
		return PhysicalProofDescriptor{}
	}
	return o.record
}

func (o PhysicalProofObservation) ObservedAt() time.Time {
	if !o.Valid() {
		return time.Time{}
	}
	return o.at
}

func ValidatePhysicalProofDescriptor(d PhysicalProofDescriptor) error {
	if d.StorageBackend != "zfs" {
		return ErrUnqualifiedBackend
	}
	zero64 := strings.Repeat("0", 64)
	if d.Version != PhysicalProofVersion ||
		!hex64(d.Challenge) || d.Challenge == zero64 ||
		!hex64(d.OwnerIncarnation) || d.OwnerIncarnation == zero64 ||
		!hex64(d.OwnerScopeSHA256) || d.OwnerScopeSHA256 == zero64 ||
		!ownerValid(d.Owner) || !d.Original.Valid() || !validDelete(d.Delete, d.Owner) {
		return ErrPhysicalProof
	}
	if d.Delete.Step != "delete" || d.Delete.Outcome != "succeeded" ||
		d.Original.OwnerIncarnation != d.OwnerIncarnation ||
		d.Original.OwnerScopeSHA256 != d.OwnerScopeSHA256 ||
		d.Original.StorageBackend != "zfs" ||
		d.Original.PermitID != d.Delete.PermitID ||
		d.Original.DomainID != d.Owner.DomainID ||
		d.Original.PolicyDigest != d.Owner.PolicyDigest ||
		d.Original.NativeName != d.Delete.NativeName ||
		d.Original.ResourceID != d.Delete.ResourceID ||
		d.Original.Dataset != d.Delete.Dataset ||
		d.Original.DatasetGUID != d.Delete.DatasetGUID {
		return ErrPhysicalProof
	}
	if !d.CgroupRemoved || d.CgroupInode == 0 || d.CgroupInode != d.Original.CgroupInode ||
		!d.NamespaceTerminated || d.NamespaceInode == 0 || d.NamespaceInode != d.Original.PIDNamespaceInode ||
		!d.InstanceAbsent || !d.DatasetIdentityAbsent || d.PoolFreeingBytes != 0 {
		return ErrPhysicalProof
	}
	for _, guidStr := range []string{d.RootGUID, d.PoolGUID, d.PoolLoadGUID} {
		v, err := strconv.ParseUint(guidStr, 10, 64)
		if err != nil || v == 0 || strconv.FormatUint(v, 10) != guidStr {
			return ErrPhysicalProof
		}
	}
	if d.RootQuotaBytes == 0 || d.PoolSizeBytes == 0 {
		return ErrPhysicalProof
	}
	for _, ts := range [...]time.Time{
		d.IssuedAt, d.CgroupObservedAt, d.NamespaceObservedAt,
		d.InstanceObservedAt, d.DatasetObservedAt, d.StorageObservedAt,
	} {
		if ts.IsZero() {
			return ErrPhysicalProof
		}
	}
	return nil
}

var physicalProofFields = []string{
	"version", "challenge", "issued_at",
	"owner_incarnation", "owner_scope_sha256",
	"owner", "original", "delete", "storage_backend",
	"cgroup_inode", "cgroup_removed", "cgroup_observed_at",
	"namespace_inode", "namespace_terminated", "namespace_observed_at",
	"instance_absent", "instance_observed_at",
	"dataset_identity_absent", "dataset_observed_at",
	"storage_observed_at",
	"root_guid", "root_quota_bytes", "root_used_bytes", "root_available_bytes",
	"pool_guid", "pool_load_guid", "pool_freeing_bytes",
	"pool_allocated_bytes", "pool_free_bytes", "pool_size_bytes",
}

func strictPhysicalProofJSON(data []byte, target *PhysicalProofDescriptor) error {
	dec := json.NewDecoder(bytes.NewReader(data))
	tok, err := dec.Token()
	if err != nil || tok != json.Delim('{') {
		return ErrPhysicalProof
	}
	allowed := make(map[string]bool, len(physicalProofFields))
	for _, f := range physicalProofFields {
		allowed[f] = true
	}
	seen := make(map[string]bool, len(physicalProofFields))
	for dec.More() {
		tok, err = dec.Token()
		k, ok := tok.(string)
		if err != nil || !ok || !allowed[k] || seen[k] {
			return ErrPhysicalProof
		}
		seen[k] = true
		var raw json.RawMessage
		if dec.Decode(&raw) != nil || bytes.Equal(bytes.TrimSpace(raw), []byte("null")) {
			return ErrPhysicalProof
		}
	}
	tok, err = dec.Token()
	if err != nil || tok != json.Delim('}') || len(seen) != len(allowed) {
		return ErrPhysicalProof
	}
	if _, err = dec.Token(); err != io.EOF {
		return ErrPhysicalProof
	}
	if json.Unmarshal(data, target) != nil {
		return ErrPhysicalProof
	}
	return nil
}

// ObservePhysicalProof performs a challenge-bound TLS 1.3 read of the owner's
// physical retirement proof for one completed DELETE claim under the pinned
// owner incarnation and scope.
func ObservePhysicalProof(ctx context.Context, c PhysicalProofConfiguration) (PhysicalProofObservation, error) {
	if c.Original.StorageBackend != "zfs" {
		return PhysicalProofObservation{}, ErrUnqualifiedBackend
	}
	t := c.TLS
	zero64 := strings.Repeat("0", 64)
	if ctx == nil || ctx.Err() != nil || t == nil || t.RootCAs == nil || t.InsecureSkipVerify ||
		t.KeyLogWriter != nil || len(t.Certificates) != 1 || len(t.Certificates[0].Certificate) == 0 ||
		!ownerValid(c.Expected) || !c.Original.Valid() || !validDelete(c.Delete, c.Expected) ||
		c.Delete.Step != "delete" || c.Delete.Outcome != "succeeded" ||
		!hex64(c.ExpectedOwnerEpoch) || c.ExpectedOwnerEpoch == zero64 ||
		!hex64(c.ExpectedOwnerScope) || c.ExpectedOwnerScope == zero64 ||
		c.Original.OwnerIncarnation != c.ExpectedOwnerEpoch ||
		c.Original.OwnerScopeSHA256 != c.ExpectedOwnerScope {
		return PhysicalProofObservation{}, ErrPhysicalProof
	}
	own := hash(t.Certificates[0].Certificate[0])
	if own == c.Expected.OwnerClientLeaf || own == c.Expected.OwnerServerLeaf {
		return PhysicalProofObservation{}, ErrPhysicalProof
	}
	u, err := url.Parse(c.Endpoint)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.RawQuery != "" || u.ForceQuery || u.Fragment != "" || u.RawPath != "" || (u.Path != "" && u.Path != "/") {
		return PhysicalProofObservation{}, ErrPhysicalProof
	}
	var challengeBytes [32]byte
	if _, err := rand.Read(challengeBytes[:]); err != nil || challengeBytes == ([32]byte{}) {
		return PhysicalProofObservation{}, ErrPhysicalProof
	}
	challenge := hex.EncodeToString(challengeBytes[:])

	trust := t.Clone()
	trust.RootCAs = t.RootCAs.Clone()
	certificate := tls.Certificate{
		SupportedSignatureAlgorithms: append([]tls.SignatureScheme(nil), t.Certificates[0].SupportedSignatureAlgorithms...),
		OCSPStaple:                   append([]byte(nil), t.Certificates[0].OCSPStaple...),
	}
	for _, der := range t.Certificates[0].Certificate {
		certificate.Certificate = append(certificate.Certificate, append([]byte(nil), der...))
	}
	keyBytes, err := x509.MarshalPKCS8PrivateKey(t.Certificates[0].PrivateKey)
	if err != nil {
		return PhysicalProofObservation{}, ErrPhysicalProof
	}
	certificate.PrivateKey, err = x509.ParsePKCS8PrivateKey(keyBytes)
	clear(keyBytes)
	if err != nil {
		return PhysicalProofObservation{}, ErrPhysicalProof
	}
	trust.Certificates = []tls.Certificate{certificate}
	trust.MinVersion = tls.VersionTLS13
	prevVerify := trust.VerifyConnection
	trust.VerifyConnection = func(s tls.ConnectionState) error {
		if s.Version < tls.VersionTLS13 || len(s.PeerCertificates) == 0 || len(s.VerifiedChains) == 0 ||
			hash(s.PeerCertificates[0].Raw) != c.Expected.OwnerServerLeaf {
			return ErrPhysicalProof
		}
		if prevVerify != nil {
			return prevVerify(s)
		}
		return nil
	}

	u.Path = PathPrefix + c.Delete.ClaimID + "/physical-proof"
	transport := &http.Transport{
		TLSClientConfig:        trust,
		Proxy:                  nil,
		DisableKeepAlives:      true,
		DialContext:            (&net.Dialer{Timeout: 5 * time.Second}).DialContext,
		TLSHandshakeTimeout:    5 * time.Second,
		ResponseHeaderTimeout:  5 * time.Second,
		MaxResponseHeaderBytes: 16384,
	}
	defer transport.CloseIdleConnections()
	client := &http.Client{
		Transport:     transport,
		Timeout:       5 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error { return ErrPhysicalProof },
	}
	reqCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	request, err := http.NewRequestWithContext(reqCtx, http.MethodGet, u.String(), nil)
	if err != nil {
		return PhysicalProofObservation{}, ErrPhysicalProof
	}
	request.Header.Set(nativeidentity.OwnerEpochHeader, c.ExpectedOwnerEpoch)
	request.Header.Set(nativeidentity.OwnerEpochScopeHeader, c.ExpectedOwnerScope)
	request.Header.Set(nativeidentity.OwnerEpochChallengeHeader, challenge)
	began := time.Now()
	resp, err := client.Do(request)
	if err != nil {
		return PhysicalProofObservation{}, ErrPhysicalProof
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK || resp.TLS == nil || !resp.TLS.HandshakeComplete ||
		resp.Header.Get(nativeidentity.OwnerEpochHeader) != c.ExpectedOwnerEpoch ||
		resp.Header.Get(nativeidentity.OwnerEpochScopeHeader) != c.ExpectedOwnerScope {
		return PhysicalProofObservation{}, ErrPhysicalProof
	}
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 16385))
	ended := time.Now()
	if err != nil || len(raw) > 16384 || ended.Sub(began) > 5*time.Second {
		return PhysicalProofObservation{}, ErrPhysicalProof
	}
	var d PhysicalProofDescriptor
	if err := strictPhysicalProofJSON(raw, &d); err != nil {
		return PhysicalProofObservation{}, err
	}
	if err := ValidatePhysicalProofDescriptor(d); err != nil {
		return PhysicalProofObservation{}, err
	}
	if d.Challenge != challenge ||
		d.OwnerIncarnation != c.ExpectedOwnerEpoch ||
		d.OwnerScopeSHA256 != c.ExpectedOwnerScope ||
		d.Owner != c.Expected ||
		d.Original != c.Original ||
		d.Delete != c.Delete {
		return PhysicalProofObservation{}, ErrPhysicalProof
	}
	out := PhysicalProofObservation{record: d, at: ended, verified: true}
	if !out.Valid() {
		return PhysicalProofObservation{}, ErrPhysicalProof
	}
	return out, nil
}
