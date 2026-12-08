//go:build linux

package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"io"
	"os"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/enrolledmonitoring"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
	"github.com/ShortCipher5/garm-capacity-controller/internal/managedgarm"
	"github.com/ShortCipher5/garm-capacity-controller/internal/observerlease"
	"github.com/ShortCipher5/garm-capacity-controller/internal/tier1writer"
	"golang.org/x/sys/unix"
)

type installedObserverTimestampConfig struct {
	Version       int    `json:"version"`
	ReceiptFile   string `json:"receipt_file"`
	ReceiptSHA256 string `json:"receipt_sha256"`
	ClientCAFile  string `json:"client_ca_file"`
}

type installedObserverTimestampReview struct {
	current    func(context.Context) bool
	projection enrolledmonitoring.Authority
}

func (a installedObserverTimestampReview) Current(ctx context.Context, host string) (enrolledmonitoring.Review, error) {
	if !a.current(ctx) {
		return enrolledmonitoring.Review{}, enrolledmonitoring.ErrUnavailable
	}
	v, err := a.projection.Current(ctx, host)
	if err != nil || !a.current(ctx) {
		return enrolledmonitoring.Review{}, enrolledmonitoring.ErrUnavailable
	}
	return v, nil
}

// All optional inputs are root-owned read-only mounts readable by the
// unprivileged child. Check the same open file used for the bounded read.
func readInstalledObserverTimestampFile(path string, limit int64) ([]byte, error) {
	bad := gatewayrpc.ErrConfiguration
	if len(path) > 4096 || managedgarm.ValidateSupervisorFilePath(path) != nil {
		return nil, bad
	}
	fd, err := unix.Openat2(unix.AT_FDCWD, path, &unix.OpenHow{
		Flags: unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NONBLOCK, Resolve: unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_MAGICLINKS,
	})
	if err != nil {
		return nil, bad
	}
	f := os.NewFile(uintptr(fd), "held-monitor-timestamp")
	defer f.Close()
	var st unix.Stat_t
	var fs unix.Statfs_t
	if unix.Fstat(fd, &st) != nil || unix.Fstatfs(fd, &fs) != nil || fs.Flags&unix.ST_RDONLY == 0 ||
		st.Uid != 0 || st.Mode != unix.S_IFREG|0444 || st.Nlink != 1 || st.Size <= 0 || st.Size > limit {
		return nil, bad
	}
	raw, err := io.ReadAll(io.LimitReader(f, limit+1))
	var current unix.Stat_t
	if err != nil || int64(len(raw)) != st.Size || unix.Lstat(path, &current) != nil || current.Dev != st.Dev || current.Ino != st.Ino || current.Mode != st.Mode || current.Nlink != st.Nlink || current.Mtim != st.Mtim || current.Ctim != st.Ctim || current.Size != st.Size || current.Uid != st.Uid {
		return nil, bad
	}
	return raw, nil
}

func installedObserverTimestampCA(raw []byte, pin string, now time.Time) (*x509.CertPool, bool) {
	block, rest := pem.Decode(raw)
	if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 ||
		!bytes.Equal(bytes.TrimSpace(raw), bytes.TrimSpace(pem.EncodeToMemory(block))) {
		return nil, false
	}
	ca, err := x509.ParseCertificate(block.Bytes)
	if err != nil || !ca.IsCA || !ca.BasicConstraintsValid || ca.KeyUsage&x509.KeyUsageCertSign == 0 ||
		now.Before(ca.NotBefore) || !now.Before(ca.NotAfter) {
		return nil, false
	}
	h := sha256.Sum256(ca.RawSubjectPublicKeyInfo)
	if pin != hex.EncodeToString(h[:]) {
		return nil, false
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca)
	return roots, true
}

// The inherited writer client is not part of the observer TLS snapshot's
// internal de-duplication. It must not also serve the listener TLS identity
// of the existing dashboard/timestamp listener or another local TLS role.
func observerTimestampWriterClientDistinct(writerPin string, snapshot *observerDashboardTLSSnapshot) bool {
	if !observerDashboardTLSPeerPin(writerPin) || snapshot == nil {
		return false
	}
	if _, ok := snapshot.credentials[observerDashboardTLSSlot{role: observerTLSDashboard}]; !ok {
		return false
	}
	for _, row := range snapshot.credentials {
		if !observerDashboardTLSPeerPin(row.identity.localPin) || row.identity.localPin == writerPin {
			return false
		}
	}
	return true
}

func prepareInstalledObserverHeldTimestamp(ctx context.Context, source string, config *signedObserverConfig,
	launch *preparedSignedObserverPressureLaunch, report tier1writer.SiteAssignmentReport,
	trust observerPressureDeploymentTrust, input *observerSignedPressureLaunchInput, writerClientSPKI string,
) *observerDashboardTimestampRoute {
	if launch == nil || launch.base == nil || launch.base.pressure == nil || launch.tls == nil || config == nil ||
		input == nil || input.bundle == nil || input.bundle.installed == nil || !observerlease.Bound(ctx) || !observerlease.Live(ctx) {
		return nil
	}
	bundle := input.bundle // exact frozen bundle already verified by the signed startup
	addon, ok := launch.base.pressure.addon.(*reviewedObserverPressureAddon)
	if !ok || addon == nil || addon.runtime == nil || addon.reviews == nil || addon.reviews.sources == nil || addon.reviews.sources.runtime != addon.runtime {
		return nil
	}
	frozen, _, err := bundle.reservations.preflightManifestByPolicy(input.manifest, bundle.digest, bundle.hosts, time.Now(), true)
	if err != nil || len(frozen) != 1 || !bundle.installed.matches(frozen) || frozen[0].host != report.Site.Host {
		return nil
	}
	opt := frozen[0].monitoring
	projection := addon.reviews.sources.reviews[frozen[0].host]
	if projection == nil || addon.reviews.refreshers[frozen[0].host] == nil {
		return nil
	}
	// Reread the exact signed role metadata, not an alternate caller roster.
	raw, err := readObserverPressureApprovedFile(bundle.files.reviewerMetadata, maxObserverPressureReviewerConfigBytes, bundle.fileApproval.reviewerMetadata)
	if err != nil {
		return nil
	}
	meta, err := parseObserverPressureReviewerConfig(raw, bundle.hosts, bundle.reservations.pins)
	if err != nil || meta == nil || len(meta.Hosts) != 1 || meta.Hosts[0].Host != report.Site.Host {
		return nil
	}
	if !observerTimestampWriterClientDistinct(writerClientSPKI, launch.tls) {
		return nil
	}
	// The supervisor can export the actual loaded writer client SPKI over
	// its sealed launch input. The independent writer server pin is a DER
	// certificate digest, not SPKI; it is not evidence about a key role.
	reserved := append([]string{writerClientSPKI}, launch.base.reservations.pins...)
	for pin := range addon.reviews.sources.reviewerReservedPins {
		reserved = append(reserved, pin)
	}
	m := meta.Hosts[0]
	reserved = append(reserved, m.Enrollment.ServerSPKI, m.Enrollment.ClientSPKI, m.Observer.ServerSPKI, m.Observer.ClientSPKI)
	roster, err := siteRosterDigest(report)
	if err != nil || bundle.installed.digest != roster || bundle.installed.epoch != trust.epoch || report.Site.Epoch != trust.epoch {
		return nil
	}
	server, err := loadObserverDashboardTLS(observerDashboardTLSSlot{role: observerTLSDashboard}, config.config.ServerTLS, launch.tls)
	if err != nil {
		return nil
	}
	return prepareObserverHeldTimestampRoute(ctx, source, server, &opt, projection, addon.runtime, reserved,
		enrolledmonitoring.Tier2CommissioningTrust{
			PressureEnvelopeSHA256: hex.EncodeToString(trust.envelopeSHA256[:]), RosterSHA256: roster,
			ObserverConfigSHA256: hex.EncodeToString(config.digest[:]), SiteEpoch: trust.epoch, Publisher: trust.publisher,
		}, launch.base.pressure.live, readInstalledObserverTimestampFile, time.Now)
}

func prepareObserverHeldTimestampRoute(owner context.Context, source string, server *tls.Config,
	opt *enrolledmonitoring.OptIn, projection enrolledmonitoring.Authority, runtime *observerPressureRuntime,
	reserved []string, trust enrolledmonitoring.Tier2CommissioningTrust, live func() bool,
	read func(string, int64) ([]byte, error), clock func() time.Time,
) *observerDashboardTimestampRoute {
	if owner == nil || source == "" || live == nil || read == nil || clock == nil || !observerlease.Live(owner) || !live() ||
		opt == nil || !opt.Enabled || projection == nil || runtime == nil {
		return nil
	}
	raw, err := read(source, 16<<10)
	var cfg installedObserverTimestampConfig
	if err != nil || json.Unmarshal(raw, &cfg) != nil || cfg.Version != 1 ||
		!observerDashboardTLSPeerPin(cfg.ReceiptSHA256) || cfg.ReceiptFile == "" || cfg.ClientCAFile == "" ||
		cfg.ReceiptFile == source || cfg.ClientCAFile == source || cfg.ClientCAFile == cfg.ReceiptFile {
		return nil
	}
	canon, err := json.Marshal(cfg)
	if err != nil || !bytes.Equal(raw, canon) {
		return nil
	}
	configurationHash := sha256.Sum256(raw)
	trust.ReceiptSHA256 = cfg.ReceiptSHA256
	receipt, err := read(cfg.ReceiptFile, 8192)
	if err != nil {
		return nil
	}
	evidence, err := enrolledmonitoring.VerifyTier2Commissioning(receipt, trust, clock())
	s := evidence.Scope
	serverPin, ok := observerDashboardTLSLocalPin(server)
	if err != nil || !ok || s.Enrollment != opt.Enrollment || s.Observer != opt.Observer ||
		s.TimestampServerSPKISHA256 != hex.EncodeToString(serverPin[:]) {
		return nil
	}
	for _, pin := range reserved {
		if pin == s.TimestampClientCASPKISHA256 {
			return nil
		}
	}
	ca, err := read(cfg.ClientCAFile, 16<<10)
	if err != nil {
		return nil
	}
	roots, ok := installedObserverTimestampCA(ca, s.TimestampClientCASPKISHA256, clock())
	if !ok {
		return nil
	}
	caHash := sha256.Sum256(ca)
	role, err := prepareObserverTimestampTLS(server, roots, s.TimestampClientSPKISHA256, reserved)
	if err != nil {
		return nil
	}
	current := func(ctx context.Context) bool {
		valid := func() bool { return observerlease.Live(ctx) && observerlease.Live(owner) && live() }
		if !valid() {
			return false
		}
		cfgNow, err := read(source, 16<<10)
		if err != nil || sha256.Sum256(cfgNow) != configurationHash || !valid() {
			return false
		}
		caNow, err := read(cfg.ClientCAFile, 16<<10)
		if err != nil || sha256.Sum256(caNow) != caHash || !valid() {
			return false
		}
		receiptNow, err := read(cfg.ReceiptFile, 8192)
		if err != nil || !valid() {
			return false
		}
		v, err := enrolledmonitoring.VerifyTier2Commissioning(receiptNow, trust, clock())
		return err == nil && v == evidence && valid()
	}
	if !current(owner) {
		return nil
	}
	handler, err := runtime.tier2HeldTimestampHandler(observerTier2TimestampGrant{owner: owner, clientSPKI: s.TimestampClientSPKISHA256, opt: *opt,
		review: installedObserverTimestampReview{current: current, projection: projection}}, observerTimestampTLSIdentity)
	if err != nil {
		return nil
	}
	return &observerDashboardTimestampRoute{role: role, handler: handler}
}
