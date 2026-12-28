package managedwriter

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"net"
	"net/http"
	"sync"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/garmmanagement"
	"github.com/ShortCipher5/garm-capacity-controller/internal/managedgarm"
	"github.com/ShortCipher5/garm-capacity-controller/internal/writeranchor"
)

// Service owns the actual root writer listener/session lifetime while preserving
// the same durable settings journal across a controlled namespace transition.
// Lifecycle methods perform actions, not grant authority; a restart coordinator
// must independently reobserve the resulting source descriptor and topology.
type Service struct {
	options                        Options
	mu                             sync.Mutex
	boundary                       managedgarm.Specification
	journal                        *garmmanagement.Journal
	custody                        *garmmanagement.WriterCustody
	anchor                         *writeranchor.Client
	trust                          *tls.Config
	clientLeaf, inspectorLeaf      string
	providers, pools, repositories []string
	session                        *managedgarm.Session
	server                         *http.Server
	done                           chan error
	stopped                        bool
	closed                         bool
	terminal                       chan error
}

func NewService(ctx context.Context, boundary managedgarm.Specification, journal *garmmanagement.Journal, trust *tls.Config, clientLeaf, inspectorLeaf string, providers, pools, repositories []string) (*Service, error) {
	return NewServiceWithOptions(ctx, boundary, journal, trust, clientLeaf, inspectorLeaf, providers, pools, repositories, Options{})
}

func NewServiceWithOptions(ctx context.Context, boundary managedgarm.Specification, journal *garmmanagement.Journal, trust *tls.Config, clientLeaf, inspectorLeaf string, providers, pools, repositories []string, options Options) (*Service, error) {
	return newService(ctx, boundary, journal, trust, clientLeaf, inspectorLeaf, providers, pools, repositories, options, nil, nil)
}

// NewReadOnlyServiceWithCustody holds the caller-owned local custody for
// startup and every protected Resume. It cannot install a mutation route.
// The caller must keep ownership until after the service is stopped/closed.
func NewReadOnlyServiceWithCustody(ctx context.Context, boundary managedgarm.Specification, custody *garmmanagement.WriterCustody, trust *tls.Config, clientLeaf, inspectorLeaf string, providers, pools, repositories []string, additionalScopesFile string) (*Service, error) {
	journal := custody.Journal()
	if journal == nil {
		return nil, garmmanagement.ErrWriterCustodyUnavailable
	}
	return newService(ctx, boundary, journal, trust, clientLeaf, inspectorLeaf, providers, pools, repositories, Options{ReadOnly: true, AdditionalScopesFile: additionalScopesFile}, custody, nil)
}

// NewReadOnlyServiceWithAnchor adds an external, independently pinned
// high-water observation to local custody. The installation's roles and
// restore domains must be reviewed separately. It installs no writable route.
func NewReadOnlyServiceWithAnchor(ctx context.Context, boundary managedgarm.Specification, custody *garmmanagement.WriterCustody, anchor *writeranchor.Client, trust *tls.Config, clientLeaf, inspectorLeaf string, providers, pools, repositories []string, additionalScopesFile string) (*Service, error) {
	journal := custody.Journal()
	if journal == nil || anchor == nil {
		return nil, writeranchor.ErrUnavailable
	}
	return newService(ctx, boundary, journal, trust, clientLeaf, inspectorLeaf, providers, pools, repositories, Options{ReadOnly: true, AdditionalScopesFile: additionalScopesFile}, custody, anchor)
}

func newService(ctx context.Context, boundary managedgarm.Specification, journal *garmmanagement.Journal, trust *tls.Config, clientLeaf, inspectorLeaf string, providers, pools, repositories []string, options Options, custody *garmmanagement.WriterCustody, anchor *writeranchor.Client) (*Service, error) {
	if ctx == nil || ctx.Err() != nil || journal == nil || trust == nil || trust.ClientAuth != tls.RequireAndVerifyClientCert || trust.ClientCAs == nil || len(trust.Certificates) != 1 || trust.InsecureSkipVerify || trust.VerifyConnection != nil || trust.VerifyPeerCertificate != nil || trust.GetCertificate != nil || trust.GetConfigForClient != nil || trust.KeyLogWriter != nil {
		return nil, managedgarm.ErrBoundary
	}
	if len(trust.Certificates[0].Certificate) == 0 || (trust.MaxVersion != 0 && trust.MaxVersion < tls.VersionTLS13) {
		return nil, managedgarm.ErrBoundary
	}
	serverHash := sha256.Sum256(trust.Certificates[0].Certificate[0])
	serverPin := hex.EncodeToString(serverHash[:])
	if clientLeaf == serverPin || clientLeaf == boundary.GarmServerFingerprint || (inspectorLeaf != "" && (inspectorLeaf == clientLeaf || inspectorLeaf == serverPin || inspectorLeaf == boundary.GarmServerFingerprint)) {
		return nil, managedgarm.ErrBoundary
	}
	if leaf := options.SiteCollectorLeaf; leaf != "" && (leaf == inspectorLeaf || leaf == serverPin || leaf == boundary.GarmServerFingerprint) {
		return nil, managedgarm.ErrBoundary
	}
	if leaf := options.GatewayAllocatorLeaf; leaf != "" {
		cert, e := x509.ParseCertificate(trust.Certificates[0].Certificate[0])
		if e != nil {
			return nil, managedgarm.ErrBoundary
		}
		serverSPKI := sha256.Sum256(cert.RawSubjectPublicKeyInfo)
		if e != nil || leaf == clientLeaf || leaf == inspectorLeaf || leaf == serverPin || leaf == boundary.GarmServerFingerprint || options.GatewayAllocatorSPKI == hex.EncodeToString(serverSPKI[:]) || custody != nil || anchor != nil {
			return nil, managedgarm.ErrBoundary
		}
	}
	options.PlannerLeaves = append([]string(nil), options.PlannerLeaves...)
	for _, leaf := range options.PlannerLeaves {
		if leaf == serverPin || leaf == boundary.GarmServerFingerprint || leaf == inspectorLeaf {
			return nil, managedgarm.ErrBoundary
		}
	}
	for _, pin := range options.GuardianStockReaders {
		if pin.Leaf == serverPin || pin.Leaf == boundary.GarmServerFingerprint || pin.Leaf == inspectorLeaf {
			return nil, managedgarm.ErrBoundary
		}
	}
	options.GuardianStockReaders = append([]GuardianStockReader(nil), options.GuardianStockReaders...)
	trust = trust.Clone()
	if trust.MinVersion < tls.VersionTLS13 {
		trust.MinVersion = tls.VersionTLS13
	}
	s := &Service{options: options, boundary: boundary, journal: journal, custody: custody, anchor: anchor, trust: trust.Clone(), clientLeaf: clientLeaf, inspectorLeaf: inspectorLeaf, providers: append([]string(nil), providers...), pools: append([]string(nil), pools...), repositories: append([]string(nil), repositories...), stopped: true, terminal: make(chan error, 1)}
	if err := s.Resume(ctx); err != nil {
		return nil, err
	}
	return s, nil
}
func (s *Service) Resume(ctx context.Context) error {
	if s == nil || ctx == nil || ctx.Err() != nil {
		return managedgarm.ErrBoundary
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.closed || !s.stopped || s.server != nil || s.session != nil {
		return managedgarm.ErrBoundary
	}
	if err := s.checkStartupCustody(ctx); err != nil {
		return err
	}
	session, err := openWriterSession(ctx, s.boundary)
	if err != nil {
		return err
	}
	valid := false
	defer func() {
		if !valid {
			session.Close()
		}
	}()
	handler, err := newHandler(ctx, session, s.journal, s.custody, s.clientLeaf, s.providers, s.pools, s.repositories, s.options)
	if err != nil {
		return err
	}
	if s.inspectorLeaf != "" {
		if err := handler.SetSourceInspector(s.inspectorLeaf); err != nil {
			return err
		}
	}
	if err := s.checkStartupCustody(ctx); err != nil {
		return err
	}
	listener, err := session.Listen(ctx)
	if err != nil {
		return err
	}
	if err := s.checkStartupCustody(ctx); err != nil {
		_ = listener.Close()
		return err
	}
	s.serve(listener, session, handler)
	valid = true
	return nil
}

// Check both sides of the network read so a local replacement during that
// read cannot make protected startup eligible. This is a bracket, not a lease.
func (s *Service) checkStartupCustody(ctx context.Context) error {
	if s.custody == nil {
		if s.anchor != nil {
			return writeranchor.ErrUnavailable
		}
		return nil
	}
	if !s.options.ReadOnly {
		return garmmanagement.ErrWriterCustodyUnavailable
	}
	if s.anchor == nil {
		return s.custody.Check(ctx, s.journal)
	}
	cp, err := s.custody.CheckedCheckpoint(ctx, s.journal)
	if err != nil {
		return err
	}
	if err := s.anchor.Verify(ctx, s.journal.Lineage(), cp.CheckpointSHA256); err != nil {
		return err
	}
	return s.custody.Check(ctx, s.journal)
}

// serve publishes the listener and starts serving after Resume authenticates
// the session. The caller holds mu until the new service is fully installed.
func (s *Service) serve(listener net.Listener, session *managedgarm.Session, handler *Handler) {
	server := &http.Server{Handler: handler, ReadHeaderTimeout: 5 * time.Second, ReadTimeout: 15 * time.Second, WriteTimeout: 30 * time.Second, IdleTimeout: 15 * time.Second, MaxHeaderBytes: 16384}
	done := make(chan error, 1)
	s.session = session
	s.server = server
	s.done = done
	s.stopped = false
	go func() {
		err := server.Serve(tls.NewListener(listener, s.trust))
		listener.Close()
		done <- err
		close(done)
		if err != http.ErrServerClosed {
			select {
			case s.terminal <- err:
			default:
			}
		}
	}()
}
func (s *Service) Suspend(ctx context.Context) error {
	if s == nil || ctx == nil {
		return managedgarm.ErrBoundary
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.stopped || s.server == nil || s.session == nil {
		return managedgarm.ErrBoundary
	}
	bounded, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	// Shutdown closes the listener first and waits for actual in-flight handlers.
	// On timeout we refuse the container restart rather than assume writes ended.
	if err := s.server.Shutdown(bounded); err != nil {
		return managedgarm.ErrBoundary
	}
	select {
	case <-s.done:
	case <-bounded.Done():
		return managedgarm.ErrBoundary
	}
	s.session.Close()
	s.server = nil
	s.session = nil
	s.stopped = true
	return nil
}
func (s *Service) Close() {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.server != nil {
		s.server.Close()
	}
	if s.session != nil {
		s.session.Close()
	}
	s.server = nil
	s.session = nil
	s.stopped = true
	s.closed = true
	select {
	case s.terminal <- nil:
	default:
	}
}
func (s *Service) Wait(ctx context.Context) error {
	if s == nil || ctx == nil {
		return managedgarm.ErrBoundary
	}
	s.mu.Lock()
	terminal := s.terminal
	s.mu.Unlock()
	if terminal == nil {
		return managedgarm.ErrBoundary
	}
	select {
	case <-ctx.Done():
		s.Close()
		return ctx.Err()
	case err := <-terminal:
		return err
	}
}

func openWriterSession(ctx context.Context, boundary managedgarm.Specification) (*managedgarm.Session, error) {
	bounded, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	for {
		session, err := managedgarm.OpenSession(bounded, boundary)
		if err == nil {
			return session, nil
		}
		timer := time.NewTimer(250 * time.Millisecond)
		select {
		case <-bounded.Done():
			timer.Stop()
			return nil, managedgarm.ErrBoundary
		case <-timer.C:
		}
	}
}
