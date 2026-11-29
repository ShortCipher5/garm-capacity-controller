package main

import (
	"context"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"github.com/ShortCipher5/garm-capacity-controller/internal/diskallocation"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
	"net/http"
)

type diskObserverEnrollment struct {
	Host        string `json:"host"`
	Reservation string `json:"reservation"`
}
type diskProofSource interface {
	ObserveDiskAllocation(context.Context, string, string) (diskallocation.Receipt, error)
}

// Existing private mTLS listener only. One dedicated leaf maps to exactly
// one host+reservation. No request body, selectors or ambient provider role.
func withDiskObservers(c configuration, next http.Handler, s diskProofSource, cert tls.Certificate) (http.Handler, error) {
	if len(c.DiskAllocationObservers) == 0 {
		return next, nil
	}
	if s == nil || next == nil || validateDiskObservers(c, cert) != nil {
		return nil, gatewayrpc.ErrConfiguration
	}
	roles := make(map[string]diskObserverEnrollment, len(c.DiskAllocationObservers))
	for fp, a := range c.DiskAllocationObservers {
		roles[fp] = a
	}
	slots := make(chan struct{}, 4)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var role diskObserverEnrollment
		var known bool
		if r.TLS != nil && len(r.TLS.VerifiedChains) > 0 && len(r.TLS.PeerCertificates) > 0 {
			sum := sha256.Sum256(r.TLS.PeerCertificates[0].Raw)
			role, known = roles[hex.EncodeToString(sum[:])]
		}
		if r.URL.Path != diskallocation.Path && !known {
			next.ServeHTTP(w, r)
			return
		}
		w.Header().Set("Cache-Control", "no-store")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		if !known || r.URL.RequestURI() != diskallocation.Path || r.Method != "GET" || r.ContentLength != 0 || len(r.TransferEncoding) != 0 {
			w.WriteHeader(http.StatusForbidden)
			return
		}
		nonce := r.Header.Values("X-Disk-Proof-Nonce")
		if len(nonce) != 1 || !diskallocation.Hash(nonce[0]) {
			w.WriteHeader(http.StatusBadRequest)
			return
		}
		select {
		case slots <- struct{}{}:
			defer func() { <-slots }()
		default:
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		p, err := s.ObserveDiskAllocation(r.Context(), role.Host, role.Reservation)
		if err != nil || p.Host != role.Host || p.Reservation != role.Reservation {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.Header().Set("X-Disk-Proof-Nonce", nonce[0])
		_ = json.NewEncoder(w).Encode(p)
	}), nil
}

func validateDiskObservers(c configuration, cert tls.Certificate) error {
	if len(c.DiskAllocationObservers) == 0 {
		return nil
	}
	if len(c.DiskAllocationObservers) > 128 || len(cert.Certificate) == 0 || len(c.PreparationPools) == 0 {
		return gatewayrpc.ErrConfiguration
	}
	forbidden := map[string]bool{c.ProviderInspectionFingerprint: true}
	srv := sha256.Sum256(cert.Certificate[0])
	forbidden[hex.EncodeToString(srv[:])] = true
	for _, roles := range [][]string{c.ProviderFingerprints, c.SourceFingerprints} {
		for _, fp := range roles {
			forbidden[fp] = true
		}
	}
	for _, scope := range c.StockProviderScopes {
		forbidden[scope.ClientFingerprint] = true
	}
	for fp, a := range c.DiskAllocationObservers {
		_, host := c.Hosts[a.Host]
		if !diskallocation.Hash(fp) || forbidden[fp] || !host || !diskallocation.Hash(a.Reservation) {
			return gatewayrpc.ErrConfiguration
		}
	}
	return nil
}
