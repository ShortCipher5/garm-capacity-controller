//go:build linux

package dirinventory

import (
	"context"
	"crypto/sha256"
	"fmt"
	"net"
	"net/url"
	"strings"
)

// EmptyObservation can only be minted by the pinned independent inventory
// client after a complete successful challenge-bound empty observation. It
// retains the authenticated reader's configured transport identity; it is
// not a ledger enrollment and cannot open readiness or authorize mutation.
type EmptyObservation struct {
	result                                           Observation
	endpoint, serverSPKI, readerLeaf, evidenceSHA256 string
}

func (o EmptyObservation) ReaderLeaf() string     { return o.readerLeaf }
func (o EmptyObservation) EvidenceSHA256() string { return o.evidenceSHA256 }

func (c *Client) ObserveEmpty(ctx context.Context) (EmptyObservation, error) {
	return c.observeEmpty(ctx, "")
}

// ObserveEmptyRecovery is reserved for an authenticated exact-plan
// continuation. It never changes the original client configuration digest.
func (c *Client) ObserveEmptyRecovery(ctx context.Context, roster string) (EmptyObservation, error) {
	if !digest(roster) {
		return EmptyObservation{}, ErrIncomplete
	}
	return c.observeEmpty(ctx, roster)
}

func (c *Client) observeEmpty(ctx context.Context, roster string) (EmptyObservation, error) {
	o, raw, err := c.inventoryEvidence(ctx, roster)
	if err != nil || !o.Complete() || len(o.Generations) != 0 || !canonicalEmptyOrigin(c.cfg.Endpoint) {
		return EmptyObservation{}, ErrIncomplete
	}
	trust := c.transport.TLSClientConfig
	if trust == nil || trust.GetClientCertificate != nil || len(trust.Certificates) != 1 || len(trust.Certificates[0].Certificate) == 0 {
		return EmptyObservation{}, ErrIncomplete
	}
	leaf := sha256.Sum256(trust.Certificates[0].Certificate[0])
	return EmptyObservation{o, c.cfg.Endpoint, c.cfg.ServerSPKI, fmt.Sprintf("%x", leaf), fmt.Sprintf("%x", sha256.Sum256(raw))}, nil
}

// BoundTo requires the exact separately reviewed private recipe values.
func (o EmptyObservation) BoundTo(endpoint, spki string) (Observation, bool) {
	if !canonicalEmptyOrigin(endpoint) || o.endpoint != endpoint || !digest(spki) || o.serverSPKI != spki ||
		!o.result.Complete() || len(o.result.Generations) != 0 || o.result.ObservedAt.IsZero() {
		return Observation{}, false
	}
	return o.result, true
}

// Empty commissioning evidence uses one unambiguous HTTPS authority spelling.
// Other inventory callers keep their existing transport configuration rules.
func canonicalEmptyOrigin(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || strings.Contains(u.Hostname(), "%") {
		return false
	}
	host := strings.ToLower(u.Hostname())
	if ip := net.ParseIP(host); ip != nil {
		host = ip.String()
	}
	if port := u.Port(); port != "" {
		host = net.JoinHostPort(host, port)
	} else if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	return raw == "https://"+host
}
