//go:build linux

package managedgarm

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
)

// Stock v0.2.2 seeds "github.com", not the forge type "github", as
// the default endpoint name. This fresh disposable pilot is restricted
// to the public GitHub service on that exact native endpoint.
const credentialStockEndpointName = "github.com"
const credentialStockEndpointListPath = "/api/v1/github/endpoints"

// Diagnostic labels are fixed locally and never include an operator value,
// remote response, URL, credential, or underlying transport error.
type credentialEndpointDiagnostic string

func (d credentialEndpointDiagnostic) Error() string {
	return "credential-enrollment phase=endpoint-preflight predicate=" + string(d)
}
func (d credentialEndpointDiagnostic) Unwrap() error { return ErrBoundary }

// CredentialEnrollmentDiagnostic returns only a fixed, sanitized predicate.
func CredentialEnrollmentDiagnostic(err error) string {
	var d credentialEndpointDiagnostic
	if errors.As(err, &d) {
		return d.Error()
	}
	return ""
}

type credentialEndpointIdentity struct {
	Name         string `json:"name"`
	EndpointType string `json:"endpoint_type"`
	BaseURL      string `json:"base_url"`
	APIBaseURL   string `json:"api_base_url"`
}

func credentialEndpointReadback(raw []byte, p RepositoryEnrollment) (credentialEndpointIdentity, bool) {
	var endpoint credentialEndpointIdentity
	// Preserve the existing exact field and URL checks, including rejection
	// of duplicate or case-alias keys, before decoding the typed identity.
	if !enrollmentEndpoint(raw, p) || json.Unmarshal(raw, &endpoint) != nil {
		return credentialEndpointIdentity{}, false
	}
	return endpoint, true
}

// verifyCredentialEndpoint observes both authenticated native collection and
// exact-name readbacks inside the existing pinned namespace session. The fresh
// pilot should have only stock's seeded default endpoint. A missing, extra,
// renamed, ambiguous, malformed or wrong-origin endpoint is a read-only hold,
// never an invitation to discover another credential target or write an
// endpoint. The plan name is not interpolated into a request path.
func verifyCredentialEndpoint(ctx context.Context, p RepositoryEnrollment, x enrollmentExchange) error {
	if p.ForgeEndpoint != credentialStockEndpointName {
		return credentialEndpointDiagnostic("plan-name")
	}
	raw, err := x(ctx, http.MethodGet, credentialStockEndpointListPath, nil, true)
	if err != nil {
		return credentialEndpointDiagnostic("list-unavailable")
	}
	rows, err := enrollmentArray(raw)
	if err != nil || len(rows) != 1 {
		return credentialEndpointDiagnostic("list-cardinality")
	}
	listed, ok := credentialEndpointReadback(rows[0], p)
	if !ok {
		return credentialEndpointDiagnostic("list-identity")
	}
	raw, err = x(ctx, http.MethodGet, credentialStockEndpointListPath+"/"+credentialStockEndpointName, nil, false)
	if err != nil {
		return credentialEndpointDiagnostic("detail-unavailable")
	}
	detail, ok := credentialEndpointReadback(raw, p)
	if !ok {
		return credentialEndpointDiagnostic("detail-identity")
	}
	if detail != listed {
		return credentialEndpointDiagnostic("readback-drift")
	}
	return nil
}
