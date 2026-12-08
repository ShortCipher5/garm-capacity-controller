package onboarding

import (
	"context"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/incusapi"
)

// EnrollReviewedHost follows only an approved deployment-owned connector
// factory and never contacts a destination, role or pool provided by the
// operator's request. The ledger repeats the approval and exact review join
// after these reads, so a concurrent edit/revocation cannot leave an enrollment.
func (s *ConnectionService) EnrollReviewedHost(ctx context.Context, review admission.DiscoveryReview, hostID string, budget admission.Resources, mode string) (admission.ConnectedHostEnrollment, error) {
	empty := admission.ConnectedHostEnrollment{}
	if s == nil || ctx == nil || mode != "disabled" || !admission.ValidOnboardingRequestID(review.ID) || !admission.ValidOnboardingProfileID(review.Profile) {
		return empty, ErrDenied
	}
	connection, err := s.store.Connection(ctx, review.Profile)
	if err != nil || connection.State != "approved" || !s.allowed(connection) || s.targets[connection.CredentialRef].StoragePool == "" {
		return empty, ErrDenied
	}
	read, observer, rev, close, err := s.Resolve(ctx, review.Profile)
	if err != nil {
		return empty, err
	}
	defer close()
	if rev != connection.Revision {
		return empty, ErrDenied
	}
	client, ok := observer.(*incusapi.Client)
	if !ok {
		return empty, ErrUnavailable
	}
	proof, err := client.ObserveConnectedEnrollment(read, review.ID, review.Revision, review.Profile, rev)
	if err != nil {
		return empty, ErrUnavailable
	}
	f, ok := proof.Facts(review.ID, review.Revision, review.Profile, rev)
	if !ok || f.StoragePool != s.targets[connection.CredentialRef].StoragePool {
		return empty, ErrUnavailable
	}
	return s.store.EnrollConnectedHostFromReview(read, hostID, budget, mode, review, proof)
}
