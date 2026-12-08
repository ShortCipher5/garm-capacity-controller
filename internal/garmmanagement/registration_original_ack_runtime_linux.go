package garmmanagement

import (
	"bytes"
	"context"
	"encoding/json"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/demandobserver"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
)

// OriginalRegistrationRecovery has no upstream write method. It fixes the
// journal operation and source locator at initialization; its caller must
// separately authenticate an operator before recording a local confirmation.
type OriginalRegistrationRecovery struct {
	manager           *Manager
	client            *garmapi.ManagementClient
	github            *demandobserver.RepositoryIdentityReader
	requestID, garmID string
}

func ValidOriginalRegistrationRecoveryScope(requestID, garmID string) bool {
	return originUUID(requestID) && originUUID(garmID) && requestID != garmID
}

func NewOriginalRegistrationRecovery(m *Manager, requestID, garmID string, github *demandobserver.RepositoryIdentityReader) (*OriginalRegistrationRecovery, error) {
	if m == nil || m.journal == nil || !ValidOriginalRegistrationRecoveryScope(requestID, garmID) || !github.MatchesGARMRepositoryLocator(garmID) {
		return nil, errRegistrationOriginUnavailable
	}
	stock, ok := m.remote.(*garmapi.ManagementClient)
	if !ok || !stock.PermitsStockRegistrationReadback(garmID) {
		return nil, errRegistrationOriginUnavailable
	}
	return &OriginalRegistrationRecovery{manager: m, client: stock, github: github, requestID: requestID, garmID: garmID}, nil
}

func (r *OriginalRegistrationRecovery) RequestID() string { return r.requestID }

// AvailableFor enables only a UI offer. The mutation path independently
// validates the exact complete original record, ACK, scope and current sources.
func (r *OriginalRegistrationRecovery) AvailableFor(i Intent, latestOverview string) bool {
	return r != nil && i.Kind == "repository" && i.RequestID == r.requestID &&
		(i.State == "pending" || i.State == "unknown") && latestOverview == registrationOriginNeedsProof
}

// Confirm expects the fixed request selected by startup configuration; its
// argument is an equality precondition from the operator's review, never a
// selector. The only effect is the local confirmation after exact readback.
func (r *OriginalRegistrationRecovery) Confirm(ctx context.Context, reviewedRequestID string) error {
	if r == nil || ctx == nil || ctx.Err() != nil || reviewedRequestID != r.requestID {
		return ErrBlocked
	}
	ctx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	m := r.manager
	db, err := m.journal.openOverviewRead()
	if err != nil {
		return ErrBlocked
	}
	defer db.Close()
	var desired []byte
	err = db.QueryRowContext(ctx, `SELECT CASE WHEN length(desired_json)<=4096 THEN desired_json END
 FROM intents WHERE request_id=? AND kind='repository' AND role='management' AND target=request_id
 AND state IN ('pending','unknown','confirmed')`, r.requestID).Scan(&desired)
	var p registrationOriginIntent
	if err != nil || json.Unmarshal(desired, &p) != nil || p.Protocol != registrationOriginProtocol ||
		!p.Scope.valid() || p.Scope.key() != r.requestID || !bytes.Equal(encoded(p), desired) ||
		p.Scope.GitHubHost != "github.com" || !m.journal.overviewReadPathMatches() {
		return ErrBlocked
	}
	a := stockOriginalRegistrationReadback{r.client, r.garmID, p.Scope}
	_, err = m.recoverAcknowledgedRepositoryRegistration(ctx, p.Scope, r.github, a, r.garmID)
	return err
}

type stockOriginalRegistrationReadback struct {
	client *garmapi.ManagementClient
	garmID string
	scope  registrationOriginScope
}

func (a stockOriginalRegistrationReadback) qualifiedScope() (registrationOriginScope, bool) {
	return a.scope, a.client.PermitsStockRegistrationReadback(a.garmID) &&
		a.scope.Management == a.client.ManagementIdentity() && a.scope.GitHubHost == "github.com"
}

func (a stockOriginalRegistrationReadback) readExact(context.Context, string) (registrationOriginRow, error) {
	// Production must use the guarded reader; no unguarded fallback.
	return registrationOriginRow{}, errRegistrationOriginUnavailable
}

func (a stockOriginalRegistrationReadback) readExactBeforeSource(ctx context.Context, id string, guard func() bool) (registrationOriginRow, error) {
	s := a.scope
	if id != a.garmID || !a.client.PermitsStockRegistrationReadback(id) {
		return registrationOriginRow{}, ErrBlocked
	}
	want := garmapi.StockRegistrationReadbackScope{RepositoryID: id, ControllerID: s.Controller, Owner: s.Owner, Name: s.Name,
		ForgeEndpoint: s.ForgeEndpoint, CredentialName: s.CredentialName, CredentialID: s.CredentialID}
	if err := a.client.VerifyStockRegistrationReadback(ctx, want, guard); err != nil {
		return registrationOriginRow{}, err
	}
	// The concrete transport independently matched every field against its
	// authenticated response; no requested value alone is affirmative proof.
	return registrationOriginRow{UUID: id, Controller: s.Controller, Owner: s.Owner, Name: s.Name, ForgeEndpoint: s.ForgeEndpoint,
		CredentialName: s.CredentialName, CredentialID: s.CredentialID}, nil
}
