package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"math"
	"net"
	"os"

	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealth"
	"github.com/ShortCipher5/garm-capacity-controller/internal/cihealthsource"
)

// This review is supplied in the existing private operator configuration,
// not inferred from the current contents of a writable directory.
type ciHealthHistoryConfiguration struct {
	Directory      string                 `json:"directory"`
	Device         uint64                 `json:"directory_device"`
	Inode          uint64                 `json:"directory_inode"`
	SnapshotSHA256 string                 `json:"snapshot_sha256"`
	SourceID       string                 `json:"source_id"`
	Workflows      []ciHealthHistoryScope `json:"workflows"`
}

type ciHealthHistoryScope struct {
	RepositoryID int64  `json:"repository_id"`
	WorkflowID   int64  `json:"workflow_id"`
	Revision     *int64 `json:"start_revision"`
	Checkpoint   *int64 `json:"start_checkpoint"`
}

// ciHealthUsageProviderScopeConfiguration pins one separately reviewed managed
// GARM pool/repository scope for installed provider-custody job usage
// collection. Never inferred from ambient GARM listings or EnableCIHealthUsage.
type ciHealthUsageProviderScopeConfiguration struct {
	SourceIdentity       string `json:"source_identity"`
	RepositoryID         string `json:"repository_id"`
	PoolID               string `json:"pool_id"`
	ProviderName         string `json:"provider_name"`
	OwnershipFingerprint string `json:"ownership_fingerprint"`
}

// The usage sidecar reopens only an independently reviewed snapshot in its
// own directory. It has no initialization path and never shares the timing
// directory: both owners hold an exclusive directory lock for their own slot.
type ciHealthUsageConfiguration struct {
	Directory      string                                    `json:"directory"`
	Device         uint64                                    `json:"directory_device"`
	Inode          uint64                                    `json:"directory_inode"`
	ProviderScopes []ciHealthUsageProviderScopeConfiguration `json:"provider_scopes,omitempty"`
}

func (c ciHealthUsageConfiguration) directoryReview() cihealth.HistoryDirectoryReview {
	return cihealth.HistoryDirectoryReview{Directory: c.Directory, Device: c.Device, Inode: c.Inode}
}

func validateCIHealthUsageConfiguration(c configuration) error {
	if c.CIHealth == nil || (c.CIHealth.Usage == nil && !c.EnableCIHealthUsage && !c.EnableInstalledProviderJobUsage) {
		return nil
	}
	usage, history := c.CIHealth.Usage, c.CIHealth.History
	if usage == nil || !c.EnableCIHealthUsage || !c.EnableCIHealthHistory || history == nil ||
		!usage.directoryReview().Valid() || usage.Device == history.Device && usage.Inode == history.Inode {
		return errCIHealthConfiguration
	}
	if !c.EnableInstalledProviderJobUsage {
		if len(usage.ProviderScopes) > 0 {
			return errCIHealthConfiguration
		}
		return nil
	}
	return validateInstalledProviderJobUsageConfiguration(c)
}

func validateInstalledProviderJobUsageConfiguration(c configuration) error {
	if !c.EnableInstalledProviderJobUsage || !c.EnableCIHealth || !c.EnableCIHealthHistory || !c.EnableCIHealthUsage ||
		!c.EnableJobObserver || c.CIHealth == nil || c.CIHealth.Usage == nil || c.JobObserver == nil ||
		len(c.JobObserver.ExactRepositoryIDs) == 0 || len(c.JobObserver.Owners) == 0 ||
		c.Controller == "" || !c.Garm.ManagedProxy || c.Garm.TokenFile != "" ||
		c.Garm.Endpoint == "" || c.Garm.ProxyServerKeyPin == "" || len(c.Garm.Providers) == 0 {
		return errCIHealthConfiguration
	}
	for _, owner := range c.JobObserver.Owners {
		if _, ok := ciHistoryDigest(owner.ExpectedOwnerEpoch); !ok {
			return errCIHealthConfiguration
		}
		if _, ok := ciHistoryDigest(owner.ExpectedOwnerScope); !ok {
			return errCIHealthConfiguration
		}
	}
	scopes := c.CIHealth.Usage.ProviderScopes
	if len(scopes) == 0 || len(scopes) > 64 {
		return errCIHealthConfiguration
	}
	allowedProviders := make(map[string]bool, len(c.Garm.Providers))
	for _, p := range c.Garm.Providers {
		if p != "" {
			allowedProviders[p] = true
		}
	}
	ciRepoIDs := make(map[string]int64, len(c.CIHealth.Repositories))
	for _, r := range c.CIHealth.Repositories {
		ciRepoIDs[r.GarmID] = r.GitHubID
	}
	seen := make(map[[2]string]bool, len(scopes))
	for _, s := range scopes {
		if _, ok := ciHistoryDigest(s.SourceIdentity); !ok {
			return errCIHealthConfiguration
		}
		if _, ok := ciHistoryDigest(s.OwnershipFingerprint); !ok {
			return errCIHealthConfiguration
		}
		if s.RepositoryID == "" || s.PoolID == "" || s.ProviderName == "" || !allowedProviders[s.ProviderName] {
			return errCIHealthConfiguration
		}
		ghID, inCI := ciRepoIDs[s.RepositoryID]
		obsGHID, inObs := c.JobObserver.ExactRepositoryIDs[s.RepositoryID]
		if !inCI || !inObs || ghID <= 0 || obsGHID != ghID {
			return errCIHealthConfiguration
		}
		key := [2]string{s.RepositoryID, s.PoolID}
		if seen[key] {
			return errCIHealthConfiguration
		}
		seen[key] = true
	}
	return nil
}

func ciHistoryDigest(value string) ([sha256.Size]byte, bool) {
	var digest [sha256.Size]byte
	if len(value) != hex.EncodedLen(len(digest)) {
		return digest, false
	}
	n, err := hex.Decode(digest[:], []byte(value))
	return digest, err == nil && n == len(digest) && digest != ([sha256.Size]byte{}) && hex.EncodeToString(digest[:]) == value
}

func validateCIHealthHistoryConfiguration(c configuration, repos map[int64]bool) error {
	history := c.CIHealth.History
	if history == nil && !c.EnableCIHealthHistory {
		return nil
	}
	if history == nil || !c.EnableCIHealthHistory || len(history.Workflows) == 0 || len(history.Workflows) > 64 {
		return errCIHealthConfiguration
	}
	if host, _, err := net.SplitHostPort(c.Admin.Listen); err != nil || !net.ParseIP(host).IsLoopback() {
		return errCIHealthConfiguration
	}
	if !history.directoryReview().Valid() {
		return errCIHealthConfiguration
	}
	if _, ok := ciHistoryDigest(history.SnapshotSHA256); !ok {
		return errCIHealthConfiguration
	}
	if _, ok := ciHistoryDigest(history.SourceID); !ok {
		return errCIHealthConfiguration
	}
	seen := make(map[[2]int64]bool, len(history.Workflows))
	for _, w := range history.Workflows {
		key := [2]int64{w.RepositoryID, w.WorkflowID}
		if !repos[w.RepositoryID] || w.WorkflowID <= 0 || seen[key] || w.Revision == nil || w.Checkpoint == nil ||
			*w.Revision < 0 || *w.Revision == math.MaxInt64 || *w.Checkpoint < 0 || (*w.Revision == 0 && *w.Checkpoint != 0) {
			return errCIHealthConfiguration
		}
		seen[key] = true
	}
	return nil
}

func (c ciHealthHistoryConfiguration) directoryReview() cihealth.HistoryDirectoryReview {
	return cihealth.HistoryDirectoryReview{Directory: c.Directory, Device: c.Device, Inode: c.Inode}
}

func openCIHistoryRoot(ctx context.Context, review cihealth.HistoryDirectoryReview) (*os.Root, error) {
	root, err := cihealth.OpenReviewedHistoryDirectory(ctx, review)
	if err != nil {
		return nil, errCIHealthConfiguration
	}
	return root, nil
}

// Only the real startup path calls this helper. It neither reads credentials
// nor starts a collector, and hands off ownership only after exact review.
func attachConfiguredCIHistory(ctx context.Context, c configuration, runtime *ciHealthRuntime) error {
	return attachConfiguredCIHistoryWithQualifiedUsage(ctx, c, runtime, nil)
}

// attachConfiguredCIUsage is the same construction-time injection as the
// history review it extends: the sidecar reopens only an independently
// reviewed snapshot in its own directory, against the exact owner history,
// before the background transfer. The public opener fails closed until a
// separately qualified source exists; this never initializes, collects,
// repairs or registers a producer.
func attachConfiguredCIUsage(ctx context.Context, c configuration, owned *cihealthsource.OwnedCycleHistory, runtime *ciHealthRuntime) error {
	return attachConfiguredCIUsageWithInstall(ctx, c, owned, runtime, nil)
}

// These fixed failure kinds are the only ones exposed from the serve path.
// They carry no raw cause, private path, identity, or reviewed value.
type historyStartupRefusalKind uint8

const (
	historySourceUnavailable historyStartupRefusalKind = iota + 1
	historySourceReviewMismatch
	historyCustodyUnverified
	historyPublicationUnverified
	historySnapshotReviewMismatch
	historyScopeReviewMismatch
	historyCursorReviewMismatch
	historyReopenUnsafe
	historyUsageUnavailable
)

func (k historyStartupRefusalKind) message() string {
	switch k {
	case historySourceUnavailable:
		return "configured history source is unavailable"
	case historySourceReviewMismatch:
		return "configured history source does not match the review"
	case historyCustodyUnverified:
		return "reviewed history directory custody could not be verified"
	case historyPublicationUnverified:
		return "history publication could not be verified; preserve the existing store for review"
	case historySnapshotReviewMismatch:
		return "history snapshot does not match independent review"
	case historyScopeReviewMismatch:
		return "stored history scope does not match independent review"
	case historyCursorReviewMismatch:
		return "history checkpoint does not match independent review"
	case historyReopenUnsafe:
		return "existing history snapshot could not be safely reopened"
	case historyUsageUnavailable:
		return "verified job-usage attachments are unavailable from documented sources"
	}
	return ""
}

func (k historyStartupRefusalKind) Error() string {
	return errCIHealthConfiguration.Error() + ": " + k.message()
}

func (k historyStartupRefusalKind) Unwrap() error { return errCIHealthConfiguration }

func historyStartupRefusal(err error) error {
	switch {
	case errors.Is(err, cihealth.ErrHistoryUncertain):
		return historyPublicationUnverified
	case errors.Is(err, cihealth.ErrHistorySnapshotReview):
		return historySnapshotReviewMismatch
	case errors.Is(err, cihealth.ErrHistoryScopeReview):
		return historyScopeReviewMismatch
	case errors.Is(err, cihealthsource.ErrHistoryCursorReview):
		return historyCursorReviewMismatch
	case errors.Is(err, cihealth.ErrUsageAttachment):
		return historyUsageUnavailable
	default:
		return historyReopenUnsafe
	}
}
