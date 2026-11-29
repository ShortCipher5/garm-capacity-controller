package observerview

import (
	"strconv"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/remotedisktelemetry"
)

// Exactly one reviewed pool per OS target. This projection has no admission
// methods, accepts no user-supplied selectors and never exposes raw identities.
type PoolHeadroom struct {
	Name           string    `json:"name"`
	ObservedAt     time.Time `json:"observed_at"`
	ExpiresAt      time.Time `json:"expires_at"`
	TotalBytes     string    `json:"total_bytes"`
	AvailableBytes string    `json:"available_bytes"`
}

type ReviewedPoolSource struct {
	Review remotedisktelemetry.Review
	Reader *remotedisktelemetry.HTTPReader
}

func projectPool(source ReviewedPoolSource, d remotedisktelemetry.DisplayReading, now time.Time) *PoolHeadroom {
	if d.TotalBytes <= 0 || d.AvailableBytes < 0 || d.AvailableBytes > d.TotalBytes || d.ObservedAt.IsZero() || d.ObservedAt.After(now) ||
		!d.ObservedAt.Before(d.ExpiresAt) || !now.Before(d.ExpiresAt) || d.ExpiresAt.After(source.Review.ExpiresAt) {
		return nil
	}
	return &PoolHeadroom{source.Review.Scope.StoragePool, d.ObservedAt, d.ExpiresAt, strconv.FormatInt(d.TotalBytes, 10), strconv.FormatInt(d.AvailableBytes, 10)}
}
