package managedread

import (
	"context"

	"github.com/ShortCipher5/garm-capacity-controller/internal/managedgarm"
)

func (s *isolatedStockReads) fetchJobs(ctx context.Context, token string) ([]byte, error) {
	return managedgarm.ReadStockJobs(func(path string) ([]byte, error) { return s.get(ctx, path, token) })
}
