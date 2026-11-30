package observerview

import (
	"context"
	"errors"
	"math"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/incusapi"
)

type testReportedPool struct {
	data incusapi.ReportedPoolSpace
	err  error
}

func (*testReportedPool) PoolName() string { return "configured-pool" }
func (s *testReportedPool) ReadReportedPoolSpace(context.Context) (incusapi.ReportedPoolSpace, error) {
	return s.data, s.err
}

func TestReportedPoolCacheExpiryFailureAndNoHeadroomFallback(t *testing.T) {
	source := &testReportedPool{data: incusapi.ReportedPoolSpace{TotalBytes: math.MaxUint64, UsedBytes: 0}}
	c, err := NewReportedPoolCache(map[string]ReportedPoolSource{"worker": source})
	if err != nil {
		t.Fatal(err)
	}
	if row := c.snapshot(time.Now())[0]; row.Status != "pending" || row.Sample != nil {
		t.Fatalf("unexpected startup row: %+v", row)
	}
	c.poll(t.Context())
	row := c.snapshot(time.Now())[0]
	if row.Status != "observed" || row.Pool != "configured-pool" || row.Sample == nil || row.Sample.TotalBytes != "18446744073709551615" || row.Sample.UsedBytes != "0" {
		t.Fatalf("no exact raw data: %+v", row)
	}
	if stale := c.snapshot(row.Sample.ExpiresAt)[0]; stale.Status != "stale" || stale.Sample != nil {
		t.Fatalf("stale bytes visible: %+v", stale)
	}
	source.err = errors.New("fixture denied")
	c.poll(t.Context())
	if missing := c.snapshot(time.Now())[0]; missing.Status != "unavailable" || missing.Sample != nil {
		t.Fatalf("retained previous bytes after failure: %+v", missing)
	}
}
