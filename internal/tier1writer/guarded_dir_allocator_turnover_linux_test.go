//go:build linux

package tier1writer_test

import (
	"context"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/brokerinput"
	"github.com/ShortCipher5/garm-capacity-controller/internal/capacitybroker"
	"github.com/ShortCipher5/garm-capacity-controller/internal/garmapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/tier1writer"
)

func TestStockDirProviderTwoRepositoryTurnover(t *testing.T) {
	tier1writer.RunStockDirProviderTwoRepositoryTurnover(t, func(t *testing.T, writer *tier1writer.Client, demand *garmapi.DemandClient,
		issue func(context.Context, uint64, admission.BrokerGrantBatch) error) {
		t.Helper()
		service, err := brokerinput.NewActiveService(writer, demand, capacitybroker.Options{MaxAge: time.Minute, MaxAssignments: 100}, time.Minute, time.Minute)
		if err != nil {
			t.Fatal(err)
		}
		issued := make(chan error, 1)
		if err := service.AttachGrantIssuer(func(ctx context.Context, generation uint64, batch admission.BrokerGrantBatch) (brokerinput.GrantCycleResult, error) {
			err := issue(ctx, generation, batch)
			issued <- err
			return brokerinput.GrantCycleResult{BatchID: batch.ID}, err
		}); err != nil {
			t.Fatal(err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), 15*time.Second)
		defer cancel()
		stopped := make(chan struct{})
		go func() {
			defer close(stopped)
			_ = service.Run(ctx)
		}()
		defer func() {
			cancel()
			<-stopped
		}()
		select {
		case err := <-issued:
			if err != nil {
				t.Fatal(err)
			}
		case <-ctx.Done():
			t.Fatalf("verified backlog did not reach the guarded grant issuer: %+v", service.Snapshot())
		}
	})
}
