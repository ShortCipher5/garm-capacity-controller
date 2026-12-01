//go:build linux

package nativecontrol

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeapi"
)

func TestObserveOriginalProtectedLaunchDoesNotMintEvidence(t *testing.T) {
	permit := strings.Repeat("f", 32)
	other := strings.Repeat("a", 32)
	x := &ownerExecution{create: &ownerStep{}, start: &ownerStep{}}
	x.start.current.Outcome = "succeeded"
	x.create.current.Outcome = "succeeded"
	x.bootstrapRecord.Outcome = "verified"
	x.parent.Envelope.PermitID = permit
	o := &executionOwner{api: new(nativeapi.Client), permits: map[string]*ownerExecution{permit: x}}
	bounded, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	canceled, stop := context.WithCancel(bounded)
	stop()
	for _, tc := range []struct {
		ctx    context.Context
		permit string
	}{
		{context.Background(), permit},
		{canceled, permit},
		{bounded, other},
		// All in-memory receipts look successful but there is no retained
		// original guest/cgroup capability. There must be no positive read.
		{bounded, permit},
	} {
		got, err := o.observeOriginalProtectedLaunch(tc.ctx, tc.permit)
		if _, ok := got.Facts(); err == nil || ok {
			t.Fatal("invented missing or unbounded launch evidence")
		}
	}
}
