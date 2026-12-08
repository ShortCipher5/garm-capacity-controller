package admission

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/stockhandle"
)

func stockDeleteReadFixture(t *testing.T) (stockhandle.Handle, StockProviderAuthority, StockDeleteHandleObservation) {
	t.Helper()
	handle, err := stockhandle.New()
	if err != nil {
		t.Fatal(err)
	}
	a := StockProviderAuthority{Controller: "controller", PoolID: "pool", ProviderName: "stock-provider", ClientFingerprint: strings.Repeat("a", 64)}
	s := StockDeleteReadSubject{
		Authority: a, PermitID: strings.Repeat("b", 32), NativeName: "same-name", Host: "host", HostBindingSequence: 7,
		DomainID: strings.Repeat("c", 64), StockSourceIdentity: strings.Repeat("d", 64),
		ResourceID:        "12345678-0000-4000-8000-000000000001",
		Generation:        "12345678-0000-4000-8000-000000000002",
		CreateOperationID: "12345678-0000-4000-8000-000000000003",
		StartOperationID:  "12345678-0000-4000-8000-000000000004",
		StockInstanceID:   "12345678-0000-4000-8000-000000000005",
	}
	s.RequestKey = executionKey(ExecutionImage{Controller: a.Controller, Name: s.NativeName}, a.PoolID)
	return handle, a, StockDeleteHandleObservation{Handle: handle, DurableOriginal: s, Current: s, Disposition: StockDeleteReadClear}
}

func TestScopedStockDeleteReadUsesOneExactOpaqueLookup(t *testing.T) {
	h, a, got := stockDeleteReadFixture(t)
	calls := 0
	read := func(ctx context.Context, scope StockProviderAuthority, id stockhandle.Handle) (StockDeleteHandleObservation, error) {
		calls++
		if scope != a || id != h || ctx.Err() != nil {
			t.Fatalf("scoped read received different scope or handle")
		}
		got.ObservedAt = time.Now()
		return got, nil
	}
	if err := CheckStockDeleteHandle(t.Context(), a, h.String(), read); err != nil || calls != 1 {
		t.Fatalf("complete matching snapshot not found: reads=%d err=%v", calls, err)
	}
	badScope := a
	badScope.ClientFingerprint = ""
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	for _, tc := range []struct {
		name  string
		ctx   context.Context
		scope StockProviderAuthority
		wire  string
	}{
		{"missing", t.Context(), a, ""},
		{"legacy runner name", t.Context(), a, got.DurableOriginal.NativeName},
		{"trailing space", t.Context(), a, h.String() + " "},
		{"malformed version", t.Context(), a, strings.Replace(h.String(), "v1.", "v2.", 1)},
		{"missing authenticated role", t.Context(), badScope, h.String()},
		{"expired request", ctx, a, h.String()},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := CheckStockDeleteHandle(tc.ctx, tc.scope, tc.wire, read); !errors.Is(err, ErrStockDeleteIdentity) || calls != 1 {
				t.Fatalf("invalid request reached lookup: reads=%d err=%v", calls, err)
			}
		})
	}
	if err := CheckStockDeleteHandle(t.Context(), a, h.String(), nil); !errors.Is(err, ErrStockDeleteIdentity) {
		t.Fatal("missing reader did not refuse")
	}
}

func TestScopedStockDeleteReadRejectsUnknownForeignOrReusedIdentity(t *testing.T) {
	h, a, baseline := stockDeleteReadFixture(t)
	other, err := stockhandle.New()
	if err != nil {
		t.Fatal(err)
	}
	for _, tc := range []struct {
		name   string
		change func(*StockDeleteHandleObservation)
	}{
		{"missing record", func(v *StockDeleteHandleObservation) { *v = StockDeleteHandleObservation{} }},
		{"wrong handle", func(v *StockDeleteHandleObservation) { v.Handle = other }},
		{"wrong controller", func(v *StockDeleteHandleObservation) {
			v.DurableOriginal.Authority.Controller = "other"
			v.Current = v.DurableOriginal
		}},
		{"wrong pool", func(v *StockDeleteHandleObservation) {
			v.DurableOriginal.Authority.PoolID = "other"
			v.Current = v.DurableOriginal
		}},
		{"wrong provider", func(v *StockDeleteHandleObservation) {
			v.DurableOriginal.Authority.ProviderName = "other"
			v.Current = v.DurableOriginal
		}},
		{"wrong original client leaf", func(v *StockDeleteHandleObservation) {
			v.DurableOriginal.Authority.ClientFingerprint = strings.Repeat("e", 64)
			v.Current = v.DurableOriginal
		}},
		{"wrong current domain", func(v *StockDeleteHandleObservation) { v.Current.DomainID = strings.Repeat("e", 64) }},
		{"wrong host binding", func(v *StockDeleteHandleObservation) { v.Current.HostBindingSequence++ }},
		{"name reused by a different resource", func(v *StockDeleteHandleObservation) { v.Current.ResourceID = "12345678-0000-4000-8000-000000000006" }},
		{"same name and resource but wrong incarnation", func(v *StockDeleteHandleObservation) { v.Current.Generation = "12345678-0000-4000-8000-000000000006" }},
		{"same name but different original CREATE", func(v *StockDeleteHandleObservation) {
			v.Current.CreateOperationID = "12345678-0000-4000-8000-000000000006"
		}},
		{"different original START", func(v *StockDeleteHandleObservation) {
			v.Current.StartOperationID = "12345678-0000-4000-8000-000000000006"
		}},
		{"wrong stock row", func(v *StockDeleteHandleObservation) {
			v.Current.StockInstanceID = "12345678-0000-4000-8000-000000000006"
		}},
		{"wrong stock source", func(v *StockDeleteHandleObservation) { v.Current.StockSourceIdentity = strings.Repeat("f", 64) }},
		{"both subjects omit incarnation", func(v *StockDeleteHandleObservation) {
			v.DurableOriginal.Generation = ""
			v.Current = v.DurableOriginal
		}},
		{"both subjects use malformed create ID", func(v *StockDeleteHandleObservation) {
			v.DurableOriginal.CreateOperationID = "runner"
			v.Current = v.DurableOriginal
		}},
		{"both subjects use malformed permit", func(v *StockDeleteHandleObservation) {
			v.DurableOriginal.PermitID = strings.Repeat("b", 65)
			v.Current = v.DurableOriginal
		}},
		{"both subjects use wrong reservation key", func(v *StockDeleteHandleObservation) {
			v.DurableOriginal.RequestKey = strings.Repeat("d", 64)
			v.Current = v.DurableOriginal
		}},
		{"unknown hold state", func(v *StockDeleteHandleObservation) { v.Disposition = StockDeleteReadUnknown }},
		{"held", func(v *StockDeleteHandleObservation) { v.Disposition = StockDeleteReadHeld }},
		{"cancelled", func(v *StockDeleteHandleObservation) { v.Disposition = StockDeleteReadCancelled }},
		{"unknown disposition code", func(v *StockDeleteHandleObservation) { v.Disposition = 255 }},
		{"old observation", func(v *StockDeleteHandleObservation) { v.ObservedAt = time.Now().Add(-time.Minute) }},
		{"future observation", func(v *StockDeleteHandleObservation) { v.ObservedAt = time.Now().Add(time.Minute) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			read := func(context.Context, StockProviderAuthority, stockhandle.Handle) (StockDeleteHandleObservation, error) {
				got := baseline
				got.ObservedAt = time.Now()
				tc.change(&got)
				return got, nil
			}
			if err := CheckStockDeleteHandle(t.Context(), a, h.String(), read); !errors.Is(err, ErrStockDeleteIdentity) {
				t.Fatalf("untrusted or unavailable target passed scoped read: %v", err)
			}
		})
	}
	for _, mode := range []string{"source error", "cancel during read"} {
		t.Run(mode, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			read := func(context.Context, StockProviderAuthority, stockhandle.Handle) (StockDeleteHandleObservation, error) {
				got := baseline
				got.ObservedAt = time.Now()
				if mode == "source error" {
					return got, errors.New("backend diagnostic not returned")
				}
				cancel()
				return got, nil
			}
			if err := CheckStockDeleteHandle(ctx, a, h.String(), read); err != ErrStockDeleteIdentity {
				t.Fatalf("uncertain or cancelled snapshot not rejected neutrally: %v", err)
			}
		})
	}
}

func TestScopedStockDeleteReadDeadlineIsStrictWithoutTimerDelivery(t *testing.T) {
	begin := time.Unix(100, 0)
	deadline := begin.Add(time.Second)
	last := deadline.Add(-time.Nanosecond)
	if !stockDeleteReadInWindow(begin, last, deadline, last) {
		t.Fatal("last observation within active inherited deadline rejected")
	}
	for _, ended := range []time.Time{deadline, deadline.Add(time.Nanosecond)} {
		if stockDeleteReadInWindow(begin, ended, deadline, last) {
			t.Fatal("returned at/after deadline even before timer delivery")
		}
	}
}
