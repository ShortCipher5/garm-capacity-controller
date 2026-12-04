package sshinventory

import (
	"context"
	"errors"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/enrolledmonitoring"
	"github.com/ShortCipher5/garm-capacity-controller/internal/hosthealth"
)

const pressureObservationBoot = "10293847-1234-5678-9abc-def012345678"
const pressureObservationWire = `{"version":1,"boot_id":"` + pressureObservationBoot + `","memory_total_bytes":"4096","memory_available_bytes":"0","slab_unreclaimable_bytes":null,"memory_full":null,"io_full":null,"swap":null}` + "\n"

func pressureObservationScope(pins RolePins) enrolledmonitoring.Observer {
	return enrolledmonitoring.Observer{
		Role: enrolledmonitoring.PressureObserverRole, Mode: enrolledmonitoring.PressureObserverMode,
		ServerSPKISHA256: pins.ServerSPKISHA256, ClientSPKISHA256: pins.ClientSPKISHA256,
		BootID: pressureObservationBoot,
	}
}

func TestPressureObservationReaderUsesAuthenticatedWire(t *testing.T) {
	opt, resolve, command := pressureFixture(t, pressureObservationWire, false)
	client, err := NewPressureClient(opt, resolve)
	if err != nil {
		t.Fatal(err)
	}
	expected := pressureObservationScope(opt.Pins)
	old := expected
	old.Mode = "fixed-bound-headroom"
	if _, err := NewPressureObservationReader(client, old); !errors.Is(err, enrolledmonitoring.ErrUnavailable) {
		t.Fatal("mixed observer scopes accepted")
	}
	wrong := expected
	wrong.ClientSPKISHA256 = strings.Repeat("b", 64)
	if _, err := NewPressureObservationReader(client, wrong); !errors.Is(err, enrolledmonitoring.ErrUnavailable) {
		t.Fatal("mismatched reviewed client pin accepted")
	}
	reader, err := NewPressureObservationReader(client, expected)
	if err != nil {
		t.Fatal(err)
	}
	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), time.Second*5)
	defer cancel()
	got, err := reader.ReadEnrolledSample(ctx)
	if err != nil || got.Observer != expected || got.ObservedAt.Before(start) || got.ObservedAt.After(time.Now()) ||
		got.Value.MemoryAvailableBytes == nil || *got.Value.MemoryAvailableBytes != 0 || got.Value.SlabUnreclaimableBytes != nil {
		t.Fatalf("authenticated observation mismatch: %+v, %v", got, err)
	}
	if <-command != pressureCommand {
		t.Fatal("observation used another SSH command")
	}
}

func TestPressureObservationRefusalReturnsNoCandidate(t *testing.T) {
	pins := RolePins{ServerSPKISHA256: strings.Repeat("a", 64), ClientSPKISHA256: strings.Repeat("b", 64)}
	for _, tc := range []struct {
		name     string
		response PressureResponse
		readErr  error
		cancel   bool
	}{
		{"other boot", PressureResponse{Wire: []byte(strings.Replace(pressureObservationWire, pressureObservationBoot, "10293847-1234-5678-9abc-def012345679", 1)), Observed: pins}, nil, false},
		{"other server", PressureResponse{Wire: []byte(pressureObservationWire), Observed: RolePins{ServerSPKISHA256: strings.Repeat("c", 64), ClientSPKISHA256: pins.ClientSPKISHA256}}, nil, false},
		{"other client", PressureResponse{Wire: []byte(pressureObservationWire), Observed: RolePins{ServerSPKISHA256: pins.ServerSPKISHA256, ClientSPKISHA256: strings.Repeat("d", 64)}}, nil, false},
		{"malformed", PressureResponse{Wire: []byte("{}\n"), Observed: pins}, nil, false},
		{"refused despite bytes", PressureResponse{Wire: []byte(pressureObservationWire), Observed: pins}, ErrInventory, false},
		{"canceled during read", PressureResponse{Wire: []byte(pressureObservationWire), Observed: pins}, nil, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			reader := &PressureObservationReader{expected: pressureObservationScope(pins), read: func(context.Context) (PressureResponse, error) {
				if tc.cancel {
					cancel()
				}
				return tc.response, tc.readErr
			}}
			got, err := reader.ReadEnrolledSample(ctx)
			if !errors.Is(err, enrolledmonitoring.ErrUnavailable) || got != (enrolledmonitoring.Sample[hosthealth.HostPressureWireV1]{}) {
				t.Fatalf("unavailable read leaked observation: %+v, %v", got, err)
			}
		})
	}
}
