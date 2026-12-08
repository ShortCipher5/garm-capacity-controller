package sshinventory

import (
	"context"
	"regexp"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/enrolledmonitoring"
	"github.com/ShortCipher5/garm-capacity-controller/internal/hosthealth"
)

var expectedPressureBoot = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// PressureObservationReader adapts fixed SSH wire data into a candidate read
// for the enrolled pressure gate. Neither matching SSH keys nor the returned
// boot ID establishes that the observer is linked to the current Incus host.
// Publication still requires the gate and its independent, current review.
type PressureObservationReader struct {
	expected enrolledmonitoring.Observer
	read     func(context.Context) (PressureResponse, error)
}

var _ enrolledmonitoring.Sampler[hosthealth.HostPressureWireV1] = (*PressureObservationReader)(nil)

// NewPressureObservationReader requires the same pressure-only observer
// identity as deployment's reviewed gate configuration. It does not fetch or
// create that review. Only the fixed pressure client can be supplied here.
func NewPressureObservationReader(client *PressureClient, expected enrolledmonitoring.Observer) (*PressureObservationReader, error) {
	if client == nil || client.client == nil ||
		client.client.config.User != PressureUser ||
		expected.Role != enrolledmonitoring.PressureObserverRole ||
		expected.Mode != enrolledmonitoring.PressureObserverMode ||
		!expectedPressureBoot.MatchString(expected.BootID) ||
		expected.BootID == "00000000-0000-0000-0000-000000000000" ||
		!validRolePin(expected.ServerSPKISHA256) || !validRolePin(expected.ClientSPKISHA256) ||
		expected.ClientSPKISHA256 == expected.ServerSPKISHA256 ||
		client.pins != (RolePins{ServerSPKISHA256: expected.ServerSPKISHA256, ClientSPKISHA256: expected.ClientSPKISHA256}) {
		return nil, enrolledmonitoring.ErrUnavailable
	}
	return &PressureObservationReader{expected: expected, read: client.ReadPressure}, nil
}

func (r *PressureObservationReader) ReadEnrolledSample(ctx context.Context) (enrolledmonitoring.Sample[hosthealth.HostPressureWireV1], error) {
	var none enrolledmonitoring.Sample[hosthealth.HostPressureWireV1]
	if r == nil || r.read == nil || ctx == nil || ctx.Err() != nil {
		return none, enrolledmonitoring.ErrUnavailable
	}
	response, err := r.read(ctx)
	if err != nil || ctx.Err() != nil {
		return none, enrolledmonitoring.ErrUnavailable
	}
	wire, err := hosthealth.DecodeHostPressureV1(response.Wire)
	if err != nil {
		return none, enrolledmonitoring.ErrUnavailable
	}
	observed := enrolledmonitoring.Observer{
		Role: enrolledmonitoring.PressureObserverRole, Mode: enrolledmonitoring.PressureObserverMode,
		ServerSPKISHA256: response.Observed.ServerSPKISHA256, ClientSPKISHA256: response.Observed.ClientSPKISHA256,
		BootID: wire.BootID,
	}
	at := time.Now()
	deadline, bounded := ctx.Deadline()
	if observed != r.expected || ctx.Err() != nil || (bounded && !at.Before(deadline)) {
		return none, enrolledmonitoring.ErrUnavailable
	}
	return enrolledmonitoring.Sample[hosthealth.HostPressureWireV1]{Observer: observed, ObservedAt: at, Value: wire}, nil
}
