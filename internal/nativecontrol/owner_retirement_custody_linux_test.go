//go:build linux

package nativecontrol

import (
	"context"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/writeranchor"
)

func TestRetirementOwnerDoesNotActivateWithoutAttestedEnrollment(t *testing.T) {
	o := &executionOwner{retirementCustody: &ownerRetirementCustody{enroll: func(context.Context, string, string) (*writeranchor.RetirementClient, writeranchor.Head, error) {
		t.Fatal("unattested generation queried the enrollment authority")
		return nil, writeranchor.Head{}, ErrControl
	}}}
	if o.retirementEnrolled(t.Context()) {
		t.Fatal("blank owner epoch became enrolled")
	}
	if o.retirementCustody.client != nil || o.retirementCustody.head != (writeranchor.Head{}) {
		t.Fatal("unattested owner acquired retirement mutation custody")
	}
}
