package garmapi

import (
	"errors"
	"reflect"
	"testing"
)

func TestReviewStockWorkflowLabelCoverage(t *testing.T) {
	spec := DisabledPoolSpec{Tags: []string{"linux", "self-hosted", "fixture-extra"}}
	in := []string{"SELF-HOSTED", "Linux"}
	got, err := ReviewStockWorkflowLabelCoverage(spec, in)
	if err != nil || !reflect.DeepEqual(got, []string{"linux", "self-hosted"}) || in[0] != "SELF-HOSTED" {
		t.Fatalf("review=%v input=%v err=%v", got, in, err)
	}
	for _, in := range [][]string{{}, {"linux", "ARM64"}, {"linux", "Linux"}, {" linux"}, make([]string, 101)} {
		if _, err := ReviewStockWorkflowLabelCoverage(spec, in); !errors.Is(err, ErrManagementUnsafe) {
			t.Fatalf("unexpected result for %q: %v", in, err)
		}
	}
	for _, spec := range []DisabledPoolSpec{{Tags: []string{"linux", "LINUX"}}, {Tags: []string{"linuK"}}} {
		if _, err := ReviewStockWorkflowLabelCoverage(spec, []string{"linux"}); !errors.Is(err, ErrManagementUnsafe) {
			t.Fatalf("ambiguous or nonmatching tag accepted: %q", spec.Tags)
		}
	}
	if got, err := ReviewStockWorkflowLabelCoverage(spec, nil); got != nil || err != nil {
		t.Fatalf("legacy staging config changed: %v (%v)", got, err)
	}
}
