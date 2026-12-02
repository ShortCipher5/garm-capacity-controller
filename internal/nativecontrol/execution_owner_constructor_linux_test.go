//go:build linux

package nativecontrol

import (
	"errors"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeapi"
)

func TestSharedExecutionOwnerConstructorDoesNotLeakOwnerOnRefusal(t *testing.T) {
	for _, api := range []*nativeapi.Client{nil, new(nativeapi.Client)} {
		var policy nativeapi.Policy
		ordinary, ordinaryErr := NewExecutionServer(api, policy, nil, nil, nil, nil, nil, "")
		server, owner, err := newExecutionServerAndOwner(api, policy, nil, nil, nil, nil, nil, "")
		if ordinary != nil || server != nil || owner != nil || !errors.Is(err, ErrControl) || !errors.Is(ordinaryErr, ErrControl) {
			t.Fatalf("owner returned without the protected construction boundary: ordinary=%v server=%v owner=%v error=%v", ordinary != nil, server != nil, owner != nil, err)
		}
	}
}
