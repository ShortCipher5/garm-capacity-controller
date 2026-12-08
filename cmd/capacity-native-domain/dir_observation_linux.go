package main

import (
	"bytes"
	"context"
	"encoding/json"
	"io"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/remotedisktelemetry"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
)

type dirObservationConfiguration struct {
	Allocation nativeidentity.DirAllocation        `json:"allocation"`
	Paths      remotedisktelemetry.GuardedDirPaths `json:"paths"`
}

func checkDirAllocation(path string, output io.Writer) error {
	const max = 8192
	raw, err := securefiles.ReadRootPublicRecord(path)
	if err != nil || len(raw) == 0 || len(raw) > max {
		return remotedisktelemetry.ErrGuardedDirObservation
	}
	var config dirObservationConfiguration
	raw = bytes.TrimSuffix(raw, []byte("\n"))
	if json.Unmarshal(raw, &config) != nil {
		return remotedisktelemetry.ErrGuardedDirObservation
	}
	canonical, err := json.Marshal(config)
	if err != nil || !bytes.Equal(raw, canonical) {
		return remotedisktelemetry.ErrGuardedDirObservation
	}
	value, err := remotedisktelemetry.ProbeGuardedDirAllocation(context.Background(), config.Allocation, config.Paths)
	if err != nil {
		return err
	}
	return json.NewEncoder(output).Encode(struct {
		Status   string                                 `json:"status"`
		Headroom remotedisktelemetry.GuardedDirHeadroom `json:"headroom"`
	}{"observation_only", value})
}
