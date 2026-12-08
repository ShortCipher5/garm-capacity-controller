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

func readDirPublicRecord(path string, target any) error {
	raw, err := securefiles.ReadRootPublicRecord(path)
	if err != nil {
		return remotedisktelemetry.ErrGuardedDirObservation
	}
	raw = bytes.TrimSuffix(raw, []byte("\n"))
	if json.Unmarshal(raw, target) != nil {
		return remotedisktelemetry.ErrGuardedDirObservation
	}
	canonical, err := json.Marshal(target)
	if err != nil || !bytes.Equal(raw, canonical) {
		return remotedisktelemetry.ErrGuardedDirObservation
	}
	return nil
}

func checkDirAllocation(path string, output io.Writer) error {
	var config dirObservationConfiguration
	if err := readDirPublicRecord(path, &config); err != nil {
		return err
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
