package adminview

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"time"
)

type syntheticPoll struct {
	At          time.Time `json:"at"`
	Restart     bool      `json:"restart,omitempty"`
	Failed      bool      `json:"failed,omitempty"`
	Acknowledge uint64    `json:"acknowledge,omitempty"`
	Events      []struct {
		Sequence  int64     `json:"sequence"`
		At        time.Time `json:"at"`
		Operation uint64    `json:"operation"`
		Outcome   string    `json:"outcome"`
	} `json:"events"`
}

// ReplaySyntheticIncidents runs the native-operation evaluator against a new
// private journal. Neither site identity nor journal path comes from the input.
// No handler, writer store, service client or delivery transport is constructed.
func ReplaySyntheticIncidents(in io.Reader, out io.Writer) error {
	const limit = 1 << 20
	raw, err := io.ReadAll(io.LimitReader(in, limit+1))
	if err != nil || len(raw) > limit {
		return ErrConfiguration
	}
	var polls []syntheticPoll
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(&polls) != nil || dec.Decode(new(any)) != io.EOF || len(polls) == 0 || len(polls) > 512 {
		return ErrConfiguration
	}
	dir, err := os.MkdirTemp("", "capacity-sim-incidents-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	cfg := IncidentConfig{Directory: dir, IntervalSeconds: 60, QueueSeconds: 900, FreePercent: 10}
	const site = "offline-synthetic"
	monitor, err := OpenIncidents(cfg, site)
	if err != nil {
		return err
	}
	enc := json.NewEncoder(out)
	for _, poll := range polls {
		if poll.At.IsZero() || poll.Failed && (len(poll.Events) != 0 || poll.Acknowledge != 0) || !poll.Failed && poll.Events == nil {
			return ErrConfiguration
		}
		if poll.Restart {
			monitor, err = OpenIncidents(cfg, site)
			if err != nil {
				return err
			}
		}
		input := evaluation{events: make([]Event, 0, len(poll.Events)), failed: poll.Failed}
		for _, e := range poll.Events {
			if e.Sequence < 1 || e.Operation == 0 || e.At.IsZero() {
				return ErrConfiguration
			}
			switch e.Outcome {
			case "accepted", "unknown", "failed", "succeeded":
			default:
				return ErrConfiguration
			}
			id := sha256.Sum256([]byte(fmt.Sprintf("sim-%d", e.Operation)))
			input.events = append(input.events, Event{Sequence: e.Sequence, Kind: "native_operation_recorded", At: e.At, RequestKey: fmt.Sprintf("%x:%s", id, e.Outcome)})
		}
		at := poll.At.UTC()
		if err := monitor.evaluateInput(at, map[signal]bool{}, nil, nil, input); err != nil {
			return err
		}
		if poll.Acknowledge != 0 {
			a := IncidentAction{ID: poll.Acknowledge, Revision: monitor.reportAt(at).Revision, Handoff: "Investigating synthetic operation"}
			if err := monitor.acknowledgeAt(a, "simulator", at); err != nil {
				return err
			}
		}
		if err := enc.Encode(struct {
			Simulation bool           `json:"simulation"`
			Restart    bool           `json:"restart"`
			Report     IncidentReport `json:"report"`
		}{true, poll.Restart, monitor.reportAt(at)}); err != nil {
			return err
		}
	}
	return nil
}
