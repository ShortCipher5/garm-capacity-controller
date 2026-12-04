package hosthealth

import "encoding/json"

type pressureJSONV1 struct {
	Version                uint8               `json:"version"`
	BootID                 string              `json:"boot_id"`
	MemoryTotalBytes       *uint64             `json:"memory_total_bytes,string"`
	MemoryAvailableBytes   *uint64             `json:"memory_available_bytes,string"`
	SlabUnreclaimableBytes *uint64             `json:"slab_unreclaimable_bytes,string"`
	MemoryFull             *pressureFullJSONV1 `json:"memory_full"`
	IOFull                 *pressureFullJSONV1 `json:"io_full"`
	Swap                   *swapWindowJSONV1   `json:"swap"`
}

type pressureFullJSONV1 struct {
	Avg10Hundredths  uint16 `json:"avg10_hundredths"`
	Avg60Hundredths  uint16 `json:"avg60_hundredths"`
	Avg300Hundredths uint16 `json:"avg300_hundredths"`
	TotalMicros      uint64 `json:"total_us,string"`
}

type swapWindowJSONV1 struct {
	InPages      uint64 `json:"in_pages,string"`
	OutPages     uint64 `json:"out_pages,string"`
	ElapsedNanos uint64 `json:"elapsed_ns,string"`
}

func fullPressureJSON(v *StallWindow) *pressureFullJSONV1 {
	if v == nil {
		return nil
	}
	return &pressureFullJSONV1{Avg10Hundredths: v.Avg10Hundredths, Avg60Hundredths: v.Avg60Hundredths,
		Avg300Hundredths: v.Avg300Hundredths, TotalMicros: v.TotalMicros}
}

// EncodePressureSnapshotV1 encodes an already-collected snapshot as one
// bounded canonical JSON record plus LF. It reuses DecodeHostPressureV1 as
// the schema validator. Encoding proves neither the host, boot, timing nor
// authority to return this record from a live command. The snapshot and
// pointed-to fields must stay unchanged during the call.
func EncodePressureSnapshotV1(snapshot PressureSnapshot) ([]byte, error) {
	// Reject an oversized boot string before handing any caller data to the encoder.
	if len(snapshot.BootID) != 36 {
		return nil, ErrHostPressureWire
	}
	record := pressureJSONV1{
		Version: 1, BootID: snapshot.BootID, MemoryTotalBytes: snapshot.MemoryTotalBytes,
		MemoryAvailableBytes: snapshot.MemoryAvailableBytes, SlabUnreclaimableBytes: snapshot.SlabUnreclaimableBytes,
		MemoryFull: fullPressureJSON(snapshot.MemoryFull), IOFull: fullPressureJSON(snapshot.IOFull),
	}
	if s := snapshot.Swap; s != nil {
		if s.Elapsed <= 0 {
			return nil, ErrHostPressureWire
		}
		// Encode exact pages and integer elapsed nanoseconds only. Ignore the
		// approximate display rates and never infer a page size.
		record.Swap = &swapWindowJSONV1{InPages: s.PagesIn, OutPages: s.PagesOut, ElapsedNanos: uint64(s.Elapsed.Nanoseconds())}
	}
	raw, err := json.Marshal(record)
	if err != nil || len(raw) >= MaxHostPressureWireBytes {
		return nil, ErrHostPressureWire
	}
	raw = append(raw, '\n')
	if _, err := DecodeHostPressureV1(raw); err != nil {
		return nil, err
	}
	return raw, nil
}
