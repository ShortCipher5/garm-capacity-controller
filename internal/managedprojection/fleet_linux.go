package managedprojection

import (
	"bytes"
	"encoding/json"
	"regexp"

	"github.com/ShortCipher5/garm-capacity-controller/internal/managedgarm"
	"github.com/google/uuid"
)

type PoolPin struct {
	Pool       string `json:"pool_id"`
	Repository string `json:"repository_id"`
	Provider   string `json:"provider_name"`
}

var providerName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)

func stockID(s string) bool {
	v, err := uuid.Parse(s)
	return err == nil && v != uuid.Nil && v.String() == s
}

// ParseAdditions accepts complete pool bindings only. A file cannot shadow a
// startup pool, supply additional connection parameters or replace a binding
// within the same snapshot.
func ParseAdditions(raw []byte, startup map[string]bool) (map[string]PoolPin, error) {
	var rows []json.RawMessage
	if len(raw) > 1<<20 || json.Unmarshal(raw, &rows) != nil || rows == nil || len(rows)+len(startup) > 1000 {
		return nil, managedgarm.ErrBoundary
	}
	pins := make(map[string]PoolPin, len(rows))
	for _, row := range rows {
		var pin PoolPin
		d := json.NewDecoder(bytes.NewReader(row))
		d.DisallowUnknownFields()
		if !singleObject(row) || d.Decode(&pin) != nil || !stockID(pin.Pool) || !stockID(pin.Repository) || !providerName.MatchString(pin.Provider) || startup[pin.Pool] || pins[pin.Pool].Pool != "" {
			return nil, managedgarm.ErrBoundary
		}
		pins[pin.Pool] = pin
	}
	return pins, nil
}
