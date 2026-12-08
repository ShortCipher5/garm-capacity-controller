//go:build linux

package tier1writer

import (
	"encoding/json"
	"errors"
	"net/http"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/dircustody"
	"github.com/ShortCipher5/garm-capacity-controller/internal/testsupport"
	"github.com/ShortCipher5/garm-capacity-controller/internal/writeranchor"
)

func TestGuardedDirCheckpointRecoversPublicationOnly(t *testing.T) {
	for _, retained := range []bool{true, false} {
		name := "missing terminal record"
		if retained {
			name = "terminal publication interrupted"
		}
		t.Run(name, func(t *testing.T) {
			var checkpoints, recoveries atomic.Int32
			head := writeranchor.Head{Epoch: 2, CheckpointSHA256: strings.Repeat("a", 64)}
			original := dircustody.RetainedReceiptRequest{Challenge: strings.Repeat("b", 64)}
			server, trust, _ := testsupport.NativeTLS(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				var body dircustody.RetainedReceiptRequest
				if r.Method != http.MethodPost || json.NewDecoder(r.Body).Decode(&body) != nil || body != original {
					t.Error("recovery changed the request")
					w.WriteHeader(http.StatusBadRequest)
					return
				}
				w.Header().Set("Content-Type", "application/json")
				switch r.URL.Path {
				case "/v1/checkpoint":
					if checkpoints.Add(1) == 1 {
						w.WriteHeader(http.StatusConflict)
						return
					}
					encoded, _ := json.Marshal(head)
					_, _ = w.Write(encoded)
				case "/v1/recover":
					recoveries.Add(1)
					if retained {
						_, _ = w.Write([]byte("{}"))
						return
					}
					w.WriteHeader(http.StatusConflict)
				default:
					t.Errorf("unexpected custodian call %s", r.URL.Path)
					w.WriteHeader(http.StatusForbidden)
				}
			}))
			reader, err := dircustody.NewClient(server.URL, writeranchor.CheckpointKey(server.Certificate()), trust)
			if err != nil {
				t.Fatal(err)
			}
			got, err := guardedDirStorageCheckpoint(t.Context(), reader, original)
			if retained {
				if err != nil || got != head || checkpoints.Load() != 2 {
					t.Fatalf("expected exact published checkpoint: %+v %v", got, err)
				}
			} else if !errors.Is(err, dircustody.ErrHeld) || got != (writeranchor.Head{}) || checkpoints.Load() != 1 {
				t.Fatalf("missing terminal record was not held: %+v %v", got, err)
			}
			if recoveries.Load() != 1 {
				t.Fatalf("recovery calls = %d", recoveries.Load())
			}
		})
	}
}
