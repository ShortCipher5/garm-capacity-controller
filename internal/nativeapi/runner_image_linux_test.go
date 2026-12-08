//go:build linux

package nativeapi

import (
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"
)

func TestBootstrapRunnerImageConsumesOneUploadAndChecksExactReadback(t *testing.T) {
	fingerprint := strings.Repeat("a", 64)
	const id = "11111111-1111-4111-8111-111111111111"
	const body = "approved unified image fixture"
	for _, test := range []struct {
		name, changedDigest string
		dropACK, public     bool
	}{
		{name: "original"},
		{name: "lost acknowledgement", dropACK: true},
		{name: "mismatched operation result", changedDigest: strings.Repeat("b", 64)},
		{name: "public image", public: true},
	} {
		t.Run(test.name, func(t *testing.T) {
			posts, lastReads := 0, 0
			client := &http.Client{Transport: operationObservationFixtureTransport(func(req *http.Request) (*http.Response, error) {
				code, output := http.StatusOK, ""
				switch req.URL.Path {
				case "/1.0/images":
					posts++
					data, err := io.ReadAll(req.Body)
					if err != nil || string(data) != body || req.Method != http.MethodPost ||
						req.Header.Get("X-Incus-Fingerprint") != fingerprint || req.Header.Get("Content-Type") != "application/octet-stream" || req.GetBody != nil {
						t.Fatal("wrong or replayable image upload")
					}
					if test.dropACK {
						return nil, errors.New("lost reply")
					}
					code, output = http.StatusAccepted, fmt.Sprintf(`{"type":"async","operation":"/1.0/operations/%s"}`, id)
				case "/1.0/operations/" + id:
					record := fingerprint
					if test.changedDigest != "" {
						record = test.changedDigest
					}
					output = fmt.Sprintf(`{"type":"sync","status_code":200,"metadata":{"class":"task","id":%q,"status_code":200,"metadata":{"fingerprint":%q,"size":%q}}}`, id, record, fmt.Sprint(len(body)))
				case "/1.0/images/" + fingerprint:
					lastReads++
					output = fmt.Sprintf(`{"type":"sync","status_code":200,"metadata":{"fingerprint":%q,"type":"container","architecture":"x86_64","public":%t,"auto_update":false}}`, fingerprint, test.public)
				default:
					t.Fatalf("unexpected image bootstrap route %q", req.URL.Path)
				}
				return &http.Response{StatusCode: code, Body: io.NopCloser(strings.NewReader(output))}, nil
			})}
			err := bootstrapRunnerImage(t.Context(), client, strings.NewReader(body), int64(len(body)), fingerprint, "amd64")
			wantOK := !test.dropACK && test.changedDigest == "" && !test.public
			wantRead := test.name == "original" || test.public
			if (err == nil) != wantOK || posts != 1 || (lastReads == 1) != wantRead {
				t.Fatalf("unexpected image settlement posts=%d final_reads=%d err=%v", posts, lastReads, err)
			}
		})
	}
}
