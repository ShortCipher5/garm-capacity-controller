//go:build linux

package nativecapsule

import (
	"bytes"
	"io"
	"net/http"
	"strings"
)

// These are the complete nativeapi StartBody and RetirementStopBody wire
// forms. This filter rejects other Incus state actions, not who may use the
// allowed actions. Running.RoundTrip calls it only after route and scope checks, and rechecks scope before dispatch.
const (
	capsuleStartStateBody = `{"action":"start","timeout":-1,"force":false,"stateful":false}`
	capsuleStopStateBody  = `{"action":"stop","timeout":30,"force":false,"stateful":false}`
)

func prepareCapsuleAdminStateRequest(req *http.Request) (*http.Request, bool) {
	if req.Method != http.MethodPut {
		return req, true
	}
	originalBody := req.Body
	if originalBody == nil {
		return nil, false
	}
	// Snapshot metadata and take ownership of this exact reader before any
	// in-process Read or Close callback. Do not revisit the caller's request.
	out := req.Clone(req.Context())
	defer originalBody.Close()
	if out.Context().Err() != nil || len(out.TransferEncoding) != 0 || len(out.Trailer) != 0 ||
		(out.ContentLength != int64(len(capsuleStartStateBody)) && out.ContentLength != int64(len(capsuleStopStateBody))) {
		return nil, false
	}
	contentTypes := 0
	for key, values := range out.Header {
		switch {
		case strings.EqualFold(key, "Content-Encoding"), strings.EqualFold(key, "Transfer-Encoding"),
			strings.EqualFold(key, "Content-Length"), strings.EqualFold(key, "Trailer"):
			return nil, false
		case strings.EqualFold(key, "Content-Type"):
			if len(values) != 1 || values[0] != "application/json" {
				return nil, false
			}
			contentTypes++
		}
	}
	if contentTypes != 1 {
		return nil, false
	}
	raw, err := io.ReadAll(io.LimitReader(originalBody, out.ContentLength+1))
	if err != nil || out.Context().Err() != nil || int64(len(raw)) != out.ContentLength ||
		(string(raw) != capsuleStartStateBody && string(raw) != capsuleStopStateBody) {
		return nil, false
	}
	// Preserve the valid request's context, headers, length and repeatable
	// body contract. A caller-provided GetBody must not substitute different
	// bytes after the original request body was checked.
	body := func() (io.ReadCloser, error) {
		return io.NopCloser(bytes.NewReader(raw)), nil
	}
	out.Body, _ = body()
	if out.GetBody != nil {
		out.GetBody = body
	}
	return out, true
}
