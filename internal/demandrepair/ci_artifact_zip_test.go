package demandrepair

import (
	"archive/zip"
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"
	"time"
)

const (
	fixtureZIPHost   = "artifact.example.com"
	fixtureZIPTarget = "https://" + fixtureZIPHost + "/private/archive.zip?sig=synthetic%2Bprivate&scope=blob"
	fixtureZIPPath   = "/repos/owner/repo/actions/artifacts/9007199254740997"
)

func fixtureArchiveZIP(t *testing.T) []byte {
	t.Helper()
	var out bytes.Buffer
	w := zip.NewWriter(&out)
	f, err := w.Create("junit.xml")
	if err != nil {
		t.Fatal(err)
	}
	_, err = io.WriteString(f, `<testsuite><testcase name="fixture"/></testsuite>`)
	if err != nil {
		t.Fatal(err)
	}
	if err := w.Close(); err != nil {
		t.Fatal(err)
	}
	return out.Bytes()
}

func TestCIArtifactZIPReaderPinsIdentityAndSeparatesCredentials(t *testing.T) {
	archive := fixtureArchiveZIP(t)
	otherBytes := bytes.Clone(archive)
	otherBytes[len(otherBytes)-1] ^= 1
	expiry := time.Now().UTC().Add(time.Hour).Truncate(time.Second)
	pin := CIArtifactZIPPin{RepositoryID: ciRepoID, ArtifactID: ciFirstJobID, SizeInBytes: int64(len(archive)), SHA256: sha256.Sum256(archive)}
	for _, mode := range []string{
		"positive", "chunked", "pin-only", "repository-mismatch", "artifact-mismatch", "run-mismatch",
		"expiry", "metadata-digest", "metadata-size", "after-drift", "after-revoked", "rate", "wrong-status",
		"location-ambiguous", "relative", "http", "user-info", "unreviewed", "explicit-port", "fragment",
		"blob-redirect", "blob-error", "cancel-body", "encoding", "range", "wrong-length", "digest", "chunked-overrun", "not-zip",
	} {
		t.Run(mode, func(t *testing.T) {
			var metadataCalls, zipCalls, blobCalls, dials atomic.Int32
			readContext, cancel := context.WithCancel(t.Context())
			defer cancel()
			blob := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if n := blobCalls.Add(1); n != 1 {
					t.Error("blob request followed an additional redirect")
				}
				if r.Method != http.MethodGet || r.Host != fixtureZIPHost || r.URL.Path != "/private/archive.zip" ||
					r.URL.RawQuery != "sig=synthetic%2Bprivate&scope=blob" || r.TLS == nil || len(r.TLS.PeerCertificates) != 0 {
					t.Error("blob request did not use the approved TLS origin and exact protected target")
				}
				for _, h := range []string{"Authorization", "Proxy-Authorization", "Cookie", "Referer", "X-GitHub-Api-Version", "Accept-Encoding"} {
					if r.Header.Get(h) != "" {
						t.Errorf("API or compression header forwarded to blob: %s", h)
					}
				}
				var body []byte
				switch mode {
				case "blob-redirect":
					w.Header().Set("Location", "https://"+fixtureZIPHost+"/other-location?signed=another")
					w.WriteHeader(http.StatusTemporaryRedirect)
					return
				case "blob-error":
					w.WriteHeader(http.StatusGone)
					return
				case "cancel-body":
					w.WriteHeader(http.StatusOK)
					_, _ = w.Write(archive[:1])
					w.(http.Flusher).Flush()
					cancel()
					return
				case "encoding":
					w.Header().Set("Content-Encoding", "gzip")
				case "range":
					w.Header().Set("Content-Range", "bytes 0-2/3")
				case "wrong-length":
					body = archive[:len(archive)-1]
				case "digest":
					body = otherBytes
				case "not-zip":
					body = bytes.Repeat([]byte("x"), len(archive))
				case "chunked", "chunked-overrun":
					w.WriteHeader(http.StatusOK)
					w.(http.Flusher).Flush()
					if mode == "chunked-overrun" {
						body = append(bytes.Clone(archive), '!') // No Content-Length; actual read exceeds the pin.
					}
				}
				if body == nil {
					body = archive
				}
				_, _ = w.Write(body)
			}))
			blob.TLS = &tls.Config{ClientAuth: tls.RequestClientCert}
			blob.StartTLS()
			t.Cleanup(blob.Close)
			roots := x509.NewCertPool()
			roots.AddCert(blob.Certificate())
			readPin := pin
			if mode == "not-zip" {
				readPin.SHA256 = sha256.Sum256(bytes.Repeat([]byte("x"), len(archive)))
			}
			source := ciTestSource(t, func(w http.ResponseWriter, r *http.Request) {
				if r.Method != http.MethodGet || r.Header.Get("Authorization") != "Bearer synthetic-test-token" ||
					r.Header.Get("X-GitHub-Api-Version") != "2026-03-10" || r.URL.RawQuery != "" {
					t.Error("API request did not keep the exact authenticated scope")
				}
				switch r.URL.Path {
				case ciFixtureAttempt:
					_, _ = io.WriteString(w, ciRunJSON(ciRepoID))
				case fixtureZIPPath:
					n := metadataCalls.Add(1)
					repository, artifact, run := readPin.RepositoryID, readPin.ArtifactID, int64(ciRunID)
					expires := expiry
					var digest any = fmt.Sprintf("sha256:%x", readPin.SHA256)
					var size any = readPin.SizeInBytes
					switch {
					case mode == "repository-mismatch" || mode == "after-drift" && n == 2:
						repository++
					case mode == "artifact-mismatch":
						artifact++
					case mode == "run-mismatch":
						run++
					case mode == "expiry":
						expires = time.Now().UTC().Add(-time.Minute)
					case mode == "metadata-digest":
						digest = fmt.Sprintf("sha256:%x", sha256.Sum256(otherBytes))
					case mode == "metadata-size":
						size = readPin.SizeInBytes + 1
					case mode == "pin-only":
						digest, size = nil, nil // Independent caller pin still required.
					case mode == "after-revoked" && n == 2:
						w.WriteHeader(http.StatusUnauthorized)
						return
					}
					_ = json.NewEncoder(w).Encode(map[string]any{
						"id": artifact, "workflow_run": map[string]int64{"id": run, "repository_id": repository},
						"expired": false, "expires_at": expires, "digest": digest, "size_in_bytes": size,
						// This source locator must be ignored even in the positive case.
						"archive_download_url": "https://unreviewed.example.com/private?api=disallowed",
					})
				case fixtureZIPPath + "/zip":
					zipCalls.Add(1)
					w.Header().Set("Set-Cookie", "synthetic-api-cookie=never-forward")
					location := fixtureZIPTarget
					switch mode {
					case "wrong-status":
						w.Header().Set("Location", location)
						w.WriteHeader(http.StatusTemporaryRedirect)
						return
					case "rate":
						w.Header().Set("X-RateLimit-Remaining", "0")
					case "location-ambiguous":
						w.Header().Add("Location", location)
					case "relative":
						location = "//" + fixtureZIPHost + "/private/archive.zip"
					case "http":
						location = "http://" + fixtureZIPHost + "/private/archive.zip"
					case "user-info":
						location = "https://username:secret@" + fixtureZIPHost + "/private/archive.zip"
					case "unreviewed":
						location = "https://unreviewed.example.com/private/archive.zip"
					case "explicit-port":
						location = "https://" + fixtureZIPHost + ":443/private/archive.zip"
					case "fragment":
						location += "#unexpected"
					}
					w.Header().Add("Location", location)
					w.WriteHeader(http.StatusFound)
				default:
					t.Error("request escaped enrolled artifact scope")
					w.WriteHeader(http.StatusNotFound)
				}
			})
			source.client.ciRate = &ciRateGate{clock: time.Now}
			a, err := source.ReadCIAttempt(t.Context(), repo.GarmID, ciRunID, 2)
			if err != nil {
				t.Fatal(err)
			}
			reader, err := NewCIArtifactZIPReader(source, []string{fixtureZIPHost}, roots)
			if err != nil {
				t.Fatal(err)
			}
			reader.blob.Transport.(*http.Transport).DialContext = func(ctx context.Context, netw, address string) (net.Conn, error) {
				dials.Add(1)
				if address != fixtureZIPHost+":443" {
					t.Error("network I/O escaped the exactly approved blob host")
					return nil, ErrObservation
				}
				return (&net.Dialer{}).DialContext(ctx, netw, blob.Listener.Addr().String())
			}
			got, err := reader.ReadZIP(readContext, a, readPin)
			switch mode {
			case "positive", "chunked", "pin-only":
				if err != nil || !bytes.Equal(got, archive) || metadataCalls.Load() != 2 || zipCalls.Load() != 1 || blobCalls.Load() != 1 || dials.Load() != 1 {
					t.Fatalf("expected bracketed, metered, exact archive read; err=%v metadata=%d redirects=%d blobs=%d dials=%d", err, metadataCalls.Load(), zipCalls.Load(), blobCalls.Load(), dials.Load())
				}
			default:
				if got != nil || err != ErrObservation {
					t.Fatal("failed read leaked data or a detailed error")
				}
				switch mode {
				case "repository-mismatch", "artifact-mismatch", "run-mismatch", "expiry", "metadata-digest", "metadata-size":
					if zipCalls.Load() != 0 || dials.Load() != 0 {
						t.Fatal("download started with unproven immutable metadata")
					}
				case "wrong-status", "rate", "location-ambiguous", "relative", "http", "user-info", "unreviewed", "explicit-port", "fragment":
					if dials.Load() != 0 {
						t.Fatal("download started from a refused redirect")
					}
				case "after-drift", "after-revoked":
					if metadataCalls.Load() != 2 || blobCalls.Load() != 1 {
						t.Fatal("did not exercise final immutable metadata or scope refusal")
					}
				default:
					if blobCalls.Load() != 1 || dials.Load() != 1 {
						t.Fatal("expected exactly one blob read and no further redirects")
					}
				}
			}
		})
	}
}

func TestCIArtifactZIPReaderRejectsUnreviewedConfigurationAndPins(t *testing.T) {
	var calls atomic.Int32
	source := ciTestSource(t, func(w http.ResponseWriter, r *http.Request) {
		calls.Add(1)
		if r.URL.Path != ciFixtureAttempt {
			t.Error("an invalid or stale pin performed a network read")
		}
		_, _ = io.WriteString(w, ciRunJSON(ciRepoID))
	})
	roots := x509.NewCertPool()
	if _, err := NewCIArtifactZIPReader(source, []string{fixtureZIPHost}, roots); err != ErrObservation {
		t.Fatal("configuration accepted nondedicated API rate gate")
	}
	source.client.ciRate = &ciRateGate{clock: time.Now}
	for _, names := range [][]string{nil, {repo.Host}, {fixtureZIPHost, fixtureZIPHost}, {"*.blob.example.org"}, {"127.0.0.1"},
		{"10.012.2.19"}, {"blob.localhost"}, {"BLOB.example.org"}, {"blob.example.org:443"}, {"blob.example.org."}} {
		if r, err := NewCIArtifactZIPReader(source, names, roots); r != nil || err != ErrObservation {
			t.Fatalf("names should be rejected: %v", names)
		}
	}
	r, err := NewCIArtifactZIPReader(source, []string{fixtureZIPHost}, roots)
	if err != nil {
		t.Fatal(err)
	}
	a, err := source.ReadCIAttempt(t.Context(), repo.GarmID, ciRunID, 2)
	if err != nil {
		t.Fatal(err)
	}
	arch := fixtureArchiveZIP(t)
	good := CIArtifactZIPPin{RepositoryID: ciRepoID, ArtifactID: ciFirstJobID, SizeInBytes: int64(len(arch)), SHA256: sha256.Sum256(arch)}
	for _, pin := range []CIArtifactZIPPin{
		{}, {good.RepositoryID, -1, good.SizeInBytes, good.SHA256},
		{good.RepositoryID + 1, good.ArtifactID, good.SizeInBytes, good.SHA256},
		{good.RepositoryID, good.ArtifactID, CIArtifactZIPMaxBytes + 1, good.SHA256},
		{good.RepositoryID, good.ArtifactID, good.SizeInBytes, [sha256.Size]byte{}},
	} {
		if got, err := r.ReadZIP(t.Context(), a, pin); got != nil || err != ErrObservation {
			t.Fatal("invalid expected pin could read")
		}
	}
	stale := a
	stale.minted = a.minted.Add(-ciAttemptLifetime)
	stale.at = stale.minted.UTC()
	for _, attempt := range []CIAttempt{{}, stale} {
		if got, err := r.ReadZIP(t.Context(), attempt, good); got != nil || err != ErrObservation {
			t.Fatal("unminted or expired attempt could read")
		}
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if got, err := r.ReadZIP(ctx, a, good); got != nil || err != ErrObservation {
		t.Fatal("canceled context could read")
	}
	if calls.Load() != 1 || fixtureZIPPath != ciRoot(a.repository)+"/actions/artifacts/"+strconv.FormatInt(good.ArtifactID, 10) {
		t.Fatal("scope tests contacted an artifact endpoint")
	}
}
