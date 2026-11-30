package authoritymodel

import (
	"bufio"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"sync"
	"testing"
	"time"
)

// TestOnlyHTTPDrain exercises the application acceptance fence over a real
// HTTP/1.1 persistent connection, not an Incus or credential-revocation test.
// State here is in memory. A deployable version needs a durable independent
// epoch/intent journal and authoritative native operation resolution.
func TestOnlyHTTPDrain(t *testing.T) {
	for _, resolved := range []bool{true, false} {
		t.Run(fmt.Sprintf("authoritative-terminal=%v", resolved), func(t *testing.T) {
			var mu sync.Mutex
			epoch, accepted, outstanding := 1, 0, 0
			stopNew := false
			admitted := make(chan struct{})
			proceed := make(chan struct{})
			var once sync.Once
			unblock := func() { once.Do(func() { close(proceed) }) }
			h := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				mu.Lock()
				if r.Method != http.MethodPost || stopNew || r.Header.Get("X-Test-Epoch") != fmt.Sprint(epoch) {
					mu.Unlock()
					w.WriteHeader(http.StatusConflict)
					return
				}
				accepted++
				outstanding++
				mu.Unlock()

				if r.URL.Path == "/in-flight" {
					close(admitted)
					<-proceed
					if !resolved {
						// Simulate an accepted native mutation whose result was
						// lost. Ending this HTTP handler cannot settle it.
						w.WriteHeader(http.StatusBadGateway)
						return
					}
				}
				mu.Lock()
				outstanding--
				mu.Unlock()
				w.WriteHeader(http.StatusNoContent)
			}))
			defer h.Close()
			defer unblock()

			newConnection := func() net.Conn {
				t.Helper()
				u, err := url.Parse(h.URL)
				if err != nil {
					t.Fatal(err)
				}
				conn, err := net.DialTimeout("tcp", u.Host, 2*time.Second)
				if err != nil {
					t.Fatal(err)
				}
				t.Cleanup(func() { conn.Close() })
				if err := conn.SetDeadline(time.Now().Add(5 * time.Second)); err != nil {
					t.Fatal(err)
				}
				return conn
			}
			send := func(conn net.Conn, path string, claimedEpoch int) {
				t.Helper()
				_, err := fmt.Fprintf(conn, "POST %s HTTP/1.1\r\nHost: fixture\r\nContent-Length: 0\r\nX-Test-Epoch: %d\r\n\r\n", path, claimedEpoch)
				if err != nil {
					t.Fatal(err)
				}
			}
			expect := func(reader *bufio.Reader, status int) {
				t.Helper()
				resp, err := http.ReadResponse(reader, nil)
				if err != nil {
					t.Fatal(err)
				}
				defer resp.Body.Close()
				if _, err := io.Copy(io.Discard, resp.Body); err != nil {
					t.Fatal(err)
				}
				if resp.StatusCode != status {
					t.Fatalf("status=%d want=%d", resp.StatusCode, status)
				}
			}
			old, inFlight := newConnection(), newConnection()
			oldReader, inFlightReader := bufio.NewReader(old), bufio.NewReader(inFlight)
			send(old, "/baseline", 1)
			expect(oldReader, http.StatusNoContent)
			send(inFlight, "/in-flight", 1)
			select {
			case <-admitted:
			case <-time.After(3 * time.Second):
				t.Fatal("request not admitted")
			}
			mu.Lock()
			stopNew = true
			epoch++
			mu.Unlock()

			tryResume := func() bool {
				mu.Lock()
				defer mu.Unlock()
				if outstanding != 0 {
					return false
				}
				stopNew = false
				return true
			}
			if tryResume() {
				t.Fatal("successor resumed with preaccepted work in flight")
			}
			send(old, "/stale", 1) // exact same established connection
			expect(oldReader, http.StatusConflict)
			fresh := newConnection()
			freshReader := bufio.NewReader(fresh)
			send(fresh, "/successor-early", 2)
			expect(freshReader, http.StatusConflict)
			unblock()
			if resolved {
				expect(inFlightReader, http.StatusNoContent)
			} else {
				expect(inFlightReader, http.StatusBadGateway)
			}
			if resumed := tryResume(); resumed != resolved {
				t.Fatalf("resumed=%v with authoritative terminal=%v", resumed, resolved)
			}
			send(old, "/stale-after-drain", 1)
			expect(oldReader, http.StatusConflict)
			send(fresh, "/successor-after-drain", 2)
			wantStatus, wantAccepted := http.StatusConflict, 2
			if resolved {
				wantStatus, wantAccepted = http.StatusNoContent, 3
			}
			expect(freshReader, wantStatus)
			mu.Lock()
			defer mu.Unlock()
			if accepted != wantAccepted {
				t.Fatalf("accepted=%d want=%d", accepted, wantAccepted)
			}
		})
	}
}
