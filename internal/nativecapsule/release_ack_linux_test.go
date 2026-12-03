//go:build linux

package nativecapsule

import (
	"context"
	"errors"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

type releaseTestConn struct {
	net.Conn
	ack         *strings.Reader
	setDeadline func() error
	write       func([]byte) (int, error)
	readBytes   int
	writeCalls  int
}

func (c *releaseTestConn) SetDeadline(time.Time) error { return c.setDeadline() }

func (c *releaseTestConn) Write(p []byte) (int, error) {
	c.writeCalls++
	return c.write(p)
}

func (c *releaseTestConn) Read(p []byte) (int, error) {
	n, err := c.ack.Read(p)
	c.readBytes += n
	return n, err
}

func TestSendNativeRelease(t *testing.T) {
	const accepted = "{\"version\":1,\"state\":\"native_exec_pending\"}\n"
	for _, tt := range []struct {
		name, ack string
		mode      string
		writes    int
		success   bool
	}{
		{"exact ACK", accepted, "", 1, true},
		{"deadline failure", accepted, "deadline", 0, false},
		{"cancel before write", accepted, "cancel", 0, false},
		{"cancel after write", accepted, "cancel after write", 1, false},
		{"short write", accepted, "short", 1, false},
		{"write error", accepted, "write error", 1, false},
		{"overlong ACK", strings.Repeat("x", 1<<16) + "\n", "", 1, false},
		{"malformed ACK", "bad\n", "", 1, false},
		{"EOF without newline", strings.TrimSuffix(accepted, "\n"), "", 1, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			conn := &releaseTestConn{
				ack: strings.NewReader(tt.ack),
				setDeadline: func() error {
					switch tt.mode {
					case "deadline":
						return errors.New("deadline rejected")
					case "cancel":
						cancel()
					}
					return nil
				},
				write: func(p []byte) (int, error) {
					if string(p) != "release\n" {
						t.Fatalf("unexpected frame: %q", p)
					}
					switch tt.mode {
					case "cancel after write":
						cancel()
					case "short":
						return len(p) - 1, nil
					case "write error":
						return len(p) - 1, io.ErrUnexpectedEOF
					}
					return len(p), nil
				},
			}
			err := sendNativeRelease(ctx, conn, time.Now().Add(time.Second), []byte("release\n"))
			if (err == nil) != tt.success || conn.writeCalls != tt.writes || conn.readBytes > len(accepted) {
				t.Fatalf("err = %v, writes = %d, read bytes = %d", err, conn.writeCalls, conn.readBytes)
			}
			if tt.mode != "" && conn.readBytes != 0 {
				t.Fatal("read ACK after failed or cancelled dispatch")
			}
		})
	}
}
