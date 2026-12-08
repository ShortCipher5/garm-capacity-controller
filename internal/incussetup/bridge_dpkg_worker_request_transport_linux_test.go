//go:build linux

package incussetup

import (
	"errors"
	"os"
	"strconv"
	"sync"
	"testing"

	"golang.org/x/sys/unix"
)

func stageBridgeDPKGWorkerRequestFixture(t *testing.T) (bridgeDPKGWorkerRequestTransport, bridgeDPKGWorkerRequestExpected) {
	t.Helper()
	expected := bridgeWorkerRequestFixture()
	raw, err := encodeBridgeDPKGWorkerRequest(expected)
	if err != nil {
		t.Fatal(err)
	}
	transport, err := stageBridgeDPKGWorkerRequest(raw, expected)
	if errors.Is(err, errBridgeDPKGWorkerRequestKernel) {
		t.Skip("Linux kernel lacks the required non-executable sealed memfd")
	}
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := transport.close(); err != nil {
			t.Error(err)
		}
	})
	raw[0] = 0
	return transport, expected
}

func TestBridgeDPKGWorkerRequestTransportOneExactOwnedReader(t *testing.T) {
	transport, expected := stageBridgeDPKGWorkerRequestFixture(t)
	owned := make(chan *os.File, 16)
	var wait sync.WaitGroup
	for range 16 {
		wait.Add(1)
		go func(alias bridgeDPKGWorkerRequestTransport) {
			defer wait.Done()
			f, err := alias.take()
			if err == nil {
				owned <- f
			} else if !errors.Is(err, errBridgeDPKGWorkerRequestTransport) {
				t.Errorf("unexpected refusal %v", err)
			}
		}(transport)
	}
	wait.Wait()
	close(owned)
	if len(owned) != 1 {
		t.Fatalf("owned reader count=%d", len(owned))
	}
	file := <-owned
	if err := transport.close(); err != nil {
		t.Fatal(err)
	}
	fd := int(file.Fd())
	flag, err := unix.FcntlInt(uintptr(fd), unix.F_GETFD, 0)
	if err != nil || flag&unix.FD_CLOEXEC == 0 {
		t.Fatalf("parent reader inheritable by default: %v", err)
	}
	if _, err := inspectBridgeDPKGWorkerRequestDescriptor(fd); err != nil {
		t.Fatalf("exact seals/type/access lost: %v", err)
	}
	if n, err := file.Write([]byte("not authorized")); err == nil || n != 0 {
		t.Fatalf("read handle allowed a write: %d, %v", n, err)
	}
	// Change only the cursor to show the consumer reads exact offset zero.
	if _, err := file.Seek(1, 0); err != nil {
		t.Fatal(err)
	}
	if got, err := consumeBridgeDPKGWorkerRequest(file, expected); err != nil || got != expected {
		t.Fatalf("sealed exact request refused: %+v %v", got, err)
	}
	if got, err := consumeBridgeDPKGWorkerRequest(file, expected); err == nil || got != (bridgeDPKGWorkerRequestExpected{}) {
		t.Fatalf("closed reader consumed again: %+v %v", got, err)
	}
}

func TestBridgeDPKGWorkerRequestTransportRefusesWrongScopeAndRWReopen(t *testing.T) {
	t.Run("wrong independently established binding", func(t *testing.T) {
		transport, expected := stageBridgeDPKGWorkerRequestFixture(t)
		file, err := transport.take()
		if err != nil {
			t.Fatal(err)
		}
		expected.descriptors[0].ino += 10
		if got, err := consumeBridgeDPKGWorkerRequest(file, expected); err == nil || got != (bridgeDPKGWorkerRequestExpected{}) {
			t.Fatalf("accepted another scope: %+v, %v", got, err)
		}
		if _, err := file.Stat(); err == nil {
			t.Fatal("invalid request did not consume reader")
		}
	})
	t.Run("even sealed RW reopen not an accepted reader", func(t *testing.T) {
		transport, expected := stageBridgeDPKGWorkerRequestFixture(t)
		file, err := transport.take()
		if err != nil {
			t.Fatal(err)
		}
		defer file.Close()
		rw, err := unix.Open("/proc/self/fd/"+strconv.Itoa(int(file.Fd())), unix.O_RDWR|unix.O_CLOEXEC, 0)
		if err != nil {
			t.Fatal(err)
		}
		if n, err := unix.Pwrite(rw, []byte("changed"), 0); err == nil || n > 0 {
			_ = unix.Close(rw)
			t.Fatalf("seals did not prevent content mutation: %d, %v", n, err)
		}
		if got, err := consumeBridgeDPKGWorkerRequest(os.NewFile(uintptr(rw), "fixture-only-rw"), expected); err == nil || got != (bridgeDPKGWorkerRequestExpected{}) {
			t.Fatalf("accepted sealed RW reopen: %+v, %v", got, err)
		}
	})
}

func TestBridgeDPKGWorkerRequestTransportNoFabricatedOrDiscardedInput(t *testing.T) {
	expected := bridgeWorkerRequestFixture()
	raw, err := encodeBridgeDPKGWorkerRequest(expected)
	if err != nil {
		t.Fatal(err)
	}
	raw[0] = 0
	if got, err := stageBridgeDPKGWorkerRequest(raw, expected); err == nil || got.state != nil {
		t.Fatalf("staged unmatched request: %+v, %v", got, err)
	}
	t.Run("close before take", func(t *testing.T) {
		transport, _ := stageBridgeDPKGWorkerRequestFixture(t)
		alias := transport
		if err := alias.close(); err != nil {
			t.Fatal(err)
		}
		if f, err := transport.take(); f != nil || err == nil {
			t.Fatalf("discarded transport handed off: %v, %v", f, err)
		}
	})
	t.Run("no pipe substitution", func(t *testing.T) {
		reader, writer, err := os.Pipe()
		if err != nil {
			t.Fatal(err)
		}
		defer writer.Close()
		if got, err := consumeBridgeDPKGWorkerRequest(reader, expected); err == nil || got != (bridgeDPKGWorkerRequestExpected{}) {
			t.Fatalf("pipe accepted: %+v, %v", got, err)
		}
		if _, err := reader.Stat(); err == nil {
			t.Fatal("rejected pipe leaked owned reader")
		}
	})
}
