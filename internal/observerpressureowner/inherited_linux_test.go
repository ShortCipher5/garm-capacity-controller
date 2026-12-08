//go:build linux

package observerpressureowner

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"syscall"
	"testing"
	"time"
)

func TestExecInheritedLifetime(t *testing.T) {
	const marker = "OBS_PRESSURE_OWNER_EXEC_TEST"
	if mode := os.Getenv(marker); mode != "" {
		ctx, cancel, err := WatchInherited(context.Background(), 3, time.Now().Add(time.Minute))
		if mode == "preclosed" || mode == "preloaded" {
			if err != ErrLifetime || ctx != nil || cancel != nil {
				t.Fatal("preexisting withdrawal admitted")
			}
			return
		}
		if err != nil {
			t.Fatal(err)
		}
		defer cancel()
		flags, _, errno := syscall.Syscall(syscall.SYS_FCNTL, 3, syscall.F_GETFD, 0)
		if errno != 0 || flags&syscall.FD_CLOEXEC == 0 {
			t.Fatal("reader may be inherited by grandchildren")
		}
		fmt.Println("child-ready")
		<-ctx.Done()
		return
	}
	for _, mode := range []string{"preclosed", "preloaded", "later-eof", "later-byte"} {
		t.Run(mode, func(t *testing.T) {
			// Intentionally blocking at inheritance, as ExtraFiles callers
			// need not know or depend on Go's runtime poller behavior.
			var pair [2]int
			if err := syscall.Pipe2(pair[:], syscall.O_CLOEXEC); err != nil {
				t.Fatal(err)
			}
			r := os.NewFile(uintptr(pair[0]), "reader")
			w := os.NewFile(uintptr(pair[1]), "writer")
			defer r.Close()
			defer w.Close()
			drop := func() {
				t.Helper()
				if err := w.Close(); err != nil {
					t.Fatal(err)
				}
			}
			write := func() {
				t.Helper()
				if _, err := w.Write([]byte{'x'}); err != nil {
					t.Fatal(err)
				}
			}
			switch mode {
			case "preclosed":
				drop()
			case "preloaded":
				write()
			}
			parent, stop := context.WithTimeout(context.Background(), 15*time.Second)
			defer stop()
			cmd := exec.CommandContext(parent, os.Args[0], "-test.run=^TestExecInheritedLifetime$")
			cmd.Env = append(os.Environ(), marker+"="+mode)
			cmd.ExtraFiles = []*os.File{r}
			var stderr bytes.Buffer
			cmd.Stderr = &stderr
			stdout, err := cmd.StdoutPipe()
			if err != nil {
				t.Fatal(err)
			}
			if err := cmd.Start(); err != nil {
				t.Fatal(err)
			}
			defer func() {
				if cmd.ProcessState == nil {
					stop()
					_ = cmd.Wait()
				}
			}()
			if err := r.Close(); err != nil {
				t.Fatal(err)
			}
			if mode == "later-eof" || mode == "later-byte" {
				line, err := bufio.NewReader(stdout).ReadString('\n')
				if err != nil || line != "child-ready\n" {
					t.Fatalf("child admission: %q, %v", line, err)
				}
				if mode == "later-eof" {
					drop()
				} else {
					write()
				}
			}
			if err := cmd.Wait(); err != nil {
				t.Fatalf("child exited: %v: %s", err, &stderr)
			}
		})
	}
}
