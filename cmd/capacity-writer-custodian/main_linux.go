// capacity-writer-custodian serves only independently retained checkpoints.
// Advance is local to the custodian host and never changes GARM.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/managedgarm"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
	"github.com/ShortCipher5/garm-capacity-controller/internal/writeranchor"
)

type reader struct {
	Listen           string               `json:"listen"`
	ClientSPKISHA256 string               `json:"client_spki_sha256"`
	TLS              securefiles.TLSFiles `json:"tls"`
}

type configuration struct {
	Store   string               `json:"store"`
	Binding writeranchor.Binding `json:"binding"`
	Reader  *reader              `json:"reader,omitempty"`
}

func decode[T any](raw []byte) (T, error) {
	var dst T
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&dst) != nil || d.Decode(new(any)) != io.EOF {
		return dst, writeranchor.ErrUnavailable
	}
	return dst, nil
}

func readPrivate(path string) ([]byte, error) {
	if managedgarm.ValidateSupervisorFilePath(path) != nil {
		return nil, writeranchor.ErrUnavailable
	}
	out, e := securefiles.Read(path, 32<<10)
	if e != nil {
		return nil, writeranchor.ErrUnavailable
	}
	return out, nil
}

func run(ctx context.Context, args []string, stdout io.Writer) error {
	if len(args) < 2 || len(args) > 3 || os.Geteuid() != 0 {
		return writeranchor.ErrUnavailable
	}
	switch args[0] {
	case "serve":
		if len(args) != 2 {
			return writeranchor.ErrUnavailable
		}
	case "inspect":
	case "initialize", "prepare", "commit":
		if len(args) != 3 {
			return writeranchor.ErrUnavailable
		}
	default:
		return writeranchor.ErrUnavailable
	}
	raw, e := readPrivate(args[1])
	if e != nil {
		return e
	}
	c, e := decode[configuration](raw)
	if e != nil || managedgarm.ValidateSupervisorFilePath(c.Store) != nil {
		return writeranchor.ErrUnavailable
	}
	var body []byte
	if len(args) == 3 {
		body, e = readPrivate(args[2])
		if e != nil {
			return e
		}
	}
	if args[0] == "serve" {
		return serve(ctx, c)
	}
	return command(ctx, args[0], c, body, stdout)
}

func command(ctx context.Context, verb string, c configuration, body []byte, stdout io.Writer) error {
	emit := func(v any) error {
		if json.NewEncoder(stdout).Encode(v) != nil {
			return writeranchor.ErrUncertain
		}
		return nil
	}
	switch verb {
	case "initialize":
		initial, e := decode[writeranchor.Head](body)
		if e != nil {
			return e
		}
		if e = writeranchor.Initialize(ctx, c.Store, c.Binding, initial); e != nil {
			return e
		}
		return emit(initial)
	case "prepare", "commit":
		a, e := decode[writeranchor.Advance](body)
		if e != nil {
			return e
		}
		s, e := writeranchor.Open(ctx, c.Store, c.Binding, true)
		if e != nil {
			return e
		}
		defer s.Close()
		if verb == "prepare" {
			e = s.Prepare(ctx, a)
		} else {
			e = s.Commit(ctx, a)
		}
		if e != nil {
			return e
		}
		receipt, e := s.Original(ctx, a.RequestID)
		want := "held"
		if verb == "commit" {
			want = "committed"
		}
		if e != nil || receipt == nil || receipt.Advance != a || receipt.State != want {
			return writeranchor.ErrUncertain
		}
		return emit(receipt)
	case "inspect":
		s, e := writeranchor.Open(ctx, c.Store, c.Binding, false)
		if e != nil {
			return e
		}
		defer s.Close()
		if len(body) != 0 {
			v, e := decode[struct {
				RequestID string `json:"request_id"`
			}](body)
			if e != nil {
				return e
			}
			receipt, e := s.Original(ctx, v.RequestID)
			if e != nil {
				return e
			}
			return emit(receipt)
		}
		status, e := s.Inspect(ctx)
		if e != nil {
			return e
		}
		return emit(status)
	default:
		return writeranchor.ErrUnavailable
	}
}

func serve(ctx context.Context, c configuration) error {
	if ctx == nil || ctx.Err() != nil || c.Reader == nil {
		return writeranchor.ErrUnavailable
	}
	for _, path := range []string{c.Reader.TLS.CA, c.Reader.TLS.Certificate, c.Reader.TLS.Key} {
		if managedgarm.ValidateSupervisorFilePath(path) != nil {
			return writeranchor.ErrUnavailable
		}
	}
	trust, e := securefiles.LoadTLS(c.Reader.TLS)
	if e != nil {
		return writeranchor.ErrUnavailable
	}
	s, e := writeranchor.Open(ctx, c.Store, c.Binding, false)
	if e != nil {
		return e
	}
	defer s.Close()
	srv, e := writeranchor.NewReaderServer(c.Reader.Listen, s, trust, c.Reader.ClientSPKISHA256)
	if e != nil {
		return e
	}
	done := make(chan error, 1)
	go func() { done <- srv.ListenAndServeTLS("", "") }()
	select {
	case e := <-done:
		if errors.Is(e, http.ErrServerClosed) && ctx.Err() != nil {
			return nil
		}
		return writeranchor.ErrUnavailable
	case <-ctx.Done():
		cut, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if e := srv.Shutdown(cut); e != nil {
			_ = srv.Close()
			return writeranchor.ErrUnavailable
		}
		<-done
		return nil
	}
}

func diagnostic(e error) string {
	switch {
	case errors.Is(e, writeranchor.ErrUncertain):
		return "custodian result uncertain; preserve state and inspect the exact original request; do not resubmit"
	case errors.Is(e, writeranchor.ErrHeld):
		return "custodian held; preserve and inspect the original pending advance"
	case errors.Is(e, writeranchor.ErrConflict):
		return "custodian refused a mismatching epoch, checkpoint or original request; no recovery action authorized"
	default:
		return "custodian unavailable; check separately reviewed store, exact scope and private role configuration"
	}
}

func main() {
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if len(os.Args) == 2 && (os.Args[1] == "-h" || os.Args[1] == "--help") {
		fmt.Println("capacity-writer-custodian {serve|initialize|prepare|commit|inspect} PRIVATE_CONFIG [PRIVATE_INPUT]")
		return
	}
	if e := run(ctx, os.Args[1:], os.Stdout); e != nil {
		fmt.Fprintln(os.Stderr, diagnostic(e))
		os.Exit(1)
	}
}
