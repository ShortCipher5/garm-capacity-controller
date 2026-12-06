//go:build linux

// capacity-retirement-custodian serves an explicitly enrolled retirement
// journal and its separate monotonic head over loopback mTLS.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/managedgarm"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
	"github.com/ShortCipher5/garm-capacity-controller/internal/writeranchor"
)

type configuration struct {
	Listen           string               `json:"listen"`
	Journal          string               `json:"journal"`
	HeadStore        string               `json:"head_store"`
	ReceiptDirectory string               `json:"receipt_directory"`
	Binding          writeranchor.Binding `json:"binding"`
	OwnerSPKI        string               `json:"owner_spki_sha256"`
	OwnerGeneration  string               `json:"owner_generation"`
	ReaderSPKI       string               `json:"reader_spki_sha256"`
	HeadAuthority    string               `json:"head_authority"`
	HeadLineage      string               `json:"head_lineage"`
	Pinned           writeranchor.Head    `json:"pinned_head"`
	TLS              securefiles.TLSFiles `json:"tls"`
}

func decodeConfiguration(raw []byte) (configuration, error) {
	var c configuration
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&c) != nil || d.Decode(new(any)) != io.EOF {
		return configuration{}, writeranchor.ErrUnavailable
	}
	address, err := netip.ParseAddrPort(c.Listen)
	if err != nil || !address.Addr().IsLoopback() || address.Port() == 0 ||
		c.Journal == "" || c.HeadStore == "" || c.HeadStore == c.Journal ||
		c.ReceiptDirectory == "" || c.ReaderSPKI == "" || c.ReaderSPKI == c.OwnerSPKI {
		return configuration{}, writeranchor.ErrUnavailable
	}
	return c, nil
}

func serve(ctx context.Context, c configuration) error {
	if ctx == nil || ctx.Err() != nil {
		return writeranchor.ErrUnavailable
	}
	for _, path := range []string{c.Journal, c.HeadStore, c.TLS.CA, c.TLS.Certificate, c.TLS.Key} {
		if managedgarm.ValidateSupervisorFilePath(path) != nil {
			return writeranchor.ErrUnavailable
		}
	}
	trust, err := securefiles.LoadTLS(c.TLS)
	if err != nil {
		return writeranchor.ErrUnavailable
	}
	enrolled := writeranchor.RetirementEnrollment{Binding: c.Binding, OwnerSPKISHA256: c.OwnerSPKI, OwnerGeneration: c.OwnerGeneration}
	journal, err := writeranchor.Open(ctx, c.Journal, c.Binding, true)
	if err != nil {
		return err
	}
	defer journal.Close()
	heads, err := writeranchor.OpenProvisionedRetirementHeads(ctx, c.HeadStore, enrolled, c.HeadAuthority, c.HeadLineage, c.Pinned, journal)
	if err != nil {
		return err
	}
	defer heads.Close()
	srv, err := writeranchor.NewDurableRetirementServer(c.Listen, journal, trust, enrolled, heads, c.ReceiptDirectory, c.ReaderSPKI)
	if err != nil {
		return err
	}
	done := make(chan error, 1)
	go func() { done <- srv.ListenAndServeTLS("", "") }()
	select {
	case err := <-done:
		if errors.Is(err, http.ErrServerClosed) && ctx.Err() != nil {
			return nil
		}
		return writeranchor.ErrUnavailable
	case <-ctx.Done():
		cut, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := srv.Shutdown(cut); err != nil {
			_ = srv.Close()
			return writeranchor.ErrUnavailable
		}
		<-done
		return nil
	}
}

func run(ctx context.Context, args []string) error {
	if len(args) != 2 || args[0] != "serve" || os.Geteuid() != 0 || managedgarm.ValidateSupervisorFilePath(args[1]) != nil {
		return writeranchor.ErrUnavailable
	}
	raw, err := securefiles.Read(args[1], 32<<10)
	if err != nil {
		return writeranchor.ErrUnavailable
	}
	cfg, err := decodeConfiguration(raw)
	if err != nil {
		return err
	}
	return serve(ctx, cfg)
}

func main() {
	if len(os.Args) == 2 && (os.Args[1] == "--help" || os.Args[1] == "-h") {
		fmt.Println("capacity-retirement-custodian serve PRIVATE_CONFIG")
		return
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err := run(ctx, os.Args[1:]); err != nil {
		fmt.Fprintln(os.Stderr, "retirement custodian unavailable: preserve state and verify the separately retained checkpoint and exact private enrollment; no restart recovery authorized")
		os.Exit(1)
	}
}
