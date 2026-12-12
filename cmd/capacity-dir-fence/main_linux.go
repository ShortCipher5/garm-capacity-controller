//go:build linux

// capacity-dir-fence serves the independent, rollback-resistant generation
// fence outside the writer SQLite restore domain. It is default-off and
// absent from existing service units.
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

	"github.com/ShortCipher5/garm-capacity-controller/internal/dirfence"
	"github.com/ShortCipher5/garm-capacity-controller/internal/managedgarm"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeidentity"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
	"github.com/ShortCipher5/garm-capacity-controller/internal/writeranchor"
	"path/filepath"
)

const usage = "capacity-dir-fence provision|preflight|serve [--allow-experimental-dir-fence] PRIVATE_CONFIG"

type configuration struct {
	WriterEnrollmentHolds bool     `json:"writer_enrollment_holds,omitempty"`
	AdditionalReaders     []string `json:"additional_reader_spki_sha256,omitempty"`
	GenerationImport      *struct {
		ServiceUID       uint32                   `json:"service_uid"`
		HandoffDirectory string                   `json:"handoff_directory"`
		Scope            dirfence.ScopeEnrollment `json:"scope"`
	} `json:"generation_import,omitempty"`
	EnableFence   bool                         `json:"enable_fence"`
	Listen        string                       `json:"listen"`
	JournalPath   string                       `json:"journal"`
	HeadStorePath string                       `json:"head_store,omitempty"`
	StateDir      string                       `json:"state_directory"`
	Binding       writeranchor.Binding         `json:"binding"`
	HeadBinding   writeranchor.Binding         `json:"head_binding,omitempty"`
	PinnedHead    writeranchor.Head            `json:"pinned_head"`
	Initial       nativeidentity.DirAllocation `json:"initial_allocation"`
	OwnerSPKI     string                       `json:"owner_spki_sha256"`
	ReaderSPKI    string                       `json:"reader_spki_sha256"`
	PromoterSPKI  string                       `json:"promoter_spki_sha256"`
	TLS           securefiles.TLSFiles         `json:"server_tls"`
}

type preflightReport struct {
	Status      string                     `json:"status"`
	EnableFence bool                       `json:"enable_fence"`
	Current     *dirfence.GenerationRecord `json:"current,omitempty"`
	HoldReasons []string                   `json:"hold_reasons,omitempty"`
}

func load(path string, dst *configuration) error {
	if managedgarm.ValidateSupervisorFilePath(path) != nil {
		return dirfence.ErrUnavailable
	}
	raw, err := securefiles.Read(path, 32768)
	if err != nil {
		return dirfence.ErrUnavailable
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if dec.Decode(dst) != nil || dec.Decode(new(any)) != io.EOF || dst.WriterEnrollmentHolds && dst.GenerationImport == nil {
		return dirfence.ErrUnavailable
	}
	return nil
}

func parseArgs(args []string) (sub string, allow bool, configPath string, ok bool) {
	if len(args) < 2 {
		return "", false, "", false
	}
	sub = args[0]
	switch sub {
	case "provision", "preflight":
		if len(args) != 2 {
			return "", false, "", false
		}
		return sub, false, args[1], true
	case "serve":
		if len(args) == 3 && args[1] == "--allow-experimental-dir-fence" {
			return sub, true, args[2], true
		}
		return sub, false, "", false
	default:
		return "", false, "", false
	}
}

func runPreflight(ctx context.Context, cfg configuration, out io.Writer) error {
	report := preflightReport{
		Status:      "observation_only",
		EnableFence: cfg.EnableFence,
	}
	if !cfg.EnableFence {
		report.HoldReasons = append(report.HoldReasons, "fence_disabled_in_config")
	}
	if cfg.OwnerSPKI == "" || cfg.ReaderSPKI == "" || cfg.PromoterSPKI == "" ||
		cfg.OwnerSPKI == cfg.ReaderSPKI || cfg.OwnerSPKI == cfg.PromoterSPKI || cfg.ReaderSPKI == cfg.PromoterSPKI {
		report.HoldReasons = append(report.HoldReasons, "distinct_role_spki_pins_required")
	}
	rec, err := dirfence.Preflight(ctx, dirfence.OpenConfig{
		JournalPath:   cfg.JournalPath,
		HeadStorePath: cfg.HeadStorePath,
		StateDir:      cfg.StateDir,
		Binding:       cfg.Binding,
		HeadBinding:   cfg.HeadBinding,
		PinnedHead:    cfg.PinnedHead,
	})
	if err != nil {
		report.HoldReasons = append(report.HoldReasons, "fence_store_unverified")
	} else {
		report.Current = &rec
	}
	if len(report.HoldReasons) == 0 {
		report.Status = "ready"
	}
	enc := json.NewEncoder(out)
	enc.SetIndent("", "  ")
	return enc.Encode(report)
}

func serve(ctx context.Context, cfg configuration) error {
	if !cfg.EnableFence {
		return dirfence.ErrUnavailable
	}
	paths := []string{cfg.TLS.CA, cfg.TLS.Certificate, cfg.TLS.Key}
	if cfg.GenerationImport == nil {
		paths = append(paths, cfg.JournalPath)
	}
	if cfg.GenerationImport == nil && cfg.HeadStorePath != "" {
		paths = append(paths, cfg.HeadStorePath)
	}
	for _, p := range paths {
		if managedgarm.ValidateSupervisorFilePath(p) != nil {
			return dirfence.ErrUnavailable
		}
	}
	trust, err := securefiles.LoadTLS(cfg.TLS)
	if err != nil {
		return dirfence.ErrUnavailable
	}
	svc, err := dirfence.Open(ctx, dirfence.OpenConfig{
		JournalPath:   cfg.JournalPath,
		HeadStorePath: cfg.HeadStorePath,
		StateDir:      cfg.StateDir,
		Binding:       cfg.Binding,
		HeadBinding:   cfg.HeadBinding,
		PinnedHead:    cfg.PinnedHead,
	})
	if err != nil {
		return err
	}
	defer svc.Close()
	roles := dirfence.ServerRoles{
		AdditionalReaders: cfg.AdditionalReaders, OwnerSPKI: cfg.OwnerSPKI,
		ReaderSPKI:   cfg.ReaderSPKI,
		PromoterSPKI: cfg.PromoterSPKI,
	}
	if cfg.WriterEnrollmentHolds && cfg.GenerationImport != nil {
		roles.WriterEnrollmentRequestKey = cfg.GenerationImport.Scope.RequestKey
	}
	srv, err := dirfence.NewServer(cfg.Listen, trust, svc, roles)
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
		return dirfence.ErrUnavailable
	case <-ctx.Done():
		cut, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		if err := srv.Shutdown(cut); err != nil {
			_ = srv.Close()
			return dirfence.ErrUnavailable
		}
		<-done
		return nil
	}
}

func run(ctx context.Context, args []string, out io.Writer) error {
	sub, allow, cfgPath, ok := parseArgs(args)
	if !ok || ctx.Err() != nil {
		return dirfence.ErrUnavailable
	}

	var cfg configuration
	if err := load(cfgPath, &cfg); err != nil {
		return err
	}
	if sub != "preflight" && os.Geteuid() != 0 && (cfg.GenerationImport == nil || cfg.GenerationImport.ServiceUID != uint32(os.Geteuid())) {
		return dirfence.ErrUnavailable
	}
	if cfg.GenerationImport != nil {
		if cfg.GenerationImport.ServiceUID == 0 || cfg.GenerationImport.ServiceUID != uint32(os.Geteuid()) || !cfg.EnableFence || cfg.Initial != (nativeidentity.DirAllocation{}) || cfg.PinnedHead != (writeranchor.Head{}) || cfg.HeadStorePath == "" || cfg.HeadBinding == cfg.Binding {
			return dirfence.ErrConflict
		}
		raw, err := securefiles.ReadRootPublicRecord(filepath.Join(cfg.GenerationImport.HandoffDirectory, "1.json"))
		var initial nativeidentity.DirAllocation
		if err != nil || json.Unmarshal(raw, &initial) != nil || !cfg.GenerationImport.Scope.Matches(initial) {
			return dirfence.ErrConflict
		}
		cfg.Initial = initial
		if sub != "provision" {
			resolve := dirfence.ImportedHead
			if sub == "serve" && allow {
				resolve = dirfence.RecoverImportedHead
			}
			cfg.PinnedHead, err = resolve(ctx, dirfence.OpenConfig{JournalPath: cfg.JournalPath, HeadStorePath: cfg.HeadStorePath, StateDir: cfg.StateDir, Binding: cfg.Binding, HeadBinding: cfg.HeadBinding}, cfg.Initial)
			if err != nil {
				return err
			}
		}
	}
	switch sub {
	case "provision":
		init := dirfence.Provision
		if cfg.GenerationImport != nil {
			init = dirfence.ProvisionImported
		}
		rec, err := init(ctx, dirfence.ProvisionConfig{
			JournalPath:   cfg.JournalPath,
			HeadStorePath: cfg.HeadStorePath,
			StateDir:      cfg.StateDir,
			Binding:       cfg.Binding,
			HeadBinding:   cfg.HeadBinding,
			Initial:       cfg.Initial,
		})
		if err != nil {
			return err
		}
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		return enc.Encode(rec)
	case "preflight":
		return runPreflight(ctx, cfg, out)
	default:
		if !allow {
			return dirfence.ErrUnavailable
		}
		return serve(ctx, cfg)
	}
}

func main() {
	if len(os.Args) == 2 && (os.Args[1] == "--help" || os.Args[1] == "-h") {
		fmt.Println(usage)
		return
	}
	ctx, cancel := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer cancel()
	if err := run(ctx, os.Args[1:], os.Stdout); err != nil {
		fmt.Fprintln(os.Stderr, err)
		os.Exit(1)
	}
}
