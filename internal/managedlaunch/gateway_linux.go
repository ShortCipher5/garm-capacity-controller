// Package managedlaunch defines the managed, explicitly staged gateway command.
package managedlaunch

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
)

const (
	ConfigurationPath   = "/run/controlplane/config/gateway.json"
	WaitFlag            = "wait-for-managed-dir-activation"
	GatewayListen       = "127.0.0.1:9443"
	StockSourceEndpoint = "https://127.0.0.1:9445"
)

func GatewayCommand(staged bool) []string {
	argv := []string{"/usr/local/bin/capacity-gateway", "-config", ConfigurationPath}
	if staged {
		argv = append(argv, "--allow-experimental-active-tier1-writer", "--"+WaitFlag)
	}
	return argv
}

func ExactStagedGatewayArgs(args []string) bool {
	return slices.Equal(args, GatewayCommand(true)[1:])
}

// WaitForConfiguration opens no listener or state while the configuration is
// absent. The deployment supervisor stages TLS files first and publishes the
// owner-only configuration by atomic rename in the private read-only mount.
// An existing invalid file never counts as a pending configuration.
func WaitForConfiguration(ctx context.Context, path string) ([]byte, error) {
	if ctx == nil {
		return nil, securefiles.ErrFile
	}
	dir, err := os.Lstat(filepath.Dir(path))
	if err != nil || !dir.IsDir() || dir.Mode().Perm()&0077 != 0 {
		return nil, securefiles.ErrFile
	}
	ticker := time.NewTicker(250 * time.Millisecond)
	defer ticker.Stop()
	for {
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		if _, err := os.Lstat(path); err == nil {
			return securefiles.Read(path, 1<<20)
		} else if !errors.Is(err, os.ErrNotExist) {
			return nil, securefiles.ErrFile
		}
		select {
		case <-ctx.Done():
			return nil, ctx.Err()
		case <-ticker.C:
		}
	}
}
