//go:build linux

package managedgarm

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
)

// StockEgressBinding independently pins the actual root relay process, its
// loaded configuration path and executable, listener inode and firewall/site
// generation. A fresh process or stock namespace requires a new review pin.
type StockEgressBinding struct {
	Config                StockEgressConfig `json:"config"`
	ConfigPath            string            `json:"config_path"`
	RelayPID              int               `json:"relay_pid"`
	RelayExecutableSHA256 string            `json:"relay_executable_sha256"`
	ExpectedListener      string            `json:"expected_listener,omitempty"`
}

func readStockEgressConfig(path string, want StockEgressConfig) ([]byte, error) {
	if ValidateSupervisorFilePath(path) != nil {
		return nil, ErrBoundary
	}
	raw, e := securefiles.Read(path, 64<<10)
	if e != nil {
		return nil, ErrBoundary
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	var loaded StockEgressConfig
	if d.Decode(&loaded) != nil || d.Decode(new(any)) != io.EOF || loaded != want {
		return nil, ErrBoundary
	}
	return raw, nil
}

func ObserveStockEgressListener(ctx context.Context, b StockEgressBinding) (string, error) {
	if ctx == nil || b.Config.validate() != nil || !digest.MatchString(b.Config.ExpectedGeneration) || b.RelayPID <= 1 || !digest.MatchString(b.RelayExecutableSHA256) || ValidateSupervisorFilePath(b.ConfigPath) != nil {
		return "", ErrBoundary
	}
	actual, e := ObserveStockEgressGeneration(ctx, b.Config)
	if e != nil || actual != b.Config.ExpectedGeneration {
		return "", ErrBoundary
	}
	start, e := processStartTime(b.RelayPID)
	if e != nil {
		return "", ErrBoundary
	}
	path := fmt.Sprintf("/proc/%d", b.RelayPID)
	raw, e := readStockEgressConfig(b.ConfigPath, b.Config)
	if e != nil {
		return "", ErrBoundary
	}
	// Require exact invocation, argument order, and one reviewed config path.
	// argv0 is permitted to vary in root-controlled launch; executable content
	// and actual listener inode are separately pinned below.
	command, e := boundedRead(path+"/cmdline", 8192)
	if e != nil {
		return "", ErrBoundary
	}
	argv := strings.Split(string(command), "\x00")
	if len(argv) != 4 || argv[0] == "" || argv[1] != "--allow-disposable-stock-egress" || argv[2] != b.ConfigPath || argv[3] != "" {
		return "", ErrBoundary
	}
	status, e := boundedRead(path+"/status", 64<<10)
	if e != nil || !strings.Contains(string(status), "\nUid:\t0\t0\t0\t0\n") {
		return "", ErrBoundary
	}
	identity, e := writerListenerIdentity(PrivatePassthroughConfig{Writer: b.Config.Listen, WriterPID: b.RelayPID, WriterExecutableSHA256: b.RelayExecutableSHA256})
	if e != nil {
		return "", ErrBoundary
	}
	after, e := processStartTime(b.RelayPID)
	again, ae := securefiles.Read(b.ConfigPath, 64<<10)
	if e != nil || ae != nil || after != start || !bytes.Equal(raw, again) {
		return "", ErrBoundary
	}
	current, e := ObserveStockEgressGeneration(ctx, b.Config)
	if e != nil || current != actual {
		return "", ErrBoundary
	}
	return fmt.Sprintf("%x", sha256.Sum256([]byte(fmt.Sprintf("stock-egress-listener/v1\x00%s\x00%s\x00%s\x00%x", actual, identity, b.ConfigPath, sha256.Sum256(raw))))), nil
}
func validateProviderTOMLForEgress(ctx context.Context, raw []byte, names []string, pins ProviderPathPins, topology Observation) error {
	if pins.StockEgress == nil {
		return validateProviderTOML(raw, names)
	}
	b := *pins.StockEgress
	if pins.GarmSHA256 != StockGARM022AMD64SHA256 || b.Config.Boundary != topology.specification || !digest.MatchString(b.ExpectedListener) || ValidateManagedProviderConfigurationWithStockProxy(raw, names, b.Config.Listen) != nil {
		return ErrBoundary
	}
	observed, e := ObserveStockEgressListener(ctx, b)
	if e != nil || observed != b.ExpectedListener {
		return ErrBoundary
	}
	return nil
}
