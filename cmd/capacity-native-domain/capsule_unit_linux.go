//go:build linux

package main

import (
	"fmt"
	"io"

	"github.com/ShortCipher5/garm-capacity-controller/internal/nativecapsule"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativezfs"
)

// renderCapsuleUnit is local inspection. It neither installs the unit nor
// asks systemd to start any process.
func renderCapsuleUnit(path string, output io.Writer) error {
	c, err := loadCapsuleControl(path)
	if err != nil {
		return err
	}
	rendered, err := capsuleUnit(c, path)
	if err != nil {
		return err
	}
	_, err = io.WriteString(output, rendered)
	return err
}

func capsuleUnit(c capsuleConfiguration, path string) (string, error) {
	if validateCapsuleActivation(c) != nil || validateCapsuleConfiguration(c) != nil ||
		!unitPath(path) || !unitPath(c.DevicePinRoot) {
		return "", errConfinement
	}
	return fmt.Sprintf(`[Unit]
Description=GARM capacity confined native owner (experimental)
StopWhenUnneeded=no

[Service]
Type=exec
ExitType=cgroup
User=root
Group=root
UMask=0077
ExecStart=/usr/libexec/garm-capacity/capacity-native-domain --allow-experimental-capsule-owner --capsule-config=%s
Restart=no
Delegate=yes
ProtectControlGroups=private
ProtectSystem=strict
RuntimeDirectory=garm
RuntimeDirectoryMode=0700
RuntimeDirectoryPreserve=yes
TemporaryFileSystem=%s:mode=0700,size=1M,nr_inodes=64,nodev,nosuid,noexec
ReadWritePaths=%s %s
MemoryMax=%d
MemorySwapMax=0
CPUQuota=%d.%d%%
CPUQuotaPeriodSec=100ms
TasksMax=%d
KillMode=control-group
SendSIGKILL=no
TimeoutStopSec=infinity
OOMPolicy=continue
StandardOutput=null
StandardError=null
`, path, nativecapsule.NspawnScratchPath, nativezfs.ArtifactRegistry, c.DevicePinRoot, c.Limits.MemoryBytes,
		c.Limits.CPUMilli/10, c.Limits.CPUMilli%10, c.Limits.Tasks), nil
}
