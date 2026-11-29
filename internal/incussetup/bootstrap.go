// SPDX-License-Identifier: Apache-2.0
package incussetup

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/pem"
	"net/netip"
	"regexp"
	"strings"
	"time"
)

// ConnectorBootstrap carries only a public client leaf. The operator sees its
// fingerprint; its private key is never read or sent by the SSH installer.
type ConnectorBootstrap struct {
	Project     string `json:"project"`
	Listen      string `json:"listen"`
	Fingerprint string `json:"client_certificate_sha256"`
	PublicDER   string `json:"-"`
}

var projectName = regexp.MustCompile("^[a-z][a-z0-9-]{0,61}[a-z0-9]$")

func NewConnectorBootstrap(project, listen string, publicPEM []byte) (*ConnectorBootstrap, error) {
	block, rest := pem.Decode(publicPEM)
	if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 || len(block.Bytes) > 8192 {
		return nil, Err
	}
	cert, err := x509.ParseCertificate(block.Bytes)
	now := time.Now()
	if err != nil || cert.IsCA || now.Before(cert.NotBefore) || !now.Before(cert.NotAfter) {
		return nil, Err
	}
	client := len(cert.ExtKeyUsage) == 0
	for _, usage := range cert.ExtKeyUsage {
		if usage == x509.ExtKeyUsageClientAuth {
			client = true
		}
	}
	if !client {
		return nil, Err
	}
	sum := sha256.Sum256(cert.Raw)
	b := &ConnectorBootstrap{project, listen, hex.EncodeToString(sum[:]), base64.StdEncoding.EncodeToString(cert.Raw)}
	if !b.valid() {
		return nil, Err
	}
	return b, nil
}
func (b *ConnectorBootstrap) valid() bool {
	addr, err := netip.ParseAddrPort(b.Listen)
	if err != nil || !addr.Addr().IsPrivate() || addr.Addr().Is4In6() || addr.Addr().Zone() != "" || addr.Port() == 0 || addr.String() != b.Listen || b.Project == "default" || !projectName.MatchString(b.Project) || strings.HasSuffix(b.Project, "-") {
		return false
	}
	raw, err := base64.StdEncoding.DecodeString(b.PublicDER)
	if err != nil || len(raw) == 0 || len(raw) > 8192 {
		return false
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]) == b.Fingerprint
}
