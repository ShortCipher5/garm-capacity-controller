//go:build linux

package managedgarm

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
)

func TestPostTerminalHeldGatewayExactMountedRecipeAndPublicPins(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "controller-config")
	if e := os.Mkdir(dir, 0700); e != nil {
		t.Fatal(e)
	}
	root, e := os.OpenRoot(dir)
	if e != nil {
		t.Fatal(e)
	}
	defer root.Close()
	info, e := root.Stat(".")
	if e != nil {
		t.Fatal(e)
	}
	st := info.Sys().(*syscall.Stat_t)
	raw := []byte(`{"fixture":"reviewed gateway bytes"}`)
	review := &admission.PostTerminalHeldGatewayReview{ConfigDirectory: dir, ConfigDirectoryDevice: uint64(st.Dev), ConfigDirectoryInode: st.Ino, ConfigDirectoryUID: st.Uid, ConfigDirectoryGID: st.Gid, SuccessorConfigSHA256: hashBytes(raw)}
	plan := admission.DIRRenewalPlan{PostTerminalHeldGateway: review}
	now := time.Now()
	pub, key, _ := ed25519.GenerateKey(rand.Reader)
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "fixture only"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	caRaw, e := x509.CreateCertificate(rand.Reader, ca, ca, pub, key)
	if e != nil {
		t.Fatal(e)
	}
	for i, item := range []struct{ role, base string }{{"gateway", "/active_tier1_writer/gateway_tls"}, {"allocator", "/active_tier1_writer/allocator_tls"}, {"external-client/reader", "/garm/tls"}, {"external-server/managed-gateway-stock", "/server_tls"}} {
		lpub, _, _ := ed25519.GenerateKey(rand.Reader)
		leaf := &x509.Certificate{SerialNumber: big.NewInt(int64(i + 2)), Subject: pkix.Name{CommonName: item.role}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(time.Hour)}
		der, e := x509.CreateCertificate(rand.Reader, leaf, ca, lpub, key)
		if e != nil {
			t.Fatal(e)
		}
		for _, ref := range []struct {
			kind, field, file string
			raw               []byte
		}{{"leaf", "certificate", big.NewInt(int64(i)).String() + ".pem", der}, {"issuer", "ca", "ca.pem", caRaw}} {
			name := filepath.Join(dir, ref.file)
			if e := os.WriteFile(name, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: ref.raw}), 0600); e != nil {
				t.Fatal(e)
			}
			review.TLSReferences = append(review.TLSReferences, admission.HeldGatewayTLSReference{Field: item.base + "/" + ref.field, Role: item.role, Kind: ref.kind, ConfigPath: "/run/controlplane/config/" + ref.file})
		}
		plan.Pins = append(plan.Pins, admission.RenewalPin{Role: item.role, Installed: hashBytes(der), InstalledCA: hashBytes(caRaw)})
	}
	if e := matchReviewedHeldGatewayInstallation(plan, root, raw, st.Uid); e != nil {
		t.Fatal("exact reviewed synthetic configuration and TLS pins rejected", e)
	}
	if e := matchReviewedHeldGatewayInstallation(plan, root, []byte("{}"), st.Uid); e == nil {
		t.Fatal("changed config digest accepted")
	}
	if e := matchReviewedHeldGatewayInstallation(plan, root, raw, st.Uid+1); e == nil {
		t.Fatal("different owner accepted")
	}
	review.ConfigDirectoryInode++
	if e := matchReviewedHeldGatewayInstallation(plan, root, raw, st.Uid); e == nil {
		t.Fatal("changed parent custody accepted")
	}
	review.ConfigDirectoryInode--
	if e := os.WriteFile(filepath.Join(dir, "ca.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: []byte("not cert")}), 0600); e != nil {
		t.Fatal(e)
	}
	if e := matchReviewedHeldGatewayInstallation(plan, root, raw, st.Uid); e == nil {
		t.Fatal("changed actual mounted CA accepted")
	}
}
