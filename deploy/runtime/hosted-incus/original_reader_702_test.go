package hostedincus

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/incusapi"
)

// Called by the disposable stock-wire fixture just after the original operation
// turns terminal. The test binary is built before provisioning; compiling now
// would commonly miss Incus's five-second terminal-operation retention window.
func TestHostedOriginalReceiptReader702(t *testing.T) {
	phase := os.Getenv("GCC_HOSTED_RECEIPT_PHASE")
	if phase == "" {
		t.Skip("requires the disposable original-operation fixture")
	}
	endpoint, project, guest, dir := os.Getenv("GCC_HOSTED_INCUS_AUTH_ENDPOINT"), os.Getenv("GCC_HOSTED_INCUS_AUTH_PROJECT"), os.Getenv("GCC_HOSTED_INCUS_AUTH_GUEST"), os.Getenv("GCC_HOSTED_INCUS_AUTH_DIR")
	id := os.Getenv("GCC_HOSTED_RECEIPT_ID")
	suffix, ok := strings.CutPrefix(guest, "garm-ci-")
	if !ok || !regexp.MustCompile("^[a-z0-9]{8}$").MatchString(suffix) || project != "garm-ci-project-"+suffix || endpoint != "https://127.0.0.1:8443" || os.Getenv("GITHUB_ACTIONS") != "true" || os.Getenv("RUNNER_ENVIRONMENT") != "github-hosted" || filepath.Dir(dir) != os.Getenv("RUNNER_TEMP") || !strings.HasPrefix(filepath.Base(dir), "gcc-702-auth.") || !(phase == "create" || phase == "delete") {
		t.Fatal("not the isolated 7.0.2 fixture")
	}
	roots := x509.NewCertPool()
	pem, err := os.ReadFile(filepath.Join(dir, "daemon.pem"))
	if err != nil || !roots.AppendCertsFromPEM(pem) {
		t.Fatal("disposable TLS trust unavailable")
	}
	cert, err := tls.LoadX509KeyPair(filepath.Join(dir, "allowed.pem"), filepath.Join(dir, "allowed.key"))
	if err != nil {
		t.Fatal("disposable project client unavailable")
	}
	client, err := incusapi.New(endpoint, project, &tls.Config{MinVersion: tls.VersionTLS12, RootCAs: roots, Certificates: []tls.Certificate{cert}})
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 4*time.Second)
	defer cancel()
	pin, err := client.PhysicalIdentity(ctx)
	if err != nil || pin.ServerVersion() != "7.0.2" {
		t.Fatal("unexpected Incus daemon", err)
	}
	if err = client.PinPhysicalIdentity(pin); err != nil {
		t.Fatal(err)
	}
	target := guest + "-original"
	key := fmt.Sprintf("%x", sha256.Sum256([]byte(target)))
	path := filepath.Join(dir, "go-original-create.json")
	switch phase {
	case "create":
		expected := incusapi.IdentityExpectation{Name: target, ControllerID: "fixture-original", PoolID: "fixture-pool", ReservationKey: key, CPUMillis: 1000, RAMMiB: 256}
		reader := client.OriginalEvidenceReader()
		identity, err := reader.ObserveInstanceIdentity(ctx, expected)
		if err != nil {
			t.Fatal("Go original incarnation capture", err)
		}
		e, err := reader.CaptureTerminalOperation(ctx, identity, id, incusapi.RecoveryCreate)
		if err != nil || !e.Valid() {
			t.Fatal("Go original create receipt", err)
		}
		r := e.Record()
		if !r.RequiresExclusiveFence || !r.ResourceReadbackMatched || r.Identity.Subject.Name != target || r.Identity.Subject.Project != project || r.Identity.Subject.UUID != os.Getenv("GCC_HOSTED_RECEIPT_UUID") || r.Identity.Subject.Generation != os.Getenv("GCC_HOSTED_RECEIPT_GENERATION") || r.Identity.Subject.ReservationKey != key {
			t.Fatal("changed original identity or evidence semantics")
		}
		value, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
		if err != nil {
			t.Fatal(err)
		}
		_, err = f.Write(value)
		closeErr := f.Close()
		if err != nil || closeErr != nil {
			t.Fatal("could not record original")
		}
	case "delete":
		raw, err := os.ReadFile(path)
		if err != nil || len(raw) > 16384 {
			t.Fatal("missing fixture's original create")
		}
		var create incusapi.TerminalOperationRecord
		dec := json.NewDecoder(bytes.NewReader(raw))
		dec.DisallowUnknownFields()
		if dec.Decode(&create) != nil || create.Kind != incusapi.RecoveryCreate || create.OperationID == id || create.Identity.Subject.Name != target || create.Identity.Subject.Project != project || create.Identity.Subject.ReservationKey != key {
			t.Fatal("invalid fixture original")
		}
		r, err := client.ReadRecordedDeleteOperation(ctx, create.Identity, id)
		if err != nil || r.Kind != incusapi.RecoveryDelete || r.OperationID != id || r.StatusCode != 200 || r.Identity != (incusapi.InstanceIdentityObservation{}) || r.ResourceReadbackMatched || !r.RequiresExclusiveFence {
			t.Fatal("Go recorded deletion operation is not a history-only receipt", err)
		}
	}
}
