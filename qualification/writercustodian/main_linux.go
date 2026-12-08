//go:build linux

// Command writercustodian is a synthetic, rootless-bubblewrap-only qualification
// harness for the public custodian and managed-writer executables, not an installer.
package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/garmmanagement"
	"github.com/ShortCipher5/garm-capacity-controller/internal/managedgarm"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
	"github.com/ShortCipher5/garm-capacity-controller/internal/writeranchor"
	"golang.org/x/sys/unix"
)

const (
	bin       = "/rehearsal/"
	address   = "127.0.0.1:19447"
	custodian = "capacity-writer-custodian"
	writer    = "capacity-managed-writer"
)

type refusal string

const (
	stockAbsent refusal = "managed stock writer unavailable; no capacity increase authorized"
	held        refusal = "managed read-only startup refused: independent custodian retains a pending original advance; inspect it without retrying"
	stale       refusal = "managed read-only startup refused: independent epoch, journal identity or checkpoint differs; preserve original state"
	unavailable refusal = "managed read-only startup refused: independent custodian unavailable or unverified; no local fallback to an older checkpoint"
)

type readerConfig struct {
	Listen    string               `json:"listen"`
	ClientPin string               `json:"client_spki_sha256"`
	TLS       securefiles.TLSFiles `json:"tls"`
}

type custodianConfig struct {
	Store   string               `json:"store"`
	Binding writeranchor.Binding `json:"binding"`
	Reader  readerConfig         `json:"reader"`
}

type anchorConfig struct {
	writeranchor.ClientConfig
	TLS securefiles.TLSFiles `json:"tls"`
}

type controllerConfig struct {
	ReadOnly              bool                            `json:"read_only"`
	ClientCertificateFile string                          `json:"client_certificate_file"`
	ClientLeaf            string                          `json:"client_leaf"`
	Boundary              managedgarm.Specification       `json:"boundary"`
	TLS                   securefiles.TLSFiles            `json:"tls"`
	Journal               string                          `json:"journal"`
	Lineage               string                          `json:"journal_lineage"`
	LocalCustody          garmmanagement.WriterCustodyPin `json:"local_custody"`
	Anchor                anchorConfig                    `json:"writer_anchor"`
}

type syntheticBindingOnly struct{ garmmanagement.Remote }

func (syntheticBindingOnly) ManagementIdentity() string { return strings.Repeat("e", 64) }

func check(err error) {
	if err != nil {
		panic(err)
	}
}

func require(ok bool, reason string) {
	if !ok {
		panic(errors.New(reason))
	}
}

func write(path string, data []byte) string {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_EXCL, 0600)
	check(err)
	_, err = f.Write(data)
	check(err)
	check(f.Close())
	return path
}

func privateJSON(path string, value any) string {
	raw, err := json.Marshal(value)
	check(err)
	return write(path, raw)
}

func bytesAt(path string) []byte {
	raw, err := os.ReadFile(path)
	check(err)
	return raw
}

func stdout[T any](ctx context.Context, executable string, args ...string) T {
	cmd := exec.CommandContext(ctx, bin+executable, args...)
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		panic(fmt.Errorf("%s failed: %w (%s)", executable, err, strings.TrimSpace(stderr.String())))
	}
	var value T
	d := json.NewDecoder(bytes.NewReader(out))
	d.DisallowUnknownFields()
	check(d.Decode(&value))
	require(d.Decode(new(any)) == io.EOF, "unexpected extra CLI output")
	return value
}

func refused(ctx context.Context, executable string, want refusal, args ...string) {
	cmd := exec.CommandContext(ctx, bin+executable, args...)
	out, err := cmd.CombinedOutput()
	var exit *exec.ExitError
	require(errors.As(err, &exit) && exit.ExitCode() == 1 && strings.TrimSpace(string(out)) == string(want),
		fmt.Sprintf("wrong refusal from %s: %v (%s)", executable, err, strings.TrimSpace(string(out))))
}

func checkpoint(ctx context.Context, path, lock, lineage string) garmmanagement.WriterCheckpoint {
	cp := stdout[garmmanagement.WriterCheckpoint](ctx, "garm-journal-archive", "writer-checkpoint", "--source", path, "--lineage", lineage, "--lock", lock)
	require(cp.Format == "garm-management-writer-checkpoint-v2" && len(cp.CheckpointSHA256) == 64 &&
		cp.JournalInode != 0 && cp.LockInode != 0 && cp.Unresolved == 0 && !cp.WritesPermitted, "not an exact read-only checkpoint")
	return cp
}

func privateDir(parent, name string) string {
	d := filepath.Join(parent, name)
	check(os.Mkdir(d, 0700))
	return d
}

func fixtureLoopback(enable bool) {
	require(os.Geteuid() == 0, "qualification requires synthetic namespace root")
	outside := os.Getenv("OUTSIDE_NETNS")
	current, err := os.Readlink("/proc/self/ns/net")
	check(err)
	require(strings.HasPrefix(outside, "net:[") && current != outside, "not a separate network namespace")
	lines := strings.Split(strings.TrimSpace(string(bytesAt("/proc/net/dev"))), "\n")
	require(len(lines) == 3 && strings.HasPrefix(strings.TrimSpace(lines[2]), "lo:"), "expected one isolated loopback device")
	fd, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	check(err)
	defer unix.Close(fd)
	ifr, err := unix.NewIfreq("lo")
	check(err)
	check(unix.IoctlIfreq(fd, unix.SIOCGIFFLAGS, ifr))
	flags := ifr.Uint16()
	require(flags&unix.IFF_LOOPBACK != 0, "isolated interface is not loopback")
	if enable {
		// A fresh namespace has lo down. Refuse modifying an active network.
		require(flags&unix.IFF_UP == 0, "refuse to alter an already active loopback")
		ifr.SetUint16(flags | unix.IFF_UP)
		check(unix.IoctlIfreq(fd, unix.SIOCSIFFLAGS, ifr))
		return
	}
	require(flags&unix.IFF_UP != 0, "isolated loopback is not active")
}

func verifyFixtureRoot() {
	require(len(os.Args) == 1 && os.Args[0] == bin+"writercustodian", "requires the isolated rehearsal launcher")
	fixtureLoopback(false)
	root, err := os.Stat("/")
	check(err)
	run, err := os.Stat("/run")
	check(err)
	var fs unix.Statfs_t
	check(unix.Statfs("/run", &fs))
	require(root.Sys().(*syscall.Stat_t).Uid == 0 && run.Sys().(*syscall.Stat_t).Uid == 0 &&
		root.Mode().Perm()&0022 == 0 && int64(fs.Type) == unix.TMPFS_MAGIC,
		"not an isolated root/private tmpfs")
	for _, path := range []string{"/run/docker.sock", "/var/run/docker.sock", "/etc/passwd", "/home", "/workspace"} {
		_, err := os.Lstat(path)
		require(errors.Is(err, os.ErrNotExist), "unexpected host path in qualification mount")
	}
}

type ca struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  []byte
}

type issued struct {
	cert  *x509.Certificate
	files securefiles.TLSFiles
}

func newCertificate(parent *x509.Certificate, signer *ecdsa.PrivateKey, isCA bool, role string, use x509.ExtKeyUsage) (*x509.Certificate, *ecdsa.PrivateKey) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	check(err)
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	check(err)
	now := time.Now()
	template := &x509.Certificate{SerialNumber: serial.Add(serial, big.NewInt(1)), Subject: pkix.Name{CommonName: role},
		NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), BasicConstraintsValid: true, IsCA: isCA,
		KeyUsage: x509.KeyUsageDigitalSignature}
	if isCA {
		template.KeyUsage |= x509.KeyUsageCertSign
		parent, signer = template, key
	} else {
		template.ExtKeyUsage = []x509.ExtKeyUsage{use}
		if use == x509.ExtKeyUsageServerAuth {
			template.IPAddresses = []net.IP{net.IPv4(127, 0, 0, 1)}
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, template, parent, key.Public(), signer)
	check(err)
	cert, err := x509.ParseCertificate(der)
	check(err)
	return cert, key
}

func newCA(role string) ca {
	cert, key := newCertificate(nil, nil, true, role, 0)
	return ca{cert, key, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})}
}

func (c ca) issue(directory, file, role string, use x509.ExtKeyUsage) issued {
	cert, key := newCertificate(c.cert, c.key, false, role, use)
	der, err := x509.MarshalPKCS8PrivateKey(key)
	check(err)
	return issued{cert, securefiles.TLSFiles{
		CA:          write(filepath.Join(directory, file+"-ca.pem"), c.pem),
		Certificate: write(filepath.Join(directory, file+"-cert.pem"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})),
		Key:         write(filepath.Join(directory, file+"-key.pem"), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})),
	}}
}

func digest(raw []byte) string {
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:])
}

func randomID() string {
	var id [32]byte
	_, err := rand.Read(id[:])
	check(err)
	return hex.EncodeToString(id[:])
}

func probe(ctx context.Context, c anchorConfig, lineage, checkpoint string) error {
	trust, err := securefiles.LoadTLS(c.TLS)
	if err != nil {
		return err
	}
	client, err := writeranchor.NewClient(c.ClientConfig, trust)
	if err != nil {
		return err
	}
	return client.Verify(ctx, lineage, checkpoint)
}

type serverProcess struct {
	cmd    *exec.Cmd
	ended  chan error
	stderr *bytes.Buffer
}

func start(ctx context.Context, config string) *serverProcess {
	errlog := new(bytes.Buffer)
	cmd := exec.CommandContext(ctx, bin+custodian, "serve", config)
	cmd.Stderr = errlog
	check(cmd.Start())
	p := &serverProcess{cmd, make(chan error, 1), errlog}
	go func() { p.ended <- cmd.Wait() }()
	return p
}

func (p *serverProcess) cleanup() {
	if p.cmd != nil {
		_ = p.cmd.Process.Kill()
		p.cmd = nil
		<-p.ended
	}
}

func (p *serverProcess) stop(kill bool) {
	cmd := p.cmd
	require(cmd != nil, "expected a running custodial process")
	p.cmd = nil
	var signal os.Signal = syscall.SIGTERM
	if kill {
		signal = syscall.SIGKILL
	}
	signalErr := cmd.Process.Signal(signal)
	err := <-p.ended
	check(signalErr)
	if kill {
		var exit *exec.ExitError
		require(errors.As(err, &exit) && exit.Sys().(syscall.WaitStatus).Signal() == syscall.SIGKILL, "custodian reader was not interrupted")
	} else {
		check(err)
	}
}

func await(ctx context.Context, p *serverProcess, c anchorConfig, h writeranchor.Head, want error) {
	wait, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	tick := time.NewTicker(25 * time.Millisecond)
	defer tick.Stop()
	for {
		err := probe(wait, c, c.Binding.Lineage, h.CheckpointSHA256)
		if errors.Is(err, want) {
			return
		}
		select {
		case e := <-p.ended:
			p.cmd = nil
			panic(fmt.Errorf("custodian reader exited: %v (%s)", e, p.stderr.String()))
		case <-wait.Done():
			panic(fmt.Errorf("custodian reader readiness: got %v, wanted %v", err, want))
		case <-tick.C:
		}
	}
}

func setCheckpoint(c *controllerConfig, cp garmmanagement.WriterCheckpoint, lock string, epoch uint64) {
	c.LocalCustody = garmmanagement.WriterCustodyPin{LockPath: lock, LockDevice: cp.LockDevice, LockInode: cp.LockInode,
		JournalDevice: cp.JournalDevice, JournalInode: cp.JournalInode, CheckpointSHA256: cp.CheckpointSHA256}
	c.Anchor.ExpectedEpoch = epoch
}

// Canonical SQLite checkpoint on a private, stopped fixture only. Some local
// filesystems leave an empty WAL plus SHM after read-only close. Do not simply
// remove those files or overwrite the database while an opener may exist.
func durableJournalBytes(ctx context.Context, path string) []byte {
	uri := url.URL{Scheme: "file", Path: path, RawQuery: "mode=rw&_busy_timeout=100"}
	db, err := sql.Open("sqlite3", uri.String())
	check(err)
	var busy, log, done int
	check(db.QueryRowContext(ctx, "PRAGMA wal_checkpoint(TRUNCATE)").Scan(&busy, &log, &done))
	require(busy == 0 && log == done, "fixture SQLite had an uncheckpointed or busy transaction")
	check(db.Close())
	for _, s := range []string{"-wal", "-shm", "-journal"} {
		_, e := os.Lstat(path + s)
		require(errors.Is(e, os.ErrNotExist), "mutable SQLite handle or sidecar remains; refuse fixture restore")
	}
	return bytesAt(path)
}

// Add a synthetic already-rejected event to the fresh fixture only. This
// changes committed bytes and the checkpoint without creating any stock intent.
func secondFixtureCheckpoint(ctx context.Context, path string) {
	uri := url.URL{Scheme: "file", Path: path, RawQuery: "mode=rw&_foreign_keys=on"}
	db, err := sql.Open("sqlite3", uri.String())
	check(err)
	_, err = db.ExecContext(ctx, `INSERT INTO intents(request_id,request_hash,kind,target,expected,reason,role,before_json,desired_json,state,created_at,updated_at)
	    VALUES(?,?,'pool','synthetic-fixture','not-dispatched','disposable rejected record','management',x'7b7d',x'7b7d','rejected','2026-01-01T00:00:00Z','2026-01-01T00:00:00Z')`,
		randomID(), randomID())
	check(err)
	check(db.Close())
}

// Intentionally preserve the inode so the stale branch is refused by the
// independent epoch, not trivially by local path/identity checks. Never restore
// across an active SQLite opener, even in the disposable rehearsal.
func restoreFixtureInPlace(ctx context.Context, path string, raw []byte) {
	_ = durableJournalBytes(ctx, path)
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_TRUNC, 0)
	check(err)
	_, err = f.Write(raw)
	check(err)
	check(f.Sync())
	check(f.Close())
	require(bytes.Equal(durableJournalBytes(ctx, path), raw), "fixture restore bytes differ")
}

func loseCommitOutput(ctx context.Context, config, input string) {
	read, write, err := os.Pipe()
	check(err)
	check(read.Close())
	defer write.Close()
	cmd := exec.CommandContext(ctx, bin+custodian, "commit", config, input)
	cmd.Stdout = write
	var exit *exec.ExitError
	require(errors.As(cmd.Run(), &exit), "local sink unexpectedly retained the commit acknowledgement")
	// The exit code cannot tell whether the high-water mark advanced. The
	// retained exact original receipt, read independently below, must prove it.
}

func assertNoManagedListener() {
	conn, err := net.DialTimeout("tcp4", "127.0.0.1:9445", 200*time.Millisecond)
	if conn != nil {
		conn.Close()
	}
	require(errors.Is(err, syscall.ECONNREFUSED), "managed settings listener unexpectedly reachable in fixture")
}

func run(ctx context.Context) {
	verifyFixtureRoot()
	fmt.Fprintln(os.Stderr, "rehearsal: building synthetic trust and two checkpoints")
	syscall.Umask(0077)
	base, err := os.MkdirTemp("/run", "writer-custodian-rehearsal-")
	check(err)
	defer os.RemoveAll(base)
	controller := privateDir(base, "controller")
	settings := privateDir(controller, "state")
	secret := privateDir(controller, "supervisor")
	stock := privateDir(controller, "stock-certificate-only")
	independent := privateDir(base, "custodian")
	caAnchor, caStock := newCA("synthetic independent checkpoint CA"), newCA("synthetic managed roles CA")
	custodianKey := caAnchor.issue(independent, "custodian", "independent checkpoint server", x509.ExtKeyUsageServerAuth)
	anchorKey := caAnchor.issue(secret, "anchor-reader", "dedicated controller checkpoint reader", x509.ExtKeyUsageClientAuth)
	wrongReader := caAnchor.issue(secret, "unreviewed-reader", "CA-valid but nonenrolled reader", x509.ExtKeyUsageClientAuth)
	serverKey := caStock.issue(secret, "managed", "managed settings certificate", x509.ExtKeyUsageServerAuth)
	clientKey := caStock.issue(secret, "operator", "managed settings client", x509.ExtKeyUsageClientAuth)
	stockKey := caStock.issue(stock, "synthetic-stock", "only a stock pin, never an observed stock service", x509.ExtKeyUsageServerAuth)
	write(filepath.Join(stock, "api-cert.pem"), bytesAt(stockKey.files.Certificate))
	keys := map[string]bool{}
	for _, issued := range []issued{custodianKey, anchorKey, wrongReader, serverKey, clientKey, stockKey} {
		public := writeranchor.CheckpointKey(issued.cert)
		require(public != "" && !keys[public], "fixture unexpectedly shares distinct TLS role keys")
		keys[public] = true
	}
	path, lock := filepath.Join(settings, "bound.db"), write(filepath.Join(secret, "writer.lock"), nil)
	init := stdout[struct {
		Lineage string `json:"journal_lineage"`
	}](ctx, "garm-journal-init", "-journal", path)
	j, err := garmmanagement.OpenJournal(path, init.Lineage)
	check(err)
	_, err = garmmanagement.New(syntheticBindingOnly{}, j)
	check(err)
	check(j.Close())
	oldLocal := checkpoint(ctx, path, lock, init.Lineage)
	oldRaw := durableJournalBytes(ctx, path)
	secondFixtureCheckpoint(ctx, path)
	newLocal := checkpoint(ctx, path, lock, init.Lineage)
	newRaw := durableJournalBytes(ctx, path)
	require(oldLocal.CheckpointSHA256 != newLocal.CheckpointSHA256 && oldLocal.JournalDevice == newLocal.JournalDevice &&
		oldLocal.JournalInode == newLocal.JournalInode, "fixture lacks distinct committed same-lineage checkpoints")
	restoreFixtureInPlace(ctx, path, oldRaw)
	require(checkpoint(ctx, path, lock, init.Lineage) == oldLocal, "stale retained bytes did not recover their original local-only checkpoint")

	binding := writeranchor.Binding{Authority: randomID(), Scope: randomID(), Lineage: init.Lineage}
	old := writeranchor.Head{Epoch: 1, CheckpointSHA256: oldLocal.CheckpointSHA256}
	new := writeranchor.Head{Epoch: 2, CheckpointSHA256: newLocal.CheckpointSHA256}
	config := custodianConfig{Store: filepath.Join(independent, "high-water.db"), Binding: binding,
		Reader: readerConfig{Listen: address, ClientPin: writeranchor.CheckpointKey(anchorKey.cert), TLS: custodianKey.files}}
	custodianJSON := privateJSON(filepath.Join(independent, "private.json"), config)
	genesis := stdout[writeranchor.Head](ctx, custodian, "initialize", custodianJSON, privateJSON(filepath.Join(independent, "genesis.json"), old))
	require(genesis == old, "custodian output is not the exact owned genesis")
	controllerCfg := controllerConfig{ReadOnly: true,
		ClientCertificateFile: clientKey.files.Certificate, ClientLeaf: digest(clientKey.cert.Raw),
		Boundary: managedgarm.Specification{DockerSocket: filepath.Join(stock, "nonexistent.sock"), AdminSecretDirectory: stock, GarmServerFingerprint: digest(stockKey.cert.Raw),
			GarmID: randomID(), ControllerID: randomID(), IngressID: randomID(),
			GarmImage: "sha256:" + randomID(), ControllerImage: "sha256:" + randomID(), IngressImage: "sha256:" + randomID()},
		TLS: serverKey.files, Journal: path, Lineage: init.Lineage,
		Anchor: anchorConfig{writeranchor.ClientConfig{Endpoint: "https://" + address, Binding: binding,
			CustodianSPKISHA256: writeranchor.CheckpointKey(custodianKey.cert), ExpectedEpoch: 1}, anchorKey.files}}
	setCheckpoint(&controllerCfg, oldLocal, lock, old.Epoch)
	oldController := privateJSON(filepath.Join(secret, "original-controller.json"), controllerCfg)
	fmt.Fprintln(os.Stderr, "rehearsal: baseline role pins and stock absence")
	first := start(ctx, custodianJSON)
	defer first.cleanup()
	await(ctx, first, controllerCfg.Anchor, old, nil)
	refused(ctx, writer, stockAbsent, oldController)
	assertNoManagedListener()
	wrong := controllerCfg.Anchor
	wrong.TLS = wrongReader.files
	require(errors.Is(probe(ctx, wrong, binding.Lineage, old.CheckpointSHA256), writeranchor.ErrUnavailable), "CA-valid certificate outside the reviewed reader pin was accepted")
	wrong = controllerCfg.Anchor
	wrong.CustodianSPKISHA256 = writeranchor.CheckpointKey(wrongReader.cert)
	require(errors.Is(probe(ctx, wrong, binding.Lineage, old.CheckpointSHA256), writeranchor.ErrUnavailable), "unreviewed custodian public key accepted")

	advance := writeranchor.Advance{RequestID: randomID(), Previous: old, Next: new}
	advanceInput := privateJSON(filepath.Join(independent, "original-advance.json"), advance)
	original := privateJSON(filepath.Join(independent, "inspect-original.json"), struct {
		ID string `json:"request_id"`
	}{advance.RequestID})
	opened := stdout[writeranchor.Receipt](ctx, custodian, "prepare", custodianJSON, advanceInput)
	require(opened == (writeranchor.Receipt{Advance: advance, State: "held"}), "prepare did not return exact owned held receipt")
	fmt.Fprintln(os.Stderr, "rehearsal: held advance, reader interruption and restart")
	first.stop(true)
	refused(ctx, writer, unavailable, oldController)
	assertNoManagedListener()
	second := start(ctx, custodianJSON)
	defer second.cleanup()
	require(second.cmd.Process.Pid != os.Getpid(), "expected separate executable process")
	await(ctx, second, controllerCfg.Anchor, old, writeranchor.ErrHeld)
	refused(ctx, writer, held, oldController)
	assertNoManagedListener()
	inspectHeld := stdout[writeranchor.Receipt](ctx, custodian, "inspect", custodianJSON, original)
	require(inspectHeld == opened, "held original changed across custodian restart")
	alternate := advance
	alternate.RequestID = randomID()
	altInput := privateJSON(filepath.Join(independent, "different-request.json"), alternate)
	refused(ctx, custodian, refusal("custodian refused a mismatching epoch, checkpoint or original request; no recovery action authorized"), "commit", custodianJSON, altInput)
	stillHeld := stdout[writeranchor.Status](ctx, custodian, "inspect", custodianJSON)
	require(stillHeld.Head == old && stillHeld.Pending != nil && *stillHeld.Pending == advance && stillHeld.LatestCommitted == nil, "wrong original changed held state")

	fmt.Fprintln(os.Stderr, "rehearsal: lost commit output and exact original inspection")
	loseCommitOutput(ctx, custodianJSON, advanceInput)
	second.stop(false)
	committed := stdout[writeranchor.Receipt](ctx, custodian, "inspect", custodianJSON, original)
	require(committed == (writeranchor.Receipt{Advance: advance, State: "committed"}), "exact original was not recovered after output loss")
	final := stdout[writeranchor.Status](ctx, custodian, "inspect", custodianJSON)
	require(final.Head == new && final.Pending == nil && final.LatestCommitted != nil && *final.LatestCommitted == advance, "unexpected advance head or pending state")
	fmt.Fprintln(os.Stderr, "rehearsal: stale restore refusal and exact successor recheck")
	third := start(ctx, custodianJSON)
	defer third.cleanup()
	// Positive observed new remote head gates the subsequent clean conflict.
	setCheckpoint(&controllerCfg, newLocal, lock, new.Epoch)
	await(ctx, third, controllerCfg.Anchor, new, nil)
	require(checkpoint(ctx, path, lock, init.Lineage) == oldLocal, "stale controller snapshot did not keep original local pin")
	refused(ctx, writer, stale, oldController)
	assertNoManagedListener()
	require(bytes.Equal(durableJournalBytes(ctx, path), oldRaw), "a failed stale startup changed committed journal bytes")
	restoreFixtureInPlace(ctx, path, newRaw)
	require(checkpoint(ctx, path, lock, init.Lineage) == newLocal, "exact reviewed successor did not recover its local pin")
	recoveredController := privateJSON(filepath.Join(secret, "reviewed-successor-controller.json"), controllerCfg)
	refused(ctx, writer, stockAbsent, recoveredController)
	assertNoManagedListener()
	require(bytes.Equal(durableJournalBytes(ctx, path), newRaw), "exact read-only successor check changed journal bytes")
	third.stop(false)
	evidence := struct {
		Fixture   string   `json:"fixture"`
		Passed    []string `json:"passed"`
		NotProven []string `json:"not_proven"`
	}{"synthetic-loopback-distinct-processes", []string{"exact owned CLI genesis and held receipt", "dedicated mTLS role and custodian key pins",
		"pending original survives interrupted custodian reader", "unavailable custodian refuses without local fallback",
		"different original cannot commit", "separate inspection recovers exact committed custodian receipt after lost output",
		"real managed binary refuses stale same-inode controller restore", "reviewed successor matches independent reader; stock listener absent"},
		[]string{"separate administrators or backup domains", "positive installed stock topology or exclusive writer", "interruption inside SQLite COMMIT", "continuous lease or authorization for stock writes"}}
	check(json.NewEncoder(os.Stdout).Encode(evidence))
}

func main() {
	defer func() {
		if failure := recover(); failure != nil {
			fmt.Fprintln(os.Stderr, "synthetic rehearsal failed:", failure)
			os.Exit(1)
		}
	}()
	if len(os.Args) == 2 && os.Args[1] == "enable-fixture-loopback" {
		fixtureLoopback(true)
		return
	}
	ctx, cancel := context.WithTimeout(context.Background(), 70*time.Second)
	defer cancel()
	run(ctx)
}
