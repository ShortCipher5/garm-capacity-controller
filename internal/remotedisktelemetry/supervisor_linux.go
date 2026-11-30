package remotedisktelemetry

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"github.com/ShortCipher5/garm-capacity-controller/internal/diskallocation"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
	"golang.org/x/sys/unix"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"syscall"
	"time"
)

type originalConfig struct {
	Origin      string `json:"origin"`
	ServerPin   string `json:"server_spki"`
	Host        string `json:"host"`
	Reservation string `json:"reservation"`
}
type supervisorConfig struct {
	DaemonRoot string          `json:"daemon_root"`
	Executable string          `json:"incus_executable_sha256"`
	MainPID    int32           `json:"systemd_main_pid"`
	UID        uint32          `json:"sampler_uid"`
	GID        uint32          `json:"sampler_gid"`
	Review     json.RawMessage `json:"review"`
}

func receiptDigest(v diskallocation.Receipt) [32]byte {
	raw, _ := json.Marshal(v)
	return sha256.Sum256(raw)
}
func readConfig(path string, target any, max int64) bool {
	raw, e := securefiles.Read(path, max)
	if e != nil {
		return false
	}
	r := json.NewDecoder(bytes.NewReader(raw))
	r.DisallowUnknownFields()
	return r.Decode(target) == nil && r.Decode(new(any)) == io.EOF
}
func installedOriginalReader(review localReview) (*originalReader, bool) {
	var c originalConfig
	if !readConfig(localReviewRoot+"/original.json", &c, 4096) {
		return nil, false
	}
	trust, e := securefiles.LoadTLS(securefiles.TLSFiles{CA: localReviewRoot + "/original-ca.pem", Certificate: localReviewRoot + "/original-cert.pem", Key: localReviewRoot + "/original-key.pem"})
	if e != nil {
		return nil, false
	}
	reader, ok := newOriginalReader(c.Origin, c.ServerPin, c.Host, c.Reservation, trust)
	return reader, ok && reader.distinctFromReview(review)
}

// In the privilege-dropped helper the only input is the existing dedicated
// observer credential. Only public, non-secret identity fields are printed.
func ReadInstalledOriginal(ctx context.Context, out io.Writer) error {
	if !isolatedLocalSampler() {
		return ErrLocalStartup
	}
	review, ok := loadLocalReview()
	if !ok {
		return ErrLocalStartup
	}
	r, ok := installedOriginalReader(review)
	if !ok {
		return ErrLocalDaemonCustody
	}
	ctx, cancel := context.WithTimeout(ctx, senderBudget)
	defer cancel()
	v, ok := r.read(ctx)
	if !ok || v.ServerSPKI != review.scope.HostFingerprint {
		return ErrLocalDaemonCustody
	}
	return json.NewEncoder(out).Encode(v)
}
func runIsolatedChild(ctx context.Context, exe string, c supervisorConfig, mode string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, exe, mode)
	cmd.Env = []string{}
	cmd.Dir = "/"
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: c.UID, Gid: c.GID, Groups: []uint32{}}, Pdeathsig: syscall.SIGKILL}
	return cmd
}

// The observer runs under the installed NoNewPrivileges service. Neither child
// receives the Incus Unix socket, privileged credentials, ambient groups or a
// command interpreter. Exec only ourselves, never config-selected programs.
func SuperviseInstalled(ctx context.Context) error {
	if ctx == nil || ctx.Err() != nil || os.Getuid() != 0 || os.Geteuid() != 0 {
		return ErrLocalStartup
	}
	nnp, e := unix.PrctlRetInt(unix.PR_GET_NO_NEW_PRIVS, 0, 0, 0, 0)
	if e != nil || nnp != 1 {
		return ErrLocalStartup
	}
	var c supervisorConfig
	if !readConfig(localReviewRoot+"/supervisor.json", &c, 8192) || !incusDirectoryPath(c.DaemonRoot) || c.MainPID < 0 || c.MainPID == 1 || c.UID == 0 || c.GID == 0 || !diskallocation.Hash(c.Executable) {
		return ErrLocalStartup
	}
	rv, ok := parseLocalReview(c.Review, time.Now().UTC())
	if !ok {
		return ErrLocalStartup
	}
	ctx, cancel := context.WithDeadline(ctx, rv.until)
	defer cancel()
	exe := "/proc/self/exe"
	helper := runIsolatedChild(ctx, exe, c, "read-original")
	// This executable emits at most one validated bounded projection. Limit output even if it fails.
	pipe, e := helper.StdoutPipe()
	if e != nil || helper.Start() != nil {
		return ErrLocalDaemonCustody
	}
	raw, e := io.ReadAll(io.LimitReader(pipe, 4097))
	pipe.Close()
	if helper.Wait() != nil || e != nil || len(raw) > 4096 {
		return ErrLocalDaemonCustody
	}
	var birth diskallocation.Receipt
	if json.Unmarshal(raw, &birth) != nil || birth.ServerSPKI != rv.scope.HostFingerprint {
		return ErrLocalDaemonCustody
	}
	rv.originalID = receiptDigest(birth)
	subject := incusRouteSubject{birth.Project, birth.Instance, birth.Controller, birth.Pool, &birth}
	var exePin [32]byte
	hex.Decode(exePin[:], []byte(c.Executable))
	var daemon *localIncusDaemon
	if c.MainPID != 0 {
		daemon, e = pinPackagedIncusDaemon(ctx, c.DaemonRoot, c.MainPID, exePin)
	} else {
		daemon, e = pinLocalIncusDaemon(ctx, c.DaemonRoot, exePin)
	}
	if e != nil {
		return ErrLocalDaemonCustody
	}
	defer daemon.close()
	dir, ok := openIncusDirectory(filepath.Join(c.DaemonRoot, "storage-pools", rv.scope.StoragePool))
	if !ok {
		return ErrLocalDaemonCustody
	}
	defer dir.Close()
	custody, ok := bindLocalIncusDirectory(ctx, daemon, subject, rv, c.DaemonRoot, dir)
	if !ok {
		return ErrLocalDaemonCustody
	}
	fds, e := unix.Socketpair(unix.AF_UNIX, unix.SOCK_SEQPACKET|unix.SOCK_CLOEXEC, 0)
	if e != nil {
		return ErrLocalStartup
	}
	rawParent := os.NewFile(uintptr(fds[0]), "proof-owner")
	childFD := os.NewFile(uintptr(fds[1]), "proof-sampler")
	defer childFD.Close()
	conn, e := net.FileConn(rawParent)
	rawParent.Close()
	if e != nil {
		return ErrLocalStartup
	}
	local, ok := conn.(*net.UnixConn)
	if !ok {
		conn.Close()
		return ErrLocalStartup
	}
	defer local.Close()
	sampler := runIsolatedChild(ctx, exe, c, "serve-reviewed")
	sampler.ExtraFiles = []*os.File{dir, childFD}
	sampler.Stderr = os.Stderr
	if sampler.Start() != nil {
		return ErrLocalStartup
	}
	childFD.Close()
	done := make(chan error, 1)
	go func() { done <- sampler.Wait(); cancel() }()
	owned := serveLocalProofOwner(ctx, local, rv, custody.current)
	cancel()
	childErr := <-done
	if childErr != nil || owned != nil {
		return ErrLocalDaemonCustody
	}
	return nil
}
