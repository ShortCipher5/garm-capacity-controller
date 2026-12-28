package managedgarm

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"syscall"
	"time"
	"unsafe"

	"golang.org/x/sys/unix"
)

// InitialProviderTransitionConfig is a root-owned, explicit fresh-deployment
// recipe. The two provider names, reviewed provider binary hash and optional
// reviewed stock proxy address are independently configured pins, not proof.
// The operator supplies just the TLS files in supervisor-admin/initial-provider-tls;
// the code renders canonical stock/provider JSON using the authenticated UUID.
type InitialProviderTransitionConfig struct {
	Boundary                Specification
	Providers               []string
	BridgeSHA256            string
	ApprovedStockProxy      string            `json:"approved_stock_proxy,omitempty"`
	RoleLeafPins            map[string]string `json:"role_leaf_pins"`
	InternalNetworkID       string            `json:"internal_network_id"`
	GatewayServerLeafSHA256 string            `json:"gateway_server_leaf_sha256"`
}

const initialStageName = "garm-config-initial-stage"
const initialTLSInputName = "initial-provider-tls"

type initialProviderStageBinding struct {
	Names                                        []string
	RoleLeafPins                                 map[string]string
	InternalNetworkID, GatewayServerLeafSHA256   string
	BridgeSHA256, ApprovedStockProxy, BaseDigest string
	Sealed                                       map[string]sealedFileIdentity
}

func validInitialProviderRecipe(p InitialProviderTransitionConfig) bool {
	if len(p.RoleLeafPins) != 4 || len(p.Providers) != 2 || !digest.MatchString(p.InternalNetworkID) || !digest.MatchString(p.GatewayServerLeafSHA256) || p.GatewayServerLeafSHA256 == p.Boundary.GarmServerFingerprint {
		return false
	}
	seen := map[string]bool{}
	for _, name := range p.Providers {
		for _, role := range []string{"maintenance", "stock"} {
			pin := p.RoleLeafPins[name+"-"+role]
			if !digest.MatchString(pin) || seen[pin] || pin == p.Boundary.GarmServerFingerprint || pin == p.GatewayServerLeafSHA256 {
				return false
			}
			seen[pin] = true
		}
	}
	return validSpec(p.Boundary) && p.Boundary.RequireUnpublishedIngress && p.Boundary.GuardedDirStagedGateway && len(p.Providers) == 2 && providerName.MatchString(p.Providers[0]) && providerName.MatchString(p.Providers[1]) && p.Providers[0] < p.Providers[1] && digest.MatchString(p.BridgeSHA256)
}
func initialProviderTLSNames(names []string) []string {
	var out []string
	for _, name := range names {
		for _, role := range []string{"maintenance", "stock"} {
			for _, part := range []string{"ca", "cert", "key"} {
				out = append(out, "provider-"+name+"-"+role+"-"+part+".pem")
			}
		}
	}
	return out
}
func initialDirNamesExact(root *os.Root, names []string) error {
	d, err := root.Open(".")
	if err != nil {
		return ErrBoundary
	}
	defer d.Close()
	rows, err := d.ReadDir(len(names) + 1)
	if err != nil || len(rows) != len(names) {
		return ErrBoundary
	}
	seen := map[string]bool{}
	for _, n := range names {
		seen[n] = true
	}
	for _, row := range rows {
		if row.IsDir() || row.Type()&os.ModeSymlink != 0 || !seen[row.Name()] {
			return ErrBoundary
		}
	}
	return nil
}
func initialReadBase(path string) (map[string][]byte, string, error) {
	info, err := os.Lstat(path)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return nil, "", ErrBoundary
	}
	owner, ok := info.Sys().(*syscall.Stat_t)
	if !ok || owner.Uid != 65530 {
		return nil, "", ErrBoundary
	}
	root, err := os.OpenRoot(path)
	if err != nil {
		return nil, "", ErrBoundary
	}
	defer root.Close()
	names := []string{"garm.toml", "api-cert.pem", "api-key.pem"}
	if initialDirNamesExact(root, names) != nil {
		return nil, "", ErrBoundary
	}
	result := map[string][]byte{}
	hashes := map[string]string{}
	for _, name := range names {
		raw, _, err := providerFile(root, name, 1<<20, 65530, false)
		if err != nil {
			return nil, "", ErrBoundary
		}
		result[name] = raw
		hashes[name] = hashBytes(raw)
	}
	canonical, err := stockBase(result["garm.toml"])
	if err != nil || !bytes.Equal(result["garm.toml"], []byte(canonical)) {
		return nil, "", ErrBoundary
	}
	raw, _ := json.Marshal(hashes)
	return result, hashBytes(raw), nil
}
func initialRenderStock(base []byte, p InitialProviderTransitionConfig) ([]byte, error) {
	if p.ApprovedStockProxy != "" {
		return RenderManagedProviderConfigurationWithStockProxy(base, p.Providers, p.ApprovedStockProxy)
	}
	return RenderManagedProviderConfiguration(base, p.Providers)
}
func initialValidCABundle(raw []byte) bool {
	count := 0
	for len(bytes.TrimSpace(raw)) > 0 {
		if !bytes.HasPrefix(bytes.TrimSpace(raw), []byte("-----BEGIN CERTIFICATE-----")) {
			return false
		}
		block, rest := pem.Decode(raw)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
			return false
		}
		if _, err := x509.ParseCertificate(block.Bytes); err != nil {
			return false
		}
		raw = rest
		count++
	}
	return count > 0
}
func initialProviderTLSIdentity(ca, cert, key []byte, client bool) (string, string, error) {
	pair, err := tls.X509KeyPair(cert, key)
	if err != nil || len(pair.Certificate) != 1 {
		return "", "", ErrBoundary
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil || time.Now().Before(leaf.NotBefore) || !time.Now().Before(leaf.NotAfter) {
		return "", "", ErrBoundary
	}
	if client {
		usage := false
		for _, u := range leaf.ExtKeyUsage {
			if u == x509.ExtKeyUsageClientAuth {
				usage = true
			}
		}
		if !usage || !initialValidCABundle(ca) {
			return "", "", ErrBoundary
		}
	}
	return hashBytes(leaf.RawSubjectPublicKeyInfo), hashBytes(pair.Certificate[0]), nil
}
func initialVerifyGatewayTrust(raw, ca []byte, pin string) error {
	block, rest := pem.Decode(raw)
	if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 || hashBytes(block.Bytes) != pin {
		return ErrBoundary
	}
	leaf, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return ErrBoundary
	}
	roots := x509.NewCertPool()
	if !initialValidCABundle(ca) || !roots.AppendCertsFromPEM(ca) {
		return ErrBoundary
	}
	intermediates := x509.NewCertPool()
	if len(bytes.TrimSpace(rest)) > 0 && (!initialValidCABundle(rest) || !intermediates.AppendCertsFromPEM(rest)) {
		return ErrBoundary
	}
	if _, err := leaf.Verify(x509.VerifyOptions{Roots: roots, Intermediates: intermediates, DNSName: "127.0.0.1", KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}); err != nil {
		return ErrBoundary
	}
	return nil
}
func initialValidateTLS(base map[string][]byte, files map[string][]byte, p InitialProviderTransitionConfig) error {
	stockKey, stockLeaf, err := initialProviderTLSIdentity(nil, base["api-cert.pem"], base["api-key.pem"], false)
	if err != nil || stockLeaf != p.Boundary.GarmServerFingerprint {
		return ErrBoundary
	}
	block, _ := pem.Decode(files["gateway-server-cert.pem"])
	if block == nil || block.Type != "CERTIFICATE" || hashBytes(block.Bytes) != p.GatewayServerLeafSHA256 {
		return ErrBoundary
	}
	gateway, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return ErrBoundary
	}
	gatewayKey := hashBytes(gateway.RawSubjectPublicKeyInfo)
	if stockKey == gatewayKey {
		return ErrBoundary
	}
	seen := map[string]bool{stockKey: true, gatewayKey: true}
	for _, name := range p.Providers {
		for _, role := range []string{"maintenance", "stock"} {
			prefix := "provider-" + name + "-" + role + "-"
			key, leaf, err := initialProviderTLSIdentity(files[prefix+"ca.pem"], files[prefix+"cert.pem"], files[prefix+"key.pem"], true)
			if err != nil || seen[key] || leaf != p.RoleLeafPins[name+"-"+role] || initialVerifyGatewayTrust(files["gateway-server-cert.pem"], files[prefix+"ca.pem"], p.GatewayServerLeafSHA256) != nil {
				return ErrBoundary
			}
			seen[key] = true
		}
	}
	return nil
}
func initialStageExpected(base map[string][]byte, p InitialProviderTransitionConfig, controller string, tlsFiles map[string][]byte) (map[string][]byte, error) {
	if !validInitialProviderRecipe(p) || !stockUUID(controller) || len(tlsFiles) != len(initialProviderTLSNames(p.Providers))+1 || initialValidateTLS(base, tlsFiles, p) != nil {
		return nil, ErrBoundary
	}
	stock, err := initialRenderStock(base["garm.toml"], p)
	if err != nil {
		return nil, ErrBoundary
	}
	files := map[string][]byte{"garm.toml": stock, "api-cert.pem": base["api-cert.pem"], "api-key.pem": base["api-key.pem"]}
	for _, name := range p.Providers {
		raw, err := EncodeManagedNativeOriginalProviderCredentials(name, controller)
		if err != nil {
			return nil, ErrBoundary
		}
		files["provider-"+name+".json"] = raw
	}
	for _, name := range initialProviderTLSNames(p.Providers) {
		raw, ok := tlsFiles[name]
		if !ok {
			return nil, ErrBoundary
		}
		files[name] = raw
	}
	return files, nil
}
func initialEnableVerity(path string) error {
	file, err := os.OpenFile(path, os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return ErrBoundary
	}
	defer file.Close()
	arg := unix.FsverityEnableArg{Version: 1, Hash_algorithm: unix.FS_VERITY_HASH_ALG_SHA256, Block_size: 4096}
	_, _, errno := unix.Syscall(unix.SYS_IOCTL, file.Fd(), uintptr(unix.FS_IOC_ENABLE_VERITY), uintptr(unsafe.Pointer(&arg)))
	runtime.KeepAlive(file)
	if errno != 0 {
		return ErrBoundary
	}
	if _, err := measuredFileIdentity(file); err != nil {
		return ErrBoundary
	}
	return file.Sync()
}
func initialProviderInputFiles(p InitialProviderTransitionConfig) (map[string][]byte, error) {
	path := filepath.Join(p.Boundary.AdminSecretDirectory, initialTLSInputName)
	input, err := openBootstrapFiles(path, 0)
	if err != nil {
		return nil, ErrBoundary
	}
	defer input.root.Close()
	names := append(initialProviderTLSNames(p.Providers), "gateway-server-cert.pem")
	if initialDirNamesExact(input.root, names) != nil {
		return nil, ErrBoundary
	}
	files := map[string][]byte{}
	for _, name := range names {
		raw, _, err := providerFile(input.root, name, 64<<10, 0, false)
		if err != nil {
			return nil, ErrBoundary
		}
		files[name] = raw
	}
	return files, nil
}
func initialProviderExecutable(s Specification, p InitialProviderTransitionConfig, stock initialStockZeroObservation) error {
	return verifyProviderExecutableAtPID(stock.PID, p.BridgeSHA256)
}

func verifyProviderExecutableAtPID(pid int, bridgeSHA256 string) error {
	root, err := os.OpenRoot(fmt.Sprintf("/proc/%d/root", pid))
	if err != nil {
		return ErrBoundary
	}
	defer root.Close()
	if _, err := providerExecutable(root, "usr/local/bin/capacity-provider", bridgeSHA256); err != nil {
		return ErrBoundary
	}
	command, err := boundedRead(fmt.Sprintf("/proc/%d/cmdline", pid), 8192)
	if err != nil || !bytes.Equal(command, []byte("/bin/garm\x00--config\x00/etc/garm/garm.toml\x00")) {
		return ErrBoundary
	}
	return nil
}
func initialLoadedProviders(ctx context.Context, s *Session, names []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.revoked || s.token == "" {
		return ErrBoundary
	}
	raw, err := s.exchangeCollection(ctx, httpMethodGet, "/api/v1/providers", s.token, nil, true)
	if err != nil {
		return ErrBoundary
	}
	return initialProviderListMatches(raw, names)
}

const httpMethodGet = "GET"

func initialProviderListMatches(raw []byte, names []string) error {
	if len(bytes.TrimSpace(raw)) == 0 || bytes.TrimSpace(raw)[0] != '[' {
		return ErrBoundary
	}
	var rows []json.RawMessage
	if json.Unmarshal(raw, &rows) != nil || len(rows) != len(names) {
		return ErrBoundary
	}
	expected := map[string]bool{}
	for _, name := range names {
		expected[name] = true
	}
	for _, row := range rows {
		var fields struct {
			Name        string `json:"name"`
			Type        string `json:"type"`
			Description string `json:"description,omitempty"`
		}
		d := json.NewDecoder(bytes.NewReader(row))
		d.DisallowUnknownFields()
		if d.Decode(&fields) != nil || d.Decode(new(any)) != io.EOF || !expected[fields.Name] || fields.Type != "external" {
			return ErrBoundary
		}
		d = json.NewDecoder(bytes.NewReader(row))
		token, err := d.Token()
		if err != nil || token != json.Delim('{') {
			return ErrBoundary
		}
		seen := map[string]bool{}
		for d.More() {
			token, err := d.Token()
			key, ok := token.(string)
			if err != nil || !ok || seen[key] || (key != "name" && key != "type" && key != "description") {
				return ErrBoundary
			}
			seen[key] = true
			var value json.RawMessage
			if d.Decode(&value) != nil {
				return ErrBoundary
			}
		}
		delete(expected, fields.Name)
	}
	return nil
}

// PrepareInitialProviderStage writes only a new private sibling directory. It
// does not restart anything, change the live stock mount, or enable a gateway.
// Unsupported fs-verity leaves a partial private stage and fails closed.
func PrepareInitialProviderStage(ctx context.Context, p InitialProviderTransitionConfig) error {
	if ctx == nil || ctx.Err() != nil || os.Geteuid() != 0 || !validInitialProviderRecipe(p) {
		return ErrBoundary
	}
	s, err := OpenSession(ctx, p.Boundary)
	if err != nil {
		return ErrBoundary
	}
	defer s.Close()
	if verifyInitialControllerURLReceipt(ctx, s, true) != nil {
		return ErrBoundary
	}
	stock, err := s.observeInitialStockResources(ctx)
	if err != nil || initialProviderExecutable(p.Boundary, p, stock) != nil || initialLoadedProviders(ctx, s, nil) != nil {
		return ErrBoundary
	}
	daemon, err := openRestartDocker(p.Boundary.DockerSocket)
	if err != nil {
		return ErrBoundary
	}
	defer daemon.transport.CloseIdleConnections()
	if initialInternalNetwork(ctx, daemon, p, true) != nil {
		return ErrBoundary
	}
	files, err := openBootstrapFiles(p.Boundary.AdminSecretDirectory, 0)
	if err != nil {
		return ErrBoundary
	}
	defer files.root.Close()
	if _, err := files.root.Lstat("initial-provider-transition-intent.json"); !os.IsNotExist(err) {
		return ErrBoundary
	}
	parent := filepath.Dir(p.Boundary.AdminSecretDirectory)
	base, _, err := initialReadBase(filepath.Join(parent, "garm-config"))
	if err != nil {
		return ErrBoundary
	}
	tlsFiles, err := initialProviderInputFiles(p)
	if err != nil {
		return ErrBoundary
	}
	expected, err := initialStageExpected(base, p, stock.ControllerUUID, tlsFiles)
	if err != nil {
		return ErrBoundary
	}
	stage := filepath.Join(parent, initialStageName)
	if os.Mkdir(stage, 0700) != nil || os.Chown(stage, 65530, 65530) != nil {
		return ErrBoundary
	}
	for name, raw := range expected {
		path := filepath.Join(stage, name)
		if exclusiveFile(path, raw, 65530) != nil || initialEnableVerity(path) != nil {
			return ErrBoundary
		}
	}
	directory, err := os.Open(stage)
	if err != nil {
		return ErrBoundary
	}
	defer directory.Close()
	if directory.Sync() != nil {
		return ErrBoundary
	}
	rootDir, err := os.Open(parent)
	if err != nil {
		return ErrBoundary
	}
	defer rootDir.Close()
	if rootDir.Sync() != nil {
		return ErrBoundary
	}
	_, err = initialReadStage(p, stock.ControllerUUID)
	return err
}

func initialReadStage(p InitialProviderTransitionConfig, controller string) (initialProviderStageBinding, error) {
	parent := filepath.Dir(p.Boundary.AdminSecretDirectory)
	base, baseDigest, err := initialReadBase(filepath.Join(parent, "garm-config"))
	if err != nil {
		return initialProviderStageBinding{}, ErrBoundary
	}
	stage := filepath.Join(parent, initialStageName)
	sealed, err := measureSealedDirectory(stage)
	if err != nil || validateSealedConfigSet(sealed, p.Providers) != nil {
		return initialProviderStageBinding{}, ErrBoundary
	}
	root, err := os.OpenRoot(stage)
	if err != nil {
		return initialProviderStageBinding{}, ErrBoundary
	}
	defer root.Close()
	tlsFiles := map[string][]byte{}
	for _, name := range initialProviderTLSNames(p.Providers) {
		raw, _, err := providerFile(root, name, 64<<10, 65530, false)
		if err != nil {
			return initialProviderStageBinding{}, ErrBoundary
		}
		tlsFiles[name] = raw
	}
	input, err := initialProviderInputFiles(p)
	if err != nil {
		return initialProviderStageBinding{}, ErrBoundary
	}
	tlsFiles["gateway-server-cert.pem"] = input["gateway-server-cert.pem"]
	expected, err := initialStageExpected(base, p, controller, tlsFiles)
	if err != nil {
		return initialProviderStageBinding{}, ErrBoundary
	}
	for name, value := range expected {
		raw, _, err := providerFile(root, name, 1<<20, 65530, false)
		if err != nil || !bytes.Equal(raw, value) {
			return initialProviderStageBinding{}, ErrBoundary
		}
	}
	after, err := measureSealedDirectory(stage)
	if err != nil || !reflect.DeepEqual(sealed, after) {
		return initialProviderStageBinding{}, ErrBoundary
	}
	return initialProviderStageBinding{Names: append([]string(nil), p.Providers...), RoleLeafPins: p.RoleLeafPins, InternalNetworkID: p.InternalNetworkID, GatewayServerLeafSHA256: p.GatewayServerLeafSHA256, BridgeSHA256: p.BridgeSHA256, ApprovedStockProxy: p.ApprovedStockProxy, BaseDigest: baseDigest, Sealed: sealed}, nil
}

// Docker inspect enumerates a mount map. Only ordering is insignificant.
// Sort a copy so a comparison cannot rewrite the original observation.
func initialDefinitionHash(c container) string {
	c.State = container{}.State
	c.NetworkSettings = nil // checked separately at every step
	c.Mounts = slices.Clone(c.Mounts)
	sort.Slice(c.Mounts, func(i, j int) bool { return c.Mounts[i].Destination < c.Mounts[j].Destination })
	for i := 1; i < len(c.Mounts); i++ {
		if c.Mounts[i].Destination == c.Mounts[i-1].Destination {
			return ""
		}
	}
	raw, err := json.Marshal(c)
	if err != nil {
		return ""
	}
	return hashBytes(raw)
}

func initialRunningAt(index int) ([3]bool, error) {
	states := [][3]bool{{true, true, true}, {true, true, false}, {true, false, false}, {false, false, false}, {false, false, false}, {true, false, false}, {true, true, false}, {true, true, true}}
	if index < 0 || index >= len(states) {
		return [3]bool{}, ErrBoundary
	}
	return states[index], nil
}

type initialNetworkResponse struct {
	ID, Name, Driver, Scope       string
	Internal, Ingress, EnableIPv6 bool
	Containers                    map[string]json.RawMessage
	Labels                        map[string]string
	IPAM                          struct {
		Config []struct{ Subnet, Gateway string }
	}
}

var initialNetworkName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)

func initialReadDockerJSON(ctx context.Context, daemon *restartDocker, path string, out any) error {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, "http://docker"+path, nil)
	if err != nil {
		return ErrBoundary
	}
	response, err := daemon.client.Do(request)
	if err != nil {
		return ErrBoundary
	}
	defer response.Body.Close()
	if response.StatusCode != 200 {
		return ErrBoundary
	}
	raw, err := io.ReadAll(io.LimitReader(response.Body, 4<<20+1))
	if err != nil || len(raw) > 4<<20 || json.Unmarshal(raw, out) != nil {
		return ErrBoundary
	}
	return nil
}
func initialValidateNetwork(n initialNetworkResponse, pinnedID, stockID, mode string, running bool) error {
	if n.ID != pinnedID || !digest.MatchString(n.ID) || !initialNetworkName.MatchString(mode) || (mode != n.ID && mode != n.Name) || n.Driver != "bridge" || n.Scope != "local" || !n.Internal || n.Ingress || n.EnableIPv6 || len(n.Containers) > 1 || n.Labels["capacity.disposable-stock-egress"] != "true" || len(n.IPAM.Config) != 1 {
		return ErrBoundary
	}
	prefix, err := netip.ParsePrefix(n.IPAM.Config[0].Subnet)
	gateway, gerr := netip.ParseAddr(n.IPAM.Config[0].Gateway)
	if err != nil || gerr != nil || !prefix.Addr().Is4() || !prefix.Addr().IsPrivate() || prefix != prefix.Masked() || !gateway.Is4() || !gateway.IsPrivate() || !prefix.Contains(gateway) {
		return ErrBoundary
	}
	for id := range n.Containers {
		if id != stockID {
			return ErrBoundary
		}
	}
	if running && len(n.Containers) != 1 {
		return ErrBoundary
	}
	return nil
}
func initialInternalNetwork(ctx context.Context, daemon *restartDocker, p InitialProviderTransitionConfig, running bool) error {
	var stock struct {
		ID              string
		HostConfig      struct{ NetworkMode string }
		NetworkSettings struct {
			Networks map[string]struct{ NetworkID string }
		}
	}
	if !digest.MatchString(p.InternalNetworkID) || initialReadDockerJSON(ctx, daemon, "/containers/"+p.Boundary.GarmID+"/json", &stock) != nil || stock.ID != p.Boundary.GarmID || !initialNetworkName.MatchString(stock.HostConfig.NetworkMode) || len(stock.NetworkSettings.Networks) > 1 || (running && len(stock.NetworkSettings.Networks) != 1) {
		return ErrBoundary
	}
	for _, network := range stock.NetworkSettings.Networks {
		if network.NetworkID != p.InternalNetworkID {
			return ErrBoundary
		}
	}
	var n initialNetworkResponse
	if initialReadDockerJSON(ctx, daemon, "/networks/"+p.InternalNetworkID, &n) != nil {
		return ErrBoundary
	}
	return initialValidateNetwork(n, p.InternalNetworkID, p.Boundary.GarmID, stock.HostConfig.NetworkMode, running)
}

type initialRuntimeTracking struct {
	Original        initialStockZeroObservation
	OriginalStarted [3]string
	FreshPIDs       [3]int
	FreshStarts     [3]uint64
}

func (r *initialRuntimeTracking) check(i, index, pid int, start uint64) error {
	if r == nil || i < 0 || i >= 3 || pid <= 1 || start == 0 {
		return ErrBoundary
	}
	if index < 4 {
		if pid != r.Original.ContainerPIDs[i] || start != r.Original.ContainerStarts[i] {
			return ErrBoundary
		}
		return nil
	}
	if pid == r.Original.ContainerPIDs[i] && start == r.Original.ContainerStarts[i] {
		return ErrBoundary
	}
	if r.FreshPIDs[i] == 0 && r.FreshStarts[i] == 0 {
		r.FreshPIDs[i] = pid
		r.FreshStarts[i] = start
		return nil
	}
	if r.FreshPIDs[i] != pid || r.FreshStarts[i] != start {
		return ErrBoundary
	}
	return nil
}
func initialInspectStep(ctx context.Context, daemon *restartDocker, p InitialProviderTransitionConfig, defs [3]string, index int, tracking *initialRuntimeTracking) error {
	want, err := initialRunningAt(index)
	if err != nil {
		return providerFailure(index, "inspect", "step")
	}
	for i, id := range []string{p.Boundary.GarmID, p.Boundary.ControllerID, p.Boundary.IngressID} {
		role := [3]string{"stock", "gateway", "ingress"}[i]
		row, err := daemon.inspect(ctx, id)
		if err != nil {
			return providerFailure(index, "inspect", role+"-read")
		}
		if !digest.MatchString(defs[i]) || initialDefinitionHash(row) != defs[i] {
			return providerFailure(index, "inspect", role+"-definition")
		}
		if row.State.Running != want[i] || row.State.Paused || row.State.Dead || row.State.Restarting ||
			(want[i] && row.State.Status != "running") || (!want[i] && (row.State.Pid != 0 || row.State.Status != "exited")) {
			return providerFailure(index, "inspect", role+"-state")
		}
		// Docker retains StartedAt on exit. Detect an intervening start/stop
		// even when no PID is available to inspect at recovery.
		if tracking == nil || row.State.StartedAt == "" || (index < 5+i && row.State.StartedAt != tracking.OriginalStarted[i]) {
			return providerFailure(index, "inspect", role+"-start-time")
		}
		if row.NetworkSettings == nil {
			return providerFailure(index, "inspect", role+"-network")
		}
		for _, bindings := range row.NetworkSettings.Ports {
			if len(bindings) > 0 {
				return providerFailure(index, "inspect", role+"-published")
			}
		}
		if want[i] {
			start, err := processStartTime(row.State.Pid)
			if err != nil || tracking.check(i, index, row.State.Pid, start) != nil {
				return providerFailure(index, "inspect", role+"-generation")
			}
		}
	}
	if initialInternalNetwork(ctx, daemon, p, want[0]) != nil {
		return providerFailure(index, "inspect", "internal-network")
	}
	if initialGatewayAbsent(p.Boundary) != nil {
		return providerFailure(index, "inspect", "gateway-absence")
	}
	return nil
}
func initialSwapStage(parent string) error {
	d, err := os.OpenFile(parent, os.O_RDONLY|syscall.O_DIRECTORY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return ErrBoundary
	}
	defer d.Close()
	if unix.Renameat2(int(d.Fd()), "garm-config", int(d.Fd()), initialStageName, unix.RENAME_EXCHANGE) != nil {
		return ErrBoundary
	}
	return d.Sync()
}

// InstallInitialProviders is an explicit one-shot pre-enrollment operation. It
// stops and starts the same reviewed immutable definitions, atomically exchanges
// the stock mount directory with a sealed private sibling, then independently
// proves the fresh authenticated stock loaded both native providers. It grants no
// admission or writer activation. No failed or partial attempt may be retried.
func InstallInitialProviders(ctx context.Context, p InitialProviderTransitionConfig) error {
	if ctx == nil || ctx.Err() != nil || os.Geteuid() != 0 || !validInitialProviderRecipe(p) {
		return providerFailure(0, "preflight", "recipe")
	}
	s, err := OpenSession(ctx, p.Boundary)
	if err != nil {
		return providerFailure(0, "preflight", "session")
	}
	defer s.Close()
	if verifyInitialControllerURLReceipt(ctx, s, true) != nil {
		return providerFailure(0, "preflight", "commissioned-urls")
	}
	stock, err := s.observeInitialStockResources(ctx)
	if err != nil || initialProviderExecutable(p.Boundary, p, stock) != nil || initialLoadedProviders(ctx, s, nil) != nil {
		return providerFailure(0, "preflight", "empty-stock")
	}
	stage, err := initialReadStage(p, stock.ControllerUUID)
	if err != nil {
		return providerFailure(0, "preflight", "stage")
	}
	files, err := openBootstrapFiles(p.Boundary.AdminSecretDirectory, 0)
	if err != nil {
		return providerFailure(0, "preflight", "admin-directory")
	}
	defer files.root.Close()
	lock, err := lockProviderTransition(files)
	if err != nil {
		return providerFailure(0, "intent", "exclusive-lock")
	}
	defer lock.Close()
	daemon, err := openRestartDocker(p.Boundary.DockerSocket)
	if err != nil {
		return providerFailure(0, "preflight", "daemon")
	}
	defer daemon.transport.CloseIdleConnections()
	var defs [3]container
	for i, id := range []string{p.Boundary.GarmID, p.Boundary.ControllerID, p.Boundary.IngressID} {
		defs[i], err = daemon.inspect(ctx, id)
		if err != nil {
			return providerFailure(0, "preflight", "definition-read")
		}
	}
	if validateContainers(p.Boundary, defs) != nil || initialInternalNetwork(ctx, daemon, p, true) != nil {
		return providerFailure(0, "preflight", "topology")
	}
	before, err := s.observeInitialStockResources(ctx)
	if err != nil || before != stock {
		return providerFailure(0, "preflight", "stock-generation")
	}
	r, err := newInitialProviderJournal(p.Boundary, stock)
	if err != nil {
		return providerFailure(0, "preflight", "journal")
	}
	r.Stage = &stage
	proof, err := observeInitialFreshStockProof(ctx, s, p.InternalNetworkID)
	if err != nil {
		return providerFailure(0, "preflight", "stock-proof")
	}
	proofHash, err := initialFreshProofDigest(proof)
	urls, ca, reviewErr := commissionedControllerEvidence(files, p.Boundary)
	if err != nil || reviewErr != nil || !proof.ControllerURLState.matches(urls.Review, ca) || proof.Generation != urls.Review.Generation || proof.Generation != providerOriginalGeneration(r) || proof.ProviderEmptyBaseSHA256 != stage.BaseDigest {
		return providerFailure(0, "preflight", "proof-binding")
	}
	r.Version = providerTransitionV2
	r.Evidence = &initialProviderEvidence{StockProofSHA256: proofHash, ReviewSHA256: urls.ReviewSHA256, ReviewerSPKISHA256: urls.ReviewerSPKISHA256}
	for i, row := range defs {
		r.Evidence.Definitions[i] = initialDefinitionHash(row)
		r.Evidence.Started[i] = row.State.StartedAt
	}
	if persistInitialProviderIntent(files, r) != nil {
		return providerFailure(0, "intent", "exclusive-write")
	}
	return continueProviderTransition(ctx, files, daemon, p, providerPrefix{Journal: r, Tracking: initialRuntimeTracking{Original: stock, OriginalStarted: r.Evidence.Started}})
}

func continueProviderTransition(ctx context.Context, files *bootstrapFiles, daemon *restartDocker, p InitialProviderTransitionConfig, prefix providerPrefix) error {
	r, index := prefix.Journal, prefix.Cursor
	stage, stock, tracking := *r.Stage, r.Stock, &prefix.Tracking
	expected := InitialProviderTransitionConfig{Boundary: r.Spec, Providers: stage.Names, BridgeSHA256: stage.BridgeSHA256, ApprovedStockProxy: stage.ApprovedStockProxy, RoleLeafPins: stage.RoleLeafPins, InternalNetworkID: stage.InternalNetworkID, GatewayServerLeafSHA256: stage.GatewayServerLeafSHA256}
	if !reflect.DeepEqual(p, expected) || validateSealedConfigSet(stage.Sealed, stage.Names) != nil {
		return providerFailure(index, "precheck", "recipe-binding")
	}
	check := func(ctx context.Context, _ initialProviderOperation) error {
		if index == 0 {
			live, err := Observe(ctx, p.Boundary)
			if err != nil || live.containerPIDs != stock.ContainerPIDs || live.containerStarts != stock.ContainerStarts || live.namespace != stock.Namespace {
				return providerFailure(index, "precheck", "original-generation")
			}
		}
		if err := checkProviderSource(ctx, r, index); err != nil {
			return err
		}
		if err := checkProviderStage(p, r, index); err != nil {
			return err
		}
		return initialInspectStep(ctx, daemon, p, r.Evidence.Definitions, index, tracking)
	}
	effect := func(ctx context.Context, op initialProviderOperation) error {
		if op.Kind == "install-sealed-provider-config" {
			if index != 3 || initialSwapStage(filepath.Dir(p.Boundary.AdminSecretDirectory)) != nil {
				return providerFailure(index, "dispatch", "sealed-exchange")
			}
		} else if daemon.transition(ctx, restartStep{Container: op.Container, Action: op.Kind}) != nil {
			return providerFailure(index, "dispatch", "docker-transition")
		}
		index++
		if err := initialInspectStep(ctx, daemon, p, r.Evidence.Definitions, index, tracking); err != nil {
			return providerPhase(index-1, "confirmation", err)
		}
		return nil
	}
	if index == len(r.Operations) {
		if err := check(ctx, initialProviderOperation{}); err != nil {
			return providerPhase(index, "precheck", err)
		}
	}
	if !prefix.Returned {
		if err := runInitialProviderSuffix(ctx, files, r, index, tracking, check, effect); err != nil {
			return err
		}
	}
	fresh, err := waitRestartSession(ctx, p.Boundary)
	if err != nil {
		return providerFailure(7, "postflight", "session")
	}
	defer fresh.Close()
	after, err := fresh.observeInitialStockResources(ctx)
	if err != nil || after.StockID != stock.StockID || after.ControllerUUID != stock.ControllerUUID || initialProviderExecutable(p.Boundary, p, after) != nil || initialLoadedProviders(ctx, fresh, p.Providers) != nil {
		return providerFailure(7, "postflight", "loaded-stock")
	}
	for i := 0; i < 3; i++ {
		if after.ContainerPIDs[i] == stock.ContainerPIDs[i] && after.ContainerStarts[i] == stock.ContainerStarts[i] {
			return providerFailure(7, "postflight", "process-generation")
		}
	}
	live, err := measureStockConfiguration(p.Boundary)
	if err != nil || !reflect.DeepEqual(stage.Sealed, live) {
		return providerFailure(7, "postflight", "host-seals")
	}
	mounted, err := measureSealedDirectory(fmt.Sprintf("/proc/%d/root/etc/garm", after.PID))
	if err != nil || !reflect.DeepEqual(stage.Sealed, mounted) {
		return providerFailure(7, "postflight", "mounted-seals")
	}
	final, err := fresh.observeInitialStockResources(ctx)
	if err != nil || final != after || final.ContainerPIDs != tracking.FreshPIDs || final.ContainerStarts != tracking.FreshStarts || initialInternalNetwork(ctx, daemon, p, true) != nil {
		return providerFailure(7, "postflight", "final-stock")
	}
	hostDB, _, err := initialStockFileInfo(filepath.Join(filepath.Dir(p.Boundary.AdminSecretDirectory), "garm-state", "garm.db"))
	if err != nil || initialStockOpenDB(final.PID, hostDB) != nil {
		return providerFailure(7, "postflight", "open-stock-database")
	}
	// Original data and config are retained in their private sibling path; no
	// compensating action is attempted after an uncertain or failed operation.
	if err := check(ctx, initialProviderOperation{}); err != nil {
		return providerPhase(7, "postflight", err)
	}
	if ctx.Err() != nil || files.create("initial-provider-transition-complete.json", initialProviderTransitionReceipt{Stock: final, Stage: stage}) != nil {
		return providerFailure(7, "completion", "exclusive-write")
	}
	return nil
}

// initialProviderTransitionReceipt is private and records observations, not a
// transferable activation capability. A later caller must reobserve every
// relevant current runtime boundary before using it.
type initialProviderTransitionReceipt struct {
	Stock initialStockZeroObservation
	Stage initialProviderStageBinding
}

func readInitialProviderTransitionEvidence(files *bootstrapFiles, spec Specification) (initialProviderTransitionReceipt, error) {
	if files == nil || files.root.Name() != spec.AdminSecretDirectory {
		return initialProviderTransitionReceipt{}, ErrBoundary
	}
	var r initialProviderTransitionReceipt
	var intent initialProviderJournal
	var returned string
	if files.read("initial-provider-transition-intent.json", &intent) != nil || files.read("initial-provider-transition-effects-returned.json", &returned) != nil || files.read("initial-provider-transition-complete.json", &r) != nil || !validInitialProviderJournal(intent) || intent.Completed != 0 || intent.Pending || intent.Stage == nil || !reflect.DeepEqual(intent.Spec, spec) || !reflect.DeepEqual(*intent.Stage, r.Stage) || intent.Stock.StockID != r.Stock.StockID || intent.Stock.ControllerUUID != r.Stock.ControllerUUID || r.Stock.StockID != spec.GarmID || !stockUUID(r.Stock.ControllerUUID) {
		return initialProviderTransitionReceipt{}, ErrBoundary
	}
	raw, err := json.Marshal(intent)
	if err != nil || returned != hashBytes(raw) {
		return initialProviderTransitionReceipt{}, ErrBoundary
	}
	for i, op := range intent.Operations {
		expected := initialProviderJournalEvent{Intent: returned, Index: i, Operation: op}
		var pending, confirmed initialProviderJournalEvent
		if files.read(fmt.Sprintf("initial-provider-transition-%d-pending.json", i), &pending) != nil || files.read(fmt.Sprintf("initial-provider-transition-%d-confirmed.json", i), &confirmed) != nil || pending != expected {
			return initialProviderTransitionReceipt{}, ErrBoundary
		}
		if intent.Evidence != nil && i >= 4 {
			expected.PID, expected.Start = r.Stock.ContainerPIDs[i-4], r.Stock.ContainerStarts[i-4]
		}
		if confirmed != expected {
			return initialProviderTransitionReceipt{}, ErrBoundary
		}
	}
	for i := 0; i < 3; i++ {
		if r.Stock.ContainerPIDs[i] <= 1 || r.Stock.ContainerStarts[i] == 0 || intent.Stock.ContainerPIDs[i] <= 1 || intent.Stock.ContainerStarts[i] == 0 || (intent.Stock.ContainerPIDs[i] == r.Stock.ContainerPIDs[i] && intent.Stock.ContainerStarts[i] == r.Stock.ContainerStarts[i]) {
			return initialProviderTransitionReceipt{}, ErrBoundary
		}
	}
	return r, nil
}

// verifyInitialProviderTransitionComplete is required immediately before a
// first credential POST. It rejects every historical completion whose exact
// generation, sealed mount, binary, network or empty stock has drifted.
func verifyInitialProviderTransitionComplete(ctx context.Context, s *Session) error {
	if ctx == nil || ctx.Err() != nil || s == nil || os.Geteuid() != 0 {
		return ErrBoundary
	}
	files, err := openBootstrapFiles(s.spec.AdminSecretDirectory, 0)
	if err != nil {
		return ErrBoundary
	}
	defer files.root.Close()
	if verifyInitialControllerURLReceipt(ctx, s, false) != nil {
		return ErrBoundary
	}
	receipt, err := readInitialProviderTransitionEvidence(files, s.spec)
	if err != nil {
		return ErrBoundary
	}
	stage := receipt.Stage
	recipe := InitialProviderTransitionConfig{Boundary: s.spec, Providers: stage.Names, BridgeSHA256: stage.BridgeSHA256, ApprovedStockProxy: stage.ApprovedStockProxy, RoleLeafPins: stage.RoleLeafPins, InternalNetworkID: stage.InternalNetworkID, GatewayServerLeafSHA256: stage.GatewayServerLeafSHA256}
	if !validInitialProviderRecipe(recipe) || validateSealedConfigSet(stage.Sealed, stage.Names) != nil {
		return ErrBoundary
	}
	before, err := s.observeInitialStockResources(ctx)
	if err != nil || before != receipt.Stock || initialProviderExecutable(s.spec, recipe, before) != nil || initialLoadedProviders(ctx, s, stage.Names) != nil {
		return ErrBoundary
	}
	live, err := measureStockConfiguration(s.spec)
	if err != nil || !reflect.DeepEqual(live, stage.Sealed) {
		return ErrBoundary
	}
	mounted, err := measureSealedDirectory(fmt.Sprintf("/proc/%d/root/etc/garm", before.PID))
	if err != nil || !reflect.DeepEqual(mounted, stage.Sealed) {
		return ErrBoundary
	}
	daemon, err := openRestartDocker(s.spec.DockerSocket)
	if err != nil {
		return ErrBoundary
	}
	defer daemon.transport.CloseIdleConnections()
	if initialInternalNetwork(ctx, daemon, recipe, true) != nil {
		return ErrBoundary
	}
	after, err := s.observeInitialStockResources(ctx)
	if err != nil || after != before {
		return ErrBoundary
	}
	afterReceipt, err := readInitialProviderTransitionEvidence(files, s.spec)
	if err != nil || !reflect.DeepEqual(afterReceipt, receipt) {
		return ErrBoundary
	}
	return nil
}

// InspectInitialProviderStage is a read-only mounted stage preflight before the
// exclusive transition intent is created; it cannot stop/start anything.
func InspectInitialProviderStage(ctx context.Context, p InitialProviderTransitionConfig) error {
	if ctx == nil || ctx.Err() != nil || os.Geteuid() != 0 || !validInitialProviderRecipe(p) {
		return ErrBoundary
	}
	s, err := OpenSession(ctx, p.Boundary)
	if err != nil {
		return ErrBoundary
	}
	defer s.Close()
	if verifyInitialControllerURLReceipt(ctx, s, true) != nil {
		return ErrBoundary
	}
	before, err := s.observeInitialStockResources(ctx)
	if err != nil || initialProviderExecutable(p.Boundary, p, before) != nil || initialLoadedProviders(ctx, s, nil) != nil {
		return ErrBoundary
	}
	stage, err := initialReadStage(p, before.ControllerUUID)
	if err != nil {
		return ErrBoundary
	}
	daemon, err := openRestartDocker(p.Boundary.DockerSocket)
	if err != nil {
		return ErrBoundary
	}
	defer daemon.transport.CloseIdleConnections()
	if initialInternalNetwork(ctx, daemon, p, true) != nil {
		return ErrBoundary
	}
	after, err := s.observeInitialStockResources(ctx)
	if err != nil || after != before {
		return ErrBoundary
	}
	stagedAgain, err := initialReadStage(p, before.ControllerUUID)
	if err != nil || !reflect.DeepEqual(stagedAgain, stage) {
		return ErrBoundary
	}
	return nil
}
