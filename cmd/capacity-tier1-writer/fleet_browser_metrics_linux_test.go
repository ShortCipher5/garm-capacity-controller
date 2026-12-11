//go:build linux && fleet_browser_fixture

package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/ShortCipher5/garm-capacity-controller/internal/hostinventory"
	"github.com/ShortCipher5/garm-capacity-controller/internal/hostmetrics"
	"github.com/ShortCipher5/garm-capacity-controller/internal/sshinventory"
	"golang.org/x/crypto/ssh"
)

func browserMetricsKey(t *testing.T) (ed25519.PublicKey, ed25519.PrivateKey, ssh.Signer) {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	signer, err := ssh.NewSignerFromKey(private)
	if err != nil {
		t.Fatal(err)
	}
	return public, private, signer
}

func startBrowserMetricsFixture(t *testing.T, sequence int64) hostmetrics.FleetConfiguration {
	t.Helper()
	_, _, host := browserMetricsKey(t)
	_, identityKey, identity := browserMetricsKey(t)
	measurementKey, measurementSigner, _ := browserMetricsKey(t)
	key, err := ssh.MarshalPrivateKey(identityKey, "disposable browser inventory client")
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "inventory-key.pem")
	if err := os.WriteFile(path, pem.EncodeToMemory(key), 0600); err != nil {
		t.Fatal(err)
	}
	server := &ssh.ServerConfig{PublicKeyCallback: func(meta ssh.ConnMetadata, key ssh.PublicKey) (*ssh.Permissions, error) {
		if meta.User() != "garm-inventory" || !bytes.Equal(key.Marshal(), identity.PublicKey().Marshal()) {
			return nil, errors.New("inventory key refused")
		}
		return nil, nil
	}}
	server.AddHostKey(host)
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			conn, err := listener.Accept()
			if err != nil {
				return
			}
			go serveBrowserMetrics(conn, server, measurementSigner)
		}
	}()
	addr := listener.Addr().(*net.TCPAddr)
	return hostmetrics.FleetConfiguration{
		Hosts: map[string]hostmetrics.FleetOSSource{"host-a": {
			BindingSequence: sequence, Signer: hex.EncodeToString(measurementKey), Inventory: sshinventory.Config{
				Address: addr.IP.String(), Port: uint16(addr.Port), User: "garm-inventory", HostKey: string(ssh.MarshalAuthorizedKey(host.PublicKey())), CredentialRef: "fixture",
			},
		}},
		KeyFiles: map[string]string{"fixture": path},
	}
}

func serveBrowserMetrics(raw net.Conn, config *ssh.ServerConfig, key ed25519.PrivateKey) {
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(10 * time.Second))
	conn, channels, requests, err := ssh.NewServerConn(raw, config)
	if err != nil {
		return
	}
	defer conn.Close()
	go ssh.DiscardRequests(requests)
	for opening := range channels {
		if opening.ChannelType() != "session" {
			_ = opening.Reject(ssh.UnknownChannelType, "unsupported inventory channel")
			continue
		}
		channel, commands, err := opening.Accept()
		if err != nil {
			return
		}
		defer channel.Close()
		for cmd := range commands {
			var command struct{ Name string }
			if cmd.Type != "exec" || ssh.Unmarshal(cmd.Payload, &command) != nil || command.Name != hostinventory.SignedMetricsCommand {
				_ = cmd.Reply(false, nil)
				continue
			}
			_ = cmd.Reply(true, nil)
			nonce, err := io.ReadAll(io.LimitReader(channel, 66))
			if err != nil || len(nonce) != 65 || nonce[64] != '\n' {
				return
			}
			busy, load, read, write := uint64(3750), uint64(1250), uint64(2<<20), uint64(1<<20)
			ioStall := uint16(425)
			measurement, err := hostinventory.EncodeSignedMetrics(string(nonce[:64]), hostinventory.OSMetrics{
				ObservedUnixMillis: time.Now().UnixMilli(), CPUNonIdleBP: &busy, CPUWindowMillis: 1000, Load1Milli: &load,
				RootReadPerSecond: &read, RootWritePerSecond: &write, DiskWindowMillis: 1000, IOStallBP: &ioStall,
			}, key)
			if err != nil {
				return
			}
			_, _ = channel.Write(measurement)
			_, _ = channel.SendRequest("exit-status", false, ssh.Marshal(struct{ Code uint32 }{0}))
			return
		}
	}
}
