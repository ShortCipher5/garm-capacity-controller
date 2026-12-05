//go:build linux

package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"math/big"
	"testing"

	"github.com/ShortCipher5/garm-capacity-controller/internal/enrolledmonitoring"
	"github.com/ShortCipher5/garm-capacity-controller/internal/gatewayrpc"
	"golang.org/x/crypto/ssh"
)

func TestPrepareObserverPressureReviewBindingsDisabledAndRefusal(t *testing.T) {
	resolve := func(context.Context, string) (ssh.Signer, error) {
		t.Fatal("binding preparation attempted to resolve a sampler credential")
		return nil, nil
	}
	cohort := observerPressureFixture(t, "east", "192.0.2.10", 10)
	sources, err := prepareObserverPressureSources([]observerPressureCohort{cohort}, nil, nil, resolve)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := prepareObserverPressureReviewBindings(sources, nil, nil); got != nil || err != nil {
		t.Fatalf("omitted reviewer roster did not stay disabled: %v", err)
	}
	for name, inputs := range map[string][]observerPressureReviewerBinding{
		"foreign":           {{host: "west"}},
		"invalid transport": {{host: "east"}},
		"extra":             {{host: "east"}, {host: "west"}},
	} {
		t.Run(name, func(t *testing.T) {
			if got, err := prepareObserverPressureReviewBindings(sources, inputs, nil); got != nil || !errors.Is(err, gatewayrpc.ErrConfiguration) {
				t.Fatalf("invalid roster returned partial bindings: %v", err)
			}
		})
	}
	if err := (&observerPressureReviewBindings{}).refresh(t.Context(), "west"); !errors.Is(err, enrolledmonitoring.ErrUnavailable) {
		t.Fatalf("unknown host: %v", err)
	}
}

func TestPrepareObserverPressureReviewBindingsAcceptsExactRoster(t *testing.T) {
	c := observerPressureFixture(t, "east", "192.0.2.10", 10)
	sources, err := prepareObserverPressureSources([]observerPressureCohort{c}, nil, nil, func(context.Context, string) (ssh.Signer, error) {
		t.Fatal("unexpected credential access")
		return nil, nil
	})
	if err != nil {
		t.Fatal(err)
	}

	row := observerPressureReviewerBinding{"east", observerPressureReviewBindingEndpoint(t, 1), observerPressureReviewBindingEndpoint(t, 2)}
	got, err := prepareObserverPressureReviewBindings(sources, []observerPressureReviewerBinding{row}, nil)
	if got == nil || err != nil {
		t.Fatalf("exact roster refused: %v", err)
	}
	if _, err := sources.reviews["east"].Current(t.Context(), "east"); !errors.Is(err, enrolledmonitoring.ErrUnavailable) {
		t.Fatalf("preparation conferred authority: %v", err)
	}
	if got, err := prepareObserverPressureReviewBindings(sources, []observerPressureReviewerBinding{row}, []string{row.observer.ClientSPKI}); got != nil || !errors.Is(err, gatewayrpc.ErrConfiguration) {
		t.Fatalf("reserved pin reuse not rejected: %v", err)
	}
}

func observerPressureReviewBindingEndpoint(t *testing.T, i int) enrolledmonitoring.PressureReviewerTransport {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{SerialNumber: big.NewInt(int64(i)), IsCA: true, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, pub, priv)
	if err != nil {
		t.Fatal(err)
	}
	return enrolledmonitoring.PressureReviewerTransport{Address: fmt.Sprintf("127.0.0.1:%d", 20000+i), ServerName: "pressure.test", ServerSPKI: fmt.Sprintf("%064x", 100+i), ClientSPKI: observerPressureReviewerPin(pub), RootCertificatesDER: [][]byte{der}, ClientCertificate: tls.Certificate{Certificate: [][]byte{der}, PrivateKey: priv}}
}

func TestObserverPressureReviewBindingsReserveOtherHostsRoles(t *testing.T) {
	east := observerPressureFixture(t, "east", "192.0.2.10", 10)
	west := observerPressureFixture(t, "west", "192.0.2.11", 20)
	west.enrollmentReviewer = observerPressureFixturePublicKey(242)
	extra := observerPressureReviewBindingEndpoint(t, 10).ClientSPKI
	sources, err := prepareObserverPressureSources([]observerPressureCohort{east, west}, []string{extra}, nil, func(context.Context, string) (ssh.Signer, error) {
		t.Fatal("unexpected credential lookup")
		return nil, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	a := observerPressureReviewerBinding{"east", observerPressureReviewBindingEndpoint(t, 1), observerPressureReviewBindingEndpoint(t, 2)}
	b := observerPressureReviewerBinding{"west", observerPressureReviewBindingEndpoint(t, 3), observerPressureReviewBindingEndpoint(t, 4)}
	if got, err := prepareObserverPressureReviewBindings(sources, []observerPressureReviewerBinding{a, b}, nil); got == nil || err != nil {
		t.Fatalf("valid two-host roster rejected: %v", err)
	}
	for _, pin := range []string{west.monitoring.Enrollment.DaemonSPKISHA256, west.monitoring.Observer.ClientSPKISHA256, observerPressureReviewerPin(west.enrollmentReviewer), extra} {
		bad := a
		bad.observer.ServerSPKI = pin
		if got, err := prepareObserverPressureReviewBindings(sources, []observerPressureReviewerBinding{bad, b}, nil); got != nil || !errors.Is(err, gatewayrpc.ErrConfiguration) {
			t.Fatalf("cross-role pin collision was accepted: %v", err)
		}
	}
}
