// Command signroutes belongs only on the isolated authority workstation.
package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"os"

	"github.com/ShortCipher5/garm-capacity-controller/internal/managedgarm"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
)

func main() {
	if len(os.Args) != 4 || (os.Args[1] != "initial" && os.Args[1] != "current") {
		fmt.Fprintln(os.Stderr, "usage: signroutes initial|current private-key.pem observation.json")
		os.Exit(2)
	}
	if run(os.Args[1] == "current", os.Args[2], os.Args[3]) != nil {
		fmt.Fprintln(os.Stderr, "route review failed; check private inputs, evidence and output paths")
		os.Exit(1)
	}
}
func write(name string, b []byte) error {
	f, err := os.OpenFile(name, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	if err != nil {
		return err
	}
	if _, err = f.Write(b); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}
func run(current bool, keyPath, reportPath string) error {
	b, err := securefiles.Read(keyPath, 4096)
	if err != nil {
		return err
	}
	defer clear(b)
	block, rest := pem.Decode(b)
	if block == nil || block.Type != "PRIVATE KEY" || len(rest) != 0 {
		return managedgarm.ErrBoundary
	}
	defer clear(block.Bytes)
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	key, ok := parsed.(ed25519.PrivateKey)
	if err != nil || !ok {
		return managedgarm.ErrBoundary
	}
	defer clear(key)
	report, err := securefiles.Read(reportPath, 1<<20)
	if err != nil {
		return err
	}
	const base = "controller-url-"
	prefix := base
	var original, signature, ca []byte
	if current {
		prefix += "current-"
		original, err = securefiles.Read(base+"review.json", 16384)
		if err != nil {
			return err
		}
		signature, err = securefiles.Read(base+"review.sig", 64)
	} else {
		ca, err = securefiles.Read(base+"ca.pem", 64<<10)
	}
	if err != nil {
		return err
	}
	certs, evidence := map[string][]byte{}, map[string][]byte{}
	for _, role := range []string{"metadata", "callback", "webhook"} {
		evidence[role], err = securefiles.Read(prefix+role+"-evidence.json", 16384)
		if err != nil {
			return err
		}
		if !current {
			certs[role], err = securefiles.Read(base+role+"-cert.pem", 64<<10)
			if err != nil {
				return err
			}
		}
	}
	raw, sig, pub, err := managedgarm.SignOfflineRouteReview(key, report, evidence, certs, ca, original, signature)
	if err != nil {
		return err
	}
	if !current && write(base+"review-public.pem", pub) != nil {
		return managedgarm.ErrBoundary
	}
	if write(prefix+"review.json", raw) != nil || write(prefix+"review.sig", sig) != nil {
		return managedgarm.ErrBoundary
	}
	public, _ := pem.Decode(pub)
	fmt.Printf("review_sha256 %x\nreviewer_spki_sha256 %x\n", sha256.Sum256(raw), sha256.Sum256(public.Bytes))
	return nil
}
