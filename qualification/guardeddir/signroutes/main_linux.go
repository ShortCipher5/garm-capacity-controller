// Command signroutes belongs only on the isolated authority workstation.
package main

import (
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"

	"github.com/ShortCipher5/garm-capacity-controller/internal/managedgarm"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
)

func main() {
	if len(os.Args) != 4 || (os.Args[1] != "initial" && os.Args[1] != "current" && os.Args[1] != "enrolled" && os.Args[1] != "gateway-successor" && os.Args[1] != "gateway-successor-exclusion" && os.Args[1] != "gateway-successor-abort" && os.Args[1] != "gateway-successor-release" && os.Args[1] != "gateway-successor-recovery") {
		fmt.Fprintln(os.Stderr, "usage: signroutes initial|current|enrolled|gateway-successor|gateway-successor-exclusion|gateway-successor-abort|gateway-successor-release|gateway-successor-recovery private-key.pem observation.json")
		os.Exit(2)
	}
	if run(os.Args[1], os.Args[2], os.Args[3]) != nil {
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
func run(mode, keyPath, reportPath string) error {
	current := mode != "initial"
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
	if mode == "gateway-successor" || mode == "gateway-successor-exclusion" {
		writer, e := securefiles.Read("writer.json", 1<<20)
		if e != nil {
			return e
		}
		var raw, sig []byte
		if mode == "gateway-successor" {
			custody, err := securefiles.Read("custody.json", 4096)
			if err != nil {
				return err
			}
			raw, sig, e = managedgarm.SignGatewaySuccessorReview(key, report, writer, custody)
		} else {
			raw, sig, e = managedgarm.SignGatewaySuccessorExclusionReview(key, report, writer)
		}
		if e != nil {
			return e
		}
		if write("native-gateway-successor-review.json", raw) != nil || write("native-gateway-successor-review.sig", sig) != nil {
			return managedgarm.ErrBoundary
		}
		fmt.Printf("review_sha256 %x\n", sha256.Sum256(raw))
		return nil
	}
	if mode == "gateway-successor-abort" {
		writer, err := securefiles.Read("writer.json", 1<<20)
		if err != nil {
			return err
		}
		raw, sig, err := managedgarm.SignGatewaySuccessorAbort(key, report, writer)
		if err != nil {
			return err
		}
		var binding struct{ PlanSHA256 string }
		if json.Unmarshal(raw, &binding) != nil || len(binding.PlanSHA256) != 64 {
			return managedgarm.ErrBoundary
		}
		prefix := "native-gateway-successor-abort-" + binding.PlanSHA256 + "-"
		if write(prefix+"review.json", raw) != nil || write(prefix+"review.sig", sig) != nil || write(prefix+"writer.json", writer) != nil {
			return managedgarm.ErrBoundary
		}
		fmt.Printf("review_sha256 %x\n", sha256.Sum256(raw))
		return nil
	}
	if mode == "gateway-successor-recovery" {
		writer, e := securefiles.Read("writer.json", 1<<20)
		if e != nil {
			return e
		}
		raw, sig, e := managedgarm.SignGatewaySuccessorRecovery(key, report, writer)
		if e != nil {
			return e
		}
		if write("native-gateway-successor-recovery-review.json", raw) != nil || write("native-gateway-successor-recovery-review.sig", sig) != nil || write("native-gateway-successor-recovery-writer.json", writer) != nil {
			return managedgarm.ErrBoundary
		}
		fmt.Printf("recovery_review_sha256 %x\n", sha256.Sum256(raw))
		return nil
	}
	if mode == "gateway-successor-release" {
		raw, sig, err := managedgarm.SignGatewaySuccessorRelease(key, report)
		if err != nil {
			return err
		}
		if write("gateway-successor-release.json", raw) != nil || write("gateway-successor-release.sig", sig) != nil {
			return managedgarm.ErrBoundary
		}
		fmt.Printf("release_sha256 %x\n", sha256.Sum256(raw))
		return nil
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
	var raw, sig, pub []byte
	if mode == "enrolled" {
		writer, errRead := securefiles.Read("writer.json", 1<<20)
		if errRead != nil {
			return errRead
		}
		raw, sig, err = managedgarm.SignEnrolledReview(key, report, writer, evidence, original, signature)
		if err == nil {
			der, _ := x509.MarshalPKIXPublicKey(key.Public())
			pub = pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
		}
	} else {
		raw, sig, pub, err = managedgarm.SignOfflineRouteReview(key, report, evidence, certs, ca, original, signature)
	}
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
