package adminview

import (
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"io"
	"strings"

	"github.com/ShortCipher5/garm-capacity-controller/internal/admission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/dircommission"
	"github.com/ShortCipher5/garm-capacity-controller/internal/nativeapi"
	"github.com/ShortCipher5/garm-capacity-controller/internal/securefiles"
	"github.com/ShortCipher5/garm-capacity-controller/internal/stockidentity"
)

// Browser users select only ID + saved size. Endpoints, credentials, provider
// roles, exact execution and native policies stay in this private deployment file.
func LoadBrokerProfileRecipes(path string) ([]BrokerProfileRecipe, error) {
	raw, err := securefiles.Read(path, 1<<20)
	if err != nil {
		return nil, ErrConfiguration
	}
	return ParseBrokerProfileRecipes(raw)
}

// ParseBrokerProfileRecipes validates the same deployment-owned recipe
// document from bytes so active-fleet enrollment bundles reuse one format.
func ParseBrokerProfileRecipes(raw []byte) ([]BrokerProfileRecipe, error) {
	var config []struct {
		ManagedServerKeyPin   string                             `json:"managed_server_key_pin"`
		ManagedControllerID   string                             `json:"managed_controller_id"`
		ClientCertificateFile string                             `json:"client_certificate_file"`
		ClientKeyFile         string                             `json:"client_key_file"`
		ID                    string                             `json:"id"`
		Endpoint              string                             `json:"endpoint"`
		CAFile                string                             `json:"ca_file"`
		TokenFile             string                             `json:"token_file"`
		Request               admission.BrokerPoolProfileRequest `json:"request"`
		AllowedSizes          map[string]admission.Resources     `json:"allowed_sizes,omitempty"`
		FirstBirth            *struct {
			Host   dircommission.ReaderConfig `json:"host"`
			Policy nativeapi.PolicySpec       `json:"policy"`
		} `json:"first_birth,omitempty"`
		Domains []struct {
			Sequence int64                `json:"sequence"`
			Policy   nativeapi.PolicySpec `json:"policy"`
		} `json:"domains"`
	}
	d := json.NewDecoder(bytes.NewReader(raw))
	d.DisallowUnknownFields()
	if d.Decode(&config) != nil || d.Decode(new(any)) != io.EOF || len(config) == 0 || len(config) > 1000 {
		return nil, ErrConfiguration
	}
	out := []BrokerProfileRecipe{}
	for _, c := range config {
		ca, e := securefiles.Read(c.CAFile, 1<<20)
		if e != nil {
			return nil, ErrConfiguration
		}
		roots := x509.NewCertPool()
		if !roots.AppendCertsFromPEM(ca) {
			return nil, ErrConfiguration
		}
		token := ""
		trust := &tls.Config{RootCAs: roots, MinVersion: tls.VersionTLS12}
		trustMaterial := append([]byte(nil), ca...)
		if c.ManagedServerKeyPin != "" {
			if c.TokenFile != "" || c.ManagedControllerID == "" {
				return nil, ErrConfiguration
			}
			trust, e = securefiles.LoadTLS(securefiles.TLSFiles{CA: c.CAFile, Certificate: c.ClientCertificateFile, Key: c.ClientKeyFile})
			if e != nil {
				return nil, ErrConfiguration
			}
			// Bind the review to the exact roots and certificate actually used.
			// LoadTLS reads key material, but its second CA read is not authority.
			trust.RootCAs = roots
			cert, e := json.Marshal(trust.Certificates[0].Certificate)
			if e != nil {
				return nil, ErrConfiguration
			}
			trustMaterial = append(trustMaterial, 0)
			trustMaterial = append(trustMaterial, cert...)

		} else {
			if c.ManagedControllerID != "" || c.ClientCertificateFile != "" || c.ClientKeyFile != "" {
				return nil, ErrConfiguration
			}
			secret, e := securefiles.Read(c.TokenFile, 16384)
			if e != nil {
				return nil, ErrConfiguration
			}
			token = strings.TrimSpace(string(secret))
			if token == "" || strings.ContainsAny(token, "\r\n\x00") {
				return nil, ErrConfiguration
			}
		}
		policies := map[int64]nativeapi.Policy{}
		if (len(c.Domains) == 0) != (c.FirstBirth != nil) || len(c.Domains) > 1000 {
			return nil, ErrConfiguration
		}
		for _, domain := range c.Domains {
			if domain.Sequence <= 0 || policies[domain.Sequence].Digest() != "" {
				return nil, ErrConfiguration
			}
			compiler := nativeapi.NewPolicy
			if domain.Policy.Version == nativeapi.GuardedDirPolicyVersion {
				compiler = nativeapi.NewGuardedDirPolicy
			}
			p, e := compiler(domain.Policy)
			if e != nil {
				return nil, ErrConfiguration
			}
			policies[domain.Sequence] = p
		}
		var first *BrokerBirthRecipe
		if b := c.FirstBirth; b != nil {
			p, err := nativeapi.NewGuardedDirPolicy(b.Policy)
			if err != nil {
				return nil, ErrConfiguration
			}
			trust, err := securefiles.LoadTLS(b.Host.TLS)
			if err != nil {
				return nil, ErrConfiguration
			}
			ca, err := securefiles.Read(b.Host.TLS.CA, 1<<20)
			if err != nil {
				return nil, ErrConfiguration
			}
			roots := x509.NewCertPool()
			if !roots.AppendCertsFromPEM(ca) {
				return nil, ErrConfiguration
			}
			trust.RootCAs = roots
			cert, err := json.Marshal(trust.Certificates[0].Certificate)
			if err != nil {
				return nil, ErrConfiguration
			}
			trustMaterial = append(append(append(trustMaterial, 0), ca...), cert...)
			first = &BrokerBirthRecipe{Host: b.Host, Policy: p, Trust: trust}
		}
		trustHash := sha256.Sum256(trustMaterial)
		out = append(out, BrokerProfileRecipe{ID: c.ID, FirstBirth: first, TrustIdentity: hex.EncodeToString(trustHash[:]), Request: c.Request, Policies: policies, AllowedSizes: c.AllowedSizes, Transport: stockidentity.Configuration{Endpoint: c.Endpoint, Token: token, Provider: c.Request.Authority.ProviderName, Pool: c.Request.Authority.PoolID, TLS: trust, ManagedServerKeyPin: c.ManagedServerKeyPin, ManagedControllerID: c.ManagedControllerID}})
	}
	if err := ValidateBrokerProfileRecipes(out); err != nil {
		return nil, err
	}
	return out, nil
}
