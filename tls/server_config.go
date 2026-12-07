package tls

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"path/filepath"
	"slices"
	"time"

	"github.com/rs/zerolog"
	"golang.org/x/crypto/acme"

	"github.com/dioad/generics"

	"github.com/dioad/util"
)

// SANConfig specifies Subject Alternative Names for a certificate (DNS names and IP addresses).
type SANConfig struct {
	DNSNames    []string `json:"dns_names,omitzero"    desc:"DNS names to include as subject alternative names" mapstructure:"dns-names"`
	IPAddresses []string `json:"ip_addresses,omitzero" desc:"IP addresses to include as subject alternative names" mapstructure:"ip-addresses"`
}

// CertificateSubject defines X.509 certificate subject information.
type CertificateSubject struct {
	Country            []string `json:"country,omitzero"             desc:"certificate subject country" mapstructure:"c"`
	Organization       []string `json:"organization,omitzero"        desc:"certificate subject organisation" mapstructure:"o"`
	OrganizationalUnit []string `json:"organizational_unit,omitzero" desc:"certificate subject organisational unit" mapstructure:"ou"`
	Locality           []string `json:"locality,omitzero"            desc:"certificate subject locality" mapstructure:"l"`
	Province           []string `json:"province,omitzero"            desc:"certificate subject state or province" mapstructure:"st"`
	StreetAddress      []string `json:"street_address,omitzero"      desc:"certificate subject street address" mapstructure:"street"`
	PostalCode         []string `json:"postal_code,omitzero"         desc:"certificate subject postal code" mapstructure:"postalcode"`
	SerialNumber       string   `json:"serial_number,omitzero"       desc:"certificate subject serial number" mapstructure:"serialnumber"`
	CommonName         string   `json:"common_name,omitzero"         desc:"certificate subject common name" mapstructure:"cn"`
}

// SelfSignedConfig specifies parameters for generating a self-signed certificate.
type SelfSignedConfig struct {
	Subject        CertificateSubject `json:"subject"                  mapstructure:"subject"`
	SAN            SANConfig          `json:"san"                      mapstructure:"san"`
	Duration       string             `json:"duration,omitzero"        desc:"validity period of the generated certificate, as a Go duration such as 8760h" mapstructure:"duration"`
	IsCA           bool               `json:"is_ca,omitzero"           desc:"mark the generated certificate as a certificate authority" mapstructure:"ca"`
	Bits           int                `json:"bits,omitzero"            desc:"RSA key size in bits for the generated key" mapstructure:"bits"`
	CacheDirectory string             `json:"cache_directory,omitzero" desc:"directory the generated certificate and key are saved in" mapstructure:"cache-directory"`
	Alias          string             `json:"alias,omitzero"           desc:"file name, without extension, for the saved certificate and key; self-signed when empty" mapstructure:"alias"`
}

// LocalConfig specifies local certificate and key file locations.
type LocalConfig struct {
	SinglePEMFile string         `json:"single_pem_file,omitzero" desc:"path to a PEM file holding both certificate and key" mapstructure:"single-pem-file"`
	Certificate   string         `json:"certificate,omitzero"     desc:"path to the PEM certificate file" mapstructure:"cert"`
	Key           string         `json:"key,omitzero"             desc:"path to the PEM private key file" mapstructure:"key"`
	FileWait      FileWaitConfig `json:"file_wait,omitzero"       mapstructure:"file-wait,squash"`
}

// FileWaitConfig specifies wait parameters for loading certificate files.
type FileWaitConfig struct {
	WaitInterval uint `json:"wait_interval,omitzero" desc:"seconds to wait between checks for the certificate files to appear" mapstructure:"file-wait-interval"`
	WaitMax      uint `json:"wait_max,omitzero"      desc:"maximum number of checks for the certificate files before giving up" mapstructure:"file-wait-max"`
}

// ServerConfig specifies TLS configuration for a server.
type ServerConfig struct {
	ServerName string `json:"server_name,omitzero" desc:"server name to present in the TLS configuration" mapstructure:"server-name"`

	ACME ACMEConfig `json:"acme" mapstructure:"acme"`

	SelfSigned SelfSignedConfig `json:"self_signed" mapstructure:"self-signed"`

	LocalConfig LocalConfig `json:"local" mapstructure:"local"`

	ClientAuthType string `json:"client_auth_type,omitzero" desc:"client certificate policy: RequestClientCert, RequireAnyClientCert, VerifyClientCertIfGiven or RequireAndVerifyClientCert; no client certificate is requested when empty" mapstructure:"client-auth-type"`
	ClientCAFile   string `json:"client_ca_file,omitzero"   desc:"path to the PEM CA bundle that client certificates are verified against" mapstructure:"client-ca-file"`

	NextProtos    []string `json:"next_protos,omitzero"     desc:"ALPN protocols to advertise, in order of preference" mapstructure:"next-protos"`
	TLSMinVersion string   `json:"tls_min_version,omitzero" desc:"minimum TLS version: TLS10, TLS11, TLS12 or TLS13; TLS12 when empty or unrecognised" mapstructure:"tls-min-version"`
}

// ConfigFunc is a function type that returns a TLS configuration.
type ConfigFunc func() (*tls.Config, error)

// configFuncFromConfig selects the TLS config arm to use. Arms are checked
// in a fixed order - ACME, then SelfSigned, then LocalConfig - and the
// first non-zero-value config wins; if more than one arm is configured, a
// warning is logged naming which ones and which one won, since this is
// almost always an accidental leftover from switching config rather than
// an intentional choice.
func configFuncFromConfig(ctx context.Context, c ServerConfig) ConfigFunc {
	acmeSet := !generics.IsZeroValue(c.ACME)
	selfSignedSet := !generics.IsZeroValue(c.SelfSigned)
	localSet := !generics.IsZeroValue(c.LocalConfig)

	configuredCount := 0
	for _, set := range []bool{acmeSet, selfSignedSet, localSet} {
		if set {
			configuredCount++
		}
	}
	if configuredCount > 1 {
		zerolog.Ctx(ctx).Warn().
			Bool("acme_configured", acmeSet).
			Bool("self_signed_configured", selfSignedSet).
			Bool("local_configured", localSet).
			Msg("multiple TLS config arms are configured; only the first in precedence order (ACME, then SelfSigned, then LocalConfig) is used")
	}

	switch {
	case acmeSet:
		return NewACMETLSConfigFunc(ctx, c.ACME)
	case selfSignedSet:
		return NewSelfSignedTLSConfigFunc(c.SelfSigned)
	case localSet:
		return NewLocalTLSConfigFunc(ctx, c.LocalConfig)
	}

	return nil
}

// NewServerTLSConfig creates a TLS configuration for a server from the given config.
func NewServerTLSConfig(ctx context.Context, c ServerConfig) (*tls.Config, error) {
	configFunc := configFuncFromConfig(ctx, c)
	if configFunc == nil {
		//nolint:nilnil // package convention: a zero-value config means "nothing to build", not an error
		return nil, nil
	}

	tlsConfig, err := configFunc()
	if err != nil {
		return nil, fmt.Errorf("error creating tls config: %w", err)
	}

	if c.TLSMinVersion != "" {
		tlsConfig.MinVersion = convertTLSVersion(c.TLSMinVersion)
	} else {
		tlsConfig.MinVersion = tls.VersionTLS12
	}

	if c.ServerName != "" {
		tlsConfig.ServerName = c.ServerName
	}

	tlsConfig.NextProtos = resolveNextProtos(tlsConfig.NextProtos, c.NextProtos)

	if err := applyClientCA(tlsConfig, c); err != nil {
		return nil, err
	}

	return tlsConfig, nil
}

// resolveNextProtos returns the ALPN list for a server whose certificate
// provider produced existing.
//
// With no configured list, the provider's own list is merged with the
// [h2, http/1.1] default. A configured list is authoritative: it replaces
// both the default and any application protocols the provider offers (ACME
// tls-alpn-01's autocert config offers h2 and http/1.1 itself), keeping
// only acme-tls/1, which the provider needs to answer certificate
// challenges. Without that, a server that cannot speak h2 could never stop
// clients negotiating it.
func resolveNextProtos(existing, configured []string) []string {
	if len(configured) == 0 {
		return mergeNextProtos(existing, []string{"h2", "http/1.1"})
	}

	resolved := slices.Clone(configured)
	if slices.Contains(existing, acme.ALPNProto) && !slices.Contains(resolved, acme.ALPNProto) {
		resolved = append(resolved, acme.ALPNProto)
	}
	return resolved
}

// mergeNextProtos returns existing's ALPN protocol list merged with
// defaultProtos: replacing it outright when existing is empty, or appending
// whichever of defaultProtos aren't already present when it isn't.
func mergeNextProtos(existing, defaultProtos []string) []string {
	if len(existing) == 0 {
		return defaultProtos
	}

	merged := existing
	for _, proto := range defaultProtos {
		if !slices.Contains(merged, proto) {
			merged = append(merged, proto)
		}
	}

	return merged
}

// applyClientCA configures tlsConfig's client-certificate verification from
// c.ClientCAFile/ClientAuthType, when a CA file is set. A no-op otherwise.
func applyClientCA(tlsConfig *tls.Config, c ServerConfig) error {
	if c.ClientCAFile == "" {
		return nil
	}

	clientCAs, err := LoadCertPoolFromFile(c.ClientCAFile)
	if err != nil {
		return fmt.Errorf("error reading client CAs: %w", err)
	}

	tlsConfig.ClientAuth = convertClientAuthType(c.ClientAuthType)
	tlsConfig.ClientCAs = clientCAs

	return nil
}

// NewLocalTLSConfigFunc creates a ConfigFunc for loading certificates from local files.
func NewLocalTLSConfigFunc(ctx context.Context, c LocalConfig) ConfigFunc {
	return func() (*tls.Config, error) { return NewLocalTLSConfig(ctx, c) }
}

// NewLocalTLSConfig creates a TLS configuration from local certificate and key files.
func NewLocalTLSConfig(ctx context.Context, config LocalConfig) (*tls.Config, error) {
	if generics.IsZeroValue(config) {
		//nolint:nilnil // package convention: a zero-value config means "nothing to build", not an error
		return nil, nil
	}
	if config.SinglePEMFile != "" {
		certs, err := CertificatesFromSinglePEMFile(ctx, config.SinglePEMFile, config.FileWait)
		if err != nil {
			return nil, fmt.Errorf("error loading certificates from single pem file: %w", err)
		}

		return &tls.Config{
			MinVersion:   tls.VersionTLS12,
			Certificates: certs,
		}, nil
	}

	if config.Certificate == "" || config.Key == "" {
		return nil, errors.New("both certificate and key need to be specified")
	}

	cert, err := CertificateFromKeyAndCertificateFiles(ctx, config.Key,
		config.Certificate,
		config.FileWait)
	if err != nil {
		return nil, fmt.Errorf("error loading key pair and certs from files: %w", err)
	}

	return &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: cert,
	}, nil
}

// NewSelfSignedTLSConfigFunc creates a ConfigFunc for self-signed certificate configuration.
func NewSelfSignedTLSConfigFunc(c SelfSignedConfig) ConfigFunc {
	return func() (*tls.Config, error) { return NewSelfSignedTLSConfig(c) }
}

// NewSelfSignedTLSConfig creates a TLS configuration with a self-signed certificate.
func NewSelfSignedTLSConfig(config SelfSignedConfig) (*tls.Config, error) {
	if generics.IsZeroValue(config) {
		//nolint:nilnil // package convention: a zero-value config means "nothing to build", not an error
		return nil, nil
	}

	alias := config.Alias
	if alias == "" {
		alias = "self-signed"
	}
	cacheDirectory, err := util.CreateDirPath(config.CacheDirectory, ".")
	if err != nil {
		return nil, fmt.Errorf("error creating cache directory: %w", err)
	}

	certPath := filepath.Join(cacheDirectory, alias+".pem")
	keyPath := filepath.Join(cacheDirectory, alias+".key")

	cert, _, err := CreateAndSaveSelfSignedKeyPair(config, certPath, keyPath)

	if err != nil {
		return nil, fmt.Errorf("error generating self signed certificate: %w", err)
	}

	return &tls.Config{
		MinVersion:   tls.VersionTLS12,
		Certificates: []tls.Certificate{*cert},
	}, nil
}

// CertificatesFromSinglePEMFile loads certificate and key from a single PEM file.
func CertificatesFromSinglePEMFile(ctx context.Context, singlePEMFile string, waitConfig FileWaitConfig) ([]tls.Certificate, error) {
	interval := time.Duration(waitConfig.WaitInterval) * time.Second // #nosec G115 -- WaitInterval is an operator-supplied config value in seconds, never near uint64/int64 boundary

	cert, err := util.WaitForReturn(ctx, interval, waitConfig.WaitMax, func() (*tls.Certificate, error) {
		return LoadKeyPairAndCertsFromFile(singlePEMFile)
	})

	if err != nil {
		return nil, fmt.Errorf("error loading key pair and certs from file: %w", err)
	}

	return []tls.Certificate{*cert}, nil
}

// CertificateFromKeyAndCertificateFiles loads certificate and key from separate files.
func CertificateFromKeyAndCertificateFiles(ctx context.Context, key, cert string, waitConfig FileWaitConfig) ([]tls.Certificate, error) {

	interval := time.Duration(waitConfig.WaitInterval) * time.Second // #nosec G115 -- WaitInterval is an operator-supplied config value in seconds, never near uint64/int64 boundary

	serverCertificate, err := util.WaitForReturn(ctx, interval, waitConfig.WaitMax, func() (*tls.Certificate, error) {
		certificate, err := tls.LoadX509KeyPair(cert, key)

		return &certificate, err
	})

	if err != nil {
		return nil, fmt.Errorf("error reading server certificates: %w", err)
	}

	return []tls.Certificate{*serverCertificate}, nil
}
