package dns

import (
	"fmt"
	"time"

	"github.com/miekg/dns"

	nettls "github.com/dioad/net/tls"
	"github.com/dioad/util"
)

// TLSARecord is a TLSA/DANE record whose value is computed from the X.509
// certificate at a templated file path. Content is fetched lazily on first
// Render and, if AutoRefresh is set, kept fresh afterward by a background
// ticker running every AutoRefreshPeriodSeconds -- see refreshableContent.
type TLSARecord struct {
	content refreshableContent
	// CertPathTemplate is a Go template string (expanded against the data
	// passed to Render) for the path to the PEM-encoded certificate file
	// this record's value is derived from.
	CertPathTemplate string `desc:"Go template for the path to the PEM certificate the record is derived from" mapstructure:"cert-path-template"`
	// Name is the DNS owner label this record targets, e.g. "mx" for a TLSA
	// record on a mail exchanger.
	Name                     string `desc:"DNS owner label the record targets, such as mx"                       mapstructure:"name"`
	Proto                    string `desc:"protocol of the service the record applies to, such as tcp"           mapstructure:"proto"`
	AutoRefreshPeriodSeconds int64  `desc:"seconds between regenerations of the record when auto-refresh is set" mapstructure:"auto-refresh-period-seconds"`
	// Port and Proto identify the service this TLSA record applies to,
	// e.g. Port 25, Proto "tcp" for SMTP.
	Port uint8 `desc:"port of the service the record applies to" mapstructure:"port"`
	// Selector, MatchingType, and Usage are the TLSA record's own fields,
	// as defined in RFC 6698.
	Selector     uint8 `desc:"TLSA selector: 0 for the full certificate, 1 for the public key" mapstructure:"selector"`
	MatchingType uint8 `desc:"TLSA matching type: 0 exact, 1 SHA-256, 2 SHA-512"               mapstructure:"matching-type"`
	Usage        uint8 `desc:"TLSA certificate usage, 0 to 3"                                  mapstructure:"usage"`
	AutoRefresh  bool  `desc:"regenerate the record periodically from the certificate file"    mapstructure:"auto-refresh"`
}

// fetchDNSContents derives the TLSA record value from the certificate at
// CertPathTemplate (expanded against data).
func (r *TLSARecord) fetchDNSContents(data any) (string, error) {
	certPath, err := util.ExpandStringTemplate(r.CertPathTemplate, data)
	if err != nil {
		return "", err
	}

	cert, err := nettls.LoadX509CertFromFile(certPath)
	if err != nil {
		return "", err
	}

	tlsaValue, err := dns.CertificateToDANE(r.Selector, r.MatchingType, cert)
	if err != nil {
		return "", err
	}

	// RFC 6698 presentation order: usage, selector, matching type.
	return fmt.Sprintf("%d %d %d %v", r.Usage, r.Selector, r.MatchingType, tlsaValue), nil
}

// Render computes this record's TLSA value from the certificate at
// CertPathTemplate (expanded against data), refreshing it in the
// background afterward when AutoRefresh is set.
func (r *TLSARecord) Render(data any) error {
	period := time.Duration(r.AutoRefreshPeriodSeconds) * time.Second

	return r.content.Render(func() (string, error) { return r.fetchDNSContents(data) }, r.AutoRefresh, period)
}

// Empty reports whether this record has no configuration and has not yet
// fetched any content.
func (r *TLSARecord) Empty() bool {
	return r.CertPathTemplate == "" && r.content.Value() == ""
}

// RecordPrefix returns the DNS owner label prefix for this TLSA record,
// e.g. "_443._tcp.mail.".
func (r *TLSARecord) RecordPrefix() string {
	return fmt.Sprintf("_%d._%s.%s.", r.Port, r.Proto, r.Name)
}

// RecordType returns the DNS record type string, "TLSA".
func (r *TLSARecord) RecordType() string { return "TLSA" }

// RecordValue returns the wire-ready TLSA record value.
func (r *TLSARecord) RecordValue() string { return r.content.Value() }

func (r *TLSARecord) String() string { return r.content.Value() }

var (
	_ DNSRecord       = (*TLSARecord)(nil)
	_ TemplatedRecord = (*TLSARecord)(nil)
)
