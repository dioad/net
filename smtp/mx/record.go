// Package mx provides a DNS MX record type for use with connect tunnels.
package mx

import (
	"fmt"

	"github.com/dioad/net/dns"
	"github.com/dioad/util"
)

// Record is a DNS MX record following the same Render pattern as dmarc.Record
// and spf.Record: fields may contain Go template strings expanded at render time.
type Record struct {
	// Host is a Go template string for the mail exchange FQDN (must end in ".").
	// Empty defaults to "{{.Domain}}." at render time — the tunnel's own FQDN.
	Host string `desc:"Go template for the mail exchange host name, ending in a dot; the domain's own name when empty" json:"host,omitempty" mapstructure:"host"`
	// Prefix is the DNS owner label relative to the base domain. "" = apex.
	Prefix string `desc:"DNS owner label relative to the base domain; the apex when empty" json:"prefix,omitempty" mapstructure:"prefix"`
	// TTL is the DNS TTL in seconds advertised to resolvers. Zero uses dns.DefaultTTL.
	TTL uint32 `desc:"DNS TTL in seconds; the default TTL when zero" json:"ttl,omitempty" mapstructure:"ttl"`
	// Priority is the MX preference value.
	Priority uint16 `desc:"MX preference value; lower is preferred" json:"priority" mapstructure:"priority"`
}

// RecordPrefix returns the DNS owner label prefix relative to the base
// domain, e.g. "sub." or "" for the apex.
func (r *Record) RecordPrefix() string {
	if r.Prefix == "" {
		return ""
	}

	return r.Prefix + "."
}

// RecordType returns the DNS record type string, "MX".
func (r *Record) RecordType() string { return "MX" }

// RecordValue returns the wire-ready MX record value, "<priority> <host>".
func (r *Record) RecordValue() string { return fmt.Sprintf("%d %s", r.Priority, r.Host) }

// Empty reports whether Priority and Host are both unset.
func (r *Record) Empty() bool { return r.Priority == 0 && r.Host == "" }

// RecordTTL returns the TTL to use for this record, falling back to dns.DefaultTTL.
func (r *Record) RecordTTL() uint32 {
	if r.TTL == 0 {
		return dns.DefaultTTL
	}

	return r.TTL
}

// Render expands the Host template. An empty Host defaults to "{{.Domain}}."
// before expansion so the MX target resolves to the tunnel's own FQDN.
func (r *Record) Render(data any) error {
	host := r.Host
	if host == "" {
		host = "{{.Domain}}."
	}
	rendered, err := util.ExpandStringTemplate(host, data)
	if err != nil {
		return fmt.Errorf("rendering MX host: %w", err)
	}
	r.Host = rendered

	return nil
}

var (
	_ dns.DNSRecord       = (*Record)(nil)
	_ dns.TemplatedRecord = (*Record)(nil)
)
