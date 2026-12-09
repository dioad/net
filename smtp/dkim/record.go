// Package dkim provides utilities for working with DKIM (DomainKeys Identified Mail) records.
package dkim

import (
	"fmt"
	"io"
	"strings"
)

// KeyType represents the DKIM key type (e.g., "rsa").
type KeyType string

// DKIM key types, per RFC 6376 section 3.6.1.
const (
	KeyTypeRSA KeyType = "rsa"
)

// Record represents a DKIM DNS record.
type Record struct {
	Version   string `desc:"DKIM version tag; DKIM1"   mapstructure:"version"`
	KeyType   string `desc:"key algorithm; rsa"        mapstructure:"key-type"`
	PublicKey string `desc:"base64-encoded public key" mapstructure:"public-key"`
}

// RecordPrefix returns the default DNS prefix for DKIM records.
func (r *Record) RecordPrefix() string {
	return "default._domainkey."
}

// RecordType returns the DNS record type for DKIM records.
func (r *Record) RecordType() string {
	return "TXT"
}

// RecordValue returns the formatted DKIM record value.
func (r *Record) RecordValue() string {
	return fmt.Sprintf("\\\"%v\\\"", r.String())
}

// String returns the string representation of the DKIM record.
func (r *Record) String() string {
	parts := make([]string, 0)

	if r.Version == "" {
		parts = append(parts, "v=DKIM1")
	} else {
		parts = append(parts, "v="+r.Version)
	}

	if r.KeyType == "" {
		parts = append(parts, fmt.Sprintf("k=%s", KeyTypeRSA))
	} else {
		parts = append(parts, "k="+r.KeyType)
	}

	parts = append(parts, "p="+r.PublicKey)

	return strings.Join(parts, "; ")
}

// FromRecordFile parses a DKIM record from a file.
func FromRecordFile(r io.Reader) (*Record, error) {
	b, err := io.ReadAll(r)
	if err != nil {
		return nil, err
	}

	m, err := ParseParams(string(b))
	if err != nil {
		return nil, err
	}

	return &Record{
		Version:   "DKIM1",
		KeyType:   m["k"],
		PublicKey: m["p"],
	}, nil
}

// ParseParams parses a DKIM-style "tag=value; tag=value" string s into a
// map, extracting only the v, k, and p tags and ignoring any other
// (per RFC 6376 section 3.2, unrecognized tags must be ignored, not rejected).
func ParseParams(s string) (map[string]string, error) {
	validParams := map[string]bool{
		"v": true,
		"k": true,
		"p": true,
	}

	return parseParams(validParams, s)
}

// ParseParams borrowed from https://github.com/emersion/go-msgauth/dkim/header.go
func parseParams(validParams map[string]bool, s string) (map[string]string, error) {
	pairs := strings.Split(s, ";")
	params := make(map[string]string)
	for _, pair := range pairs {
		pair = strings.TrimSpace(pair)
		if pair == "" {
			continue
		}

		k, v, found := strings.Cut(pair, "=")
		if !found {
			return nil, fmt.Errorf("invalid parameter format: %q", pair)
		}

		// RFC 6376 3.2: unrecognized tags must be ignored, not rejected --
		// real-world key records commonly carry tags (h=, t=, s=, g=, n=)
		// that this package doesn't extract.
		strippedK := strings.TrimSpace(k)
		if p, ok := validParams[strippedK]; ok && p {
			params[strippedK] = strings.TrimSpace(v)
		}
	}

	return params, nil
}
