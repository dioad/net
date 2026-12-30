// Package blocklist looks IP addresses up in DNS blocklists (DNSBLs,
// RFC 5782) such as Spamhaus ZEN.
//
// A lookup has three outcomes, not two: an address is listed, it is not
// listed, or the blocklist could not say. The last is common, because
// blocklist operators refuse queries that arrive through public resolvers,
// and must not be mistaken for either of the others.
package blocklist

import (
	"context"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
)

// ErrUnusable means the blocklist gave no usable answer to a query that
// itself succeeded: it refused the query, usually because it came through a
// public resolver, or it does not list its own test address as RFC 5782
// requires. Trying again through the same resolver is unlikely to help.
var ErrUnusable = errors.New("blocklist gave no usable answer")

// ErrInvalidAddress means the address to look up is the zero netip.Addr.
var ErrInvalidAddress = errors.New("invalid address")

// Status is the outcome of a lookup.
type Status int

const (
	// StatusUnknown means the lookup could not tell whether the address is
	// listed. It is the zero value, so an unset Result never reads as clean.
	StatusUnknown Status = iota
	// StatusNotListed means the blocklist does not list the address.
	StatusNotListed
	// StatusListed means the blocklist lists the address.
	StatusListed
)

// String returns "listed", "not_listed" or "unknown".
func (s Status) String() string {
	switch s {
	case StatusListed:
		return "listed"
	case StatusNotListed:
		return "not_listed"
	default:
		return "unknown"
	}
}

// Resolver is the part of *net.Resolver a lookup uses.
type Resolver interface {
	LookupNetIP(ctx context.Context, network, host string) ([]netip.Addr, error)
	LookupTXT(ctx context.Context, name string) ([]string, error)
}

// Zone describes a DNS blocklist.
type Zone struct {
	// Name is the DNS zone queried, e.g. "zen.spamhaus.org".
	Name string
	// Lists names the list behind each return code, for a zone that combines
	// several. It may be nil: an address with an unnamed code is still listed.
	Lists map[netip.Addr]string
}

// SpamhausZEN returns the zone combining Spamhaus's IP blocklists. Its lists
// are named "sbl", "css", "xbl", "drop" and "pbl".
//
// Spamhaus allows free use only within its fair use policy:
// https://www.spamhaus.org/blocklists/dnsbl-fair-use-policy/
func SpamhausZEN() Zone {
	return Zone{
		Name: "zen.spamhaus.org",
		Lists: map[netip.Addr]string{
			netip.AddrFrom4([4]byte{127, 0, 0, 2}):  "sbl",
			netip.AddrFrom4([4]byte{127, 0, 0, 3}):  "css",
			netip.AddrFrom4([4]byte{127, 0, 0, 4}):  "xbl",
			netip.AddrFrom4([4]byte{127, 0, 0, 9}):  "drop",
			netip.AddrFrom4([4]byte{127, 0, 0, 10}): "pbl",
			netip.AddrFrom4([4]byte{127, 0, 0, 11}): "pbl",
		},
	}
}

// Result is what a blocklist says about an address.
type Result struct {
	// Addr is the address looked up. An IPv4-mapped IPv6 address is looked up,
	// and returned here, as IPv4.
	Addr   netip.Addr
	Status Status
	// Codes are the return codes of a listed address, sorted.
	Codes []netip.Addr
	// Lists names the lists the address is on, sorted and without duplicates.
	// A code Zone.Lists does not name adds nothing here.
	Lists []string
	// Reasons is the text the blocklist publishes for a listed address. It
	// comes from the blocklist, so treat it as untrusted. It is empty if there
	// is none or it could not be read.
	Reasons []string
}

// Checker looks addresses up in one blocklist. It is safe for concurrent use
// if its Resolver is.
type Checker struct {
	Zone Zone
	// Resolver makes the queries. Nil means net.DefaultResolver.
	Resolver Resolver
}

// Lookup reports whether addr is on the blocklist. The error is non-nil
// exactly when the status is StatusUnknown, and wraps ErrUnusable when the
// blocklist cannot be used through this resolver.
//
// Before trusting an answer, Lookup confirms that the blocklist lists its test
// address and not its counterpart (RFC 5782 section 5). That catches a
// resolver that answers every name, or none. ctx bounds all the queries.
func (c Checker) Lookup(ctx context.Context, addr netip.Addr) (Result, error) {
	addr = addr.Unmap()
	result := Result{Addr: addr}
	if !addr.IsValid() {
		return result, ErrInvalidAddress
	}
	if c.Resolver == nil {
		c.Resolver = net.DefaultResolver
	}

	codes, err := c.query(ctx, addr)
	if err != nil {
		return result, err
	}
	if err := c.verifyZone(ctx, addr.Is4()); err != nil {
		return result, err
	}
	if len(codes) == 0 {
		result.Status = StatusNotListed
		return result, nil
	}

	result.Status = StatusListed
	result.Codes = codes
	result.Lists = c.Zone.listNames(codes)
	// The listing stands without its explanation, so a failure here is not an
	// error.
	if reasons, err := c.Resolver.LookupTXT(ctx, c.Zone.queryName(addr)); err == nil {
		result.Reasons = reasons
	}

	return result, nil
}

// query returns the sorted return codes for addr, or none if it is not listed.
func (c Checker) query(ctx context.Context, addr netip.Addr) ([]netip.Addr, error) {
	codes, err := c.Resolver.LookupNetIP(ctx, "ip4", c.Zone.queryName(addr))
	if dnsErr, ok := errors.AsType[*net.DNSError](err); ok && dnsErr.IsNotFound {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("looking up %s in %s: %w", addr, c.Zone.Name, err)
	}
	if len(codes) == 0 {
		return nil, fmt.Errorf("%w: empty answer from %s", ErrUnusable, c.Zone.Name)
	}

	for i, code := range codes {
		codes[i] = code.Unmap()
		if !isListingCode(codes[i]) {
			return nil, fmt.Errorf("%w: %s returned %s%s", ErrUnusable, c.Zone.Name, codes[i], explainCode(codes[i]))
		}
	}
	slices.SortFunc(codes, netip.Addr.Compare)

	return codes, nil
}

// verifyZone checks the test addresses of RFC 5782 section 5, in the address
// family being looked up.
func (c Checker) verifyZone(ctx context.Context, is4 bool) error {
	listed, notListed := netip.AddrFrom4([4]byte{127, 0, 0, 2}), netip.AddrFrom4([4]byte{127, 0, 0, 1})
	if !is4 {
		// The IPv6 test addresses are the IPv4-mapped forms of the same two.
		listed, notListed = netip.AddrFrom16(listed.As16()), netip.AddrFrom16(notListed.As16())
	}

	codes, err := c.query(ctx, listed)
	if err != nil {
		return err
	}
	if len(codes) == 0 {
		return fmt.Errorf("%w: %s does not list its test address %s", ErrUnusable, c.Zone.Name, listed)
	}

	codes, err = c.query(ctx, notListed)
	if err != nil {
		return err
	}
	if len(codes) != 0 {
		return fmt.Errorf("%w: %s lists %s, which no blocklist should", ErrUnusable, c.Zone.Name, notListed)
	}

	return nil
}

// queryName returns the name to query for addr. It ends in a dot so that a
// resolver never appends a search domain, where a wildcard record would look
// like a listing.
func (z Zone) queryName(addr netip.Addr) string {
	var labels []string
	if addr.Is4() {
		for _, b := range addr.As4() {
			labels = append(labels, strconv.Itoa(int(b)))
		}
	} else {
		b := addr.As16()
		labels = strings.Split(hex.EncodeToString(b[:]), "")
	}
	slices.Reverse(labels)

	return strings.Join(labels, ".") + "." + strings.TrimSuffix(z.Name, ".") + "."
}

func (z Zone) listNames(codes []netip.Addr) []string {
	var names []string
	for _, code := range codes {
		if name, ok := z.Lists[code]; ok {
			names = append(names, name)
		}
	}
	slices.Sort(names)

	return slices.Compact(names)
}

// isListingCode reports whether code can mean "listed". Listings are in
// 127.0.0.0/8, but 127.0.0.1 is never a listing, and 127.255.255.0/24 is how
// Spamhaus reports errors.
func isListingCode(code netip.Addr) bool {
	if !code.Is4() {
		return false
	}
	b := code.As4()

	return b[0] == 127 && b != [4]byte{127, 0, 0, 1} && (b[1] != 255 || b[2] != 255)
}

// explainCode returns the meaning of a Spamhaus error code, ready to append to
// a message, or "" if it has none.
func explainCode(code netip.Addr) string {
	switch code {
	case netip.AddrFrom4([4]byte{127, 255, 255, 252}):
		return " (mistyped zone name)"
	case netip.AddrFrom4([4]byte{127, 255, 255, 254}):
		return " (query came through a public resolver)"
	case netip.AddrFrom4([4]byte{127, 255, 255, 255}):
		return " (too many queries)"
	default:
		return ""
	}
}
