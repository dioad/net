package dns

import (
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"

	"github.com/miekg/dns"
)

// dohMediaType is the media type of a DNS message carried over HTTPS
// (RFC 8484).
const dohMediaType = "application/dns-message"

// dohPath is the path a query is sent to, below the client's URL.
const dohPath = "/dns-query"

// maxDOHResponseSize is the most of an answer the client reads: the largest
// DNS message there is.
const maxDOHResponseSize = dns.MaxMsgSize

// ErrDOHResponse means a DoH server answered with something other than a DNS
// message: a status other than 200, another content type, or a body too large
// to be one.
var ErrDOHResponse = errors.New("unexpected DNS over HTTPS response")

// DOHClient describes a DNS over HTTPS client.
type DOHClient struct {
	Client *http.Client
	URL    *url.URL
}

// Exchange performs a DNS query using DNS over HTTPS. It is ExchangeContext
// with context.Background, bounded only by Client.Timeout.
func (c *DOHClient) Exchange(msg *dns.Msg) (*dns.Msg, error) {
	return c.ExchangeContext(context.Background(), msg)
}

// ExchangeContext performs a DNS query using DNS over HTTPS (RFC 8484), as a
// GET to the client's URL with /dns-query appended. ctx bounds the whole
// exchange. It returns an error wrapping ErrDOHResponse when the server does
// not answer 200 with a DNS message of at most 64 KiB.
func (c *DOHClient) ExchangeContext(ctx context.Context, msg *dns.Msg) (*dns.Msg, error) {
	req, err := c.newRequest(ctx, msg)
	if err != nil {
		return nil, err
	}
	resp, err := c.Client.Do(req)
	if err != nil {
		return nil, err
	}
	defer func() { _ = resp.Body.Close() }()

	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%w: status %d", ErrDOHResponse, resp.StatusCode)
	}
	if mediaType, _, err := mime.ParseMediaType(resp.Header.Get("Content-Type")); err != nil || mediaType != dohMediaType {
		return nil, fmt.Errorf("%w: content type %q", ErrDOHResponse, resp.Header.Get("Content-Type"))
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxDOHResponseSize+1))
	if err != nil {
		return nil, fmt.Errorf("reading DNS over HTTPS response: %w", err)
	}
	if len(body) > maxDOHResponseSize {
		return nil, fmt.Errorf("%w: body larger than %d bytes", ErrDOHResponse, maxDOHResponseSize)
	}
	answer := new(dns.Msg)
	if err := answer.Unpack(body); err != nil {
		return nil, fmt.Errorf("unpacking DNS over HTTPS response: %w", err)
	}
	return answer, nil
}

// newRequest returns the GET request that carries msg, base64url-encoded in
// the dns parameter.
func (c *DOHClient) newRequest(ctx context.Context, msg *dns.Msg) (*http.Request, error) {
	wire, err := msg.Pack()
	if err != nil {
		return nil, fmt.Errorf("packing DNS query: %w", err)
	}
	target := *c.URL
	target.Path = strings.TrimSuffix(target.Path, "/") + dohPath
	target.RawPath = ""
	target.RawQuery = url.Values{"dns": {base64.RawURLEncoding.EncodeToString(wire)}}.Encode()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, target.String(), nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", dohMediaType)
	return req, nil
}

// NewDOHClient creates a new DNS over HTTPS client with the provided URL. Each
// client has its own transport, a clone of http.DefaultTransport, so changing
// one client's TLS config or dialer changes no other client's.
func NewDOHClient(url *url.URL) *DOHClient {
	return &DOHClient{
		Client: &http.Client{Transport: ownTransport()},
		URL:    url,
	}
}

// ownTransport returns a clone of http.DefaultTransport, or the default
// transport itself if a program has replaced it with another kind.
func ownTransport() http.RoundTripper {
	if t, ok := http.DefaultTransport.(*http.Transport); ok {
		return t.Clone()
	}
	return http.DefaultTransport
}
