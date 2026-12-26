package dns

import (
	"context"
	"encoding/base64"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"sync"
	"testing"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// dohServer is an RFC 8484 server for tests. It answers an A query for any
// name with 192.0.2.1, and records the last request it was sent.
type dohServer struct {
	*httptest.Server

	mu   sync.Mutex
	last sentRequest
}

// sentRequest is what a test checks of a request the server was sent.
type sentRequest struct {
	method, path, accept string
}

// lastRequest returns the last request s was sent.
func (s *dohServer) lastRequest() sentRequest {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.last
}

func newDOHServer(t *testing.T, handler http.HandlerFunc) *dohServer {
	t.Helper()
	s := &dohServer{}
	if handler == nil {
		handler = s.answer
	}
	s.Server = httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		s.mu.Lock()
		s.last = sentRequest{method: r.Method, path: r.URL.Path, accept: r.Header.Get("Accept")}
		s.mu.Unlock()
		handler(w, r)
	}))
	t.Cleanup(s.Close)
	return s
}

func (s *dohServer) answer(w http.ResponseWriter, r *http.Request) {
	wire, err := base64.RawURLEncoding.DecodeString(r.URL.Query().Get("dns"))
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	query := new(dns.Msg)
	if err := query.Unpack(wire); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	reply := new(dns.Msg)
	reply.SetReply(query)
	reply.Answer = append(reply.Answer, &dns.A{
		Hdr: dns.RR_Header{Name: query.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
		A:   net.ParseIP("192.0.2.1"),
	})
	out, err := reply.Pack()
	if err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}
	w.Header().Set("Content-Type", "application/dns-message")
	_, _ = w.Write(out)
}

// client returns a DOHClient for s at path, trusting its certificate.
func (s *dohServer) client(t *testing.T, path string) *DOHClient {
	t.Helper()
	u, err := url.Parse(s.URL + path)
	require.NoError(t, err)
	c := NewDOHClient(u)
	own, ok := c.Client.Transport.(*http.Transport)
	require.True(t, ok)
	trusting, ok := s.Client().Transport.(*http.Transport)
	require.True(t, ok)
	own.TLSClientConfig = trusting.TLSClientConfig
	return c
}

// query returns an A query for example.org.
func query() *dns.Msg {
	m := new(dns.Msg)
	m.SetQuestion("example.org.", dns.TypeA)
	return m
}

func TestDOHClient_ExchangeContext(t *testing.T) {
	t.Parallel()

	t.Run("sends an RFC 8484 GET and returns the answer", func(t *testing.T) {
		t.Parallel()
		s := newDOHServer(t, nil)
		q := query()

		answer, err := s.client(t, "").ExchangeContext(t.Context(), q)
		require.NoError(t, err)
		require.Len(t, answer.Answer, 1)
		a, ok := answer.Answer[0].(*dns.A)
		require.True(t, ok)
		assert.Equal(t, "192.0.2.1", a.A.String())
		assert.Equal(t, q.Id, answer.Id, "the answer carries the query's ID")

		assert.Equal(t, sentRequest{method: http.MethodGet, path: "/dns-query", accept: "application/dns-message"}, s.lastRequest())
	})

	for _, tc := range []struct{ path, want string }{
		{path: "/", want: "/dns-query"},
		{path: "/resolver", want: "/resolver/dns-query"},
	} {
		t.Run("appends /dns-query to the path "+tc.path, func(t *testing.T) {
			t.Parallel()
			s := newDOHServer(t, nil)
			_, err := s.client(t, tc.path).ExchangeContext(t.Context(), query())
			require.NoError(t, err)
			assert.Equal(t, tc.want, s.lastRequest().path)
		})
	}

	t.Run("Exchange still works without a context", func(t *testing.T) {
		t.Parallel()
		s := newDOHServer(t, nil)
		answer, err := s.client(t, "").Exchange(query())
		require.NoError(t, err)
		assert.Len(t, answer.Answer, 1)
	})

	t.Run("stops when the context is done", func(t *testing.T) {
		t.Parallel()
		release := make(chan struct{})
		s := newDOHServer(t, func(_ http.ResponseWriter, r *http.Request) {
			select {
			case <-release:
			case <-r.Context().Done():
			}
		})
		t.Cleanup(func() { close(release) })
		ctx, cancel := context.WithCancel(t.Context())
		cancel()

		_, err := s.client(t, "").ExchangeContext(ctx, query())
		require.ErrorIs(t, err, context.Canceled)
	})

	for _, tc := range []struct {
		name    string
		handler http.HandlerFunc
	}{
		{name: "a status other than 200", handler: func(w http.ResponseWriter, _ *http.Request) {
			http.Error(w, "upstream down", http.StatusBadGateway)
		}},
		{name: "a content type other than a DNS message", handler: func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "text/html")
			_, _ = w.Write([]byte("<html>login</html>"))
		}},
		{name: "a body larger than any DNS message", handler: func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/dns-message")
			_, _ = w.Write([]byte(strings.Repeat("x", dns.MaxMsgSize+1)))
		}},
	} {
		t.Run("refuses "+tc.name, func(t *testing.T) {
			t.Parallel()
			s := newDOHServer(t, tc.handler)
			_, err := s.client(t, "").ExchangeContext(t.Context(), query())
			require.ErrorIs(t, err, ErrDOHResponse)
		})
	}
}

func TestNewDOHClient_GivesEachClientItsOwnTransport(t *testing.T) {
	t.Parallel()
	u, err := url.Parse("https://resolver.example")
	require.NoError(t, err)

	a, b := NewDOHClient(u), NewDOHClient(u)
	ta, ok := a.Client.Transport.(*http.Transport)
	require.True(t, ok, "the transport stays an *http.Transport, so callers can configure it")
	tb, ok := b.Client.Transport.(*http.Transport)
	require.True(t, ok)

	assert.NotSame(t, http.DefaultTransport, ta, "configuring one client must not change the process-wide transport")
	assert.NotSame(t, ta, tb, "configuring one client must not change another")
}
