package blocklist_test

import (
	"context"
	"fmt"
	"maps"
	"net"
	"net/netip"
	"testing"
	"time"

	"github.com/miekg/dns"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/dioad/net/dns/blocklist"
)

const (
	listed4    = "2.0.0.127.zen.spamhaus.org."
	notListed4 = "1.0.0.127.zen.spamhaus.org."
	listed6    = "2.0.0.0.0.0.f.7.f.f.f.f.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.zen.spamhaus.org."
	subject4   = "5.2.0.192.zen.spamhaus.org."
	subject6   = "1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.8.b.d.0.1.0.0.2.zen.spamhaus.org."
)

// blocklistServer is a DNS server's answers. A name in none of them does not
// exist.
type blocklistServer struct {
	a      map[string][]string
	txt    map[string]string
	rcode  map[string]int
	silent map[string]bool
	// wildcard, if set, is the answer to every other A query.
	wildcard string
}

func (s blocklistServer) ServeDNS(w dns.ResponseWriter, req *dns.Msg) {
	q := req.Question[0]
	if s.silent[q.Name] {
		return
	}
	resp := new(dns.Msg).SetReply(req)
	hdr := dns.RR_Header{Name: q.Name, Rrtype: q.Qtype, Class: dns.ClassINET, Ttl: 60}
	codes := s.a[q.Name]
	if len(codes) == 0 && s.wildcard != "" {
		codes = []string{s.wildcard}
	}

	switch {
	case s.rcode[q.Name] != 0:
		resp.Rcode = s.rcode[q.Name]
	case len(codes) == 0:
		resp.Rcode = dns.RcodeNameError
	case q.Qtype == dns.TypeA:
		for _, code := range codes {
			resp.Answer = append(resp.Answer, &dns.A{Hdr: hdr, A: net.ParseIP(code)})
		}
	case q.Qtype == dns.TypeTXT && s.txt[q.Name] != "":
		resp.Answer = append(resp.Answer, &dns.TXT{Hdr: hdr, Txt: []string{s.txt[q.Name]}})
	}
	_ = w.WriteMsg(resp)
}

// newChecker returns a checker for ZEN whose queries go to server, through the
// standard library's resolver.
func newChecker(t *testing.T, server blocklistServer) blocklist.Checker {
	t.Helper()

	conn, err := (&net.ListenConfig{}).ListenPacket(t.Context(), "udp", "127.0.0.1:0")
	require.NoError(t, err)
	started := make(chan struct{})
	srv := &dns.Server{PacketConn: conn, Handler: server, NotifyStartedFunc: func() { close(started) }}
	go func() { _ = srv.ActivateAndServe() }()
	<-started
	t.Cleanup(func() { _ = srv.Shutdown() })

	return blocklist.Checker{
		Zone: blocklist.SpamhausZEN(),
		Resolver: &net.Resolver{
			PreferGo: true,
			Dial: func(ctx context.Context, _, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, "udp", conn.LocalAddr().String())
			},
		},
	}
}

// withTestAddresses adds the entries every working blocklist has.
func withTestAddresses(a map[string][]string) map[string][]string {
	all := map[string][]string{listed4: {"127.0.0.2"}, listed6: {"127.0.0.2"}}
	maps.Copy(all, a)

	return all
}

func addrs(ss ...string) []netip.Addr {
	out := make([]netip.Addr, 0, len(ss))
	for _, s := range ss {
		out = append(out, netip.MustParseAddr(s))
	}

	return out
}

func TestChecker_Lookup_listed(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		addr      string
		name      string
		codes     []string
		wantLists []string
	}{
		"sbl":                    {"192.0.2.5", subject4, []string{"127.0.0.2"}, []string{"sbl"}},
		"css":                    {"192.0.2.5", subject4, []string{"127.0.0.3"}, []string{"css"}},
		"xbl":                    {"192.0.2.5", subject4, []string{"127.0.0.4"}, []string{"xbl"}},
		"drop":                   {"192.0.2.5", subject4, []string{"127.0.0.9"}, []string{"drop"}},
		"pbl from two sources":   {"192.0.2.5", subject4, []string{"127.0.0.10", "127.0.0.11"}, []string{"pbl"}},
		"several lists":          {"192.0.2.5", subject4, []string{"127.0.0.4", "127.0.0.10"}, []string{"pbl", "xbl"}},
		"code without a name":    {"192.0.2.5", subject4, []string{"127.0.0.99"}, nil},
		"ipv6":                   {"2001:db8::1", subject6, []string{"127.0.0.3"}, []string{"css"}},
		"ipv4-mapped is as ipv4": {"::ffff:192.0.2.5", subject4, []string{"127.0.0.2"}, []string{"sbl"}},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			checker := newChecker(t, blocklistServer{
				a:   withTestAddresses(map[string][]string{tt.name: tt.codes}),
				txt: map[string]string{tt.name: "https://example.com/why"},
			})

			got, err := checker.Lookup(t.Context(), netip.MustParseAddr(tt.addr))

			require.NoError(t, err)
			assert.Equal(t, blocklist.Result{
				Addr:    netip.MustParseAddr(tt.addr).Unmap(),
				Status:  blocklist.StatusListed,
				Codes:   addrs(tt.codes...),
				Lists:   tt.wantLists,
				Reasons: []string{"https://example.com/why"},
			}, got)
		})
	}
}

func TestChecker_Lookup_listedWithoutReason(t *testing.T) {
	t.Parallel()
	checker := newChecker(t, blocklistServer{a: withTestAddresses(map[string][]string{subject4: {"127.0.0.2"}})})

	got, err := checker.Lookup(t.Context(), netip.MustParseAddr("192.0.2.5"))

	require.NoError(t, err)
	assert.Equal(t, blocklist.StatusListed, got.Status)
	assert.Empty(t, got.Reasons)
}

func TestChecker_Lookup_notListed(t *testing.T) {
	t.Parallel()
	checker := newChecker(t, blocklistServer{a: withTestAddresses(nil)})

	for _, addr := range addrs("192.0.2.5", "2001:db8::1") {
		got, err := checker.Lookup(t.Context(), addr)

		require.NoError(t, err)
		assert.Equal(t, blocklist.Result{Addr: addr, Status: blocklist.StatusNotListed}, got)
	}
}

// Each of these once read as "listed" or "not listed".
func TestChecker_Lookup_unknown(t *testing.T) {
	t.Parallel()

	tests := map[string]struct {
		server       blocklistServer
		wantUnusable bool
	}{
		"public resolver refused": {blocklistServer{wildcard: "127.255.255.254"}, true},
		"listing beside an error code": {
			blocklistServer{a: withTestAddresses(map[string][]string{subject4: {"127.0.0.2", "127.255.255.255"}})}, true,
		},
		"answer outside 127.0.0.0/8": {
			blocklistServer{a: withTestAddresses(map[string][]string{subject4: {"203.0.113.1"}})}, true,
		},
		"127.0.0.1 is not a listing": {
			blocklistServer{a: withTestAddresses(map[string][]string{subject4: {"127.0.0.1"}})}, true,
		},
		"resolver answers every name": {blocklistServer{wildcard: "127.0.0.2"}, true},
		"resolver finds no name":      {blocklistServer{}, true},
		"server failure": {
			blocklistServer{a: withTestAddresses(nil), rcode: map[string]int{subject4: dns.RcodeServerFailure}}, false,
		},
		"server failure on the listed test address": {
			blocklistServer{rcode: map[string]int{listed4: dns.RcodeServerFailure}}, false,
		},
		"server failure on the unlisted test address": {
			blocklistServer{a: withTestAddresses(nil), rcode: map[string]int{notListed4: dns.RcodeServerFailure}}, false,
		},
		"no reply": {
			blocklistServer{a: withTestAddresses(nil), silent: map[string]bool{subject4: true}}, false,
		},
	}
	for name, tt := range tests {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			checker := newChecker(t, tt.server)
			ctx, cancel := context.WithTimeout(t.Context(), time.Second)
			defer cancel()
			addr := netip.MustParseAddr("192.0.2.5")

			got, err := checker.Lookup(ctx, addr)

			require.Error(t, err)
			assert.Equal(t, blocklist.Result{Addr: addr}, got)
			assert.Equal(t, blocklist.StatusUnknown, got.Status)
			if tt.wantUnusable {
				assert.ErrorIs(t, err, blocklist.ErrUnusable)
			} else {
				assert.NotErrorIs(t, err, blocklist.ErrUnusable)
			}
		})
	}
}

func TestChecker_Lookup_invalidAddress(t *testing.T) {
	t.Parallel()

	got, err := blocklist.Checker{Zone: blocklist.SpamhausZEN()}.Lookup(t.Context(), netip.Addr{})

	require.ErrorIs(t, err, blocklist.ErrInvalidAddress)
	assert.Equal(t, blocklist.StatusUnknown, got.Status)
}

func ExampleStatus_String() {
	fmt.Println(blocklist.StatusListed, blocklist.StatusNotListed, blocklist.StatusUnknown)
	// Output:
	// listed not_listed unknown
}
