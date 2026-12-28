package libnetwork

import (
	"context"
	"encoding/binary"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/miekg/dns"
	"github.com/moby/moby/v2/daemon/libnetwork/types"
	"gotest.tools/v3/assert"
	is "gotest.tools/v3/assert/cmp"
)

// ilnpTestName is the addresses one network has for a name.
type ilnpTestName struct {
	ipv4 []netip.Addr
	ipv6 []netip.Addr
}

// ilnpTestNet is one network the client is attached to. Names are keyed in
// lower case with a trailing dot.
type ilnpTestNet struct {
	ilnp  bool // the network has the ILNP option
	names map[string]ilnpTestName
}

// ilnpTestBackend is a DNSBackend with a fixed list of networks. As a
// Sandbox does, it answers from the first network that has the name.
type ilnpTestBackend struct {
	noopDNSBackend
	networks []ilnpTestNet
	ndots    bool
}

func (b ilnpTestBackend) lookup(name string) (ilnpTestNet, ilnpTestName, bool) {
	for _, nw := range b.networks {
		if n, ok := nw.names[strings.ToLower(name)]; ok {
			return nw, n, true
		}
	}
	return ilnpTestNet{}, ilnpTestName{}, false
}

func (b ilnpTestBackend) ResolveName(_ context.Context, name string, ipType types.IPFamily) ([]net.IP, bool) {
	_, n, ok := b.lookup(name)
	if !ok {
		return nil, false
	}
	addrs := n.ipv4
	if ipType == types.IPv6 {
		addrs = n.ipv6
	}
	ips := make([]net.IP, 0, len(addrs))
	for _, a := range addrs {
		ips = append(ips, a.AsSlice())
	}
	return ips, true
}

func (b ilnpTestBackend) ResolveILNP(_ context.Context, name string) ([]netip.Addr, bool) {
	nw, n, ok := b.lookup(name)
	if !ok {
		return nil, false
	}
	if !nw.ilnp {
		return nil, true
	}
	return slices.Clone(n.ipv6), true
}

func (b ilnpTestBackend) NdotsSet() bool { return b.ndots }

// ilnpTestUpstream is what stands behind the resolver as its external DNS
// server.
type ilnpTestUpstream int

const (
	// ilnpTestUpstreamNXDOMAIN answers every query with NXDOMAIN. It is
	// the default, so a row that expects no query to be forwarded fails
	// twice over if one is.
	ilnpTestUpstreamNXDOMAIN ilnpTestUpstream = iota
	// ilnpTestUpstreamILNP answers every query with an NID record in the
	// answer section and an L64 record in the additional section. Their
	// TTL and preference differ from the ones the resolver uses.
	ilnpTestUpstreamILNP
	// ilnpTestUpstreamNone configures no external DNS server, and turns
	// forwarding from the host's network namespace off.
	ilnpTestUpstreamNone
)

// ilnpTestStartUpstream starts the external DNS server of a test, points
// rsv at it, and returns the count of the queries the server receives.
func ilnpTestStartUpstream(t *testing.T, rsv *Resolver, kind ilnpTestUpstream) *atomic.Int32 {
	t.Helper()
	received := new(atomic.Int32)
	if kind == ilnpTestUpstreamNone {
		return received
	}

	started := make(chan struct{})
	srv := &dns.Server{
		Net:  "udp",
		Addr: "127.0.0.1:0",
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, q *dns.Msg) {
			received.Add(1)
			msg := new(dns.Msg).SetRcode(q, dns.RcodeNameError)
			if kind == ilnpTestUpstreamILNP {
				name := q.Question[0].Name
				msg = new(dns.Msg).SetReply(q)
				msg.Answer = append(msg.Answer, &dns.NID{
					Hdr:        dns.RR_Header{Name: name, Rrtype: dns.TypeNID, Class: dns.ClassINET, Ttl: 3600},
					Preference: 20,
					NodeID:     0x020000fffe000001,
				})
				msg.Extra = append(msg.Extra, &dns.L64{
					Hdr:        dns.RR_Header{Name: name, Rrtype: dns.TypeL64, Class: dns.ClassINET, Ttl: 3600},
					Preference: 20,
					Locator64:  0x20010db8ffff0001,
				})
			}
			if err := w.WriteMsg(msg); err != nil {
				t.Log(err)
			}
		}),
		NotifyStartedFunc: func() { close(started) },
	}
	done := make(chan error, 1)
	go func() {
		defer close(done)
		done <- srv.ListenAndServe()
	}()
	select {
	case err := <-done:
		t.Fatal(err)
	case <-started:
	}
	t.Cleanup(func() {
		if err := srv.Shutdown(); err != nil {
			t.Error(err)
		}
		if err := <-done; err != nil {
			t.Error(err)
		}
	})

	addr := netip.MustParseAddrPort(srv.PacketConn.LocalAddr().String())
	rsv.SetExtServers([]extDNSEntry{
		{IPStr: addr.Addr().String(), port: addr.Port(), HostLoopback: true},
	})
	return received
}

// ilnpTestQuery is one query as a container would send it.
type ilnpTestQuery struct {
	name      string
	qtype     uint16
	transport string // "udp" or "tcp"
	ednsSize  uint16 // 0 sends no OPT record
}

func (q ilnpTestQuery) msg() *dns.Msg {
	m := new(dns.Msg).SetQuestion(q.name, q.qtype)
	if q.ednsSize != 0 {
		m.SetEdns0(q.ednsSize, false)
	}
	return m
}

// The header flags of a reply, as ilnpTestFlags renders them.
const (
	// ilnpTestFlagsLocal is a reply the resolver made itself: recursion
	// was asked for, and is on offer for the names it forwards.
	ilnpTestFlagsLocal = "qr rd ra"
	// ilnpTestFlagsNoRA is a reply that does not offer recursion: one of
	// the external DNS server of the tests, passed on as it came, or the
	// failure that the resolver reports when it has nowhere to forward to.
	ilnpTestFlagsNoRA = "qr rd"
)

// ilnpTestFlags renders the header flags that are set in a reply, in the
// order of the header. TC is left out: ilnpTestReply has a field for it.
func ilnpTestFlags(m *dns.Msg) string {
	flags := []string{}
	for _, f := range []struct {
		name string
		set  bool
	}{
		{"qr", m.Response},
		{"aa", m.Authoritative},
		{"rd", m.RecursionDesired},
		{"ra", m.RecursionAvailable},
		{"ad", m.AuthenticatedData},
		{"cd", m.CheckingDisabled},
	} {
		if f.set {
			flags = append(flags, f.name)
		}
	}
	return strings.Join(flags, " ")
}

// ilnpTestReply is the part of a reply the tests compare.
type ilnpTestReply struct {
	flags string
	rcode string
	// answer and additional are rendered by ilnpTestRecords, or by
	// ilnpTestCounts in a row that sets counted.
	answer     []string
	additional []string
	// authority is the number of records in the authority section.
	authority int
	truncated bool
	// length is the size of the packed reply in bytes. It is compared
	// only in a row that sets it.
	length int
	// forwarded is the number of queries the external DNS server
	// received.
	forwarded int
}

// ilnpTestValue renders the value of a record: the preference and the 64
// bits of an NID or L64 record, the address of an A or AAAA record.
func ilnpTestValue(rr dns.RR) string {
	switch v := rr.(type) {
	case *dns.NID:
		return fmt.Sprintf("%d %016x", v.Preference, v.NodeID)
	case *dns.L64:
		return fmt.Sprintf("%d %016x", v.Preference, v.Locator64)
	case *dns.A:
		return v.A.String()
	case *dns.AAAA:
		return v.AAAA.String()
	default:
		return rr.String()
	}
}

// ilnpTestRecords renders records as "name TYPE ttl value", sorted: the
// resolver shuffles them. The OPT pseudo-record is left out, it is not
// data about the name.
func ilnpTestRecords(rrs []dns.RR) []string {
	out := []string{}
	for _, rr := range rrs {
		h := rr.Header()
		if h.Rrtype == dns.TypeOPT {
			continue
		}
		out = append(out, fmt.Sprintf("%s %s %d %s", h.Name, dns.TypeToString[h.Rrtype], h.Ttl, ilnpTestValue(rr)))
	}
	slices.Sort(out)
	return out
}

// ilnpTestCounts renders records as "count TYPE ttl preference", for a
// reply too long to list, or one that holds a random part of the records.
// It fails the test if a record is repeated, is not owned by name, or
// carries a value that none of addrs has.
func ilnpTestCounts(t *testing.T, rrs []dns.RR, name string, addrs []netip.Addr) []string {
	t.Helper()
	nids := map[uint64]bool{}
	l64s := map[uint64]bool{}
	for _, a := range addrs {
		b := a.As16()
		l64s[binary.BigEndian.Uint64(b[:8])] = true
		nids[binary.BigEndian.Uint64(b[8:])] = true
	}

	seen := map[string]bool{}
	counts := map[string]int{}
	for _, rr := range rrs {
		h := rr.Header()
		var (
			preference uint16
			known      bool
		)
		switch v := rr.(type) {
		case *dns.NID:
			preference, known = v.Preference, nids[v.NodeID]
		case *dns.L64:
			preference, known = v.Preference, l64s[v.Locator64]
		case *dns.OPT:
			continue
		}
		record := fmt.Sprintf("%s %s %s", h.Name, dns.TypeToString[h.Rrtype], ilnpTestValue(rr))
		assert.Check(t, known, "record %q is not from an address of the name", record)
		assert.Check(t, !seen[record], "record %q is repeated", record)
		assert.Check(t, is.Equal(h.Name, name), "record %q", record)
		seen[record] = true
		counts[fmt.Sprintf("%s %d %d", dns.TypeToString[h.Rrtype], h.Ttl, preference)]++
	}

	out := []string{}
	for key, count := range counts {
		out = append(out, fmt.Sprintf("%d %s", count, key))
	}
	slices.Sort(out)
	return out
}

// ilnpTestAddrs returns n addresses with the Node Identifiers 1 to n. They
// are on one /64, or each on its own /64 if spread is set.
func ilnpTestAddrs(n int, spread bool) []netip.Addr {
	addrs := make([]netip.Addr, 0, n)
	for i := 1; i <= n; i++ {
		subnet := 0x1000
		if spread {
			subnet += i
		}
		addrs = append(addrs, netip.MustParseAddr(fmt.Sprintf("2001:db8:1140:%x::%x", subnet, i)))
	}
	return addrs
}

func TestILNPReplies(t *testing.T) {
	const (
		serverNID = "server. NID 600 10 00144fffff20ee64"
		serverL64 = "server. L64 600 10 20010db811401000"
	)
	server := ilnpTestName{
		ipv4: []netip.Addr{netip.MustParseAddr("192.0.2.2")},
		ipv6: []netip.Addr{netip.MustParseAddr("2001:db8:1140:1000:14:4fff:ff20:ee64")},
	}

	// The network with the ILNP option, and the names a client on it can
	// ask for.
	ilnpNet := ilnpTestNet{ilnp: true, names: map[string]ilnpTestName{
		"server.":         server,
		"server.ilnpnet.": server,
		"db.":             server, // a network alias of server
		"v4only.":         {ipv4: []netip.Addr{netip.MustParseAddr("192.0.2.3")}},
		// An alias that three containers on one /64 share.
		"trio.": {ipv6: ilnpTestAddrs(3, false)},
		// One usable address, one that is link-local, and one with a
		// zero Node Identifier.
		"mixed.": {ipv6: []netip.Addr{
			netip.MustParseAddr("2001:db8:1140:1000::45"),
			netip.MustParseAddr("fe80::45"),
			netip.MustParseAddr("2001:db8:1140:2000::"),
		}},
		// 15 NID and 15 L64 records: 684 bytes with compressed names,
		// over the 512 limit. The 15 answers alone are 444 bytes with
		// the names written in full, so they go out uncompressed.
		"wide15.": {ipv6: ilnpTestAddrs(15, true)},
		// 30 NID records and one L64 record: 684 bytes of answers.
		"many30.": {ipv6: ilnpTestAddrs(30, false)},
		// 21 NID records and one L64 record. A compressed record is 22
		// bytes, and the header and the question are 18 bytes and the
		// name: 512 bytes for a name of 10 letters, 513 for one of 11.
		"exactly512.":  {ipv6: ilnpTestAddrs(21, false)},
		"onebyteover.": {ipv6: ilnpTestAddrs(21, false)},
		// 30 L64 records and 30 NID records.
		"spread30.": {ipv6: ilnpTestAddrs(30, true)},
		// A link-local address and nothing else.
		"linklocal.": {ipv6: []netip.Addr{netip.MustParseAddr("fe80::45")}},
	}}
	// A network without the option. It has server too, at another
	// address.
	plainNet := ilnpTestNet{ilnp: false, names: map[string]ilnpTestName{
		"server.": {
			ipv4: []netip.Addr{netip.MustParseAddr("198.51.100.2")},
			ipv6: []netip.Addr{netip.MustParseAddr("2001:db8:1140:2000::5")},
		},
	}}

	onILNP := ilnpTestBackend{networks: []ilnpTestNet{ilnpNet}}
	onPlain := ilnpTestBackend{networks: []ilnpTestNet{plainNet}}

	// A reply with no records that is not an error: the name exists and
	// has no data of the type asked for.
	empty := ilnpTestReply{flags: ilnpTestFlagsLocal, rcode: "NOERROR", answer: []string{}, additional: []string{}}

	tests := []struct {
		description string
		query       ilnpTestQuery
		backend     ilnpTestBackend
		upstream    ilnpTestUpstream
		counted     bool // render the records with ilnpTestCounts
		expected    ilnpTestReply
	}{
		// Positive.
		{
			description: "DDNS-020 NID query",
			query:       ilnpTestQuery{name: "server.", qtype: dns.TypeNID, transport: "udp"},
			backend:     onILNP,
			expected:    ilnpTestReply{flags: ilnpTestFlagsLocal, rcode: "NOERROR", answer: []string{serverNID}, additional: []string{serverL64}},
		},
		{
			description: "DDNS-021 L64 query",
			query:       ilnpTestQuery{name: "server.", qtype: dns.TypeL64, transport: "udp"},
			backend:     onILNP,
			expected:    ilnpTestReply{flags: ilnpTestFlagsLocal, rcode: "NOERROR", answer: []string{serverL64}, additional: []string{serverNID}},
		},
		{
			description: "DDNS-022 NID query over TCP",
			query:       ilnpTestQuery{name: "server.", qtype: dns.TypeNID, transport: "tcp"},
			backend:     onILNP,
			expected:    ilnpTestReply{flags: ilnpTestFlagsLocal, rcode: "NOERROR", answer: []string{serverNID}, additional: []string{serverL64}},
		},
		{
			description: "DDNS-023 NID query for <name>.<network>",
			query:       ilnpTestQuery{name: "server.ilnpnet.", qtype: dns.TypeNID, transport: "udp"},
			backend:     onILNP,
			expected: ilnpTestReply{
				flags:      ilnpTestFlagsLocal,
				rcode:      "NOERROR",
				answer:     []string{"server.ilnpnet. NID 600 10 00144fffff20ee64"},
				additional: []string{"server.ilnpnet. L64 600 10 20010db811401000"},
			},
		},
		{
			description: "DDNS-024 NID query for a network alias",
			query:       ilnpTestQuery{name: "db.", qtype: dns.TypeNID, transport: "udp"},
			backend:     onILNP,
			expected: ilnpTestReply{
				flags:      ilnpTestFlagsLocal,
				rcode:      "NOERROR",
				answer:     []string{"db. NID 600 10 00144fffff20ee64"},
				additional: []string{"db. L64 600 10 20010db811401000"},
			},
		},
		{
			description: "DDNS-025 NID query, name not Docker's, upstream answers NID with L64 additional",
			query:       ilnpTestQuery{name: "outside.example.", qtype: dns.TypeNID, transport: "udp"},
			backend:     onILNP,
			upstream:    ilnpTestUpstreamILNP,
			expected: ilnpTestReply{
				flags:      ilnpTestFlagsNoRA,
				rcode:      "NOERROR",
				answer:     []string{"outside.example. NID 3600 20 020000fffe000001"},
				additional: []string{"outside.example. L64 3600 20 20010db8ffff0001"},
				forwarded:  1,
			},
		},

		// Negative.
		{
			description: "DDNS-026 NID query, Docker name on a network without the option",
			query:       ilnpTestQuery{name: "server.", qtype: dns.TypeNID, transport: "udp"},
			backend:     onPlain,
			expected:    empty,
		},
		{
			description: "DDNS-027 L32 query",
			query:       ilnpTestQuery{name: "server.", qtype: dns.TypeL32, transport: "udp"},
			backend:     onILNP,
			expected:    empty,
		},
		{
			description: "DDNS-028 LP query",
			query:       ilnpTestQuery{name: "server.", qtype: dns.TypeLP, transport: "udp"},
			backend:     onILNP,
			expected:    empty,
		},
		{
			description: "DDNS-029 NID query, the name has an IPv4 address only",
			query:       ilnpTestQuery{name: "v4only.", qtype: dns.TypeNID, transport: "udp"},
			backend:     onILNP,
			expected:    empty,
		},
		{
			description: "DDNS-030 NID query, name not Docker's, upstream answers NXDOMAIN",
			query:       ilnpTestQuery{name: "outside.example.", qtype: dns.TypeNID, transport: "udp"},
			backend:     onILNP,
			upstream:    ilnpTestUpstreamNXDOMAIN,
			expected:    ilnpTestReply{flags: ilnpTestFlagsNoRA, rcode: "NXDOMAIN", answer: []string{}, additional: []string{}, forwarded: 1},
		},
		{
			description: "DDNS-031 AAAA query",
			query:       ilnpTestQuery{name: "server.", qtype: dns.TypeAAAA, transport: "udp"},
			backend:     onILNP,
			expected: ilnpTestReply{
				flags:      ilnpTestFlagsLocal,
				rcode:      "NOERROR",
				answer:     []string{"server. AAAA 600 2001:db8:1140:1000:14:4fff:ff20:ee64"},
				additional: []string{},
			},
		},
		{
			description: "DDNS-032 A query",
			query:       ilnpTestQuery{name: "server.", qtype: dns.TypeA, transport: "udp"},
			backend:     onILNP,
			expected:    ilnpTestReply{flags: ilnpTestFlagsLocal, rcode: "NOERROR", answer: []string{"server. A 600 192.0.2.2"}, additional: []string{}},
		},

		// Boundary.
		{
			description: "DDNS-033 NID query, the answers fit in 512 bytes and the additional records do not",
			query:       ilnpTestQuery{name: "wide15.", qtype: dns.TypeNID, transport: "udp"},
			backend:     onILNP,
			counted:     true,
			expected:    ilnpTestReply{flags: ilnpTestFlagsLocal, rcode: "NOERROR", answer: []string{"15 NID 600 10"}, additional: []string{}, length: 444},
		},
		{
			description: "DDNS-034 NID query, the answers alone exceed 512 bytes",
			query:       ilnpTestQuery{name: "many30.", qtype: dns.TypeNID, transport: "udp"},
			backend:     onILNP,
			counted:     true,
			expected: ilnpTestReply{
				flags:      ilnpTestFlagsLocal,
				rcode:      "NOERROR",
				answer:     []string{"22 NID 600 10"},
				additional: []string{},
				truncated:  true,
				length:     508,
			},
		},
		{
			description: "DDNS-035 as DDNS-034 with an EDNS buffer of 1232",
			query:       ilnpTestQuery{name: "many30.", qtype: dns.TypeNID, transport: "udp", ednsSize: 1232},
			backend:     onILNP,
			counted:     true,
			expected:    ilnpTestReply{flags: ilnpTestFlagsLocal, rcode: "NOERROR", answer: []string{"30 NID 600 10"}, additional: []string{"1 L64 600 10"}},
		},
		{
			description: "DDNS-036 as DDNS-034 over TCP",
			query:       ilnpTestQuery{name: "many30.", qtype: dns.TypeNID, transport: "tcp"},
			backend:     onILNP,
			counted:     true,
			expected:    ilnpTestReply{flags: ilnpTestFlagsLocal, rcode: "NOERROR", answer: []string{"30 NID 600 10"}, additional: []string{"1 L64 600 10"}},
		},
		{
			description: "DDNS-037a a reply that is exactly 512 bytes",
			query:       ilnpTestQuery{name: "exactly512.", qtype: dns.TypeNID, transport: "udp"},
			backend:     onILNP,
			counted:     true,
			expected: ilnpTestReply{
				flags:      ilnpTestFlagsLocal,
				rcode:      "NOERROR",
				answer:     []string{"21 NID 600 10"},
				additional: []string{"1 L64 600 10"},
				length:     512,
			},
		},
		{
			description: "DDNS-037b a reply that would be one byte longer than 512 bytes",
			query:       ilnpTestQuery{name: "onebyteover.", qtype: dns.TypeNID, transport: "udp"},
			backend:     onILNP,
			counted:     true,
			expected:    ilnpTestReply{flags: ilnpTestFlagsLocal, rcode: "NOERROR", answer: []string{"21 NID 600 10"}, additional: []string{}, length: 491},
		},
		{
			// The limit of 512 bytes is also the least one: this row has the
			// same boundary at a limit that a client chose.
			description: "DDNS-037c a reply that is exactly an EDNS buffer of 513 bytes",
			query:       ilnpTestQuery{name: "onebyteover.", qtype: dns.TypeNID, transport: "udp", ednsSize: 513},
			backend:     onILNP,
			counted:     true,
			expected: ilnpTestReply{
				flags:      ilnpTestFlagsLocal,
				rcode:      "NOERROR",
				answer:     []string{"21 NID 600 10"},
				additional: []string{"1 L64 600 10"},
				length:     513,
			},
		},

		{
			description: "DDNS-046 L64 query, the answers fit in 512 bytes and the additional records do not",
			query:       ilnpTestQuery{name: "wide15.", qtype: dns.TypeL64, transport: "udp"},
			backend:     onILNP,
			counted:     true,
			expected:    ilnpTestReply{flags: ilnpTestFlagsLocal, rcode: "NOERROR", answer: []string{"15 L64 600 10"}, additional: []string{}, length: 444},
		},
		{
			description: "DDNS-047 L64 query, the answers alone exceed 512 bytes",
			query:       ilnpTestQuery{name: "spread30.", qtype: dns.TypeL64, transport: "udp"},
			backend:     onILNP,
			counted:     true,
			expected: ilnpTestReply{
				flags:      ilnpTestFlagsLocal,
				rcode:      "NOERROR",
				answer:     []string{"22 L64 600 10"},
				additional: []string{},
				truncated:  true,
				length:     510,
			},
		},
		{
			// A client cannot ask for less than 512 bytes: the reply of
			// DDNS-037, which is 512 bytes, keeps its additional record.
			description: "DDNS-048 an EDNS buffer of 100 bytes, below the least limit",
			query:       ilnpTestQuery{name: "exactly512.", qtype: dns.TypeNID, transport: "udp", ednsSize: 100},
			backend:     onILNP,
			counted:     true,
			expected: ilnpTestReply{
				flags:      ilnpTestFlagsLocal,
				rcode:      "NOERROR",
				answer:     []string{"21 NID 600 10"},
				additional: []string{"1 L64 600 10"},
				length:     512,
			},
		},

		// Corner.
		{
			description: "DDNS-049 L32 query, name not Docker's: forwarded, as NID is",
			query:       ilnpTestQuery{name: "outside.example.", qtype: dns.TypeL32, transport: "udp"},
			backend:     onILNP,
			upstream:    ilnpTestUpstreamNXDOMAIN,
			expected:    ilnpTestReply{flags: ilnpTestFlagsNoRA, rcode: "NXDOMAIN", answer: []string{}, additional: []string{}, forwarded: 1},
		},
		{
			description: "DDNS-050 NID query, name not Docker's, no upstream configured and forwarding off",
			query:       ilnpTestQuery{name: "outside.example.", qtype: dns.TypeNID, transport: "udp"},
			backend:     onILNP,
			upstream:    ilnpTestUpstreamNone,
			expected:    ilnpTestReply{flags: ilnpTestFlagsNoRA, rcode: "SERVFAIL", answer: []string{}, additional: []string{}},
		},
		{
			description: "DDNS-051 NID query, the only address of the name is link-local",
			query:       ilnpTestQuery{name: "linklocal.", qtype: dns.TypeNID, transport: "udp"},
			backend:     onILNP,
			expected:    empty,
		},
		{
			description: "DDNS-038 NID query, an alias shared by three containers on one /64",
			query:       ilnpTestQuery{name: "trio.", qtype: dns.TypeNID, transport: "udp"},
			backend:     onILNP,
			expected: ilnpTestReply{
				flags: ilnpTestFlagsLocal,
				rcode: "NOERROR",
				answer: []string{
					"trio. NID 600 10 0000000000000001",
					"trio. NID 600 10 0000000000000002",
					"trio. NID 600 10 0000000000000003",
				},
				additional: []string{"trio. L64 600 10 20010db811401000"},
			},
		},
		{
			description: "DDNS-039 L64 query for the same alias",
			query:       ilnpTestQuery{name: "trio.", qtype: dns.TypeL64, transport: "udp"},
			backend:     onILNP,
			expected: ilnpTestReply{
				flags:  ilnpTestFlagsLocal,
				rcode:  "NOERROR",
				answer: []string{"trio. L64 600 10 20010db811401000"},
				additional: []string{
					"trio. NID 600 10 0000000000000001",
					"trio. NID 600 10 0000000000000002",
					"trio. NID 600 10 0000000000000003",
				},
			},
		},
		{
			description: "DDNS-040 name on two of the client's networks, the first with the option",
			query:       ilnpTestQuery{name: "server.", qtype: dns.TypeNID, transport: "udp"},
			backend:     ilnpTestBackend{networks: []ilnpTestNet{ilnpNet, plainNet}},
			expected:    ilnpTestReply{flags: ilnpTestFlagsLocal, rcode: "NOERROR", answer: []string{serverNID}, additional: []string{serverL64}},
		},
		{
			description: "DDNS-041 as DDNS-040, the first network without the option",
			query:       ilnpTestQuery{name: "server.", qtype: dns.TypeNID, transport: "udp"},
			backend:     ilnpTestBackend{networks: []ilnpTestNet{plainNet, ilnpNet}},
			expected:    empty,
		},
		{
			description: "DDNS-042 NID query for a Docker name, no upstream configured and forwarding off",
			query:       ilnpTestQuery{name: "server.", qtype: dns.TypeNID, transport: "udp"},
			backend:     onILNP,
			upstream:    ilnpTestUpstreamNone,
			expected:    ilnpTestReply{flags: ilnpTestFlagsLocal, rcode: "NOERROR", answer: []string{serverNID}, additional: []string{serverL64}},
		},
		{
			description: "DDNS-043 NID query, the name in mixed case: the records of DDNS-020, owned by the name as asked",
			query:       ilnpTestQuery{name: "SeRvEr.", qtype: dns.TypeNID, transport: "udp"},
			backend:     onILNP,
			expected: ilnpTestReply{
				flags:      ilnpTestFlagsLocal,
				rcode:      "NOERROR",
				answer:     []string{"SeRvEr. NID 600 10 00144fffff20ee64"},
				additional: []string{"SeRvEr. L64 600 10 20010db811401000"},
			},
		},
		{
			description: "DDNS-044 NID query for a single-label name not Docker's, ndots set",
			query:       ilnpTestQuery{name: "printer.", qtype: dns.TypeNID, transport: "udp"},
			backend:     ilnpTestBackend{networks: []ilnpTestNet{ilnpNet}, ndots: true},
			upstream:    ilnpTestUpstreamILNP,
			expected: ilnpTestReply{
				flags:      ilnpTestFlagsNoRA,
				rcode:      "NOERROR",
				answer:     []string{"printer. NID 3600 20 020000fffe000001"},
				additional: []string{"printer. L64 3600 20 20010db8ffff0001"},
				forwarded:  1,
			},
		},
		{
			description: "DDNS-045 the backend returns a good address and two that fail derivation",
			query:       ilnpTestQuery{name: "mixed.", qtype: dns.TypeNID, transport: "udp"},
			backend:     onILNP,
			expected: ilnpTestReply{
				flags:      ilnpTestFlagsLocal,
				rcode:      "NOERROR",
				answer:     []string{"mixed. NID 600 10 0000000000000045"},
				additional: []string{"mixed. L64 600 10 20010db811401000"},
			},
		},
	}

	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			rsv := NewResolver("", tc.upstream != ilnpTestUpstreamNone, tc.backend)
			rsv.logger = testLogger(t)
			forwarded := ilnpTestStartUpstream(t, rsv, tc.upstream)

			w := &tstwriter{network: tc.query.transport}
			rsv.serveDNS(w, tc.query.msg())
			resp := w.GetResponse()
			checkNonNullResponse(t, resp)
			t.Log("Response:\n" + resp.String())

			// Every reply answers the question as it was asked, and holds
			// records of the Internet class only.
			query := tc.query.msg()
			assert.Check(t, is.DeepEqual(resp.Question, query.Question))
			for _, rr := range slices.Concat(resp.Answer, resp.Ns, resp.Extra) {
				if h := rr.Header(); h.Rrtype != dns.TypeOPT {
					assert.Check(t, is.Equal(h.Class, uint16(dns.ClassINET)), "record %q", rr)
				}
			}

			actual := ilnpTestReply{
				flags:     ilnpTestFlags(resp),
				authority: len(resp.Ns),
				rcode:     dns.RcodeToString[resp.Rcode],
				truncated: resp.Truncated,
				forwarded: int(forwarded.Load()),
			}
			if tc.counted {
				_, name, _ := tc.backend.lookup(tc.query.name)
				actual.answer = ilnpTestCounts(t, resp.Answer, tc.query.name, name.ipv6)
				actual.additional = ilnpTestCounts(t, resp.Extra, tc.query.name, name.ipv6)
			} else {
				actual.answer = ilnpTestRecords(resp.Answer)
				actual.additional = ilnpTestRecords(resp.Extra)
			}
			if tc.expected.length != 0 {
				packed, err := resp.Pack()
				assert.NilError(t, err)
				actual.length = len(packed)
			}
			assert.DeepEqual(t, actual, tc.expected, cmpILNPTestReply)
		})
	}
}

// TestILNPReplyOrder checks that the records of a reply come in a random
// order: a client that takes the first one must not always get the same.
// Twenty replies in one order are as good as impossible for ten records,
// and one chance in 10^15 for three.
func TestILNPReplyOrder(t *testing.T) {
	const replies = 20
	backend := ilnpTestBackend{networks: []ilnpTestNet{{ilnp: true, names: map[string]ilnpTestName{
		"ten.":  {ipv6: ilnpTestAddrs(10, true)},
		"trio.": {ipv6: ilnpTestAddrs(3, false)},
	}}}}

	tests := []struct {
		description string
		query       ilnpTestQuery
		section     func(*dns.Msg) []dns.RR
		expected    string // of the orders seen: "several" or "one"
	}{
		{
			description: "DDNS-052a the ten NID answers of twenty replies",
			query:       ilnpTestQuery{name: "ten.", qtype: dns.TypeNID, transport: "udp", ednsSize: 1232},
			section:     func(m *dns.Msg) []dns.RR { return m.Answer },
			expected:    "several",
		},
		{
			description: "DDNS-052b the ten additional L64 records of the same replies",
			query:       ilnpTestQuery{name: "ten.", qtype: dns.TypeNID, transport: "udp", ednsSize: 1232},
			section:     func(m *dns.Msg) []dns.RR { return m.Extra },
			expected:    "several",
		},
		{
			description: "DDNS-052c the three additional NID records of twenty L64 replies",
			query:       ilnpTestQuery{name: "trio.", qtype: dns.TypeL64, transport: "udp"},
			section:     func(m *dns.Msg) []dns.RR { return m.Extra },
			expected:    "several",
		},
		{
			description: "DDNS-052d the single L64 answer of the same replies has one order",
			query:       ilnpTestQuery{name: "trio.", qtype: dns.TypeL64, transport: "udp"},
			section:     func(m *dns.Msg) []dns.RR { return m.Answer },
			expected:    "one",
		},
	}

	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			rsv := NewResolver("", false, backend)
			rsv.logger = testLogger(t)

			orders := map[string]bool{}
			for range replies {
				w := &tstwriter{network: tc.query.transport}
				rsv.serveDNS(w, tc.query.msg())
				resp := w.GetResponse()
				checkNonNullResponse(t, resp)
				order := []string{}
				for _, rr := range tc.section(resp) {
					if rr.Header().Rrtype != dns.TypeOPT {
						order = append(order, ilnpTestValue(rr))
					}
				}
				orders[strings.Join(order, ",")] = true
			}

			actual := "several"
			if len(orders) == 1 {
				actual = "one"
			}
			assert.Check(t, is.Equal(actual, tc.expected), "%d orders in %d replies", len(orders), replies)
		})
	}
}

// cmpILNPTestReply lets assert.DeepEqual compare the unexported fields.
var cmpILNPTestReply = cmp.AllowUnexported(ilnpTestReply{})

// ilnpTestDerived is what one address gives. The values are written as
// DNS presents them, in four groups of four hex digits. Both are empty
// when the address gives no record.
type ilnpTestDerived struct {
	l64 string
	nid string
}

// ilnpTestHex renders a 64-bit value in the presentation format of the
// NID and L64 records (RFC 6742, sections 2.1.2 and 2.3.2).
func ilnpTestHex(v uint64) string {
	h := fmt.Sprintf("%016x", v)
	return h[0:4] + ":" + h[4:8] + ":" + h[8:12] + ":" + h[12:16]
}

func TestILNPRecords(t *testing.T) {
	noRecord := ilnpTestDerived{}

	tests := []struct {
		description string
		addr        netip.Addr
		expected    ilnpTestDerived
	}{
		{
			description: "DDNS-001 a global unicast address",
			addr:        netip.MustParseAddr("2001:db8:1140:1000:14:4fff:ff20:ee64"),
			expected:    ilnpTestDerived{l64: "2001:0db8:1140:1000", nid: "0014:4fff:ff20:ee64"},
		},
		{
			description: "DDNS-002 a ULA address from Docker's default pool",
			addr:        netip.MustParseAddr("fdb0:5fd0:5e1c:1::2"),
			expected:    ilnpTestDerived{l64: "fdb0:5fd0:5e1c:0001", nid: "0000:0000:0000:0002"},
		},
		{
			description: "DDNS-003 an IPv4 address",
			addr:        netip.MustParseAddr("192.0.2.1"),
			expected:    noRecord,
		},
		{
			description: "DDNS-004 an IPv4-mapped IPv6 address",
			addr:        netip.MustParseAddr("::ffff:192.0.2.1"),
			expected:    noRecord,
		},
		{
			description: "DDNS-005 the zero netip.Addr",
			addr:        netip.Addr{},
			expected:    noRecord,
		},
		{
			description: "DDNS-006 low 64 bits all ones",
			addr:        netip.MustParseAddr("2001:db8:1140:1000:ffff:ffff:ffff:ffff"),
			expected:    ilnpTestDerived{l64: "2001:0db8:1140:1000", nid: "ffff:ffff:ffff:ffff"},
		},
		{
			description: "DDNS-007 low 64 bits one, the smallest Node Identifier",
			addr:        netip.MustParseAddr("2001:db8:1140:1000::1"),
			expected:    ilnpTestDerived{l64: "2001:0db8:1140:1000", nid: "0000:0000:0000:0001"},
		},
		{
			description: "DDNS-008 low 64 bits zero, the subnet-router anycast address",
			addr:        netip.MustParseAddr("2001:db8:1140:1000::"),
			expected:    noRecord,
		},
		{
			description: "DDNS-009 a link-local address",
			addr:        netip.MustParseAddr("fe80::14:4fff:ff20:ee64"),
			expected:    noRecord,
		},
		{
			description: "DDNS-010 an address with a zone",
			addr:        netip.MustParseAddr("2001:db8:1140:1000:14:4fff:ff20:ee64%eth0"),
			expected:    ilnpTestDerived{l64: "2001:0db8:1140:1000", nid: "0014:4fff:ff20:ee64"},
		},
		{
			description: "DDNS-011 the last address before the link-local range",
			addr:        netip.MustParseAddr("fe7f:ffff:ffff:ffff:ffff:ffff:ffff:ffff"),
			expected:    ilnpTestDerived{l64: "fe7f:ffff:ffff:ffff", nid: "ffff:ffff:ffff:ffff"},
		},
		{
			description: "DDNS-012 the last address of the link-local range, fe80::/10",
			addr:        netip.MustParseAddr("febf:ffff:ffff:ffff:ffff:ffff:ffff:ffff"),
			expected:    noRecord,
		},
		{
			description: "DDNS-013 the first address after the link-local range",
			addr:        netip.MustParseAddr("fec0::1"),
			expected:    ilnpTestDerived{l64: "fec0:0000:0000:0000", nid: "0000:0000:0000:0001"},
		},
		{
			description: "DDNS-014 the loopback address",
			addr:        netip.IPv6Loopback(),
			expected:    noRecord,
		},
		{
			description: "DDNS-015 a multicast address",
			addr:        netip.MustParseAddr("ff02::1"),
			expected:    noRecord,
		},
		{
			description: "DDNS-016 the unspecified address",
			addr:        netip.IPv6Unspecified(),
			expected:    noRecord,
		},
	}

	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			var actual ilnpTestDerived
			if v, ok := ilnpFromAddr(tc.addr); ok {
				actual = ilnpTestDerived{l64: ilnpTestHex(v.l64), nid: ilnpTestHex(v.nid)}
			}
			assert.DeepEqual(t, actual, tc.expected, cmp.AllowUnexported(ilnpTestDerived{}))

			// The same address twice gives each value once, or none.
			nids, l64s := ilnpValueSets([]netip.Addr{tc.addr, tc.addr})
			var set ilnpTestDerived
			if len(nids) == 1 && len(l64s) == 1 {
				set = ilnpTestDerived{l64: ilnpTestHex(l64s[0]), nid: ilnpTestHex(nids[0])}
			} else {
				assert.Check(t, len(nids) == 0 && len(l64s) == 0, "value sets: %d NIDs and %d L64s", len(nids), len(l64s))
			}
			assert.DeepEqual(t, set, tc.expected, cmp.AllowUnexported(ilnpTestDerived{}))
		})
	}
}

// BenchmarkILNPReplies measures one query through the resolver, with no
// socket: for the address types that it answered before, and for an NID
// query whose reply carries additional records.
func BenchmarkILNPReplies(b *testing.B) {
	backend := ilnpTestBackend{networks: []ilnpTestNet{{ilnp: true, names: map[string]ilnpTestName{
		"one.": {ipv6: ilnpTestAddrs(1, false)},
		"ten.": {ipv6: ilnpTestAddrs(10, false)},
	}}}}

	for _, bm := range []struct {
		description string
		query       ilnpTestQuery
	}{
		{description: "AAAA, one address", query: ilnpTestQuery{name: "one.", qtype: dns.TypeAAAA, transport: "udp"}},
		{description: "NID, one address", query: ilnpTestQuery{name: "one.", qtype: dns.TypeNID, transport: "udp"}},
		{description: "L64, one address", query: ilnpTestQuery{name: "one.", qtype: dns.TypeL64, transport: "udp"}},
		{description: "NID, ten addresses", query: ilnpTestQuery{name: "ten.", qtype: dns.TypeNID, transport: "udp"}},
		{description: "NID, ten addresses, over TCP", query: ilnpTestQuery{name: "ten.", qtype: dns.TypeNID, transport: "tcp"}},
		{description: "L32, an empty reply", query: ilnpTestQuery{name: "one.", qtype: dns.TypeL32, transport: "udp"}},
	} {
		b.Run(bm.description, func(b *testing.B) {
			rsv := NewResolver("", false, backend)
			query := bm.query.msg()
			w := &tstwriter{network: bm.query.transport}
			b.ReportAllocs()
			for b.Loop() {
				rsv.serveDNS(w, query)
			}
			if w.GetResponse() == nil {
				b.Fatal("no reply")
			}
		})
	}
}
