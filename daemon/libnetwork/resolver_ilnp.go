package libnetwork

import (
	"context"
	"encoding/binary"
	"net/netip"

	"github.com/miekg/dns"
)

// ilnpPreference is the preference of every NID and L64 record: the
// embedded DNS server makes no claim about their order.
const ilnpPreference = 10

// ilnpValues is the Locator and the Node Identifier (RFC 6740) that an
// IPv6 address carries: its high and its low 64 bits.
type ilnpValues struct {
	l64 uint64
	nid uint64
}

// ilnpFromAddr splits addr into its Locator and Node Identifier. It
// reports false for an address that gives no ILNP records: one that is
// not IPv6, is IPv4-mapped, is not a unicast address with more than link
// scope (link-local, loopback, multicast, unspecified), or has a zero
// Node Identifier. A zone is ignored.
func ilnpFromAddr(addr netip.Addr) (ilnpValues, bool) {
	if !addr.Is6() || addr.Is4In6() || !addr.IsGlobalUnicast() {
		return ilnpValues{}, false
	}
	b := addr.As16()
	v := ilnpValues{
		l64: binary.BigEndian.Uint64(b[:8]),
		nid: binary.BigEndian.Uint64(b[8:]),
	}
	if v.nid == 0 {
		return ilnpValues{}, false
	}
	return v, true
}

// ilnpValueSets returns the distinct Node Identifiers and the distinct
// Locators of addrs, each in the order first seen. Addresses that give no
// ILNP records are skipped.
func ilnpValueSets(addrs []netip.Addr) (nids, l64s []uint64) {
	seenNID := make(map[uint64]struct{}, len(addrs))
	seenL64 := make(map[uint64]struct{}, len(addrs))
	for _, addr := range addrs {
		v, ok := ilnpFromAddr(addr)
		if !ok {
			continue
		}
		if _, dup := seenNID[v.nid]; !dup {
			seenNID[v.nid] = struct{}{}
			nids = append(nids, v.nid)
		}
		if _, dup := seenL64[v.l64]; !dup {
			seenL64[v.l64] = struct{}{}
			l64s = append(l64s, v.l64)
		}
	}
	return nids, l64s
}

// ilnpNIDRecords returns an NID record (RFC 6742, section 2.1) owned by
// name for each of nids, in a random order.
func ilnpNIDRecords(name string, nids []uint64) []dns.RR {
	rrs := make([]dns.RR, 0, len(nids))
	for _, nid := range nids {
		rrs = append(rrs, &dns.NID{
			Hdr:        dns.RR_Header{Name: name, Rrtype: dns.TypeNID, Class: dns.ClassINET, Ttl: respTTL},
			Preference: ilnpPreference,
			NodeID:     nid,
		})
	}
	shuffle(rrs)
	return rrs
}

// ilnpL64Records returns an L64 record (RFC 6742, section 2.3) owned by
// name for each of l64s, in a random order.
func ilnpL64Records(name string, l64s []uint64) []dns.RR {
	rrs := make([]dns.RR, 0, len(l64s))
	for _, l64 := range l64s {
		rrs = append(rrs, &dns.L64{
			Hdr:        dns.RR_Header{Name: name, Rrtype: dns.TypeL64, Class: dns.ClassINET, Ttl: respTTL},
			Preference: ilnpPreference,
			Locator64:  l64,
		})
	}
	shuffle(rrs)
	return rrs
}

// handleILNPQuery answers a query for one of the ILNP record types, NID,
// L64, L32 and LP (RFC 6742). It returns a nil reply for a name that is
// not in docker domain, and the query is then forwarded.
//
// An NID reply carries the name's L64 records in its additional section,
// and an L64 reply its NID records (RFC 6742, sections 2.1.4 and 2.3.4),
// so that one query gives a client all it needs. The additional records
// are left out, all of them, if the reply would not fit in maxSize bytes
// with them: they must not be the reason a reply is truncated.
//
// The reply is empty if the name's network does not publish ILNP records,
// and for L32 and LP, which the embedded DNS server never has.
func (r *Resolver) handleILNPQuery(ctx context.Context, query *dns.Msg, maxSize int) (*dns.Msg, error) {
	name := query.Question[0].Name
	addrs, ok := r.backend.ResolveILNP(ctx, name)
	if !ok {
		return nil, nil
	}

	r.log(ctx).Debugf("[resolver] ILNP lookup for %s: IP %v", name, addrs)

	resp := createRespMsg(query)
	nids, l64s := ilnpValueSets(addrs)
	switch query.Question[0].Qtype {
	case dns.TypeNID:
		resp.Answer = ilnpNIDRecords(name, nids)
		resp.Extra = ilnpL64Records(name, l64s)
	case dns.TypeL64:
		resp.Answer = ilnpL64Records(name, l64s)
		resp.Extra = ilnpNIDRecords(name, nids)
	}

	// Truncate decides what fits, and it may compress the reply first. It
	// works on a copy, which a reply that fits as it is does not need.
	if len(resp.Extra) > 0 && resp.Len() > maxSize {
		fitted := resp.Copy()
		fitted.Truncate(maxSize)
		if len(fitted.Extra) < len(resp.Extra) {
			resp.Extra = nil
		}
	}
	return resp, nil
}
