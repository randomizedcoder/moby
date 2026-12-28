package libnetwork

import (
	"net"
	"slices"
	"strconv"
	"testing"

	"github.com/google/go-cmp/cmp"
	"github.com/moby/moby/v2/daemon/libnetwork/ipams/defaultipam"
	"github.com/moby/moby/v2/daemon/libnetwork/netlabel"
	"github.com/moby/moby/v2/internal/testutil/libnetworkutils"
	"github.com/moby/moby/v2/internal/testutil/netnsutils"
	"gotest.tools/v3/assert"
)

// ilnpTestJoin is one network that the client's sandbox joins. The
// sandbox searches its networks from the highest priority down.
type ilnpTestJoin struct {
	network  string
	priority int
}

// ilnpTestResolved is the outcome of one Sandbox.ResolveILNP call.
type ilnpTestResolved struct {
	// exists is true if the name is in the docker domain.
	exists bool
	// addrs are the addresses to derive records from, sorted.
	addrs []string
}

// TestILNPSandboxResolve runs the cases of the reply table that depend on
// which network answers, against a real Sandbox: that rule lives in the
// backend, and the reply table uses a fake one.
func TestILNPSandboxResolve(t *testing.T) {
	defer netnsutils.SetupTestOSContext(t)()
	ctx := t.Context()

	c, err := New(ctx, libnetworkutils.OptionTempNetnsDir(t))
	assert.NilError(t, err)

	// The networks, in the order they are created.
	networkConfigs := []struct {
		name string
		ilnp bool
		ipv4 string
		ipv6 string // IPv6 is off if empty
	}{
		{name: "ilnpa", ilnp: true, ipv4: "10.240.1.0/24", ipv6: "2001:db8:1140:a::/64"},
		{name: "ilnpb", ilnp: true, ipv4: "10.240.2.0/24", ipv6: "2001:db8:1140:b::/64"},
		{name: "plain", ipv4: "10.240.3.0/24", ipv6: "2001:db8:1140:c::/64"},
		{name: "v4only", ipv4: "10.240.4.0/24"},
	}
	networks := map[string]*Network{}
	for _, nc := range networkConfigs {
		driverOpts := map[string]string{}
		if nc.ilnp {
			driverOpts[netlabel.ILNP] = "true"
		}
		ipv6Conf := []*IpamConf{}
		if nc.ipv6 != "" {
			ipv6Conf = append(ipv6Conf, &IpamConf{PreferredPool: nc.ipv6})
		}
		nw, err := c.NewNetwork(ctx, "bridge", nc.name, "",
			NetworkOptionDriverOpts(driverOpts),
			NetworkOptionEnableIPv4(true),
			NetworkOptionEnableIPv6(nc.ipv6 != ""),
			NetworkOptionIpam(defaultipam.DriverName, "", []*IpamConf{{PreferredPool: nc.ipv4}}, ipv6Conf, nil),
		)
		assert.NilError(t, err)
		assert.Equal(t, nw.ilnpEnabled(), nc.ilnp)
		networks[nc.name] = nw
	}

	// The containers that the client looks up. Each is one endpoint in a
	// sandbox of its own.
	servers := []struct {
		network string
		names   []string // the endpoint's name, then its aliases
		ipv6    string   // the network chooses the address if empty
	}{
		{network: "ilnpa", names: []string{"server", "web"}, ipv6: "2001:db8:1140:a::10"},
		{network: "ilnpa", names: []string{"shared"}, ipv6: "2001:db8:1140:a::40"},
		{network: "ilnpb", names: []string{"shared"}, ipv6: "2001:db8:1140:b::40"},
		{network: "plain", names: []string{"shared"}, ipv6: "2001:db8:1140:c::40"},
		{network: "plain", names: []string{"onplain"}, ipv6: "2001:db8:1140:c::26"},
		{network: "v4only", names: []string{"onv4"}},
		{network: "ilnpa", names: []string{"trio-1", "trio"}, ipv6: "2001:db8:1140:a::31"},
		{network: "ilnpa", names: []string{"trio-2", "trio"}, ipv6: "2001:db8:1140:a::32"},
		{network: "ilnpa", names: []string{"trio-3", "trio"}, ipv6: "2001:db8:1140:a::33"},
	}
	for i, srv := range servers {
		opts := []EndpointOption{CreateOptionDNSNames(srv.names)}
		if srv.ipv6 != "" {
			opts = append(opts, CreateOptionIPAM(nil, net.ParseIP(srv.ipv6), nil))
		}
		ep, err := networks[srv.network].CreateEndpoint(ctx, srv.names[0], opts...)
		assert.NilError(t, err)
		sb, err := c.NewSandbox(ctx, "server-"+strconv.Itoa(i))
		assert.NilError(t, err)
		assert.NilError(t, ep.Join(ctx, sb))
	}

	onA := []ilnpTestJoin{{network: "ilnpa"}}
	found := func(addrs ...string) ilnpTestResolved {
		return ilnpTestResolved{exists: true, addrs: addrs}
	}
	// The name exists and its network publishes no ILNP record for it.
	noRecords := ilnpTestResolved{exists: true, addrs: []string{}}
	// The name is not in the docker domain: the resolver forwards it.
	notFound := ilnpTestResolved{addrs: []string{}}

	tests := []struct {
		description string
		joins       []ilnpTestJoin
		name        string
		expected    ilnpTestResolved
	}{
		// Positive.
		{
			description: "DDNS-020 name on a network with the option",
			joins:       onA,
			name:        "server.",
			expected:    found("2001:db8:1140:a::10"),
		},
		{
			description: "DDNS-023 <name>.<network>",
			joins:       onA,
			name:        "server.ilnpa.",
			expected:    found("2001:db8:1140:a::10"),
		},
		{
			description: "DDNS-023 <name>.<network>, the network is not the client's first",
			joins:       []ilnpTestJoin{{network: "plain", priority: 2}, {network: "ilnpa", priority: 1}},
			name:        "server.ilnpa.",
			expected:    found("2001:db8:1140:a::10"),
		},
		{
			description: "DDNS-024 network alias",
			joins:       onA,
			name:        "web.",
			expected:    found("2001:db8:1140:a::10"),
		},

		// Negative.
		{
			description: "DDNS-026 name on a network without the option",
			joins:       []ilnpTestJoin{{network: "plain"}},
			name:        "onplain.",
			expected:    noRecords,
		},
		{
			description: "DDNS-026 <name>.<network>, the network without the option",
			joins:       []ilnpTestJoin{{network: "ilnpa", priority: 2}, {network: "plain", priority: 1}},
			name:        "onplain.plain.",
			expected:    noRecords,
		},
		{
			description: "DDNS-029 the name has an IPv4 address only",
			joins:       []ilnpTestJoin{{network: "ilnpa", priority: 2}, {network: "v4only", priority: 1}},
			name:        "onv4.",
			expected:    noRecords,
		},
		{
			description: "DDNS-030 name that no network of the client has",
			joins:       onA,
			name:        "nosuch.",
			expected:    notFound,
		},
		{
			description: "DDNS-030 name on a network that the client is not on",
			joins:       []ilnpTestJoin{{network: "ilnpb"}},
			name:        "server.",
			expected:    notFound,
		},
		{
			description: "DDNS-030 <name>.<network>, a network that the client is not on",
			joins:       []ilnpTestJoin{{network: "ilnpb"}},
			name:        "server.ilnpa.",
			expected:    notFound,
		},

		// Corner.
		{
			description: "DDNS-038 an alias shared by three containers on one /64",
			joins:       onA,
			name:        "trio.",
			expected:    found("2001:db8:1140:a::31", "2001:db8:1140:a::32", "2001:db8:1140:a::33"),
		},
		{
			description: "DDNS-040 name on two of the client's networks, the first with the option",
			joins:       []ilnpTestJoin{{network: "ilnpa", priority: 2}, {network: "plain", priority: 1}},
			name:        "shared.",
			expected:    found("2001:db8:1140:a::40"),
		},
		{
			description: "DDNS-040 both networks with the option",
			joins:       []ilnpTestJoin{{network: "ilnpa", priority: 2}, {network: "ilnpb", priority: 1}},
			name:        "shared.",
			expected:    found("2001:db8:1140:a::40"),
		},
		{
			description: "DDNS-040 both networks with the option, the priorities swapped",
			joins:       []ilnpTestJoin{{network: "ilnpa", priority: 1}, {network: "ilnpb", priority: 2}},
			name:        "shared.",
			expected:    found("2001:db8:1140:b::40"),
		},
		{
			description: "DDNS-041 as DDNS-040, the first network without the option",
			joins:       []ilnpTestJoin{{network: "plain", priority: 2}, {network: "ilnpa", priority: 1}},
			name:        "shared.",
			expected:    noRecords,
		},
		{
			description: "DDNS-043 the name in mixed case",
			joins:       onA,
			name:        "SeRvEr.",
			expected:    found("2001:db8:1140:a::10"),
		},
	}

	for i, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			sb, err := c.NewSandbox(ctx, "client-"+strconv.Itoa(i))
			assert.NilError(t, err)
			defer func() { assert.Check(t, sb.Delete(ctx)) }()

			// The client's endpoints have no names: a name it looks up is
			// never its own.
			for _, join := range tc.joins {
				ep, err := networks[join.network].CreateEndpoint(ctx, "client-"+strconv.Itoa(i))
				assert.NilError(t, err)
				assert.NilError(t, ep.Join(ctx, sb, JoinOptionPriority(join.priority)))
			}

			addrs, exists := sb.ResolveILNP(ctx, tc.name)
			actual := ilnpTestResolved{exists: exists, addrs: []string{}}
			for _, addr := range addrs {
				actual.addrs = append(actual.addrs, addr.String())
			}
			slices.Sort(actual.addrs)
			assert.DeepEqual(t, actual, tc.expected, cmp.AllowUnexported(ilnpTestResolved{}))
		})
	}
}
