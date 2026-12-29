package libnetwork

import (
	"net/netip"
	"slices"
	"strings"
	"testing"

	cerrdefs "github.com/containerd/errdefs"
	"github.com/google/go-cmp/cmp"
	"github.com/moby/moby/v2/daemon/libnetwork/config"
	"github.com/moby/moby/v2/daemon/libnetwork/ipams/defaultipam"
	"github.com/moby/moby/v2/daemon/libnetwork/ipamutils"
	"github.com/moby/moby/v2/daemon/libnetwork/netlabel"
	"github.com/moby/moby/v2/daemon/libnetwork/scope"
	"github.com/moby/moby/v2/internal/testutil/libnetworkutils"
	"github.com/moby/moby/v2/internal/testutil/netnsutils"
	"gotest.tools/v3/assert"
)

// ilnpTestNetwork is one request to create a network.
type ilnpTestNetwork struct {
	name   string
	driver string // "bridge" if empty
	// option is the value of the ILNP option. It is not set if empty.
	option      string
	ipv4Off     bool
	ipv6        bool
	ipv6Subnets []string
	scope       string
	configOnly  bool
	configFrom  string
}

func (n ilnpTestNetwork) create(t *testing.T, c *Controller) (*Network, error) {
	t.Helper()
	driver := n.driver
	if driver == "" {
		driver = "bridge"
	}
	opts := []NetworkOption{}
	if n.configFrom != "" {
		// A network made from a configuration network has no settings of
		// its own.
		opts = append(opts, NetworkOptionConfigFrom(n.configFrom))
	} else {
		driverOpts := map[string]string{}
		if n.option != "" {
			driverOpts[netlabel.ILNP] = n.option
		}
		ipv6Conf := []*IpamConf{}
		for _, subnet := range n.ipv6Subnets {
			ipv6Conf = append(ipv6Conf, &IpamConf{PreferredPool: subnet})
		}
		opts = append(opts,
			NetworkOptionDriverOpts(driverOpts),
			NetworkOptionEnableIPv4(!n.ipv4Off),
			NetworkOptionEnableIPv6(n.ipv6),
			NetworkOptionIpam(defaultipam.DriverName, "", nil, ipv6Conf, nil),
		)
	}
	if n.scope != "" {
		opts = append(opts, NetworkOptionScope(n.scope))
	}
	if n.configOnly {
		opts = append(opts, NetworkOptionConfigOnly())
	}
	return c.NewNetwork(t.Context(), driver, n.name, "", opts...)
}

// ilnpTestCreated is the outcome of one request.
type ilnpTestCreated struct {
	created bool
	// stage is the validation stage of Controller.NewNetwork that rejected
	// the request: 1 for the option's value, 2 for the settings once the
	// configuration is complete, 3 for the pools that IPAM allocated. It is
	// 0 if the network was created, and -1 if the request was rejected for
	// a reason that does not name the option.
	stage int
	err   string
	// publishes is true if the created network publishes ILNP records.
	publishes bool
	// ipv4Pools and ipv6Pools are the pools the created network has.
	ipv4Pools []string
	ipv6Pools []string
}

func ilnpTestOutcome(nw *Network, err error) ilnpTestCreated {
	if err != nil {
		msg := err.Error()
		out := ilnpTestCreated{stage: 2, err: msg}
		switch {
		case !strings.Contains(msg, netlabel.ILNP):
			out.stage = -1
		case strings.Contains(msg, "must be a boolean"):
			out.stage = 1
		case strings.Contains(msg, "allocated IPv6 pool"):
			out.stage = 3
		}
		return out
	}
	out := ilnpTestCreated{created: true, publishes: nw.ilnpEnabled()}
	ipv4Info, ipv6Info := nw.IpamInfo()
	for _, info := range ipv4Info {
		out.ipv4Pools = append(out.ipv4Pools, info.Pool.String())
	}
	for _, info := range ipv6Info {
		out.ipv6Pools = append(out.ipv6Pools, info.Pool.String())
	}
	return out
}

// ilnpTestStep is a request made before the one a row tests, on the same
// controller.
type ilnpTestStep struct {
	network  ilnpTestNetwork
	expected ilnpTestCreated
}

func TestILNPNetworkOption(t *testing.T) {
	const (
		ipv4Pool     = "10.201.0.0/24"
		ipv6Pool64   = "fdd1:8161:2d2c::/64"
		ipv6Pool80   = "fdd1:8161:2d2c:80::/80"
		errNotBool   = `value for option com.docker.network.ilnp "yes" must be a boolean`
		errIPv6Off   = "option com.docker.network.ilnp requires IPv6 to be enabled on the network"
		errScope     = "option com.docker.network.ilnp is only supported on a local scope network"
		errSubnet    = "option com.docker.network.ilnp: IPv6 subnet "
		errAllocated = "option com.docker.network.ilnp: allocated IPv6 pool "
	)

	// One IPv4 subnet in every set of default pools: a second network on
	// a controller is created only if the first released its subnet.
	pools64 := []*ipamutils.NetworkToSplit{
		{Base: netip.MustParsePrefix(ipv4Pool), Size: 24},
		{Base: netip.MustParsePrefix("fdd1:8161:2d2c::/48"), Size: 64},
	}
	pools80 := []*ipamutils.NetworkToSplit{
		{Base: netip.MustParsePrefix(ipv4Pool), Size: 24},
		{Base: netip.MustParsePrefix(ipv6Pool80), Size: 80},
	}

	created := func(publishes bool, ipv6Pools ...string) ilnpTestCreated {
		return ilnpTestCreated{created: true, publishes: publishes, ipv4Pools: []string{ipv4Pool}, ipv6Pools: ipv6Pools}
	}
	rejected := func(stage int, err string) ilnpTestCreated {
		return ilnpTestCreated{stage: stage, err: err}
	}

	noSubnet80 := ilnpTestNetwork{name: "ilnp-80", option: "true", ipv6: true}

	tests := []struct {
		description string
		pools       []*ipamutils.NetworkToSplit
		before      []ilnpTestStep
		network     ilnpTestNetwork
		expected    ilnpTestCreated
	}{
		{
			description: "DDNS-060 option true, IPv6 on, one /64 subnet",
			pools:       pools64,
			network:     ilnpTestNetwork{name: "n060", option: "true", ipv6: true, ipv6Subnets: []string{"2001:db8:60::/64"}},
			expected:    created(true, "2001:db8:60::/64"),
		},
		{
			description: "DDNS-061 option 1",
			pools:       pools64,
			network:     ilnpTestNetwork{name: "n061", option: "1", ipv6: true, ipv6Subnets: []string{"2001:db8:61::/64"}},
			expected:    created(true, "2001:db8:61::/64"),
		},
		{
			description: "DDNS-062 option true, IPv6 off",
			pools:       pools64,
			network:     ilnpTestNetwork{name: "n062", option: "true"},
			expected:    rejected(2, errIPv6Off),
		},
		{
			description: "DDNS-063 option yes, not a Go bool",
			pools:       pools64,
			network:     ilnpTestNetwork{name: "n063", option: "yes", ipv6: true, ipv6Subnets: []string{"2001:db8:63::/64"}},
			expected:    rejected(1, errNotBool),
		},
		{
			description: "DDNS-064 option true, bridge driver, scope Swarm, on a node that is not in a Swarm",
			pools:       pools64,
			network:     ilnpTestNetwork{name: "n064", option: "true", ipv6: true, ipv6Subnets: []string{"2001:db8:64::/64"}, scope: scope.Swarm},
			expected:    rejected(2, errScope),
		},
		{
			description: "DDNS-065 IPv6 subnet /64",
			pools:       pools64,
			network:     ilnpTestNetwork{name: "n065", option: "true", ipv6: true, ipv6Subnets: []string{"2001:db8:65::/64"}},
			expected:    created(true, "2001:db8:65::/64"),
		},
		{
			description: "DDNS-066 IPv6 subnet /63",
			pools:       pools64,
			network:     ilnpTestNetwork{name: "n066", option: "true", ipv6: true, ipv6Subnets: []string{"2001:db8:66::/63"}},
			expected:    rejected(2, errSubnet+"2001:db8:66::/63 must be a /64"),
		},
		{
			description: "DDNS-067 IPv6 subnet /65",
			pools:       pools64,
			network:     ilnpTestNetwork{name: "n067", option: "true", ipv6: true, ipv6Subnets: []string{"2001:db8:67::/65"}},
			expected:    rejected(2, errSubnet+"2001:db8:67::/65 must be a /64"),
		},
		{
			description: "DDNS-068 two IPv6 subnets, a /64 and an /80",
			pools:       pools64,
			network:     ilnpTestNetwork{name: "n068", option: "true", ipv6: true, ipv6Subnets: []string{"2001:db8:68::/64", "2001:db8:68:1::/80"}},
			expected:    rejected(2, errSubnet+"2001:db8:68:1::/80 must be a /64"),
		},
		{
			description: "DDNS-069 option false, an /80 subnet",
			pools:       pools64,
			network:     ilnpTestNetwork{name: "n069", option: "false", ipv6: true, ipv6Subnets: []string{"2001:db8:69::/80"}},
			expected:    created(false, "2001:db8:69::/80"),
		},
		{
			description: "DDNS-070 option absent",
			pools:       pools64,
			network:     ilnpTestNetwork{name: "n070", ipv6: true, ipv6Subnets: []string{"2001:db8:70::/64"}},
			expected:    created(false, "2001:db8:70::/64"),
		},
		{
			description: "DDNS-071 option true, IPv4 off",
			pools:       pools64,
			network:     ilnpTestNetwork{name: "n071", option: "true", ipv4Off: true, ipv6: true, ipv6Subnets: []string{"2001:db8:71::/64"}},
			expected:    ilnpTestCreated{created: true, publishes: true, ipv6Pools: []string{"2001:db8:71::/64"}},
		},
		{
			description: "DDNS-072 option true, no subnet given, default pool of /64s",
			pools:       pools64,
			network:     ilnpTestNetwork{name: "n072", option: "true", ipv6: true},
			expected:    created(true, ipv6Pool64),
		},
		{
			description: "DDNS-073 option true, no subnet given, the only default IPv6 pool is one /80",
			pools:       pools80,
			network:     noSubnet80,
			expected:    rejected(3, errAllocated+ipv6Pool80+" must be a /64"),
		},
		{
			description: "DDNS-074 after DDNS-073 fails, a create on the same controller without the option",
			pools:       pools80,
			before: []ilnpTestStep{
				{network: noSubnet80, expected: rejected(3, errAllocated+ipv6Pool80+" must be a /64")},
			},
			network:  ilnpTestNetwork{name: "n074", ipv6: true},
			expected: created(false, ipv6Pool80),
		},
		{
			description: "DDNS-075 a network from a configuration network that has option true, IPv6 on and a /64",
			pools:       pools64,
			before: []ilnpTestStep{
				{
					network:  ilnpTestNetwork{name: "c075", option: "true", ipv6: true, ipv6Subnets: []string{"2001:db8:75::/64"}, configOnly: true},
					expected: ilnpTestCreated{created: true, publishes: true},
				},
			},
			network:  ilnpTestNetwork{name: "n075", configFrom: "c075"},
			expected: created(true, "2001:db8:75::/64"),
		},
		{
			description: "DDNS-076 a configuration network with option yes",
			pools:       pools64,
			network:     ilnpTestNetwork{name: "c076", option: "yes", ipv6: true, ipv6Subnets: []string{"2001:db8:76::/64"}, configOnly: true},
			expected:    rejected(1, errNotBool),
		},
		{
			description: "DDNS-077 a network from a configuration network that has option true and an /80",
			pools:       pools64,
			before: []ilnpTestStep{
				{
					network:  ilnpTestNetwork{name: "c077", option: "true", ipv6: true, ipv6Subnets: []string{"2001:db8:77::/80"}, configOnly: true},
					expected: ilnpTestCreated{created: true, publishes: true},
				},
			},
			network:  ilnpTestNetwork{name: "n077", configFrom: "c077"},
			expected: rejected(2, errSubnet+"2001:db8:77::/80 must be a /64"),
		},
		{
			description: "DDNS-078 option true, overlay driver, whose data scope is global",
			pools:       pools64,
			network:     ilnpTestNetwork{name: "n078", driver: "overlay", option: "true", ipv6: true, ipv6Subnets: []string{"2001:db8:78::/64"}},
			expected:    rejected(2, errScope),
		},
	}

	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			defer netnsutils.SetupTestOSContext(t)()
			c, err := New(t.Context(), libnetworkutils.OptionTempNetnsDir(t), config.OptionDefaultAddressPoolConfig(tc.pools))
			assert.NilError(t, err)

			// A network made from a configuration network is deleted before it.
			var networks []*Network
			defer func() {
				for _, nw := range slices.Backward(networks) {
					assert.Check(t, nw.Delete())
				}
			}()

			run := func(network ilnpTestNetwork, expected ilnpTestCreated) {
				t.Helper()
				nw, err := network.create(t, c)
				if err == nil {
					networks = append(networks, nw)
				} else {
					assert.Check(t, cerrdefs.IsInvalidArgument(err), "error type of: %v", err)
				}
				assert.DeepEqual(t, ilnpTestOutcome(nw, err), expected, cmp.AllowUnexported(ilnpTestCreated{}))
			}
			for _, step := range tc.before {
				run(step.network, step.expected)
			}
			run(tc.network, tc.expected)
		})
	}
}
