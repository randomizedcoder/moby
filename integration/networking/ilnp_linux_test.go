package networking

import (
	"context"
	"encoding/hex"
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"testing"

	cerrdefs "github.com/containerd/errdefs"
	"github.com/google/go-cmp/cmp"
	"github.com/miekg/dns"
	"github.com/moby/moby/client"
	"github.com/moby/moby/v2/daemon/libnetwork/netlabel"
	"github.com/moby/moby/v2/integration/internal/container"
	"github.com/moby/moby/v2/integration/internal/network"
	"github.com/moby/moby/v2/internal/testutil"
	"github.com/moby/moby/v2/internal/testutil/daemon"
	"gotest.tools/v3/assert"
	"gotest.tools/v3/skip"
)

// ilnpDNSNetwork is the network that a row's containers are on.
type ilnpDNSNetwork struct {
	ilnp     bool // has the com.docker.network.ilnp option
	internal bool
	ipv4Off  bool
	// subnet is the IPv6 subnet. The daemon takes one from its default
	// address pools if empty.
	subnet string
}

// ilnpDNSChange is what a row does between its first look at the server
// and its queries.
type ilnpDNSChange int

const (
	ilnpDNSNoChange ilnpDNSChange = iota
	// ilnpDNSRestartServer stops the server, gives its address to another
	// container, and starts it again.
	ilnpDNSRestartServer
	// ilnpDNSRestartDaemon restarts the daemon, and then the containers.
	ilnpDNSRestartDaemon
)

// ilnpDNSReplies are the replies to three queries for the server's name,
// as ilnpDNSRender gives them.
type ilnpDNSReplies struct {
	nid  string
	l64  string
	aaaa string
}

// ilnpDNSOutcome is what a row sees.
type ilnpDNSOutcome struct {
	// replies are the replies once the row's change is made.
	replies ilnpDNSReplies
	// whileStopped are the replies while the server is stopped. Only
	// ilnpDNSRestartServer sets them.
	whileStopped ilnpDNSReplies
	// moved is true if the server has another address than at first.
	// Only ilnpDNSRestartServer sets it.
	moved bool
	// subnetKept is true if the network has the IPv6 subnet it had at
	// first. Only ilnpDNSRestartDaemon sets it.
	subnetKept bool
}

// ilnpDNSStartUpstream starts a DNS server on the loopback address that
// has no names: it answers every query with NXDOMAIN. The daemon forwards
// to it the queries that are not for a container's name.
func ilnpDNSStartUpstream(t *testing.T) {
	t.Helper()
	conn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1), Port: 53})
	assert.NilError(t, err)
	server := &dns.Server{
		PacketConn: conn,
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, query *dns.Msg) {
			_ = w.WriteMsg(new(dns.Msg).SetRcode(query, dns.RcodeNameError))
		}),
	}
	go func() { _ = server.ActivateAndServe() }()
	t.Cleanup(func() { _ = server.Shutdown() })
}

// ilnpDNSAsk sends one query from inside a container to the embedded DNS
// server, and returns the reply. The nslookup of busybox cannot ask for the
// ILNP record types, so the query goes as bytes through nc, and od prints
// the bytes of the reply.
func ilnpDNSAsk(ctx context.Context, t *testing.T, c client.APIClient, ctrID, name string, qtype uint16) *dns.Msg {
	t.Helper()
	query := new(dns.Msg).SetQuestion(dns.Fqdn(name), qtype)
	wire, err := query.Pack()
	assert.NilError(t, err)
	var escaped strings.Builder
	for _, b := range wire {
		fmt.Fprintf(&escaped, `\%03o`, b)
	}
	res := container.ExecT(ctx, t, c, ctrID, []string{
		"sh", "-c", "printf '" + escaped.String() + "' | nc -u -w 1 127.0.0.11 53 | od -An -v -tx1",
	})
	packed, err := hex.DecodeString(strings.Join(strings.Fields(res.Stdout()), ""))
	assert.NilError(t, err, "stdout: %q, stderr: %q", res.Stdout(), res.Stderr())
	reply := new(dns.Msg)
	assert.NilError(t, reply.Unpack(packed), "stdout: %q, stderr: %q", res.Stdout(), res.Stderr())
	assert.Equal(t, reply.Id, query.Id)
	return reply
}

// ilnpDNSRender gives a reply as one line: the response code and the
// records of the answer and additional sections, each as its type, TTL and
// data. The values that addr must give are replaced by a placeholder, so
// that a row's expected reply does not depend on the address: <nid> for
// its low 64 bits, <l64> for its high 64 bits, and <addr> for the address.
// Any other value stays as it is, and so fails the comparison.
func ilnpDNSRender(reply *dns.Msg, addr netip.Addr) string {
	b := addr.As16()
	hide := strings.NewReplacer(
		hex.EncodeToString(b[8:]), "<nid>",
		hex.EncodeToString(b[:8]), "<l64>",
		addr.String(), "<addr>",
	)
	section := func(rrs []dns.RR) string {
		out := make([]string, 0, len(rrs))
		for _, rr := range rrs {
			ttl := rr.Header().Ttl
			switch rr := rr.(type) {
			case *dns.NID:
				out = append(out, fmt.Sprintf("NID %d %d %016x", ttl, rr.Preference, rr.NodeID))
			case *dns.L64:
				out = append(out, fmt.Sprintf("L64 %d %d %016x", ttl, rr.Preference, rr.Locator64))
			case *dns.AAAA:
				ip, _ := netip.AddrFromSlice(rr.AAAA)
				out = append(out, fmt.Sprintf("AAAA %d %s", ttl, ip))
			default:
				out = append(out, rr.String())
			}
		}
		slices.Sort(out)
		return hide.Replace(strings.Join(out, ", "))
	}
	return fmt.Sprintf("%s answer=[%s] additional=[%s]",
		dns.RcodeToString[reply.Rcode], section(reply.Answer), section(reply.Extra))
}

// TestILNPDNS checks the ILNP records (RFC 6742) that the embedded DNS
// server has for the containers of a network with the
// com.docker.network.ilnp option.
func TestILNPDNS(t *testing.T) {
	skip.If(t, testEnv.IsRootless, "the daemon cannot use a resolver on the host in rootless mode")
	ctx := setupTest(t)

	ilnpDNSStartUpstream(t)
	d := daemon.New(t, daemon.WithResolvConf(network.GenResolvConf("127.0.0.1")))
	d.StartWithBusybox(ctx, t)
	defer d.Stop(t)

	c := d.NewClientT(t)
	defer c.Close()

	const serverName = "server"

	// The name has ILNP records.
	records := ilnpDNSReplies{
		nid:  "NOERROR answer=[NID 600 10 <nid>] additional=[L64 600 10 <l64>]",
		l64:  "NOERROR answer=[L64 600 10 <l64>] additional=[NID 600 10 <nid>]",
		aaaa: "NOERROR answer=[AAAA 600 <addr>] additional=[]",
	}
	// The name is a container's and has no ILNP records.
	noRecords := ilnpDNSReplies{
		nid:  "NOERROR answer=[] additional=[]",
		l64:  "NOERROR answer=[] additional=[]",
		aaaa: "NOERROR answer=[AAAA 600 <addr>] additional=[]",
	}
	// The name is no container's: the queries are forwarded.
	unknown := ilnpDNSReplies{
		nid:  "NXDOMAIN answer=[] additional=[]",
		l64:  "NXDOMAIN answer=[] additional=[]",
		aaaa: "NXDOMAIN answer=[] additional=[]",
	}

	tests := []struct {
		description string
		network     ilnpDNSNetwork
		change      ilnpDNSChange
		expected    ilnpDNSOutcome
	}{
		{
			description: "DDNS-080 a container queries NID and L64 for another on an ILNP network",
			network:     ilnpDNSNetwork{ilnp: true, subnet: "fd00:1140:80::/64"},
			expected:    ilnpDNSOutcome{replies: records},
		},
		{
			description: "DDNS-081 the same on a network without the option",
			network:     ilnpDNSNetwork{subnet: "fd00:1140:81::/64"},
			expected:    ilnpDNSOutcome{replies: noRecords},
		},
		{
			description: "DDNS-082 an internal, IPv6-only ILNP network",
			network:     ilnpDNSNetwork{ilnp: true, internal: true, ipv4Off: true, subnet: "fd00:1140:82::/64"},
			expected:    ilnpDNSOutcome{replies: records},
		},
		{
			description: "DDNS-083 the named container is stopped, then started with a new address",
			network:     ilnpDNSNetwork{ilnp: true, subnet: "fd00:1140:83::/64"},
			change:      ilnpDNSRestartServer,
			expected:    ilnpDNSOutcome{whileStopped: unknown, moved: true, replies: records},
		},
		{
			description: "DDNS-084 an ILNP network with no subnet given, then the daemon is restarted",
			network:     ilnpDNSNetwork{ilnp: true},
			change:      ilnpDNSRestartDaemon,
			expected:    ilnpDNSOutcome{subnetKept: true, replies: records},
		},
	}

	for i, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			ctx := testutil.StartSpan(ctx, t)
			netName := "ilnp" + strconv.Itoa(i)
			netOpts := []func(*client.NetworkCreateOptions){
				network.WithDriver("bridge"),
				network.WithIPv4(!tc.network.ipv4Off),
				network.WithIPv6(),
			}
			if tc.network.ilnp {
				netOpts = append(netOpts, network.WithOption(netlabel.ILNP, "true"))
			}
			if tc.network.internal {
				netOpts = append(netOpts, network.WithInternal())
			}
			if tc.network.subnet != "" {
				netOpts = append(netOpts, network.WithIPAM(tc.network.subnet, ""))
			}
			network.CreateNoError(ctx, t, c, netName, netOpts...)
			defer network.RemoveNoError(ctx, t, c, netName)

			var ctrs []string
			defer func() {
				for _, id := range ctrs {
					container.Remove(ctx, t, c, id, client.ContainerRemoveOptions{Force: true})
				}
			}()
			run := func(ops ...func(*container.TestContainerConfig)) string {
				t.Helper()
				id := container.Run(ctx, t, c, append(ops, container.WithNetworkMode(netName))...)
				ctrs = append(ctrs, id)
				return id
			}
			start := func(id string) {
				t.Helper()
				_, err := c.ContainerStart(ctx, id, client.ContainerStartOptions{})
				assert.NilError(t, err)
			}
			serverAddr := func() netip.Addr {
				t.Helper()
				return container.Inspect(ctx, t, c, serverName).NetworkSettings.Networks[netName].GlobalIPv6Address
			}
			subnet := func() netip.Prefix {
				t.Helper()
				insp := network.InspectNoError(ctx, t, c, netName, client.NetworkInspectOptions{})
				for _, cfg := range insp.Network.IPAM.Config {
					if cfg.Subnet.Addr().Is6() {
						return cfg.Subnet
					}
				}
				t.Fatalf("network %s has no IPv6 subnet", netName)
				return netip.Prefix{}
			}

			serverID := run(container.WithName(serverName))
			clientID := run()
			ask := func(addr netip.Addr) ilnpDNSReplies {
				t.Helper()
				return ilnpDNSReplies{
					nid:  ilnpDNSRender(ilnpDNSAsk(ctx, t, c, clientID, serverName, dns.TypeNID), addr),
					l64:  ilnpDNSRender(ilnpDNSAsk(ctx, t, c, clientID, serverName, dns.TypeL64), addr),
					aaaa: ilnpDNSRender(ilnpDNSAsk(ctx, t, c, clientID, serverName, dns.TypeAAAA), addr),
				}
			}

			firstAddr := serverAddr()
			firstSubnet := subnet()
			var actual ilnpDNSOutcome
			switch tc.change {
			case ilnpDNSNoChange:
			case ilnpDNSRestartServer:
				_, err := c.ContainerStop(ctx, serverID, client.ContainerStopOptions{})
				assert.NilError(t, err)
				actual.whileStopped = ask(firstAddr)
				// The address is free now. Another container takes it, so
				// the server cannot have it back.
				run(container.WithIPv6(netName, firstAddr.String()))
				start(serverID)
				actual.moved = serverAddr() != firstAddr
			case ilnpDNSRestartDaemon:
				d.Restart(t)
				start(serverID)
				start(clientID)
				actual.subnetKept = subnet() == firstSubnet
			}
			actual.replies = ask(serverAddr())

			assert.DeepEqual(t, actual, tc.expected, cmp.AllowUnexported(ilnpDNSOutcome{}, ilnpDNSReplies{}))
		})
	}
}

// ilnpCreateRequest is one request to create a network.
type ilnpCreateRequest struct {
	name   string
	driver string // "bridge" if empty
	// option is the value of the com.docker.network.ilnp option. It is
	// not set if empty.
	option string
	ipv6   bool
	subnet string // IPv6. The daemon takes one from its pools if empty.
	scope  string
}

// ilnpCreateOutcome is the daemon's answer to one request.
type ilnpCreateOutcome struct {
	// created is true if the network exists after the request.
	created bool
	// option is the value that inspect lists for the option.
	option string
	// ipv6Subnet is the network's IPv6 subnet.
	ipv6Subnet string
	// invalid is true if the daemon refused the request as invalid: the
	// API responds 400.
	invalid bool
	// message is the daemon's error.
	message string
}

// TestILNPNetworkCreate checks, through the API, which networks can have
// the com.docker.network.ilnp option.
func TestILNPNetworkCreate(t *testing.T) {
	ctx := setupTest(t)

	// Default address pools with one IPv6 subnet that is not a /64, and
	// no other.
	pools80 := []string{
		"--default-address-pool", "base=10.173.0.0/16,size=24",
		"--default-address-pool", "base=fd00:1140:73::/80,size=80",
	}

	const (
		errIPv6Off = "option com.docker.network.ilnp requires IPv6 to be enabled on the network"
		errScope   = "option com.docker.network.ilnp is only supported on a local scope network"
	)
	created := func(option, ipv6Subnet string) ilnpCreateOutcome {
		return ilnpCreateOutcome{created: true, option: option, ipv6Subnet: ipv6Subnet}
	}
	refused := func(message string) ilnpCreateOutcome {
		return ilnpCreateOutcome{invalid: true, message: message}
	}

	tests := []struct {
		description string
		// pools are the daemon's flags for its default address pools.
		pools []string
		// before is a request made first, on the same daemon.
		before         *ilnpCreateRequest
		beforeExpected ilnpCreateOutcome
		request        ilnpCreateRequest
		expected       ilnpCreateOutcome
	}{
		{
			description: "DDNS-060 option true, IPv6 on, one /64 subnet",
			request:     ilnpCreateRequest{name: "n060", option: "true", ipv6: true, subnet: "fd00:1140:60::/64"},
			expected:    created("true", "fd00:1140:60::/64"),
		},
		{
			description: "DDNS-062 option true, IPv6 off",
			request:     ilnpCreateRequest{name: "n062", option: "true"},
			expected:    refused(errIPv6Off),
		},
		{
			description: "DDNS-063 option yes, not a Go bool",
			request:     ilnpCreateRequest{name: "n063", option: "yes", ipv6: true, subnet: "fd00:1140:63::/64"},
			expected:    refused(`value for option com.docker.network.ilnp "yes" must be a boolean`),
		},
		{
			description: "DDNS-064 option true, bridge driver, scope Swarm, on a node that is not in a Swarm",
			request:     ilnpCreateRequest{name: "n064", option: "true", ipv6: true, subnet: "fd00:1140:64::/64", scope: "swarm"},
			expected:    refused(errScope),
		},
		{
			description: "DDNS-067 IPv6 subnet /65",
			request:     ilnpCreateRequest{name: "n067", option: "true", ipv6: true, subnet: "fd00:1140:67::/65"},
			expected:    refused("option com.docker.network.ilnp: IPv6 subnet fd00:1140:67::/65 must be a /64"),
		},
		{
			description: "DDNS-069 option false, an /80 subnet",
			request:     ilnpCreateRequest{name: "n069", option: "false", ipv6: true, subnet: "fd00:1140:69::/80"},
			expected:    created("false", "fd00:1140:69::/80"),
		},
		{
			description: "DDNS-073 option true, no subnet given, the only default IPv6 pool is one /80",
			pools:       pools80,
			request:     ilnpCreateRequest{name: "n073", option: "true", ipv6: true},
			expected:    refused("option com.docker.network.ilnp: allocated IPv6 pool fd00:1140:73::/80 must be a /64"),
		},
		{
			description: "DDNS-074 after DDNS-073 fails, a create on the same daemon without the option",
			pools:       pools80,
			before:      &ilnpCreateRequest{name: "n074a", option: "true", ipv6: true},
			beforeExpected: refused(
				"option com.docker.network.ilnp: allocated IPv6 pool fd00:1140:73::/80 must be a /64"),
			request:  ilnpCreateRequest{name: "n074b", ipv6: true},
			expected: created("", "fd00:1140:73::/80"),
		},
	}

	d := daemon.New(t)
	// No container is run: the daemon needs no image.
	d.Start(t)
	defer d.Stop(t)
	c := d.NewClientT(t)
	defer c.Close()
	var pools []string

	for _, tc := range tests {
		t.Run(tc.description, func(t *testing.T) {
			ctx := testutil.StartSpan(ctx, t)
			if !slices.Equal(tc.pools, pools) {
				d.Restart(t, tc.pools...)
				pools = tc.pools
			}

			run := func(req ilnpCreateRequest) ilnpCreateOutcome {
				t.Helper()
				driver := req.driver
				if driver == "" {
					driver = "bridge"
				}
				opts := []func(*client.NetworkCreateOptions){network.WithDriver(driver)}
				if req.option != "" {
					opts = append(opts, network.WithOption(netlabel.ILNP, req.option))
				}
				if req.ipv6 {
					opts = append(opts, network.WithIPv6())
				}
				if req.subnet != "" {
					opts = append(opts, network.WithIPAM(req.subnet, ""))
				}
				if req.scope != "" {
					opts = append(opts, network.WithScope(req.scope))
				}
				_, err := network.Create(ctx, c, req.name, opts...)
				if err != nil {
					// The client puts its own words before the daemon's.
					message := strings.TrimPrefix(err.Error(), "Error response from daemon: ")
					_, inspErr := c.NetworkInspect(ctx, req.name, client.NetworkInspectOptions{})
					return ilnpCreateOutcome{created: inspErr == nil, invalid: cerrdefs.IsInvalidArgument(err), message: message}
				}
				t.Cleanup(func() { network.RemoveNoError(ctx, t, c, req.name) })
				insp := network.InspectNoError(ctx, t, c, req.name, client.NetworkInspectOptions{})
				out := ilnpCreateOutcome{created: true, option: insp.Network.Options[netlabel.ILNP]}
				for _, cfg := range insp.Network.IPAM.Config {
					if cfg.Subnet.Addr().Is6() {
						out.ipv6Subnet = cfg.Subnet.String()
					}
				}
				return out
			}

			if tc.before != nil {
				assert.DeepEqual(t, run(*tc.before), tc.beforeExpected, cmp.AllowUnexported(ilnpCreateOutcome{}))
			}
			assert.DeepEqual(t, run(tc.request), tc.expected, cmp.AllowUnexported(ilnpCreateOutcome{}))
		})
	}
}
