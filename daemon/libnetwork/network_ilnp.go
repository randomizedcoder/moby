package libnetwork

import (
	"fmt"
	"net/netip"
	"strconv"

	"github.com/moby/moby/v2/daemon/internal/netiputil"
	"github.com/moby/moby/v2/daemon/libnetwork/netlabel"
	"github.com/moby/moby/v2/daemon/libnetwork/scope"
	"github.com/moby/moby/v2/daemon/libnetwork/types"
)

// ilnpPrefixLen is the only IPv6 prefix length a network that publishes
// ILNP records can have: the Locator of an L64 record is 64 bits.
const ilnpPrefixLen = 64

// parseILNPOption returns the value of the ILNP option in a network's
// driver options. It is false when the option is not set.
func parseILNPOption(driverOpts map[string]string) (bool, error) {
	value, ok := driverOpts[netlabel.ILNP]
	if !ok {
		return false, nil
	}
	enabled, err := strconv.ParseBool(value)
	if err != nil {
		return false, types.InvalidParameterErrorf("value for option %s %q must be a boolean", netlabel.ILNP, value)
	}
	return enabled, nil
}

// ilnpEnabled reports whether the embedded DNS server publishes ILNP
// records for the network's endpoints. The option was validated when the
// network was created, so a value that does not validate reads as false.
func (n *Network) ilnpEnabled() bool {
	enabled, err := n.validatedILNP()
	return err == nil && enabled
}

// validateILNPConfig checks the settings that a network with the ILNP
// option needs, once the settings of its configuration network, if it has
// one, have been applied. Nothing has been allocated at this point, so
// only subnets that the request names are checked: validateILNPPools
// checks the ones that IPAM chooses.
//
// driverScope is the data scope of the network's driver.
func (n *Network) validateILNPConfig(driverScope string) error {
	enabled, err := n.validatedILNP()
	if err != nil {
		return err
	}
	if !enabled {
		return nil
	}
	if !n.enableIPv6 {
		return types.InvalidParameterErrorf("option %s requires IPv6 to be enabled on the network", netlabel.ILNP)
	}
	if driverScope == scope.Global || n.scope == scope.Swarm {
		return types.InvalidParameterErrorf("option %s is only supported on a local scope network", netlabel.ILNP)
	}
	for _, conf := range n.ipamV6Config {
		subnet, err := netiputil.ParseCIDR(conf.PreferredPool)
		if err != nil {
			// Not set, or not a subnet: IPAM allocates or rejects it.
			continue
		}
		if err := checkILNPPrefix(subnet); err != nil {
			return types.InvalidParameterErrorf("option %s: IPv6 subnet %v", netlabel.ILNP, err)
		}
	}
	return nil
}

// validateILNPPools checks the IPv6 pools that IPAM allocated to a network
// with the ILNP option. A network created with no subnet gets one from the
// default address pools, which can be of any size.
func (n *Network) validateILNPPools() error {
	if !n.ilnpEnabled() {
		return nil
	}
	for _, info := range n.ipamV6Info {
		pool, ok := netiputil.ToPrefix(info.Pool)
		if !ok {
			continue
		}
		if err := checkILNPPrefix(pool); err != nil {
			return types.InvalidParameterErrorf("option %s: allocated IPv6 pool %v", netlabel.ILNP, err)
		}
	}
	return nil
}

// checkILNPPrefix returns an error unless prefix is a /64.
func checkILNPPrefix(prefix netip.Prefix) error {
	if prefix.Bits() != ilnpPrefixLen {
		return fmt.Errorf("%s must be a /%d", prefix, ilnpPrefixLen)
	}
	return nil
}
