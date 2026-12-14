// ============================================================================
// kernel/src/net/l3/ipv4/config_impl.rs - L3 / IPv4 / 設定実装
// ============================================================================

use super::*;

impl Default for Ipv4Config {
    fn default() -> Self {
        Ipv4Config {
            address: Ipv4Address::ANY,
            subnet_mask: Ipv4Address::new([255, 255, 255, 0]),
            gateway: Ipv4Address::ANY,
            dns: None,
        }
    }
}

impl Ipv4Config {
    /// Check if an address is on the local subnet
    pub fn is_local(&self, addr: &Ipv4Address) -> bool {
        self.address.same_subnet(addr, self.subnet_mask)
    }

    /// Is this the subnet's directed broadcast, not the limited broadcast?
    /// Both /31 endpoints are hosts (RFC 3021 §2), and /32 is a host route.
    pub(crate) fn is_directed_broadcast(&self, destination: Ipv4Address) -> bool {
        !destination.is_broadcast()
            && self.subnet_mask.to_u32().count_zeros() > 1
            && destination == self.broadcast_address()
    }

    /// TCP and ICMP require the current ingress address, even after reassembly.
    /// The unconfigured IPv4 receive exception is for DHCP, not local unicast.
    pub(crate) fn is_assigned_unicast(&self, destination: Ipv4Address) -> bool {
        destination == self.address
            && !destination.is_any()
            && !destination.is_multicast()
            && !destination.is_broadcast()
            && !self.is_directed_broadcast(destination)
    }

    /// Compute the all-host-bits-set address, even for /31 and /32.
    /// Use `is_directed_broadcast` to classify an incoming destination.
    pub fn broadcast_address(&self) -> Ipv4Address {
        let net = self.address.apply_mask(self.subnet_mask);
        let inv_mask = Ipv4Address::new([
            !self.subnet_mask.as_bytes()[0],
            !self.subnet_mask.as_bytes()[1],
            !self.subnet_mask.as_bytes()[2],
            !self.subnet_mask.as_bytes()[3],
        ]);
        Ipv4Address::new([
            net.as_bytes()[0] | inv_mask.as_bytes()[0],
            net.as_bytes()[1] | inv_mask.as_bytes()[1],
            net.as_bytes()[2] | inv_mask.as_bytes()[2],
            net.as_bytes()[3] | inv_mask.as_bytes()[3],
        ])
    }
}
