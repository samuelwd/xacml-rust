//! Which network addresses can be a receiver's.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Metadata services that have no link-local address: of EC2 and of EKS, and of Google
/// Cloud, over IPv6.
const METADATA_V6: [Ipv6Addr; 3] = [
    Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254),
    Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0023),
    Ipv6Addr::new(0xfd20, 0x00ce, 0, 0, 0, 0, 0, 0x0254),
];
/// Those of Alibaba Cloud, of Azure, whose agents ask it for a machine's settings, and of
/// Oracle Cloud.
const METADATA_V4: [Ipv4Addr; 3] = [
    Ipv4Addr::new(100, 100, 100, 200),
    Ipv4Addr::new(168, 63, 129, 16),
    Ipv4Addr::new(192, 0, 0, 192),
];

fn is_metadata(address: Ipv4Addr) -> bool {
    address.is_link_local() || METADATA_V4.contains(&address)
}

/// Whether a receiver can have this address, whatever name led to it. Link-local
/// addresses can't: the metadata services of cloud providers have them, and hand out
/// the credentials of a machine. Neither can the other addresses that such services are
/// known to have, and multicast and unspecified ones.
///
/// Private and loopback addresses can: that's where most receivers and collectors are.
pub(super) fn may_receive(address: IpAddr) -> bool {
    match address.to_canonical() {
        IpAddr::V4(v4) => {
            !(is_metadata(v4) || v4.is_multicast() || v4.is_broadcast() || v4.octets()[0] == 0)
        }
        IpAddr::V6(v6) => {
            // Link-local, and site-local, which RFC 3879 took back.
            let local = matches!(v6.segments()[0] & 0xffc0, 0xfe80 | 0xfec0);
            may_receive_inside(v6)
                && !(local || v6.is_multicast() || v6.is_unspecified() || METADATA_V6.contains(&v6))
        }
    }
}

/// The same for an IPv4 address inside, which a translator (RFC 6052, RFC 8215), a
/// 6to4 relay (RFC 3056), or the system would follow.
fn may_receive_inside(address: Ipv6Addr) -> bool {
    let bytes = address.octets();
    let v4 = |at: [usize; 4]| Ipv4Addr::from(at.map(|index| bytes[index]));
    match address.segments() {
        [0x64, 0xff9b, 0, 0, 0, 0, high, _] | [0, 0, 0, 0, 0, 0, high, _] if high != 0 => {
            may_receive(v4([12, 13, 14, 15]).into())
        }
        [0x2002, ..] => may_receive(v4([2, 3, 4, 5]).into()),
        // The network chooses how long its prefix is, and so where the address is.
        [0x64, 0xff9b, 1, ..] => ![
            [12, 13, 14, 15],
            [9, 10, 11, 12],
            [7, 9, 10, 11],
            [6, 7, 9, 10],
        ]
        .into_iter()
        .any(|at| is_metadata(v4(at))),
        _ => true,
    }
}

/// The error for a name that has only such addresses.
#[derive(Debug)]
pub(super) struct Forbidden;

impl std::fmt::Display for Forbidden {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(
            "a link-local, multicast, or unspecified address, or that of a metadata service, \
             can't be a receiver's",
        )
    }
}

impl std::error::Error for Forbidden {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metadata_services_are_no_receivers() {
        for address in [
            "169.254.169.254",
            "100.100.100.200",
            "168.63.129.16",
            "192.0.0.192",
            "fd00:ec2::254",
            "fd00:ec2::23",
            "fd20:ce::254",
            "fe80::1",
            "::ffff:169.254.169.254",
            "::169.254.169.254",
            "64:ff9b::169.254.169.254",
            "64:ff9b::100.100.100.200",
            "2002:a9fe:a9fe::1",
            "64:ff9b:1::169.254.169.254",
            "64:ff9b:1:0:a9:fea9:fe00:0",
            "64:ff9b:1:a9:fe:a9fe::",
            "64:ff9b:1:a9fe:a9:fe00::",
            "0.0.0.0",
            "::",
            "224.0.0.1",
            "ff02::1",
        ] {
            assert!(!may_receive(address.parse().unwrap()), "{address}");
        }
        for address in [
            "127.0.0.1",
            "::1",
            "10.0.0.5",
            "100.100.100.201",
            "168.63.129.17",
            "192.0.2.1",
            "2001:db8::1",
            "fd00:ec2::1",
            "64:ff9b::10.0.0.5",
            "64:ff9b:1::10.0.0.5",
            "2002:c000:201::1",
        ] {
            assert!(may_receive(address.parse().unwrap()), "{address}");
        }
    }
}
