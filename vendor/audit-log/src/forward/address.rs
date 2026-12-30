//! Decides which network addresses a receiver can have.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// The IPv6 addresses of metadata services that aren't link-local: those of EC2, EKS, and
/// Google Cloud.
const METADATA_V6: [Ipv6Addr; 3] = [
    Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0254),
    Ipv6Addr::new(0xfd00, 0x0ec2, 0, 0, 0, 0, 0, 0x0023),
    Ipv6Addr::new(0xfd20, 0x00ce, 0, 0, 0, 0, 0, 0x0254),
];
/// The IPv4 addresses of metadata services that aren't link-local: those of Alibaba
/// Cloud, of Azure (which its agents ask for a machine's settings), and of Oracle Cloud.
const METADATA_V4: [Ipv4Addr; 3] = [
    Ipv4Addr::new(100, 100, 100, 200),
    Ipv4Addr::new(168, 63, 129, 16),
    Ipv4Addr::new(192, 0, 0, 192),
];

fn is_metadata(address: Ipv4Addr) -> bool {
    address.is_link_local() || METADATA_V4.contains(&address)
}

/// Returns whether a receiver can have this address, whatever name was resolved to it.
///
/// Link-local addresses aren't allowed, because the metadata services of cloud providers
/// use them and hand out a machine's credentials. Other known addresses of such services,
/// and multicast, broadcast, and unspecified addresses, aren't allowed either.
///
/// Private and loopback addresses are allowed, because most receivers and collectors have
/// them.
pub(super) fn may_receive(address: IpAddr) -> bool {
    match address.to_canonical() {
        IpAddr::V4(v4) => {
            !(is_metadata(v4) || v4.is_multicast() || v4.is_broadcast() || v4.octets()[0] == 0)
        }
        IpAddr::V6(v6) => {
            // Link-local addresses, and site-local addresses, which RFC 3879 deprecated.
            let local = matches!(v6.segments()[0] & 0xffc0, 0xfe80 | 0xfec0);
            may_receive_inside(v6)
                && !(local || v6.is_multicast() || v6.is_unspecified() || METADATA_V6.contains(&v6))
        }
    }
}

/// Checks an IPv4 address inside an IPv6 address, which a translator (RFC 6052,
/// RFC 8215), a 6to4 relay (RFC 3056), or the system would connect to. For the prefix of
/// RFC 8215, only checks for link-local addresses and those of metadata services.
fn may_receive_inside(address: Ipv6Addr) -> bool {
    let bytes = address.octets();
    let v4 = |at: [usize; 4]| Ipv4Addr::from(at.map(|index| bytes[index]));
    match address.segments() {
        [0x64, 0xff9b, 0, 0, 0, 0, high, _] | [0, 0, 0, 0, 0, 0, high, _] if high != 0 => {
            may_receive(v4([12, 13, 14, 15]).into())
        }
        [0x2002, ..] => may_receive(v4([2, 3, 4, 5]).into()),
        // The network chooses the length of this prefix, and the length decides where the
        // IPv4 address is. So every possible position is checked.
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

/// The error for a name that only has addresses that aren't allowed.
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
