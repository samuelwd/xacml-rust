//! For which host a request is. A web page can point a name of its own at the
//! loopback address (DNS rebinding), and a browser then takes this server for a
//! part of the page's site. The name in the request gives it away.

use std::net::{IpAddr, Ipv6Addr};

use hyper::header::HOST;
use hyper::http::uri::Authority;
use hyper::{HeaderMap, StatusCode, Uri};

use crate::config::Config;
use crate::server::Side;
use crate::socket::Address;

/// The names that a listener answers to.
pub(crate) struct Hosts {
    /// `None` if any name will do.
    names: Option<Vec<String>>,
}

impl Hosts {
    /// Another machine that reaches a listener needs no rebinding, so there names
    /// count only if the settings have some. No browser reaches a Unix socket.
    pub fn of(config: &Config, side: Side) -> Self {
        let address = match side {
            Side::Decisions => Some(&config.listen),
            Side::Admin => config.admin.as_ref(),
        };
        let names = match address {
            Some(Address::Tcp(address)) if address.ip().is_loopback() || !config.allowed_hosts.is_empty() => {
                Some(config.allowed_hosts.clone())
            }
            _ => None,
        };
        Hosts { names }
    }

    /// 400 for a request without exactly one valid `Host` (RFC 9112, section 3.2),
    /// and 421 for one with another name (RFC 9110, section 15.5.20).
    pub fn check(&self, headers: &HeaderMap, target: &Uri) -> Result<(), StatusCode> {
        let mut values = headers.get_all(HOST).iter();
        let (Some(value), None) = (values.next(), values.next()) else { return Err(StatusCode::BAD_REQUEST) };
        let host = match value.as_bytes() {
            // Valid if the target has no authority.
            b"" => None,
            bytes => Some(Authority::try_from(bytes).map_err(|_| StatusCode::BAD_REQUEST)?),
        };
        // The target of an absolute URI comes before the header (section 3.2.2).
        let both = [host.as_ref(), target.authority()];
        if !both.iter().flatten().all(|authority| is_plain(authority)) {
            return Err(StatusCode::BAD_REQUEST);
        }
        let Some(names) = &self.names else { return Ok(()) };
        let is_ours = |authority: &Authority| is_known(authority.host(), names);
        match host.is_some() && both.into_iter().flatten().all(is_ours) {
            true => Ok(()),
            false => Err(StatusCode::MISDIRECTED_REQUEST),
        }
    }
}

/// Whether there's nothing beside the host but a port. `Authority` takes
/// `[::1].evil.example` and `localhost:evil.example` too.
fn is_plain(authority: &Authority) -> bool {
    let rest = authority.as_str().strip_prefix(authority.host());
    rest.is_some_and(|rest| match rest.strip_prefix(':') {
        Some(port) => port.bytes().all(|byte| byte.is_ascii_digit()),
        None => rest.is_empty(),
    })
}

/// An address can't be rebound, and `localhost` is no name of the DNS.
fn is_known(host: &str, names: &[String]) -> bool {
    let is_address = match host.strip_prefix('[').and_then(|rest| rest.strip_suffix(']')) {
        Some(inner) => inner.parse::<Ipv6Addr>().is_ok(),
        None => host.parse::<IpAddr>().is_ok(),
    };
    is_address || host.eq_ignore_ascii_case("localhost") || names.iter().any(|name| host.eq_ignore_ascii_case(name))
}

#[cfg(test)]
mod tests {
    use hyper::header::HeaderValue;

    use super::*;
    use crate::config::{Command, read};

    fn check(names: Option<&[&str]>, target: &str, hosts: &[&str]) -> u16 {
        let names = names.map(|names| names.iter().map(|name| (*name).to_owned()).collect());
        let mut headers = HeaderMap::new();
        for host in hosts {
            headers.append(HOST, HeaderValue::from_str(host).unwrap());
        }
        Hosts { names }.check(&headers, &target.parse().unwrap()).map_or_else(|status| status.as_u16(), |()| 200)
    }

    #[test]
    fn a_name_must_be_known() {
        let own = Some(&["pdp.example"][..]);
        for good in ["127.0.0.1", "127.0.0.1:8080", "[::1]:8080", "[::1]", "localhost", "LocalHost:1", "PDP.example:80"]
        {
            assert_eq!(check(own, "/pdp", &[good]), 200, "{good}");
        }
        for bad in
            ["evil.example", "evil.example:8080", "localhost.evil.example", "xlocalhost", "pdp", "127.0.0.1.x", ""]
        {
            assert_eq!(check(own, "/pdp", &[bad]), 421, "{bad}");
            assert_eq!(check(None, "/pdp", &[bad]), 200, "{bad}");
        }
        assert_eq!(check(Some(&[]), "/pdp", &["pdp.example"]), 421);
        assert_eq!(check(own, "http://localhost/pdp", &["localhost"]), 200);
        assert_eq!(check(own, "http://evil.example/pdp", &["localhost"]), 421);
        assert_eq!(check(own, "http://localhost/pdp", &["evil.example"]), 421);
    }

    /// Each listener goes by its own address.
    #[test]
    fn a_listener_on_the_loopback_address_knows_its_names() {
        let settings = "--policies /p --listen 0.0.0.0:80 --insecure-listen --admin-listen 127.0.0.1:81";
        let Ok(Command::Run(config)) = read(settings.split(' ').map(Into::into), std::iter::empty()) else {
            panic!("the settings are right")
        };
        let names = [Side::Decisions, Side::Admin].map(|side| Hosts::of(&config, side).names);
        assert_eq!(names, [None, Some(Vec::new())]);
    }

    #[test]
    fn there_is_one_host() {
        for names in [None, Some(&[][..])] {
            assert_eq!(check(names, "/pdp", &[]), 400);
            assert_eq!(check(names, "http://localhost/pdp", &[]), 400);
            assert_eq!(check(names, "/pdp", &["localhost", "localhost"]), 400);
            assert_eq!(check(names, "/pdp", &["local host"]), 400);
            assert_eq!(check(names, "/pdp", &["localhost@evil.example"]), 400);
            for wrong in ["[::1].evil.example", "[::1]evil.example", "localhost:evil.example", "localhost:80:80"] {
                assert_eq!(check(names, "/pdp", &[wrong]), 400, "{wrong}");
                let target = format!("http://{wrong}/pdp");
                // Hyper refuses the others.
                if target.parse::<Uri>().is_ok() {
                    assert_eq!(check(names, &target, &["localhost"]), 400, "{wrong}");
                }
            }
        }
    }
}
