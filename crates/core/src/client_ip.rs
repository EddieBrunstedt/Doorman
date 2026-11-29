use std::fmt;
use std::net::{AddrParseError, IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;

use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(into = "String", try_from = "String")]
pub struct ClientIp(IpAddr);

impl ClientIp {
    // An IPv4 client reached over IPv6 shows up as a mapped address; canonicalising keeps it one
    // client wherever it is compared, counted or stored.
    pub fn new(ip: IpAddr) -> Self {
        Self(ip.to_canonical())
    }

    pub fn addr(self) -> IpAddr {
        self.0
    }

    // Every IPv6 client typically controls at least a /64, so keying per-IP rate limits on the full
    // address lets it rotate the low 64 bits for a fresh bucket. Because `ClientIp::new`
    // canonicalises IPv4-mapped IPv6 addresses to `IpAddr::V4` first, those stay per-address here.
    pub(crate) fn rate_limit_network(self) -> ClientNetwork {
        match self.0 {
            IpAddr::V4(addr) => ClientNetwork::V4(addr),
            IpAddr::V6(addr) => {
                let [a, b, c, d, ..] = addr.segments();
                ClientNetwork::V6Prefix64(Ipv6Addr::new(a, b, c, d, 0, 0, 0, 0))
            }
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(crate) enum ClientNetwork {
    V4(Ipv4Addr),
    V6Prefix64(Ipv6Addr),
}

impl fmt::Display for ClientNetwork {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::V4(addr) => addr.fmt(f),
            Self::V6Prefix64(network) => write!(f, "{network}/64"),
        }
    }
}

impl From<IpAddr> for ClientIp {
    fn from(ip: IpAddr) -> Self {
        Self::new(ip)
    }
}

impl FromStr for ClientIp {
    type Err = AddrParseError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        s.parse().map(Self::new)
    }
}

impl TryFrom<String> for ClientIp {
    type Error = AddrParseError;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        value.parse()
    }
}

impl From<ClientIp> for String {
    fn from(value: ClientIp) -> Self {
        value.to_string()
    }
}

impl fmt::Display for ClientIp {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_mapped_ipv4_address_is_the_same_client_as_the_plain_one() {
        let mapped: ClientIp = "::ffff:192.0.2.1".parse().expect("ip");
        let plain: ClientIp = "192.0.2.1".parse().expect("ip");
        assert_eq!(mapped, plain);
        assert_eq!(mapped.to_string(), "192.0.2.1");
    }

    #[test]
    fn serializes_as_its_canonical_text() {
        let ip: ClientIp = "2001:0db8:0000::0001".parse().expect("ip");
        let json = serde_json::to_string(&ip).expect("serialize");
        assert_eq!(json, "\"2001:db8::1\"");
        assert_eq!(serde_json::from_str::<ClientIp>(&json).expect("parse"), ip);
        assert!(serde_json::from_str::<ClientIp>("\"not an ip\"").is_err());
    }

    #[test]
    fn ipv4_and_mapped_ipv4_stay_per_address_in_rate_limits() {
        let a: ClientIp = "192.0.2.1".parse().expect("ip");
        let b: ClientIp = "192.0.2.2".parse().expect("ip");
        let mapped_a: ClientIp = "::ffff:192.0.2.1".parse().expect("ip");
        let mapped_b: ClientIp = "::ffff:192.0.2.2".parse().expect("ip");

        assert_eq!(a.rate_limit_network().to_string(), "192.0.2.1");
        assert_eq!(a.rate_limit_network(), mapped_a.rate_limit_network());
        assert_ne!(a.rate_limit_network(), b.rate_limit_network());
        assert_ne!(mapped_a.rate_limit_network(), mapped_b.rate_limit_network());
    }

    #[test]
    fn ipv6_rate_limit_network_groups_by_slash_64() {
        let base: ClientIp = "2001:0db8:abcd:1234::".parse().expect("ip");
        let first: ClientIp = "2001:0db8:abcd:1234::1".parse().expect("ip");
        let last: ClientIp = "2001:db8:abcd:1234:ffff:ffff:ffff:ffff"
            .parse()
            .expect("ip");
        let neighbour: ClientIp = "2001:db8:abcd:1235::1".parse().expect("ip");
        let loopback: ClientIp = "::1".parse().expect("ip");

        assert_eq!(
            first.rate_limit_network().to_string(),
            "2001:db8:abcd:1234::/64"
        );
        assert_eq!(base.rate_limit_network(), first.rate_limit_network());
        assert_eq!(first.rate_limit_network(), last.rate_limit_network());
        assert_ne!(first.rate_limit_network(), neighbour.rate_limit_network());
        assert_eq!(
            neighbour.rate_limit_network().to_string(),
            "2001:db8:abcd:1235::/64"
        );
        assert_eq!(loopback.rate_limit_network().to_string(), "::/64");
        assert_eq!(first.to_string(), "2001:db8:abcd:1234::1");
    }
}
