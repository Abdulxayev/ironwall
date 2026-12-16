// SPDX-License-Identifier: MIT OR Apache-2.0

use std::net::IpAddr;

use ipnet::IpNet;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpDecision {
    /// Skip inspection. A deny entry always wins over an allow entry.
    Allow,
    Deny,
    Neutral,
}

#[derive(Debug, Clone, Default)]
pub struct IpPolicy {
    allow: Vec<IpNet>,
    deny: Vec<IpNet>,
}

impl IpPolicy {
    pub fn parse(allow: &[String], deny: &[String]) -> Result<Self, String> {
        Ok(Self {
            allow: parse_list(allow)?,
            deny: parse_list(deny)?,
        })
    }

    pub fn decide(&self, ip: IpAddr) -> IpDecision {
        if self.deny.iter().any(|net| net.contains(&ip)) {
            return IpDecision::Deny;
        }
        if self.allow.iter().any(|net| net.contains(&ip)) {
            return IpDecision::Allow;
        }
        IpDecision::Neutral
    }
}

fn parse_list(list: &[String]) -> Result<Vec<IpNet>, String> {
    list.iter()
        .map(|raw| {
            let value = raw.trim();
            if value.is_empty() {
                return Err("empty IP entry".into());
            }
            if value.contains('/') {
                value
                    .parse::<IpNet>()
                    .map_err(|err| format!("invalid network {value}: {err}"))
            } else {
                let ip: IpAddr = value
                    .parse()
                    .map_err(|_| format!("invalid IP address {value}"))?;
                Ok(IpNet::from(ip))
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn deny_wins_and_cidr_matches() {
        let policy = IpPolicy::parse(
            &["10.0.0.0/8".into(), "203.0.113.5".into()],
            &["10.1.0.0/16".into()],
        )
        .unwrap();
        let denied: IpAddr = "10.1.2.3".parse().unwrap();
        let allowed: IpAddr = "10.2.2.3".parse().unwrap();
        let exact: IpAddr = "203.0.113.5".parse().unwrap();
        let other: IpAddr = "192.0.2.1".parse().unwrap();
        assert_eq!(policy.decide(denied), IpDecision::Deny);
        assert_eq!(policy.decide(allowed), IpDecision::Allow);
        assert_eq!(policy.decide(exact), IpDecision::Allow);
        assert_eq!(policy.decide(other), IpDecision::Neutral);
    }
}
