//! Where the local DNS filter sends the lookups it doesn't block itself. Paladin's own lists do the adult
//! blocking either way; a family service behind them is a second layer. Moving between these applies at once,
//! so one that stops answering or blocks too much can be swapped right away.
//!
//! Every service is reached by a fixed address inside a DNS stamp, so the filter never has to look its name up
//! (plain DNS to outside servers is blocked on the PC, and the bypass list blocks DNS services' names).

use anyhow::{bail, Result};
use base64::Engine;
use serde_json::{json, Value};

use crate::filter::agh::Agh;

pub struct Service {
    pub id: &'static str,
    pub name: &'static str,
    pub note: &'static str,
    /// DNS over HTTPS: (address, host name, path), one per server.
    servers: &'static [(&'static str, &'static str, &'static str)],
}

/// The default first. Mullvad's family filter, the phone's recommended one, isn't here: its DNS over HTTPS address
/// didn't answer when this list was made (December 2026), while its DNS over TLS, which the phone uses, did.
pub const SERVICES: &[Service] = &[
    Service {
        id: "quad9",
        name: "Quad9",
        note: "Malware only. Paladin's lists block adult sites.",
        servers: &[],
    },
    Service {
        id: "cleanbrowsing",
        name: "CleanBrowsing Adult",
        note: "Blocks adult sites. Also some piracy and streaming sites.",
        servers: &[("185.228.168.10", "doh.cleanbrowsing.org", "/doh/adult-filter/")],
    },
    Service {
        id: "dns4eu",
        name: "DNS4EU Child",
        note: "Blocks adult sites and malware. Run by the EU.",
        servers: &[("86.54.11.12", "child.joindns4.eu", "/dns-query"), ("86.54.11.212", "child.joindns4.eu", "/dns-query")],
    },
    Service {
        id: "cloudflare",
        name: "Cloudflare Family",
        note: "Blocks adult sites and malware. Also some piracy sites.",
        servers: &[("1.1.1.3", "family.cloudflare-dns.com", "/dns-query"), ("1.0.0.3", "family.cloudflare-dns.com", "/dns-query")],
    },
    Service {
        id: "adguard",
        name: "AdGuard Family",
        note: "Blocks adult sites, ads and trackers. Also some piracy sites.",
        servers: &[("94.140.14.15", "family.adguard-dns.com", "/dns-query"), ("94.140.15.16", "family.adguard-dns.com", "/dns-query")],
    },
];

/// Quad9's less known addresses, so the well-known public resolvers can be closed to everything else on the PC.
const QUAD9: [&str; 2] = ["https://9.9.9.11/dns-query", "https://149.112.112.11/dns-query"];
pub const BOOTSTRAP: [&str; 2] = ["9.9.9.11", "149.112.112.11"];

/// The service with this id, or the default for an empty or unknown one.
pub fn service(id: &str) -> &'static Service {
    SERVICES.iter().find(|s| s.id == id).unwrap_or(&SERVICES[0])
}

/// What the DNS filter is set to for this service. If the service stops answering, lookups fall back to Quad9,
/// so the internet keeps working and Paladin's own lists still block adult sites.
pub fn config(id: &str) -> Value {
    json!({ "upstream_dns": upstreams(id), "fallback_dns": QUAD9, "bootstrap_dns": BOOTSTRAP })
}

/// Asks the DNS filter to try the service before switching to it, so a dead one is refused instead of used.
pub fn check(agh: &Agh, id: &str) -> Result<()> {
    let wanted = upstreams(id);
    let reply = agh.call("POST", "/control/test_upstream_dns", Some(&json!({ "upstream_dns": wanted, "bootstrap_dns": BOOTSTRAP })))?;
    let failed: Vec<String> = wanted
        .iter()
        .filter_map(|u| match reply[u.as_str()].as_str() {
            Some("OK") => None,
            Some(e) => Some(e.to_string()),
            None => Some("no answer".into()),
        })
        .collect();
    if !failed.is_empty() {
        bail!("{} didn't answer from this PC ({}), so the DNS filter stays as it was", service(id).name, failed.join("; "));
    }
    Ok(())
}

/// The upstream list the DNS filter takes for this service.
pub fn upstreams(id: &str) -> Vec<String> {
    let s = service(id);
    if s.servers.is_empty() {
        return QUAD9.iter().map(|u| u.to_string()).collect();
    }
    s.servers.iter().map(|(addr, host, path)| doh_stamp(addr, host, path)).collect()
}

/// A DNS-over-HTTPS stamp (dnscrypt.info/stamps-specifications) that carries the server's address, so it's used
/// as is instead of being looked up.
fn doh_stamp(addr: &str, host: &str, path: &str) -> String {
    let mut b = vec![0x02];
    b.extend_from_slice(&0u64.to_le_bytes());
    for part in [addr, ""] {
        b.push(part.len() as u8);
        b.extend_from_slice(part.as_bytes());
    }
    for part in [host, path] {
        b.push(part.len() as u8);
        b.extend_from_slice(part.as_bytes());
    }
    format!("sdns://{}", base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(b))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_stamp_carries_the_address_host_and_path() {
        let s = doh_stamp("1.1.1.3", "family.cloudflare-dns.com", "/dns-query");
        let b = base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(s.strip_prefix("sdns://").unwrap()).unwrap();
        assert_eq!(b[0], 0x02);
        assert_eq!(&b[1..9], &[0; 8]);
        assert_eq!(b[9] as usize, "1.1.1.3".len());
        assert_eq!(&b[10..17], b"1.1.1.3");
        assert_eq!(b[17], 0, "no certificate hashes");
        assert_eq!(b[18] as usize, "family.cloudflare-dns.com".len());
        assert_eq!(&b[19..44], b"family.cloudflare-dns.com");
        assert_eq!(b[44] as usize, "/dns-query".len());
        assert_eq!(&b[45..], b"/dns-query");
    }

    #[test]
    fn quad9_is_the_default_and_unknown_ids_fall_back_to_it() {
        assert_eq!(upstreams(""), QUAD9.to_vec());
        assert_eq!(upstreams("nope"), QUAD9.to_vec());
        assert!(upstreams("cloudflare").iter().all(|u| u.starts_with("sdns://")));
        assert_eq!(upstreams("adguard").len(), 2);
        assert_eq!(config("cleanbrowsing")["fallback_dns"], json!(QUAD9));
    }
}
