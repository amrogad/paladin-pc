//! Where the local DNS filter sends the lookups it doesn't block itself: Quad9, with its second address as the
//! fallback. Paladin's own lists do the adult blocking; there's no choice of service on the PC (Amro,
//! 2026-12-11: "i feel like remove dns completely would be fine on pc, since paladin blocks either way").
//!
//! Quad9 is reached by fixed addresses, so the filter never has to look its name up (plain DNS to outside
//! servers is blocked on the PC, and the bypass list blocks DNS services' names).

use serde_json::{json, Value};

/// Quad9's less known addresses, so the well-known public resolvers can be closed to everything else on the PC.
const QUAD9: [&str; 2] = ["https://9.9.9.11/dns-query", "https://149.112.112.11/dns-query"];
pub const BOOTSTRAP: [&str; 2] = ["9.9.9.11", "149.112.112.11"];

/// What the DNS filter is set to: both Quad9 addresses, each the other's fallback.
pub fn config() -> Value {
    json!({ "upstream_dns": upstreams(), "fallback_dns": QUAD9, "bootstrap_dns": BOOTSTRAP })
}

/// The upstream list the DNS filter takes.
pub fn upstreams() -> Vec<String> {
    QUAD9.iter().map(|u| u.to_string()).collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn quad9_with_its_second_address_as_the_fallback() {
        assert_eq!(upstreams(), QUAD9.to_vec());
        assert_eq!(config()["fallback_dns"], json!(QUAD9));
    }
}
