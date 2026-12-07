//! What gets blocked: the local DNS filter (AdGuard Home), the page filter for Edge, the site and keyword
//! rules, the services the DNS filter asks, and the check against two family DNS services.

pub mod agh;
pub mod judge;
pub mod proxy;
pub mod content;
pub mod rules;
pub mod upstreams;
