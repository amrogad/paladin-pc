# Third-party notices

Paladin is free software under the GNU General Public License, version 3 or later.

## Bundled

- **Inter** font, by Rasmus Andersson and the Inter Project Authors. SIL Open Font License 1.1, in `assets/fonts/OFL.txt`.
- **Rust crates** listed in `Cargo.lock`, under their own licenses (MIT, Apache-2.0, BSD, ISC, MPL-2.0 and similar). Run `cargo license` for the full list with each license.

## Downloaded at setup, not bundled

- **AdGuard Home**, the local DNS filter on Windows. GNU GPL v3. Downloaded from AdGuard's own release server.
- **HaGeZi DNS blocklists** (NSFW, and DoH/VPN/proxy bypass). GNU GPL v3. https://github.com/hagezi/dns-blocklists
- **OISD NSFW** blocklist. https://oisd.nl

## Services Paladin asks

- Cloudflare Family DNS (1.1.1.3), OpenDNS FamilyShield and AdGuard Family DNS answer whether a site is adult. Paladin sends them one site name at a time, only when someone asks to unblock that site.
