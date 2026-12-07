//! First start on a fresh PC: the DNS filter, the DNS firewall rules and the browser block.
//! Each part is skipped when it's already there, so a PC that ran the older blocker keeps its setup.

use std::time::Duration;

use anyhow::{bail, Context, Result};
use serde_json::json;

use crate::filter::agh::{Agh, BYPASS_LIST};
use crate::service::handler;
use crate::system::secrets;
use crate::service::state::State;
use crate::system::{self, ps};
use crate::service::tick::log;

const AGH_DIR: &str = r"C:\Program Files\AdGuardHome";
/// The filter's own upstreams: Quad9's less known addresses, so the well-known public resolvers below can be
/// closed to everything else on the PC.
const UPSTREAMS: [&str; 2] = ["https://9.9.9.11/dns-query", "https://149.112.112.11/dns-query"];
const BOOTSTRAP: [&str; 2] = ["9.9.9.11", "149.112.112.11"];
/// Public resolvers that answer DNS over HTTPS by address (no name lookup to stop). An app or a browser
/// setting pointed at one of these would skip the filter, so HTTPS to them is blocked.
const DOH_ADDRESSES: &[&str] = &[
    "1.1.1.1", "1.0.0.1", "1.1.1.2", "1.0.0.2", "8.8.8.8", "8.8.4.4", "9.9.9.9", "149.112.112.112", "9.9.9.10",
    "149.112.112.10", "94.140.14.14", "94.140.15.15", "94.140.14.140", "94.140.14.141", "208.67.222.222",
    "208.67.220.220", "76.76.2.0", "76.76.10.0", "194.242.2.2", "2606:4700:4700::1111", "2606:4700:4700::1001",
    "2001:4860:4860::8888", "2001:4860:4860::8844", "2620:fe::fe", "2620:fe::9", "2a10:50c0::ad1:ff",
    "2a10:50c0::ad2:ff", "2620:119:35::35", "2620:119:53::53", "2a07:e340::2",
];
const AGH_ZIP: &str = "https://static.adguard.com/adguardhome/release/AdGuardHome_windows_amd64.zip";
pub const LISTS: [(&str, &str); 3] = [
    ("OISD NSFW", "https://nsfw.oisd.nl"),
    ("HaGeZi NSFW", "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/nsfw.txt"),
    ("HaGeZi DoH/VPN/proxy bypass", BYPASS_LIST),
];

pub fn provision(s: &mut State) -> Result<()> {
    if s.provisioned {
        return Ok(());
    }
    if let Err(e) = system::save_original_dns() {
        log(&format!("saving the DNS settings from before Paladin failed: {e:#}"));
    }
    ensure_adguard().context("setting up the DNS filter")?;
    ensure_dns_rules().context("adding the DNS firewall rules")?;
    ensure_doh_rules().context("blocking DNS over HTTPS by address")?;
    if s.settings.block_browsers && !system::app_control_on() && !home_has_app_control() {
        handler::apply_app_locks(s).context("turning on the browser block")?;
    }
    s.provisioned = true;
    s.save()?;
    log("first-start setup done");
    Ok(())
}

/// The parts first-start setup made, checked again later: the DNS filter is installed and its firewall
/// rules exist. A missing part is put back.
pub fn ensure_parts() -> Result<()> {
    ensure_adguard().context("checking the DNS filter")?;
    ensure_dns_rules().context("checking the DNS firewall rules")?;
    ensure_doh_rules().context("checking the DNS over HTTPS block")?;
    Ok(())
}

fn home_has_app_control() -> bool {
    crate::service::state::home().join("app-control.cip").exists()
}

fn service_exists(name: &str) -> bool {
    system::run("sc.exe", &["query", name]).is_ok_and(|(code, _)| code == 0)
}

fn ensure_adguard() -> Result<()> {
    if service_exists("AdGuardHome") {
        if secrets::get("agh")?.is_none() {
            bail!("AdGuard Home is installed but Paladin doesn't have its password");
        }
        return Ok(());
    }
    ps(&format!(
        r#"
$zip = Join-Path $env:TEMP 'paladin-adguardhome.zip'
Invoke-WebRequest -UseBasicParsing -Uri '{AGH_ZIP}' -OutFile $zip
$tmp = Join-Path $env:TEMP 'paladin-adguardhome'
if (Test-Path $tmp) {{ Remove-Item -Recurse -Force $tmp }}
Expand-Archive -Path $zip -DestinationPath $tmp -Force
New-Item -ItemType Directory -Force '{AGH_DIR}' | Out-Null
Copy-Item -Recurse -Force (Join-Path $tmp 'AdGuardHome\*') '{AGH_DIR}'
Remove-Item -Recurse -Force $tmp, $zip
Push-Location '{AGH_DIR}'
& '{AGH_DIR}\AdGuardHome.exe' -s install | Out-Null
Pop-Location
sc.exe failure AdGuardHome reset= 86400 actions= restart/5000/restart/5000/restart/30000 | Out-Null
"#
    ))?;
    let password = secrets::new_password();
    let wizard = Agh::new("127.0.0.1:3000", "", "");
    let mut ready = false;
    for _ in 0..30 {
        if wizard.call("GET", "/control/install/get_addresses", None).is_ok() {
            ready = true;
            break;
        }
        std::thread::sleep(Duration::from_secs(1));
    }
    if !ready {
        bail!("AdGuard Home's first-run page didn't come up");
    }
    wizard.call(
        "POST",
        "/control/install/configure",
        Some(&json!({
            "web": { "ip": "127.0.0.1", "port": 3010, "status": "", "can_autofix": false },
            "dns": { "ip": "127.0.0.1", "port": 53, "status": "", "can_autofix": false },
            "username": "paladin",
            "password": password,
        })),
    )?;
    secrets::set("agh_user", "paladin")?;
    secrets::set("agh", &password)?;
    let agh = Agh::new("127.0.0.1:3010", "paladin", &password);
    let mut up = false;
    for _ in 0..30 {
        if agh.protection().is_ok() {
            up = true;
            break;
        }
        std::thread::sleep(Duration::from_secs(1));
    }
    if !up {
        bail!("AdGuard Home didn't come back after its first-run setup");
    }
    configure_adguard(&agh)
}

/// Only adult lists, no ad blocking, nothing logged, safe search everywhere except YouTube.
/// Each step is logged on its own, so one API difference doesn't stop the rest.
fn configure_adguard(agh: &Agh) -> Result<()> {
    let step = |name: &str, r: Result<serde_json::Value>| {
        if let Err(e) = r {
            log(&format!("AdGuard Home setup, {name}: {e:#}"));
        }
    };
    let status = agh.call("GET", "/control/filtering/status", None)?;
    for f in status["filters"].as_array().into_iter().flatten() {
        if let Some(url) = f["url"].as_str() {
            step("removing a default list", agh.call("POST", "/control/filtering/remove_url", Some(&json!({ "url": url, "whitelist": false }))));
        }
    }
    for (name, url) in LISTS {
        step(name, agh.call("POST", "/control/filtering/add_url", Some(&json!({ "name": name, "url": url, "whitelist": false }))));
    }
    step("upstreams", agh.call(
        "POST",
        "/control/dns_config",
        Some(&json!({
            "upstream_dns": UPSTREAMS,
            "fallback_dns": UPSTREAMS,
            "bootstrap_dns": BOOTSTRAP,
            "upstream_mode": "parallel",
            "cache_optimistic": true,
            "cache_size": 16 * 1024 * 1024,
            "ratelimit": 0,
        })),
    ));
    step(
        "safe search",
        agh.call(
            "PUT",
            "/control/safesearch/settings",
            Some(&json!({ "enabled": true, "bing": true, "duckduckgo": true, "ecosia": true, "google": true, "pixabay": true, "yandex": true, "youtube": false })),
        ),
    );
    step(
        "query log off",
        agh.call("PUT", "/control/querylog/config/update", Some(&json!({ "enabled": false, "interval": 3_600_000, "anonymize_client_ip": true, "ignored": [] }))),
    );
    step(
        "statistics off",
        agh.call("PUT", "/control/stats/config/update", Some(&json!({ "enabled": false, "interval": 3_600_000, "ignored": [] }))),
    );
    agh.set_protection(true)?;
    log("AdGuard Home installed and set up");
    Ok(())
}

/// Lets paired devices on the same network reach Paladin: beacons, sync and pairing, local subnet only.
pub fn ensure_sync_rules() -> Result<()> {
    let exe = std::env::current_exe()?.display().to_string();
    ps(&format!(
        r#"
$rules = @(
    @{{ Name = 'paladin-sync-udp'; Protocol = 'UDP'; Port = '48761' }},
    @{{ Name = 'paladin-sync-tcp'; Protocol = 'TCP'; Port = '48762-48763' }}
)
foreach ($r in $rules) {{
    if (-not (Get-NetFirewallRule -Name $r.Name -ErrorAction SilentlyContinue)) {{
        New-NetFirewallRule -Name $r.Name -DisplayName "Paladin: Wi-Fi sync ($($r.Protocol))" -Direction Inbound -Protocol $r.Protocol -LocalPort $r.Port -RemoteAddress LocalSubnet -Program '{exe}' -Action Allow | Out-Null
    }}
}}
"#
    ))?;
    Ok(())
}

/// Blocks HTTPS to the public resolvers. The filter's own upstreams move off them first (an install from
/// before this used 9.9.9.9 and 1.1.1.1), so the block never cuts the filter off from the internet.
fn ensure_doh_rules() -> Result<()> {
    let agh = handler::agh()?;
    let info = agh.call("GET", "/control/dns_info", None)?;
    if info["upstream_dns"] != json!(UPSTREAMS) {
        agh.call(
            "POST",
            "/control/dns_config",
            Some(&json!({ "upstream_dns": UPSTREAMS, "fallback_dns": UPSTREAMS, "bootstrap_dns": BOOTSTRAP })),
        )?;
        if agh.call("GET", "/control/dns_info", None)?["upstream_dns"] != json!(UPSTREAMS) {
            bail!("the DNS filter kept its old upstreams, so the DNS over HTTPS block stays off");
        }
        log("DNS filter upstreams moved to Quad9's other addresses");
    }
    let remote = DOH_ADDRESSES.iter().map(|a| format!("'{a}'")).collect::<Vec<_>>().join(",");
    ps(&format!(
        r#"
$remote = @({remote})
foreach ($p in 'TCP', 'UDP') {{
    $name = "paladin-block-doh-$p"
    $rule = Get-NetFirewallRule -Name $name -ErrorAction SilentlyContinue
    if (-not $rule) {{
        New-NetFirewallRule -Name $name -DisplayName "Paladin: block DNS over HTTPS to public resolvers ($p)" -Direction Outbound -Protocol $p -RemotePort 443 -RemoteAddress $remote -Action Block | Out-Null
    }} elseif ((($rule | Get-NetFirewallAddressFilter).RemoteAddress -join ',') -ne ($remote -join ',')) {{
        Set-NetFirewallRule -Name $name -RemoteAddress $remote
    }}
}}
"#
    ))?;
    Ok(())
}

fn ensure_dns_rules() -> Result<()> {
    ps(&format!(
        r#"
# Every DNS server but the local filter is blocked, except Tailscale's own (100.100.100.100), for a
# Tailscale that was installed after waiting the time lock.
$remote = @('0.0.0.0-100.100.100.99', '100.100.100.101-255.255.255.255', '::-fd7a:115c:a1e0::52', 'fd7a:115c:a1e0::54-ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff')
Remove-NetFirewallRule -Name {old} -ErrorAction SilentlyContinue
foreach ($p in 'TCP', 'UDP') {{
    $name = "paladin-block-dns-$p"
    $rule = Get-NetFirewallRule -Name $name -ErrorAction SilentlyContinue
    if (-not $rule) {{
        New-NetFirewallRule -Name $name -DisplayName "Paladin: block outside DNS ($p)" -Direction Outbound -Protocol $p -RemotePort 53,853 -RemoteAddress $remote -Action Block | Out-Null
    }} elseif ((($rule | Get-NetFirewallAddressFilter).RemoteAddress -join ',') -ne ($remote -join ',')) {{
        Set-NetFirewallRule -Name $name -RemoteAddress $remote
    }}
}}
# WSL's Linux has its own network stack, which the rule above doesn't cover: its DNS to the internet is
# blocked too, so it uses the PC's own (filtered) DNS. Home-network addresses stay reachable.
if (Get-Command New-NetFirewallHyperVRule -ErrorAction SilentlyContinue) {{
    foreach ($p in 'TCP', 'UDP') {{
        $name = "paladin-wsl-dns-$p"
        if (-not (Get-NetFirewallHyperVRule -Name $name -ErrorAction SilentlyContinue)) {{
            try {{
                New-NetFirewallHyperVRule -Name $name -DisplayName "Paladin: WSL uses the PC's DNS ($p)" -Direction Outbound -VMCreatorId '{{40E0AC32-46A5-438A-A0B2-2B479E8F2E90}}' -Protocol $p -RemotePorts 53,853 -RemoteAddresses '0.0.0.0-9.255.255.255','11.0.0.0-172.15.255.255','172.32.0.0-192.167.255.255','192.169.0.0-255.255.255.255' -Action Block | Out-Null
            }} catch {{ }}
        }}
    }}
}}
"#,
        old = crate::system::OLD_DNS_RULES.map(|r| format!("'{r}'")).join(",")
    ))?;
    Ok(())
}
