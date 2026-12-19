//! Small client for the local AdGuard Home that does Paladin's DNS filtering.

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use base64::Engine;
use serde_json::{json, Value};

pub const BYPASS_LIST: &str = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/doh-vpn-proxy-bypass.txt";
/// Torrent sites that also carry porn, and torrent search engines (made by scripts/torrent-list.py).
pub const TORRENT_LIST: &str = "https://raw.githubusercontent.com/amrogad/paladin-pc/main/assets/torrent-sites.txt";

pub struct Agh {
    addr: String,
    auth: String,
}

impl Agh {
    pub fn new(addr: &str, user: &str, password: &str) -> Agh {
        let auth = base64::engine::general_purpose::STANDARD.encode(format!("{user}:{password}"));
        Agh { addr: addr.to_string(), auth }
    }

    pub fn call(&self, method: &str, path: &str, body: Option<&Value>) -> Result<Value> {
        let mut stream = TcpStream::connect(&self.addr).with_context(|| format!("AdGuard Home at {}", self.addr))?;
        stream.set_read_timeout(Some(Duration::from_secs(30)))?;
        let payload = body.map(|b| b.to_string()).unwrap_or_default();
        let mut req = format!(
            "{method} {path} HTTP/1.1\r\nHost: {}\r\nAuthorization: Basic {}\r\nConnection: close\r\nContent-Length: {}\r\n",
            self.addr,
            self.auth,
            payload.len()
        );
        if body.is_some() {
            req.push_str("Content-Type: application/json\r\n");
        }
        req.push_str("\r\n");
        req.push_str(&payload);
        stream.write_all(req.as_bytes())?;
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw)?;
        let (head, body) = split_response(&raw)?;
        let status: u16 = head.split(' ').nth(1).and_then(|s| s.parse().ok()).unwrap_or(0);
        if !(200..300).contains(&status) {
            bail!("AdGuard Home {method} {path}: HTTP {status}: {}", String::from_utf8_lossy(&body).trim());
        }
        if body.is_empty() || body.iter().all(|b| b.is_ascii_whitespace()) {
            return Ok(Value::Null);
        }
        Ok(serde_json::from_slice(&body).unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&body).into_owned())))
    }

    pub fn protection(&self) -> Result<bool> {
        Ok(self.call("GET", "/control/status", None)?["protection_enabled"].as_bool().unwrap_or(false))
    }

    pub fn set_protection(&self, on: bool) -> Result<()> {
        self.call("POST", "/control/protection", Some(&json!({ "enabled": on })))?;
        Ok(())
    }

    pub fn user_rules(&self) -> Result<Vec<String>> {
        let status = self.call("GET", "/control/filtering/status", None)?;
        Ok(status["user_rules"]
            .as_array()
            .map(|a| a.iter().filter_map(|r| r.as_str()).filter(|r| !r.is_empty()).map(String::from).collect())
            .unwrap_or_default())
    }

    pub fn set_user_rules(&self, rules: &[String]) -> Result<()> {
        self.call("POST", "/control/filtering/set_rules", Some(&json!({ "rules": rules })))?;
        let _ = self.call("POST", "/control/cache_clear", None);
        Ok(())
    }

    /// Adds `||host^` (block), `@@||host^` (allow with every subdomain) or `@@|host^` (allow this exact name),
    /// replacing any earlier rule for the same host.
    pub fn set_host_rule(&self, host: &str, rule: HostRule) -> Result<()> {
        let forms = [format!("||{host}^"), format!("@@||{host}^"), format!("@@|{host}^")];
        let mut rules: Vec<String> = self.user_rules()?.into_iter().filter(|r| !forms.contains(r)).collect();
        rules.push(match rule {
            HostRule::Block => forms[0].clone(),
            HostRule::AllowAll => forms[1].clone(),
            HostRule::AllowExact => forms[2].clone(),
        });
        self.set_user_rules(&rules)
    }

    /// Takes away an unblock of this name (both forms), so the filter judges it again.
    pub fn drop_allow(&self, host: &str) -> Result<()> {
        let allows = [format!("@@||{host}^"), format!("@@|{host}^")];
        let current = self.user_rules()?;
        if current.iter().any(|r| allows.contains(r)) {
            self.set_user_rules(&current.into_iter().filter(|r| !allows.contains(r)).collect::<Vec<_>>())?;
        }
        Ok(())
    }

    /// Takes away a block (only a block; an unblock stays).
    pub fn drop_block(&self, host: &str) -> Result<()> {
        let block = format!("||{host}^");
        let current = self.user_rules()?;
        if current.contains(&block) {
            self.set_user_rules(&current.into_iter().filter(|r| *r != block).collect::<Vec<_>>())?;
        }
        Ok(())
    }

    /// Takes away the allows for names under `host` (`@@|m.host^`, `@@||m.host^`), so a new block for
    /// `host` covers them too.
    pub fn drop_allows_under(&self, host: &str) -> Result<()> {
        let tail = format!(".{host}^");
        let current = self.user_rules()?;
        let keep: Vec<String> = current.iter().filter(|r| !(r.starts_with("@@|") && r.ends_with(&tail))).cloned().collect();
        if keep.len() != current.len() {
            self.set_user_rules(&keep)?;
        }
        Ok(())
    }

    /// Puts back site blocks that went missing (AdGuard's config reset or reinstalled). A site that was
    /// opened after its wait has an allow line and is left alone.
    pub fn ensure_site_blocks(&self, hosts: &[String]) -> Result<bool> {
        let current = self.user_rules()?;
        let missing: Vec<String> = hosts
            .iter()
            .filter(|h| [format!("||{h}^"), format!("@@||{h}^"), format!("@@|{h}^")].iter().all(|f| !current.contains(f)))
            .map(|h| format!("||{h}^"))
            .collect();
        if missing.is_empty() {
            return Ok(false);
        }
        let mut rules = current;
        rules.extend(missing);
        self.set_user_rules(&rules)?;
        Ok(true)
    }

    /// Keeps Paladin's keyword rules (regexes starting with "/(") in the user rules, leaving the person's own rules alone.
    pub fn ensure_keyword_rules(&self, wanted: &[String]) -> Result<bool> {
        let current = self.user_rules()?;
        if wanted.iter().all(|w| current.contains(w)) {
            return Ok(false);
        }
        let mut rules: Vec<String> = current.into_iter().filter(|r| !(r.starts_with("/(") && r.ends_with('/'))).collect();
        rules.extend(wanted.iter().cloned());
        self.set_user_rules(&rules)?;
        Ok(true)
    }

    /// Makes sure each adult list is there and switched on; asks for a refresh when one has no rules yet
    /// (a download that failed offline). Returns true when every list has rules loaded.
    pub fn ensure_lists(&self, wanted: &[(&str, &str)]) -> Result<bool> {
        let status = self.call("GET", "/control/filtering/status", None)?;
        let filters = status["filters"].as_array().cloned().unwrap_or_default();
        let mut loaded = true;
        for (name, url) in wanted {
            match filters.iter().find(|f| f["url"] == *url) {
                None => {
                    self.call("POST", "/control/filtering/add_url", Some(&json!({ "name": name, "url": url, "whitelist": false })))?;
                    loaded = false;
                }
                Some(f) => {
                    if f["enabled"].as_bool() == Some(false) {
                        self.call(
                            "POST",
                            "/control/filtering/set_url",
                            Some(&json!({ "url": url, "whitelist": false, "data": { "name": name, "url": url, "enabled": true } })),
                        )?;
                        loaded = false;
                    }
                    if f["rules_count"].as_i64().unwrap_or(0) == 0 {
                        loaded = false;
                    }
                }
            }
        }
        if !loaded {
            let _ = self.call("POST", "/control/filtering/refresh", Some(&json!({ "whitelist": false })));
        }
        Ok(loaded)
    }

    /// Which of Paladin's own blocks catch this name: the bypass list, the torrent list, an adult list, or a
    /// rule of the user's.
    pub fn hits(&self, host: &str) -> Result<Hits> {
        let status = self.call("GET", "/control/filtering/status", None)?;
        let id_of = |url: &str| {
            status["filters"].as_array().and_then(|f| f.iter().find(|x| x["url"] == url)).and_then(|x| x["id"].as_i64())
        };
        let check = self.call("GET", &format!("/control/filtering/check_host?name={host}"), None)?;
        Ok(hits_from(&check, id_of(BYPASS_LIST), id_of(TORRENT_LIST)))
    }
    /// No query log and no statistics, ever: browsing stays private. Anything already stored is cleared
    /// the moment logging is found switched on. Newer AdGuard Home versions have `/control/querylog/config`;
    /// older ones only the `_info`/`_config` pair, so both are tried.
    pub fn ensure_private(&self) -> Result<bool> {
        let mut changed = false;
        for (get, put, old_get, old_put, clear) in [
            ("/control/querylog/config", "/control/querylog/config/update", "/control/querylog_info", "/control/querylog_config", "/control/querylog_clear"),
            ("/control/stats/config", "/control/stats/config/update", "/control/stats_info", "/control/stats_config", "/control/stats_reset"),
        ] {
            let (mut config, new_api) = match self.call("GET", get, None) {
                Ok(c) => (c, true),
                Err(_) => (self.call("GET", old_get, None)?, false),
            };
            if config["enabled"].as_bool() != Some(false) {
                config["enabled"] = json!(false);
                if new_api {
                    self.call("PUT", put, Some(&config))?;
                } else {
                    self.call("POST", old_put, Some(&config))?;
                }
                self.call("POST", clear, None)?;
                changed = true;
            }
        }
        Ok(changed)
    }

    /// Clears the query log and statistics once, for anything stored before the privacy check worked.
    pub fn clear_history(&self) -> Result<()> {
        self.call("POST", "/control/querylog_clear", None)?;
        self.call("POST", "/control/stats_reset", None)?;
        Ok(())
    }

    pub fn ensure_speed(&self) -> Result<bool> {
        let info = self.call("GET", "/control/dns_info", None)?;
        let fine = info["upstream_mode"] == "parallel"
            && info["cache_optimistic"].as_bool() == Some(true)
            && info["cache_size"].as_i64().unwrap_or(0) >= 16 * 1024 * 1024;
        if fine {
            return Ok(false);
        }
        self.call(
            "POST",
            "/control/dns_config",
            Some(&json!({ "upstream_mode": "parallel", "cache_optimistic": true, "cache_size": 16 * 1024 * 1024 })),
        )?;
        Ok(true)
    }
}

/// What blocks a name in the local filter. Allow rules (`@@`) don't count.
#[derive(Debug, Default, PartialEq)]
pub struct Hits {
    pub bypass: bool,
    pub torrent: bool,
    pub adult_list: bool,
    /// A block rule of the user's own (a site or a keyword they blocked).
    pub user: bool,
}

fn hits_from(check: &Value, bypass_id: Option<i64>, torrent_id: Option<i64>) -> Hits {
    let mut h = Hits::default();
    if !check["reason"].as_str().is_some_and(|r| r.starts_with("FilteredBlack")) {
        return h;
    }
    for r in check["rules"].as_array().into_iter().flatten() {
        if r["text"].as_str().is_some_and(|t| t.starts_with("@@")) {
            continue;
        }
        match r["filter_list_id"].as_i64() {
            Some(0) => h.user = true,
            Some(id) if Some(id) == bypass_id => h.bypass = true,
            Some(id) if Some(id) == torrent_id => h.torrent = true,
            Some(_) => h.adult_list = true,
            None => {}
        }
    }
    h
}

#[derive(Clone, Copy)]
pub enum HostRule {
    Block,
    /// After the wait, or a work exception from an admin window: the site and its subdomains.
    AllowAll,
    /// An instant unblock: only the name that was checked, since a big host can have adult subdomains.
    AllowExact,
}

/// Keyword rules for the DNS filter: any site with one of these words in its name.
/// Keyword rules for the DNS filter: the same site-name words as the page filter, with the same word edges.
pub fn keyword_rules(extra: &[String]) -> Vec<String> {
    let mut words: Vec<String> = crate::filter::rules::HOST_WORDS.iter().map(|w| w.to_string()).collect();
    words.extend(extra.iter().filter(|w| crate::filter::rules::is_keyword(w)).cloned());
    words.sort();
    words.dedup();
    let whole = crate::filter::rules::HOST_WHOLE_WORDS.join("|");
    vec![
        format!("/({})/", words.join("|")),
        format!("/(^|[.0-9-])({whole})($|[.0-9-])/"),
        "/(^|[.0-9-])sex/".to_string(),
    ]
}

fn split_response(raw: &[u8]) -> Result<(String, Vec<u8>)> {
    let pos = raw.windows(4).position(|w| w == b"\r\n\r\n").ok_or_else(|| anyhow!("bad HTTP response"))?;
    let head = String::from_utf8_lossy(&raw[..pos]).to_string();
    let body = &raw[pos + 4..];
    if head.to_ascii_lowercase().contains("transfer-encoding: chunked") {
        return Ok((head, dechunk(body)));
    }
    Ok((head, body.to_vec()))
}

pub fn dechunk(mut body: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(eol) = body.windows(2).position(|w| w == b"\r\n") {
        let size_text = String::from_utf8_lossy(&body[..eol]);
        let size = usize::from_str_radix(size_text.split(';').next().unwrap_or("0").trim(), 16).unwrap_or(0);
        body = &body[eol + 2..];
        if size == 0 || body.len() < size {
            break;
        }
        out.extend_from_slice(&body[..size]);
        body = &body[(size + 2).min(body.len())..];
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hits_name_the_list() {
        let check = json!({ "reason": "FilteredBlackList", "rules": [{ "text": "||x.com^", "filter_list_id": 7 }] });
        assert_eq!(hits_from(&check, Some(7), Some(8)), Hits { bypass: true, ..Default::default() });
        assert_eq!(hits_from(&check, Some(3), Some(7)), Hits { torrent: true, ..Default::default() });
        assert_eq!(hits_from(&check, Some(3), Some(4)), Hits { adult_list: true, ..Default::default() });
        let mine = json!({ "reason": "FilteredBlackList", "rules": [{ "text": "||x.com^", "filter_list_id": 0 }] });
        assert!(hits_from(&mine, None, None).user);
        let open = json!({ "reason": "NotFilteredNotFound", "rules": [] });
        assert_eq!(hits_from(&open, Some(7), Some(8)), Hits::default());
    }

    #[test]
    fn chunked_bodies() {
        let raw = b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\n{\"a\"\r\n3\r\n:1}\r\n0\r\n\r\n";
        let (_, body) = split_response(raw).unwrap();
        assert_eq!(body, b"{\"a\":1}");
    }

    #[test]
    fn keyword_rules_match_the_old_worker() {
        let r = keyword_rules(&[]);
        assert!(r[0].starts_with("/(brazzers|camgirl|"));
        assert!(r[1].contains("milf") && r[1].starts_with("/(^|[.0-9-])("));
        assert_eq!(r[2], "/(^|[.0-9-])sex/");
    }
}
