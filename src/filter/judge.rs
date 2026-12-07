//! Asks two public family DNS filters whether a site is adult. Both saying yes means adult (never unblocked);
//! one saying yes means the unblock waits the time lock.

use std::io::{Read, Write};
use std::net::{Ipv4Addr, SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::Duration;

use anyhow::{anyhow, bail, Context, Result};
use base64::Engine;
use rustls::pki_types::ServerName;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Verdict {
    Adult,
    /// Only one of the two flags it.
    Flagged,
    Clean,
    Unknown,
}

struct Resolver {
    ip: [u8; 4],
    host: &'static str,
    path: &'static str,
    blocked: fn(&[Ipv4Addr]) -> bool,
}

const CLOUDFLARE: Resolver = Resolver {
    ip: [1, 1, 1, 3],
    host: "family.cloudflare-dns.com",
    path: "/dns-query",
    blocked: |ips| ips.iter().any(|ip| ip.is_unspecified()),
};

const OPENDNS: Resolver = Resolver {
    ip: [146, 112, 41, 3],
    host: "doh.familyshield.opendns.com",
    path: "/dns-query",
    blocked: |ips| ips.iter().any(|ip| ip.octets()[..3] == [146, 112, 61]),
};

pub fn judge(host: &str) -> Verdict {
    match (lookup(&CLOUDFLARE, host), lookup(&OPENDNS, host)) {
        (Ok(a), Ok(b)) => match ((CLOUDFLARE.blocked)(&a), (OPENDNS.blocked)(&b)) {
            (true, true) => Verdict::Adult,
            (false, false) => Verdict::Clean,
            _ => Verdict::Flagged,
        },
        (Ok(a), Err(_)) if (CLOUDFLARE.blocked)(&a) => Verdict::Flagged,
        (Err(_), Ok(b)) if (OPENDNS.blocked)(&b) => Verdict::Flagged,
        _ => Verdict::Unknown,
    }
}

fn query(name: &str) -> Vec<u8> {
    let mut q = vec![0, 0, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0];
    for label in name.split('.') {
        q.push(label.len() as u8);
        q.extend_from_slice(label.as_bytes());
    }
    q.extend_from_slice(&[0, 0, 1, 0, 1]);
    q
}

fn lookup(r: &Resolver, name: &str) -> Result<Vec<Ipv4Addr>> {
    let b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(query(name));
    let request = format!(
        "GET {}?dns={b64} HTTP/1.1\r\nHost: {}\r\nAccept: application/dns-message\r\nConnection: close\r\n\r\n",
        r.path, r.host
    );
    let roots = rustls::RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() };
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()?
        .with_root_certificates(roots)
        .with_no_client_auth();
    let server = ServerName::try_from(r.host.to_string())?;
    let mut conn = rustls::ClientConnection::new(Arc::new(config), server)?;
    let addr = SocketAddr::from((r.ip, 443));
    let mut sock = TcpStream::connect_timeout(&addr, Duration::from_secs(10)).with_context(|| r.host)?;
    sock.set_read_timeout(Some(Duration::from_secs(15)))?;
    let mut tls = rustls::Stream::new(&mut conn, &mut sock);
    tls.write_all(request.as_bytes())?;
    let mut raw = Vec::new();
    match tls.read_to_end(&mut raw) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::UnexpectedEof && !raw.is_empty() => {}
        Err(e) => return Err(e.into()),
    }
    let pos = raw.windows(4).position(|w| w == b"\r\n\r\n").ok_or_else(|| anyhow!("bad DoH reply"))?;
    let head = String::from_utf8_lossy(&raw[..pos]).to_ascii_lowercase();
    if !head.starts_with("http/1.1 200") {
        bail!("{} answered {}", r.host, head.lines().next().unwrap_or(""));
    }
    let mut body = raw[pos + 4..].to_vec();
    if head.contains("transfer-encoding: chunked") {
        body = crate::filter::agh::dechunk(&body);
    }
    a_records(&body)
}

fn a_records(d: &[u8]) -> Result<Vec<Ipv4Addr>> {
    let get = |i: usize| d.get(i).copied().ok_or_else(|| anyhow!("short DNS answer"));
    let answers = (get(6)? as usize) << 8 | get(7)? as usize;
    let mut i = 12;
    while get(i)? != 0 {
        i += get(i)? as usize + 1;
    }
    i += 5;
    let mut ips = Vec::new();
    for _ in 0..answers {
        if get(i)? & 0xC0 == 0xC0 {
            i += 2;
        } else {
            while get(i)? != 0 {
                i += get(i)? as usize + 1;
            }
            i += 1;
        }
        let kind = (get(i)? as u16) << 8 | get(i + 1)? as u16;
        let len = (get(i + 8)? as usize) << 8 | get(i + 9)? as usize;
        i += 10;
        if kind == 1 && len == 4 {
            ips.push(Ipv4Addr::new(get(i)?, get(i + 1)?, get(i + 2)?, get(i + 3)?));
        }
        i += len;
    }
    Ok(ips)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_answers() {
        // one CNAME answer then one A answer, both with compressed names
        let mut d = vec![0, 0, 0x81, 0x80, 0, 1, 0, 2, 0, 0, 0, 0];
        d.extend_from_slice(&[1, b'x', 3, b'c', b'o', b'm', 0, 0, 1, 0, 1]);
        d.extend_from_slice(&[0xC0, 12, 0, 5, 0, 1, 0, 0, 0, 60, 0, 2, 0xC0, 12]);
        d.extend_from_slice(&[0xC0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 1, 2, 3, 4]);
        assert_eq!(a_records(&d).unwrap(), vec![Ipv4Addr::new(1, 2, 3, 4)]);
    }

    #[test]
    #[ignore = "needs the internet"]
    fn live_judges() {
        assert_eq!(judge("pornhub.com"), Verdict::Adult);
        assert_eq!(judge("github.com"), Verdict::Clean);
        assert_eq!(judge("1337x.to"), Verdict::Clean);
    }
}
