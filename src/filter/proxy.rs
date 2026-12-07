use std::fs;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock};

use anyhow::{Context, Result};
use http_body_util::{BodyExt, Limited};
use hudsucker::certificate_authority::RcgenAuthority;
use hudsucker::hyper::header::{self, HeaderValue};
use hudsucker::hyper::{Request, Response, StatusCode};
use hudsucker::rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, KeyUsagePurpose};
use hudsucker::rustls::crypto::aws_lc_rs;
use hudsucker::{Body, HttpContext, HttpHandler, Proxy, RequestOrResponse};

use crate::filter::content::{self, Site};
use crate::filter::rules::{self, Filter};
use crate::system::secrets;
use crate::service::state::home;

pub const CA_NAME: &str = "Paladin local filter";
/// A name only Paladin's own check asks for: the proxy answers it itself, so the check proves the proxy
/// really handles requests (a hung one, or another program on the port, doesn't).
pub const HEALTH_HOST: &str = "paladin.health";
const MAX_HTML: usize = 16 * 1024 * 1024;

#[derive(Clone)]
pub struct Shared {
    pub filter: Arc<RwLock<Filter>>,
    pub off: Arc<AtomicBool>,
    /// Only the sites worth reading are decrypted; the rest pass through, checked by name.
    pub narrow: Arc<AtomicBool>,
    /// The person's own reasons, shown on the blocked page. Kept only on this PC.
    pub reasons: Arc<RwLock<Vec<String>>>,
    /// Fired when a new certificate was made, so the proxy restarts with it.
    pub ca_renew: Arc<tokio::sync::Notify>,
}

// The keyword filter switch shares the `off` flag: when it's off, the proxy only passes traffic through.

impl Shared {
    pub fn new(words: &[String]) -> Shared {
        Shared {
            filter: Arc::new(RwLock::new(Filter::new(words))),
            off: Arc::new(AtomicBool::new(false)),
            narrow: Arc::new(AtomicBool::new(false)),
            reasons: Arc::new(RwLock::new(Vec::new())),
            ca_renew: Arc::new(tokio::sync::Notify::new()),
        }
    }

    pub fn set_words(&self, words: &[String]) {
        let allowed = self.filter.read().unwrap().allowed_sites();
        *self.filter.write().unwrap() = Filter::with_allowed(words, &allowed);
    }

    pub fn set_rules(&self, words: &[String], allowed: &[String]) {
        *self.filter.write().unwrap() = Filter::with_allowed(words, allowed);
    }
}

#[derive(Clone)]
struct Guard {
    shared: Shared,
    /// The social site of this request, when its adult posts are taken out of what it sends.
    site: Option<Arc<Site>>,
    /// The site of the request being handled, for the error page.
    host: String,
    /// The path of the request, so a page about one adult post can be blocked whole.
    path: String,
    page: bool,
}

fn is_page(req: &Request<Body>) -> bool {
    match req.headers().get("sec-fetch-dest").and_then(|v| v.to_str().ok()) {
        Some(dest) => dest == "document" || dest == "iframe" || dest == "frame",
        None => req
            .headers()
            .get(header::ACCEPT)
            .and_then(|v| v.to_str().ok())
            .is_some_and(|a| a.starts_with("text/html")),
    }
}

const NOTICE_PAGE: &str = include_str!("../../assets/notice.html");
/// The urge moment: one calm action (wait five minutes, breathing), the person's reasons, support, and the
/// way to fix a wrong block. No counter, no lecture.
const BLOCKED_PAGE: &str = include_str!("../../assets/blocked.html");
const NEXT_STEP: &str = "<p style=\"font-size:15px;line-height:24px\">If this site shouldn't be blocked, open Paladin, go to Sites and apps, and press Unblock. Sites that aren't adult open at once.</p>";

/// Nunito, cut down to plain English letters, so the page looks the same on a PC that doesn't have it.
static NOTICE_FONTS: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
    use base64::Engine;
    let face = |weight: u16, bytes: &[u8]| {
        let data = base64::engine::general_purpose::STANDARD.encode(bytes);
        format!("@font-face{{font-family:Nunito;font-weight:{weight};src:url(data:font/woff2;base64,{data}) format(\"woff2\")}}")
    };
    face(400, include_bytes!("../../assets/fonts/Nunito-Regular-ascii.woff2")) + &face(800, include_bytes!("../../assets/fonts/Nunito-ExtraBold-ascii.woff2"))
});

fn escape(s: &str) -> String {
    s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;")
}

fn blocked_page(reason: &str, reasons: &[String]) -> String {
    let mine = if reasons.is_empty() {
        String::new()
    } else {
        let items: String = reasons.iter().map(|r| format!("<li>{}</li>", escape(r))).collect();
        format!("<details open><summary>My reasons</summary><div><ul>{items}</ul></div></details>")
    };
    BLOCKED_PAGE
        .replace("{reason}", &escape(reason))
        .replace("{reasons}", &mine)
        .replace("{next}", "Paladin keeps no record of what you visit.")
        .replace("{fonts}", &NOTICE_FONTS)
}

impl Guard {
    fn blocked(&self, page: bool, reason: &str) -> Response<Body> {
        let builder = Response::builder().status(StatusCode::FORBIDDEN).header(header::CACHE_CONTROL, "no-store");
        if !page {
            return builder.body(Body::empty()).unwrap();
        }
        let reasons = self.shared.reasons.read().map(|r| r.clone()).unwrap_or_default();
        builder
            .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
            .body(Body::from(blocked_page(reason, &reasons)))
            .unwrap()
    }
}

fn notice(status: StatusCode, page: bool, title: &str, reason: &str) -> Response<Body> {
    let builder = Response::builder()
        .status(status)
        .header(header::CACHE_CONTROL, "no-store");
    if !page {
        return builder.body(Body::empty()).unwrap();
    }
    // A block says what to do next; other notices (a site that's down) don't need it.
    let next = if status == StatusCode::FORBIDDEN { NEXT_STEP } else { "" };
    let html = NOTICE_PAGE.replace("{title}", title).replace("{reason}", reason).replace("{next}", next).replace("{fonts}", &NOTICE_FONTS);
    builder
        .header(header::CONTENT_TYPE, "text/html; charset=utf-8")
        .body(Body::from(html))
        .unwrap()
}

impl HttpHandler for Guard {
    async fn handle_request(&mut self, _ctx: &HttpContext, req: Request<Body>) -> RequestOrResponse {
        self.site = None;
        // The websocket relay can't unpack compressed frames, so the site must not be offered compression;
        // otherwise its first compressed message drops the connection (Messenger shows "no internet").
        let mut req = req;
        req.headers_mut().remove(header::SEC_WEBSOCKET_EXTENSIONS);
        if req.uri().host() == Some(HEALTH_HOST) {
            return Response::builder().status(StatusCode::NO_CONTENT).body(Body::empty()).unwrap().into();
        }
        if self.shared.off.load(Ordering::Relaxed) {
            return req.into();
        }
        let host = req.uri().host().unwrap_or_default().trim_end_matches('.').to_ascii_lowercase();
        let path = req.uri().path_and_query().map(|p| p.as_str()).unwrap_or("/").to_string();
        let page = is_page(&req);
        self.host = host.clone();
        self.path = path.clone();
        self.page = page;
        let verdict = self.shared.filter.read().unwrap().check(&host, &path, page);
        if let Some(reason) = verdict {
            // A blocked name on a secure site is let through to the decrypting step, so the browser shows
            // the blocked page instead of a broken connection.
            if req.method() == hudsucker::hyper::Method::CONNECT {
                return req.into();
            }
            return self.blocked(page, reason).into();
        }
        // A translation or archive page showing a blocked site is blocked too: the real site is looked up
        // through the DNS filter, which answers 0.0.0.0 for blocked names.
        if let Some(inner) = rules::inner_host(&host, &path) {
            if self.shared.filter.read().unwrap().check(&inner, "/", false).is_some() || dns_blocks(&inner).await {
                return self.blocked(page, "This page shows a site Paladin blocks.").into();
            }
        }
        self.site = content::site_for(&self.shared.filter.read().unwrap().sites, &host).cloned();
        if self.site.is_some() {
            // Adult posts are taken out of these sites' pages and data, so they must come back in an encoding
            // Paladin can unpack. Browsers also offer shared-dictionary encodings (dcb, dcz) that it can't.
            let h = req.headers_mut();
            h.remove("available-dictionary");
            h.insert(header::ACCEPT_ENCODING, HeaderValue::from_static("gzip, deflate, br"));
        }
        req.into()
    }

    async fn should_intercept_connect(&mut self, _ctx: &HttpContext, req: &Request<Body>) -> bool {
        if self.shared.off.load(Ordering::Relaxed) || !self.shared.narrow.load(Ordering::Relaxed) {
            return !self.shared.off.load(Ordering::Relaxed);
        }
        let host = req.uri().host().unwrap_or_default().trim_end_matches('.').to_ascii_lowercase();
        // Blocked sites are decrypted too, only so the blocked page can be shown in place of an error.
        rules::worth_reading(&host) || self.shared.filter.read().unwrap().check(&host, "/", false).is_some() || dns_blocks(&host).await
    }

    async fn handle_error(&mut self, _ctx: &HttpContext, err: hudsucker::hyper_util::client::legacy::Error) -> Response<Body> {
        // Not logged: the error names the site, and browsing stays private.
        let _ = err;
        // The DNS filter answers 0.0.0.0 for a blocked site: say so, instead of a broken connection.
        if !self.host.is_empty() && dns_blocks(&self.host).await {
            return self.blocked(true, "Paladin's site filter blocks this site.");
        }
        notice(
            StatusCode::BAD_GATEWAY,
            true,
            "This site can't be reached",
            "It may be down, or it's an adult site that Paladin's DNS filter blocks.",
        )
    }

    async fn handle_response(&mut self, _ctx: &HttpContext, res: Response<Body>) -> Response<Body> {
        let Some(site) = self.site.clone() else { return res };
        if self.shared.off.load(Ordering::Relaxed) || res.status() != StatusCode::OK {
            return res;
        }
        let kind = res.headers().get(header::CONTENT_TYPE).and_then(|v| v.to_str().ok()).unwrap_or_default().to_ascii_lowercase();
        let html = kind.starts_with("text/html") && site.reads_pages();
        if !html && !kind.starts_with("application/json") {
            return res;
        }
        let post = if html && self.page { site.post_id(&self.path) } else { None };
        match clean(res, html, &site, post.as_deref()).await {
            Ok(Cleaned::Page(res)) => res,
            Ok(Cleaned::AdultPost) => self.blocked(true, &format!("This {} post is marked as adult.", site.name)),
            Err(_) => notice(
                StatusCode::BAD_GATEWAY,
                true,
                &format!("{} didn't load", site.name),
                "Paladin couldn't read this page. Reload it; if it keeps happening, tell whoever set up Paladin.",
            ),
        }
    }
}

async fn dns_blocks(host: &str) -> bool {
    match tokio::time::timeout(std::time::Duration::from_secs(3), tokio::net::lookup_host((host, 443))).await {
        Ok(Ok(addrs)) => {
            let addrs: Vec<SocketAddr> = addrs.collect();
            !addrs.is_empty() && addrs.iter().all(|a| a.ip().is_unspecified())
        }
        _ => false,
    }
}

enum Cleaned {
    Page(Response<Body>),
    /// A page about one adult post: the whole page is blocked.
    AdultPost,
}

async fn clean(res: Response<Body>, html: bool, site: &Site, post: Option<&str>) -> Result<Cleaned> {
    let res = hudsucker::decode_response(res)?;
    let (mut parts, body) = res.into_parts();
    let bytes = Limited::new(body, MAX_HTML)
        .collect()
        .await
        .map_err(|e| anyhow::anyhow!("{e}"))?
        .to_bytes();
    let out = if html {
        let (text, main_gone) = site.strip_html(&String::from_utf8_lossy(&bytes), post)?;
        if main_gone {
            return Ok(Cleaned::AdultPost);
        }
        // The site's CSP would block the inline style otherwise.
        parts.headers.remove(header::CONTENT_SECURITY_POLICY);
        parts.headers.remove(header::CONTENT_SECURITY_POLICY_REPORT_ONLY);
        text.into_bytes()
    } else {
        site.strip_json(&bytes).unwrap_or_else(|| bytes.to_vec())
    };
    // The body is rebuilt whole, so its old length and chunking no longer apply.
    parts.headers.remove(header::CONTENT_LENGTH);
    parts.headers.remove(header::TRANSFER_ENCODING);
    parts.headers.remove(header::CONTENT_ENCODING);
    parts.headers.insert(header::CONTENT_LENGTH, HeaderValue::from(out.len()));
    Ok(Cleaned::Page(Response::from_parts(parts, Body::from(out))))
}

pub struct Ca {
    pub cert_pem: String,
    key_pem: String,
}

impl Ca {
    pub fn cert_path() -> std::path::PathBuf {
        home().join("paladin-ca.crt")
    }

    /// Loads the CA, or makes a new one the first time. The key is kept encrypted for the service account only.
    pub fn load_or_create() -> Result<Ca> {
        Self::load_or_create_new().map(|(ca, _)| ca)
    }

    /// Also says whether the CA was just made, so an older one in the Windows store can be replaced.
    pub fn load_or_create_new() -> Result<(Ca, bool)> {
        // The proxy and the tick both call this; only one may make a certificate.
        static ONE: std::sync::Mutex<()> = std::sync::Mutex::new(());
        let _one = ONE.lock().unwrap_or_else(|e| e.into_inner());
        let cert_path = Self::cert_path();
        if let (Ok(cert_pem), Some(key_pem)) = (fs::read_to_string(&cert_path), secrets::get("ca_key")?) {
            return Ok((Ca { cert_pem, key_pem }, false));
        }
        let key = KeyPair::generate()?;
        let mut params = CertificateParams::new(Vec::<String>::new())?;
        params.distinguished_name.push(DnType::CommonName, CA_NAME);
        params.distinguished_name.push(DnType::OrganizationName, "Paladin");
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign, KeyUsagePurpose::DigitalSignature];
        params.not_before = hudsucker::rcgen::date_time_ymd(2026, 1, 1);
        params.not_after = hudsucker::rcgen::date_time_ymd(2036, 1, 1);
        let cert = params.self_signed(&key)?;
        let ca = Ca { cert_pem: cert.pem(), key_pem: key.serialize_pem() };
        secrets::set("ca_key", &ca.key_pem)?;
        fs::create_dir_all(cert_path.parent().unwrap())?;
        fs::write(&cert_path, &ca.cert_pem)?;
        Ok((ca, true))
    }

    fn authority(&self) -> Result<RcgenAuthority> {
        let key = KeyPair::from_pem(&self.key_pem).context("CA key")?;
        let issuer = Issuer::from_ca_cert_pem(&self.cert_pem, key).context("CA certificate")?;
        Ok(RcgenAuthority::new(issuer, 1_000, aws_lc_rs::default_provider()))
    }
}

pub async fn run(addr: SocketAddr, ca: &Ca, shared: Shared, stop: impl Future<Output = ()> + Send + 'static) -> Result<()> {
    let proxy = Proxy::builder()
        .with_addr(addr)
        .with_ca(ca.authority()?)
        .with_rustls_connector(aws_lc_rs::default_provider())
        // Sites like Reddit close idle connections early; reusing one then fails with "incomplete message".
        .with_client({
            let mut b = hudsucker::hyper_util::client::legacy::Builder::new(hudsucker::hyper_util::rt::TokioExecutor::new());
            b.pool_timer(hudsucker::hyper_util::rt::TokioTimer::new())
                .pool_idle_timeout(std::time::Duration::from_secs(3))
                .retry_canceled_requests(true);
            b
        })
        .with_http_handler(Guard { shared, site: None, host: String::new(), path: String::new(), page: false })
        .with_graceful_shutdown(stop)
        .build()
        .context("building the proxy")?;
    proxy.start().await.context("proxy stopped")?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn head_is_found() {
        let t = "<!doctype html><html><HEAD lang=en><title>x</title>";
        let i = content::find_head_end(t).unwrap();
        assert_eq!(&t[..i], "<!doctype html><html><HEAD lang=en>");
        assert!(content::find_head_end("<div>fragment</div>").is_none());
    }

    #[test]
    fn notice_page_fills_every_slot() {
        let html = NOTICE_PAGE.replace("{title}", "T").replace("{reason}", "R").replace("{fonts}", &NOTICE_FONTS);
        assert!(!html.contains("{title}") && !html.contains("{reason}") && !html.contains("{fonts}"));
        assert!(html.contains("font/woff2;base64,d09G"));
        assert!(html.contains(r#"name="paladin" content="notice""#));
    }
}
