use regex::Regex;

pub const REDDIT_WORDS: &[&str] = &[
    "gonewild", "nsfw", "porn", "nude", "hentai", "ecchi", "rule34", "onlyfans", "milf", "lewd", "xxx", "boobs", "tits",
    "cumsluts", "realgirls", "holdthemoan", "sexy", "bdsm", "fetish", "erotic", "pawg", "bustypetite", "collegesluts",
    "legalteens", "titties", "boobies", "camwhores", "jerkoff", "topless", "lingerie", "upskirt", "voyeur",
];

/// Words that start an adult word wherever they appear ("pornhub", "hentaihaven").
const PAGE_WORDS: &[&str] = &["porn", "hentai", "ecchi", "onlyfans", "rule34", "xvideos", "xnxx", "gonewild"];
/// Words that also sit inside normal ones ("xxxl", "nsfwjs"), so they count only as a whole word. The
/// Egyptian slang written in Latin letters is here too.
const PAGE_WHOLE_WORDS: &[&str] = &["xxx", "nsfw", "sharmota", "sharmoota", "metnak", "manyook"];

/// Site-name words that count anywhere in a name.
pub const HOST_WORDS: &[&str] = &[
    "porn", "hentai", "nsfw", "camgirl", "onlyfans", "fansly", "xvideo", "xhamster", "redtube", "youporn", "brazzers",
    "rule34", "sexcam", "camsex",
];
/// Site-name words that also sit inside ordinary names (Milford, Titsworth), so they count only as a whole
/// part of the name, between dots, dashes or digits.
pub const HOST_WHOLE_WORDS: &[&str] = &["xxx", "nude", "nudes", "milf", "erotic", "fetish", "bdsm", "boobs", "tits"];

/// Sites where reading the address itself helps (searches, Reddit and the social sites, translators,
/// archives). Only these are decrypted; every other site passes through and is checked by name (D13).
const WORTH_READING: &[&str] = &[
    "google.com", "google.com.eg", "bing.com", "duckduckgo.com", "yahoo.com", "yandex.com", "yandex.ru", "baidu.com",
    "ecosia.org", "search.brave.com", "startpage.com", "qwant.com", "ask.com", "youtube.com", "reddit.com", "redd.it",
    "x.com", "twitter.com", "tumblr.com", "bsky.app", "bsky.social", "bsky.network", "discord.com", "imgur.com", "translate.goog", "archive.org",
    "pinterest.com", "instagram.com", "facebook.com", "tiktok.com", "twitch.tv", "kick.com",
];

pub fn worth_reading(host: &str) -> bool {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    // Google and Yahoo have country domains (google.de, google.co.uk).
    let google = host.split('.').any(|l| l == "google" || l == "yahoo" || l == "yandex" || l == "bing");
    google || WORTH_READING.iter().any(|s| host == *s || host.ends_with(&format!(".{s}")))
}

/// Egyptian and standard Arabic words, percent-encoded the way they show up in addresses.
const ARABIC: &[&str] = &[
    "%d8%b3%d9%83%d8%b3", "%d8%b4%d8%b1%d9%85%d9%88%d8%b7", "%d9%85%d8%aa%d9%86%d8%a7%d9%83", "%d9%85%d9%86%d9%8a%d9%88%d9%83",
    "%d9%86%d9%8a%d8%a7%d9%83", "%d9%82%d8%ad%d8%a8", "%d8%b9%d8%a7%d9%87%d8%b1", "%d8%a7%d8%a8%d8%a7%d8%ad%d9%8a",
    "%d8%a5%d8%a8%d8%a7%d8%ad%d9%8a", "%d8%b3%d8%ad%d8%a7%d9%82", "%d8%b7%d9%8a%d8%b2", "%d8%a8%d8%b2%d8%a7%d8%b2",
    "%d9%84%d8%a8%d9%88%d9%87", "%d8%b9%d8%b1%d9%8a%d8%a7%d9%86",
];

pub struct Filter {
    reddit_path: Regex,
    reddit_any: Regex,
    page: Regex,
    arabic: Regex,
    arabic_short: Regex,
    host: Regex,
    /// Sites the person unblocked: their name no longer counts against them here.
    allowed: Vec<String>,
    /// The social sites whose adult posts are taken out of their pages and data.
    pub sites: Vec<std::sync::Arc<super::content::Site>>,
}

fn join(words: impl IntoIterator<Item = String>) -> String {
    let mut all: Vec<String> = words.into_iter().map(|w| regex::escape(&w.to_ascii_lowercase())).collect();
    all.sort();
    all.dedup();
    all.join("|")
}

/// A word edge in a site name: the start or end, a dot, a dash or a digit.
const HOST_EDGE_L: &str = r"(^|[.0-9-])";
const HOST_EDGE_R: &str = r"($|[.0-9-])";

pub fn host_pattern(extra: &[String]) -> String {
    let extra = extra.iter().filter(|w| is_keyword(w)).cloned();
    let anywhere = join(HOST_WORDS.iter().map(|w| w.to_string()).chain(extra));
    let whole = join(HOST_WHOLE_WORDS.iter().map(|w| w.to_string()));
    format!(r"({anywhere})|{HOST_EDGE_L}({whole}){HOST_EDGE_R}|{HOST_EDGE_L}sex")
}

impl Filter {
    pub fn new(extra: &[String]) -> Filter {
        Filter::with_allowed(extra, &[])
    }

    pub fn with_allowed(extra: &[String], allowed: &[String]) -> Filter {
        let host_re = host_pattern(extra);
        let extra = extra.iter().filter(|w| is_keyword(w)).cloned();
        let reddit = join(REDDIT_WORDS.iter().map(|w| w.to_string()).chain(extra.clone()));
        let page = join(PAGE_WORDS.iter().map(|w| w.to_string()).chain(extra));
        let page_whole = join(PAGE_WHOLE_WORDS.iter().map(|w| w.to_string()));
        // An Arabic word counts only on its own (with "al-" in front, or the feminine ending), so the name
        // Isaac or the surname Bazzaz, which hold a shorter word inside them, stay open. A letter of another
        // Arabic word next to it is a %d8-%db pair; any other sign or a space ends the word.
        let arabic_left = r"(^|[^0-9a-f%]|%[0-7][0-9a-f])(%d8%a7%d9%84)?";
        let arabic_right = r"(%d8%a9)?($|[^%]|%[^d]|%d[^89ab])";
        Filter {
            reddit_path: Regex::new(&format!(r"^/(r|u|user)/[^/?#]*({reddit})")).unwrap(),
            // A word counts after any sign or space (a slash, `+`, `%20` decoded to a space, `#`...), never
            // inside a longer word, so "essex" stays open.
            reddit_any: Regex::new(&format!(r"[^a-z0-9]({reddit})")).unwrap(),
            page: Regex::new(&format!(r"[^a-z0-9]({page})|[^a-z0-9]({page_whole})($|[^a-z0-9])")).unwrap(),
            arabic: Regex::new(&format!("{arabic_left}({}){arabic_right}", ARABIC.join("|"))).unwrap(),
            arabic_short: Regex::new(r"(^|[/?=&+_.-]|%20)(%d8%a7%d9%84)?%d9%86%d9%8a%d9%83(%d8%a9)?($|[/?=&+#_.-]|%20)").unwrap(),
            host: Regex::new(&host_re).unwrap(),
            allowed: allowed.iter().map(|a| a.trim_end_matches('.').to_ascii_lowercase()).collect(),
            sites: super::content::sites(&reddit),
        }
    }

    /// `path` is the path and query exactly as sent. `page` is true for top-level page loads.
    pub fn allowed_sites(&self) -> Vec<String> {
        self.allowed.clone()
    }

    pub fn check(&self, host: &str, path: &str, page: bool) -> Option<&'static str> {
        let host = host.trim_end_matches('.').to_ascii_lowercase();
        let raw = path.to_ascii_lowercase();
        // Servers decode %XX, so "/r/%67onewild" counts as the word itself. Non-ASCII stays encoded for the Arabic lists.
        // Doubled slashes ("//settings") are read as one, the way servers do.
        let path = squash_slashes(&decode_ascii(&raw));
        let allowed = self.allowed.iter().any(|a| host == *a || host.ends_with(&format!(".{a}")));
        if !allowed && self.host.is_match(&host) {
            return Some("The site's name has an adult word in it.");
        }
        if is_reddit(&host) {
            if self.reddit_path.is_match(&path) {
                return Some("This is an adult subreddit or profile.");
            }
            if self.reddit_any.is_match(&path) {
                return Some("This Reddit address has an adult word in it.");
            }
            if is_reddit_settings(&path) {
                return Some("Reddit's adult-content settings stay closed.");
            }
        }
        if adult_setting(&host, &path) {
            return Some("This site's adult-content setting stays closed.");
        }
        // Searches typed inside a page (X, Bluesky, Tumblr...) are background requests, not page loads.
        if page || path.contains("search") || path.contains("query") {
            let full = format!("{host}{path}");
            if self.page.is_match(&full) {
                return Some("This address has an adult word in it.");
            }
            if self.arabic.is_match(&raw) || self.arabic_short.is_match(&raw) {
                return Some("This address has an adult word in it.");
            }
        }
        None
    }
}

/// Decodes %XX escapes that stand for ASCII characters (lowercased); everything else is left as it is.
fn decode_ascii(s: &str) -> String {
    let b = s.as_bytes();
    let hex = |c: u8| (c as char).to_digit(16);
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let (Some(h), Some(l)) = (hex(b[i + 1]), hex(b[i + 2])) {
                let v = (h * 16 + l) as u8;
                if v.is_ascii() {
                    out.push(v.to_ascii_lowercase());
                    i += 3;
                    continue;
                }
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn squash_slashes(path: &str) -> String {
    let mut out = String::with_capacity(path.len());
    let query_at = path.find('?').unwrap_or(path.len());
    for (i, c) in path.char_indices() {
        if c == '/' && i < query_at && out.ends_with('/') {
            continue;
        }
        out.push(c);
    }
    out
}

/// The pages where other social sites switch adult content on.
fn adult_setting(host: &str, path: &str) -> bool {
    let on = |site: &str| host == site || host.ends_with(&format!(".{site}"));
    let starts = |prefixes: &[&str]| prefixes.iter().any(|p| path.starts_with(p));
    (on("x.com") || on("twitter.com")) && starts(&["/settings/content_you_see", "/settings/search", "/i/api/1.1/account/settings"])
        || on("tumblr.com") && starts(&["/settings/account", "/settings/dashboard", "/api/v2/user/settings"])
        || on("bsky.app") && starts(&["/moderation", "/settings/content-moderation", "/settings/moderation"])
        || on("imgur.com") && starts(&["/account/settings"])
        || on("discord.com") && path.contains("view_nsfw")
}

/// The site a translation or archive page really shows: `www-example-com.translate.goog`,
/// `web.archive.org/web/2020/https://example.com/`. None for anything else.
pub fn inner_host(host: &str, path: &str) -> Option<String> {
    let host = host.trim_end_matches('.');
    if let Some(label) = host.strip_suffix(".translate.goog") {
        // Google writes dots as single dashes and real dashes as double ones.
        let name = label.replace("--", "\u{0}").replace('-', ".").replace('\u{0}', "-");
        return is_hostname(&name).then_some(name);
    }
    if host == "web.archive.org" || host == "archive.org" || host == "wayback.archive.org" {
        let rest = path.strip_prefix("/web/")?;
        let after = rest.split_once('/')?.1;
        let url = after.trim_start_matches("https://").trim_start_matches("http://").trim_start_matches("https:/").trim_start_matches("http:/");
        let name = url.split(['/', '?', ':', '#']).next()?.to_ascii_lowercase();
        let name = name.trim_start_matches("www.").to_string();
        return is_hostname(&name).then_some(name);
    }
    None
}

pub fn is_reddit(host: &str) -> bool {
    host == "reddit.com" || host.ends_with(".reddit.com")
}

fn is_reddit_settings(path: &str) -> bool {
    ["/settings", "/prefs", "/over18"].iter().any(|p| path.starts_with(p))
}

/// Words that are in nearly every address; blocking one would take most of the internet down with no way back.
const TOO_COMMON: [&str; 16] = [
    "com", "net", "org", "www", "http", "https", "html", "htm", "php", "edu", "gov", "app", "api", "cdn", "web", "static",
];

pub fn is_keyword(w: &str) -> bool {
    (3..=30).contains(&w.len()) && w.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit()) && !TOO_COMMON.contains(&w)
}

pub fn is_hostname(d: &str) -> bool {
    if d.is_empty() || d.len() > 253 || !d.contains('.') {
        return false;
    }
    let labels: Vec<&str> = d.split('.').collect();
    let last = labels.last().unwrap();
    if !last.bytes().next().is_some_and(|b| b.is_ascii_lowercase()) {
        return false;
    }
    labels.iter().all(|l| {
        !l.is_empty()
            && l.len() <= 63
            && l.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
            && !l.starts_with('-')
            && !l.ends_with('-')
    })
}

const BYPASS_PARTS: &[&str] = &[
    "vpn", "proxy", "wireguard", "psiphon", "shadowsocks", "v2ray", "xray", "hiddify", "nekoray", "ultrasurf", "dnscrypt",
    "tailscale", "zerotier", "ngrok", "virtualbox", "vmware", "docker", "cloudflare.warp", "cloudflarewarp", "anydesk",
    "teamviewer", "rustdesk", "remotedesktop", "parsec", "remotepc", "splashtop", "chromeremote", "realvnc", "tightvnc",
    "ultravnc", "tigervnc", "privateinternetaccess", "qemu", "vagrant", "multipass", "waydroid", "bluestacks",
];
const BYPASS_TOKENS: &[&str] = &[
    "tor", "dns", "sudo", "hyper", "opera", "clash", "outline", "tunnel", "lantern", "browser", "vnc", "wsl",
];

/// True when a package's id, name or tags look like something that can route around the filter.
pub fn is_bypass_package(words: &str) -> bool {
    let all = words.to_ascii_lowercase();
    let squashed: String = all.chars().filter(|c| !c.is_whitespace()).collect();
    let tokens = all.split(|c: char| !c.is_ascii_alphanumeric()).filter(|t| !t.is_empty());
    tokens.into_iter().any(|t| BYPASS_TOKENS.contains(&t)) || BYPASS_PARTS.iter().any(|p| squashed.contains(p))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn f() -> Filter {
        Filter::new(&[])
    }

    #[test]
    fn reddit_subreddits_and_fetches() {
        let f = f();
        assert!(f.check("www.reddit.com", "/r/gonewild/", true).is_some());
        assert!(f.check("www.reddit.com", "/r/GoneWild30Plus/", false).is_some());
        assert!(f.check("www.reddit.com", "/svc/shreddit/community-more-posts/hot/?name=gonewild", false).is_some());
        assert!(f.check("www.reddit.com", "/search/?q=nsfw", false).is_some());
        assert!(f.check("www.reddit.com", "/settings/preferences", true).is_some());
        assert!(f.check("www.reddit.com", "/r/pcmasterrace/", true).is_none());
        assert!(f.check("www.reddit.com", "/r/Egypt/comments/abc/hello/", true).is_none());
    }

    #[test]
    fn signs_spaces_and_double_slashes_dont_hide_words() {
        let f = f();
        assert!(f.check("www.google.com", "/search?q=hot%20porn", true).is_some());
        assert!(f.check("www.google.com", "/search?q=%23porn", true).is_some());
        assert!(f.check("www.reddit.com", "//settings/preferences", true).is_some());
        assert!(f.check("reddit.com.", "/r/gonewild/", true).is_some());
        assert!(f.check("old.reddit.com", "/r/gonewild/", true).is_some());
        assert!(f.check("www.google.com", "/search?q=essex+university", true).is_none());
    }

    #[test]
    fn other_sites_adult_settings_and_in_page_searches() {
        let f = f();
        assert!(f.check("x.com", "/settings/content_you_see", true).is_some());
        assert!(f.check("www.tumblr.com", "/settings/account", true).is_some());
        assert!(f.check("bsky.app", "/moderation", true).is_some());
        assert!(f.check("imgur.com", "/account/settings", true).is_some());
        assert!(f.check("x.com", "/home", true).is_none());
        assert!(f.check("x.com", "/i/api/graphql/abc/SearchTimeline?variables=%7B%22rawQuery%22%3A%22porn%22%7D", false).is_some());
        assert!(f.check("x.com", "/i/api/graphql/abc/HomeTimeline", false).is_none());
    }

    #[test]
    fn translations_and_archives_name_the_real_site() {
        assert_eq!(inner_host("www-example-com.translate.goog", "/").as_deref(), Some("www.example.com"));
        assert_eq!(inner_host("my--site-org.translate.goog", "/").as_deref(), Some("my-site.org"));
        assert_eq!(inner_host("web.archive.org", "/web/2020/https://www.example.com/page").as_deref(), Some("example.com"));
        assert_eq!(inner_host("web.archive.org", "/web/2020id_/http://example.com").as_deref(), Some("example.com"));
        assert_eq!(inner_host("example.com", "/web/2020/https://x.com"), None);
    }

    #[test]
    fn ordinary_names_stay_open() {
        let f = f();
        for (host, path) in [
            ("www.milfordschools.org", "/"),
            ("titsworth.com", "/"),
            ("www.amazon.com", "/s?k=xxxl+shirt"),
            ("www.npmjs.com", "/package/nsfwjs"),
            ("ar.wikipedia.org", "/wiki/%D8%A5%D8%B3%D8%AD%D8%A7%D9%82_%D9%86%D9%8A%D9%88%D8%AA%D9%86"),
        ] {
            assert!(f.check(host, path, true).is_none(), "{host}{path}");
        }
        assert!(f.check("milf-tube.net", "/", true).is_some());
        assert!(f.check("xxx.example.com", "/", true).is_some());
        assert!(f.check("www.google.com", "/search?q=xxx+videos", true).is_some());
        assert!(f.check("www.google.com", "/search?q=%D8%B3%D8%AD%D8%A7%D9%82", true).is_some());
        assert!(f.check("www.google.com", "/search?q=%D8%A7%D9%84%D8%B3%D8%AD%D8%A7%D9%82", true).is_some());
    }

    #[test]
    fn unblocked_sites_pass_by_name() {
        let f = Filter::with_allowed(&[], &["sussexsexualhealth.nhs.uk".into()]);
        assert!(f.check("www.sussexsexualhealth.nhs.uk", "/", true).is_none());
        assert!(f.check("sexualhealth.example", "/", true).is_some());
    }

    #[test]
    fn only_some_sites_are_read() {
        assert!(worth_reading("www.google.de") && worth_reading("old.reddit.com") && worth_reading("x.com"));
        assert!(!worth_reading("www.mybank.com") && !worth_reading("github.com"));
    }

    #[test]
    fn page_words() {
        let f = f();
        assert!(f.check("www.google.com", "/search?q=porn", true).is_some());
        assert!(f.check("www.google.com", "/search?q=porn", false).is_some());
        assert!(f.check("cdn.example.com", "/img/porn-free-logo.png", false).is_none());
        assert!(f.check("www.google.com", "/search?q=essex+football", true).is_none());
        assert!(f.check("1337x.to", "/search/elden+ring/1/", true).is_none());
        assert!(f.check("fitgirl-repacks.site", "/", true).is_none());
    }

    #[test]
    fn percent_encoded_letters_still_count() {
        let f = f();
        assert!(f.check("www.reddit.com", "/r/%67onewild/", false).is_some());
        assert!(f.check("www.google.com", "/search?q=p%6Frn", true).is_some());
        assert!(f.check("www.google.com", "/search?q=%D8%B3%D9%83%D8%B3", true).is_some());
        assert!(f.check("www.google.com", "/search?q=100%25+cotton%", true).is_none());
        assert_eq!(decode_ascii("/a%2Fb%e2%82%ac%zz%4"), "/a/b%e2%82%ac%zz%4");
    }

    #[test]
    fn common_address_parts_are_not_keywords() {
        assert!(is_keyword("camsite"));
        assert!(!is_keyword("com") && !is_keyword("www") && !is_keyword("https"));
    }

    #[test]
    fn host_words_keep_essex_open() {
        let f = f();
        assert!(f.check("sexstories.com", "/", false).is_some());
        assert!(f.check("my-sex.net", "/", false).is_some());
        assert!(f.check("essex.ac.uk", "/", true).is_none());
        assert!(f.check("sussexpolice.uk", "/", true).is_none());
        assert!(f.check("pornhub.com", "/", false).is_some());
    }

    #[test]
    fn arabic_words() {
        let f = f();
        // "sex" in Arabic, as Google encodes it
        assert!(f.check("www.google.com", "/search?q=%D8%B3%D9%83%D8%B3", true).is_some());
        // the short word only matches on its own, not inside "mechanic"
        assert!(f.check("www.google.com", "/search?q=%D9%86%D9%8A%D9%83", true).is_some());
        assert!(f.check("www.google.com", "/search?q=%D9%85%D9%8A%D9%83%D8%A7%D9%86%D9%8A%D9%83%D9%8A", true).is_none());
    }

    #[test]
    fn extra_words() {
        let f = Filter::new(&["badword".into(), "NO".into()]);
        assert!(f.check("example.com", "/badword", true).is_some());
        assert!(f.check("badword.com", "/", false).is_some());
    }

    #[test]
    fn hostnames() {
        assert!(is_hostname("example.com"));
        assert!(is_hostname("a-b.c.example.co"));
        assert!(!is_hostname("example"));
        assert!(!is_hostname("@@||x.com^"));
        assert!(!is_hostname("Example.com"));
        assert!(!is_hostname("x.com\n||y.com^"));
        assert!(!is_hostname("-x.com"));
    }

    #[test]
    fn bypass_packages() {
        assert!(is_bypass_package("Cloudflare.Warp Cloudflare WARP"));
        assert!(is_bypass_package("ProtonTechnologies.ProtonVPN"));
        assert!(is_bypass_package("TorProject.TorBrowser Tor Browser tor"));
        assert!(is_bypass_package("Oracle.VirtualBox"));
        assert!(!is_bypass_package("Valve.Steam Steam games"));
        assert!(!is_bypass_package("Mozilla.Thunderbird thunderbird mail"));
        assert!(!is_bypass_package("Microsoft.VisualStudioCode code editor"));
        assert!(is_bypass_package("Mozilla.Firefox Firefox browser"));
        assert!(is_bypass_package("AnyDeskSoftwareGmbH.AnyDesk AnyDesk"));
        assert!(is_bypass_package("RustDesk.RustDesk"));
        assert!(!is_bypass_package("Discord.Discord Discord chat voice"));
        assert!(!is_bypass_package("OBSProject.OBSStudio OBS Studio recording streaming"));
        assert!(is_bypass_package("Tailscale.Tailscale Tailscale"));
    }
}
