//! Takes adult posts out of social sites' pages and data before the browser gets them, so nothing in
//! the browser (an extension, a userscript, the developer tools) can show them again. What to take out
//! comes from each site's own adult flags, listed per site in `assets/content-rules.json`.

use std::cell::Cell;
use std::sync::{Arc, LazyLock};

use anyhow::Result;
use lol_html::{element, rewrite_str, RewriteStrSettings, Selector};
use serde::Deserialize;
use serde_json::Value;

const RULES: &str = include_str!("../../assets/content-rules.json");

#[derive(Deserialize)]
struct RuleFile {
    sites: Vec<Site>,
}

#[derive(Deserialize, Clone, Default)]
#[serde(default)]
pub struct Site {
    pub name: String,
    hosts: Vec<String>,
    /// Page elements the site marks as adult.
    remove: Vec<String>,
    /// Page elements naming an adult word; `{w}` is each word.
    remove_with_words: Vec<String>,
    /// A page about one post, blocked whole when that post is adult.
    post_page: Option<PostPage>,
    /// Keys the site's data sets to true on adult posts.
    flags: Vec<String>,
    /// Label values the site's data attaches to adult posts or accounts.
    labels: Vec<String>,
    #[serde(skip)]
    css: String,
}

#[derive(Deserialize, Clone, Default)]
struct PostPage {
    path: String,
    marks: Vec<String>,
}

static SITES: LazyLock<Vec<Site>> = LazyLock::new(|| serde_json::from_str::<RuleFile>(RULES).map(|f| f.sites).unwrap_or_default());

/// Words that sit inside ordinary names ("milford") would take out normal links, so they stay out.
const TOO_SHORT: [&str; 5] = ["milf", "tits", "boobs", "sexy", "thick"];

/// The sites with `words` (the filter's regex alternation of adult words) filled into their rules.
/// A selector the page rewriter can't read is dropped, so a bad rule can't take the filter down.
pub fn sites(words: &str) -> Vec<Arc<Site>> {
    let words: Vec<String> = words.split('|').filter(|w| !w.is_empty() && !TOO_SHORT.contains(w)).map(|w| w.replace('\\', "")).collect();
    SITES
        .iter()
        .map(|s| {
            let mut s = s.clone();
            let with_words = s.remove_with_words.iter().flat_map(|t| words.iter().map(move |w| t.replace("{w}", w)));
            s.remove = s.remove.iter().cloned().chain(with_words).filter(|sel| sel.parse::<Selector>().is_ok()).collect();
            s.remove_with_words.clear();
            if !s.remove.is_empty() {
                s.css = format!("<style id=\"paladin\">{}{{display:none!important}}</style>", s.remove.join(","));
            }
            Arc::new(s)
        })
        .collect()
}

pub fn site_for<'a>(sites: &'a [Arc<Site>], host: &str) -> Option<&'a Arc<Site>> {
    sites.iter().find(|s| s.hosts.iter().any(|h| host == h || host.ends_with(&format!(".{h}"))))
}

impl Site {
    /// The post a page is about: `/r/x/comments/abc123/title/` gives `abc123`.
    pub fn post_id(&self, path: &str) -> Option<String> {
        let page = self.post_page.as_ref()?;
        let rest = path.split(page.path.as_str()).nth(1)?;
        let id: String = rest.chars().take_while(|c| c.is_ascii_alphanumeric()).collect();
        (!id.is_empty()).then(|| id.to_ascii_lowercase())
    }

    pub fn reads_pages(&self) -> bool {
        !self.remove.is_empty()
    }

    /// The page without its adult posts, and whether the post the page is about was one of them. The same
    /// rules go in as a style too, for posts the page builds itself from data the filter doesn't read.
    pub fn strip_html(&self, html: &str, post: Option<&str>) -> Result<(String, bool)> {
        let main_gone = Cell::new(false);
        let marks: Option<Vec<String>> =
            post.zip(self.post_page.as_ref()).map(|(id, p)| p.marks.iter().map(|m| m.replace("{id}", id)).collect());
        let mut settings = RewriteStrSettings::new();
        for sel in &self.remove {
            let marks = marks.clone();
            let main_gone = &main_gone;
            settings = settings.append_element_content_handler(element!(sel, move |el| {
                if let Some(marks) = &marks {
                    if el.attributes().iter().any(|a| marks.iter().any(|m| a.value().to_ascii_lowercase().contains(m.as_str()))) {
                        main_gone.set(true);
                    }
                }
                el.remove();
                Ok(())
            }));
        }
        let out = rewrite_str(html, settings)?;
        let out = match find_head_end(&out) {
            Some(i) => format!("{}{}{}", &out[..i], self.css, &out[i..]),
            None => format!("{}{out}", self.css),
        };
        Ok((out, main_gone.get()))
    }

    fn labelled(&self, v: &Value) -> bool {
        // Bluesky: `[{"val": "porn"}]`, or a post's own `{"values": [{"val": "porn"}]}`.
        let list = match v {
            Value::Array(a) => a,
            Value::Object(o) => match o.get("values") {
                Some(Value::Array(a)) => a,
                _ => return false,
            },
            _ => return false,
        };
        list.iter().any(|l| l.get("val").and_then(Value::as_str).is_some_and(|val| self.labels.iter().any(|x| x == val)))
    }

    /// Whether an item is adult, by a flag or label anywhere in its own objects (not inside its lists,
    /// which are judged item by item).
    fn adult(&self, v: &Value, depth: u8) -> bool {
        let Some(o) = v.as_object() else { return false };
        if self.flags.iter().any(|f| o.get(f) == Some(&Value::Bool(true))) {
            return true;
        }
        if !self.labels.is_empty() && o.get("labels").is_some_and(|l| self.labelled(l)) {
            return true;
        }
        depth > 0 && o.values().any(|i| self.adult(i, depth - 1))
    }

    fn strip(&self, v: &mut Value) -> bool {
        match v {
            Value::Array(items) => {
                // Inner lists first, so one adult post doesn't take its whole timeline with it.
                let mut changed = items.iter_mut().fold(false, |c, i| self.strip(i) | c);
                let before = items.len();
                items.retain(|i| !self.adult(i, 8));
                changed |= items.len() != before;
                changed
            }
            Value::Object(o) => o.values_mut().fold(false, |c, i| self.strip(i) | c),
            _ => false,
        }
    }

    /// The site's data without adult items in its lists. None when there was nothing to take out (or it
    /// isn't JSON), so the original goes through untouched.
    pub fn strip_json(&self, bytes: &[u8]) -> Option<Vec<u8>> {
        if self.flags.is_empty() && self.labels.is_empty() {
            return None;
        }
        let mut v: Value = serde_json::from_slice(bytes).ok()?;
        self.strip(&mut v).then(|| serde_json::to_vec(&v).ok()).flatten()
    }
}

pub fn find_head_end(text: &str) -> Option<usize> {
    let mut end = text.len().min(64 * 1024);
    while !text.is_char_boundary(end) {
        end -= 1;
    }
    let lower = text[..end].to_ascii_lowercase();
    let start = lower.find("<head")?;
    let close = lower[start..].find('>')?;
    Some(start + close + 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn site(name: &str) -> Arc<Site> {
        sites("gonewild|nsfw|milf").into_iter().find(|s| s.name == name).unwrap()
    }

    fn strip(s: &Site, html: &str, post: Option<&str>) -> (String, bool) {
        let (out, main) = s.strip_html(html, post).unwrap();
        (out.replacen(&s.css, "", 1), main)
    }

    #[test]
    fn every_rule_loads_and_parses() {
        assert!(SITES.len() >= 3);
        for s in SITES.iter() {
            for sel in &s.remove {
                assert!(sel.parse::<Selector>().is_ok(), "{sel}");
            }
            for t in &s.remove_with_words {
                assert!(t.replace("{w}", "word").parse::<Selector>().is_ok(), "{t}");
            }
        }
        assert_eq!(site_for(&sites(""), "old.reddit.com").unwrap().name, "Reddit");
        assert_eq!(site_for(&sites(""), "morel.us-east.host.bsky.network").unwrap().name, "Bluesky");
        assert!(site_for(&sites(""), "notreddit.com").is_none());
    }

    #[test]
    fn nsfw_posts_are_taken_out() {
        let html = r#"<div><shreddit-post id="t3_a1" nsfw="">bad<img src="x"></shreddit-post><shreddit-post id="t3_b2">good</shreddit-post></div>"#;
        let (out, main) = strip(&site("Reddit"), html, None);
        assert_eq!(out, r#"<div><shreddit-post id="t3_b2">good</shreddit-post></div>"#);
        assert!(!main);
    }

    #[test]
    fn the_style_goes_in_the_head() {
        let s = site("Reddit");
        let (out, _) = s.strip_html("<html><head><title>t</title></head><body></body></html>", None).unwrap();
        assert!(out.starts_with(&format!("<html><head>{}<title>", s.css)));
    }

    #[test]
    fn a_false_flag_stays() {
        let html = r#"<shreddit-post nsfw="false">ok</shreddit-post><x is-nsfw="false">ok</x>"#;
        assert_eq!(strip(&site("Reddit"), html, None).0, html);
    }

    #[test]
    fn old_reddit_posts_go() {
        let html = r#"<div class="thing link over18" data-fullname="t3_zz">bad</div><div class="thing" data-nsfw="true">bad</div><div class="thing">ok</div>"#;
        assert_eq!(strip(&site("Reddit"), html, None).0, r#"<div class="thing">ok</div>"#);
    }

    #[test]
    fn adult_subreddit_names_go_and_ordinary_ones_stay() {
        let html = r#"<shreddit-post subreddit-prefixed-name="r/GoneWild">x</shreddit-post><a href="/r/gonewild/">l</a><a href="/r/milford/">m</a>"#;
        assert_eq!(strip(&site("Reddit"), html, None).0, r#"<a href="/r/milford/">m</a>"#);
    }

    #[test]
    fn the_main_post_of_a_comments_page_is_noticed() {
        let s = site("Reddit");
        let id = s.post_id("/r/pics/comments/Abc123/some_title/").unwrap();
        assert_eq!(id, "abc123");
        assert!(strip(&s, r#"<shreddit-post id="t3_abc123" nsfw="">x</shreddit-post><p>c</p>"#, Some(&id)).1);
        assert!(!strip(&s, r#"<shreddit-post id="t3_other" nsfw="">x</shreddit-post>"#, Some(&id)).1);
        assert_eq!(s.post_id("/r/pics/"), None);
        assert_eq!(site("X").post_id("/a/comments/b"), None);
    }

    #[test]
    fn reddit_data_loses_nsfw_items() {
        let s = site("Reddit");
        let listing = br#"{"kind":"Listing","data":{"children":[{"kind":"t3","data":{"id":"a","over_18":true}},{"kind":"t3","data":{"id":"b","over_18":false}}]}}"#;
        let out: Value = serde_json::from_slice(&s.strip_json(listing).unwrap()).unwrap();
        let kids = out["data"]["children"].as_array().unwrap();
        assert_eq!(kids.len(), 1);
        assert_eq!(kids[0]["data"]["id"], "b");

        let gql = br#"{"data":{"feed":{"edges":[{"node":{"id":"x","isNsfw":true}},{"node":{"id":"y","subreddit":{"isNsfw":true}}},{"node":{"id":"z","isNsfw":false}}]}}}"#;
        let out: Value = serde_json::from_slice(&s.strip_json(gql).unwrap()).unwrap();
        assert_eq!(out["data"]["feed"]["edges"].as_array().unwrap().len(), 1);
    }

    #[test]
    fn x_timeline_loses_sensitive_tweets_but_keeps_the_rest() {
        let tl = br#"{"data":{"home":{"instructions":[{"type":"TimelineAddEntries","entries":[
            {"entryId":"tweet-1","content":{"itemContent":{"tweet_results":{"result":{"legacy":{"full_text":"bad","possibly_sensitive":true}}}}}},
            {"entryId":"tweet-2","content":{"itemContent":{"tweet_results":{"result":{"legacy":{"full_text":"ok","possibly_sensitive":false}}}}}},
            {"entryId":"tweet-3","content":{"itemContent":{"tweet_results":{"result":{"legacy":{"full_text":"pic","extended_entities":{"media":[
                {"id":"m1","sensitive_media_warning":{"adult_content":true}},{"id":"m2"}]}}}}}}}
        ]}]}}}"#;
        let out: Value = serde_json::from_slice(&site("X").strip_json(tl).unwrap()).unwrap();
        let entries = out["data"]["home"]["instructions"][0]["entries"].as_array().unwrap();
        let ids: Vec<&str> = entries.iter().map(|e| e["entryId"].as_str().unwrap()).collect();
        assert_eq!(ids, ["tweet-2", "tweet-3"]);
        let media = entries[1]["content"]["itemContent"]["tweet_results"]["result"]["legacy"]["extended_entities"]["media"].as_array().unwrap();
        assert_eq!(media.len(), 1);
        assert_eq!(media[0]["id"], "m2");
    }

    #[test]
    fn bluesky_feed_loses_labelled_posts_and_accounts() {
        let feed = br#"{"feed":[
            {"post":{"uri":"1","labels":[{"val":"porn"}]}},
            {"post":{"uri":"2","record":{"labels":{"$type":"com.atproto.label.defs#selfLabels","values":[{"val":"nudity"}]}},"labels":[]}},
            {"post":{"uri":"3","author":{"labels":[{"val":"sexual"}]},"labels":[]}},
            {"post":{"uri":"4","labels":[{"val":"graphic-media"}],"author":{"labels":[]}}}
        ]}"#;
        let out: Value = serde_json::from_slice(&site("Bluesky").strip_json(feed).unwrap()).unwrap();
        let uris: Vec<&str> = out["feed"].as_array().unwrap().iter().map(|p| p["post"]["uri"].as_str().unwrap()).collect();
        assert_eq!(uris, ["4"]);
    }

    #[test]
    fn clean_data_is_left_alone() {
        assert!(site("Reddit").strip_json(br#"{"data":{"children":[{"data":{"over_18":false}}]}}"#).is_none());
        assert!(site("Reddit").strip_json(b"not json").is_none());
        assert!(site("X").strip_html("<p>x</p>", None).unwrap().0 == "<p>x</p>");
    }
}
