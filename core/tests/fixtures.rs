//! Writes the fixtures the phone's Kotlin core is checked against: scripted command lists run through the
//! same commands the phone used to call, with every reply, the final view and the files left on disk.
//!
//! PALADIN_FIXTURES=<phone repo>/android/app/src/test/resources/core cargo test -p paladin-core --test fixtures -- --ignored

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};
use std::sync::Mutex;

use paladin_core::commands;
use paladin_core::notes::Notes;
use paladin_core::rules::{Event, Kind, Settings};
use paladin_core::store::Store;
use serde_json::{json, Value};

const ME: &str = "a1b2c3d4e5f6";
const PEER: &str = "0f0e0d0c0b0a";
const H: i64 = 3600;
const D: i64 = 24 * H;

/// Monday 16 Nov 2026, 10:00 UTC (12:00 in Cairo).
fn base() -> i64 {
    chrono::DateTime::parse_from_rfc3339("2026-11-16T10:00:00Z").unwrap().timestamp()
}

struct Step {
    at: i64,
    cmd: &'static str,
    /// "{0}" is replaced by the short id of the first request in the view at that moment, "{1}" the second.
    arg: String,
    parent: bool,
}

fn step(at: i64, cmd: &'static str, arg: &str) -> Step {
    Step { at, cmd, arg: arg.into(), parent: false }
}

fn parent(at: i64, cmd: &'static str, arg: &str) -> Step {
    Step { at, cmd, arg: arg.into(), parent: true }
}

struct Script {
    name: &'static str,
    defaults: Value,
    start: Vec<(&'static str, String)>,
    steps: Vec<Step>,
}

fn meta(device: &str, seq: u64) -> String {
    serde_json::to_string_pretty(&json!({ "device": device, "name": "Redmi Note 14 Pro", "seq": seq, "group_key": null, "group_id": null, "peer_names": {} })).unwrap()
}

fn events(list: &[(&str, u64, i64, Kind)]) -> String {
    list.iter()
        .map(|(device, seq, at, kind)| serde_json::to_string(&Event { device: device.to_string(), seq: *seq, at: *at, kind: kind.clone() }).unwrap() + "\n")
        .collect()
}

fn settings(f: impl FnOnce(&mut Settings)) -> Settings {
    let mut s = Settings { week_day: 1, week_hour: 0, ..Settings::default() };
    f(&mut s);
    s
}

/// A store this device made at `base() - 1 day` with these settings.
fn begun(s: Settings) -> Vec<(&'static str, String)> {
    vec![("meta.json", meta(ME, 1)), ("events.jsonl", events(&[(ME, 1, base() - D, Kind::Genesis { settings: s })]))]
}

fn defaults() -> Value {
    serde_json::to_value(settings(|_| {})).unwrap()
}

fn scripts() -> Vec<Script> {
    let t = base();
    let mut out = Vec::new();

    out.push(Script {
        name: "settings",
        defaults: defaults(),
        start: begun(settings(|_| {})),
        steps: vec![
            step(t, "view", ""),
            step(t + 10, "set", "passes-per-week 3"),
            step(t + 20, "set", "passes-per-week 5"),
            step(t + 30, "set", "passes-per-week 5"),
            step(t + 40, "set", "pass-minutes 300"),
            step(t + 50, "set", "pass-minutes 90"),
            step(t + 60, "set", "time-lock 30"),
            step(t + 70, "set", "site-filter off"),
            step(t + 80, "set", "site-filter on"),
            step(t + 90, "set", "bogus 3"),
            step(t + 100, "set", "passes-per-week abc"),
            step(t + 110, "set", "passes-per-week 99"),
            step(t + 120, "set", "time-lock 99999999"),
            step(t + 130, "set", "week-start sat 8"),
            step(t + 140, "set", "week-start someday"),
            step(t + 145, "set", "week-start 152"),
            step(t + 150, "set", "passes-per-week"),
            step(t + 160, "view", ""),
            step(t + 170, "cancel", "{1}"),
            step(t + 180, "view", ""),
            // A longer lock slows what is already waiting.
            step(t + 190, "set", "time-lock 2880"),
            step(t + 200, "view", ""),
            step(t + 210, "go", "{0}"),
            step(t + 3 * H, "view", ""),
            step(t + 2 * D + 200, "view", ""),
            step(t + 2 * D + 300, "set", "delay-hours 1"),
            step(t + 2 * D + 400, "set", "delay 48"),
            step(t + 2 * D + 500, "set", "pass-length 45"),
            step(t + 2 * D + 600, "set", "dns-filter yes"),
            parent(t + 2 * D + 700, "set", "time-lock 0"),
            step(t + 2 * D + 800, "set", "passes-per-week 6"),
            step(t + 2 * D + 900, "set", "time-lock 0"),
            step(t + 2 * D + 1000, "view", ""),
        ],
    });

    out.push(Script {
        name: "rules",
        defaults: defaults(),
        start: begun(settings(|_| {})),
        steps: vec![
            step(t, "set", "rule:app:Snapchat 7d"),
            step(t + 10, "set", "rule:app:snapchat 7d"),
            step(t + 20, "set", "rule:app:snapchat never"),
            step(t + 30, "set", "rule:app:snapchat off"),
            step(t + 40, "set", "rule:app:snapchat off"),
            step(t + 50, "set", "keep:app:snapchat on"),
            step(t + 60, "set", "keep:app:snapchat on"),
            step(t + 70, "set", "keep:app:snapchat off"),
            step(t + 80, "set", "keep:app:reddit on"),
            step(t + 90, "set", "keep:app:snapchat maybe"),
            step(t + 100, "set", "rule:site:https://www.Example.com/ 24"),
            step(t + 110, "set", "rule:site:example.com 36h"),
            step(t + 120, "set", "rule:site:example.com 12"),
            parent(t + 130, "set", "rule:site:example.com off"),
            step(t + 140, "set", "rule:game:x 24"),
            step(t + 150, "set", "rule:app:x 24"),
            step(t + 160, "set", "rule:site:com 24"),
            step(t + 170, "set", "rule:app:tiktok 40d"),
            step(t + 180, "set", "rule:app:tiktok -3"),
            step(t + 190, "set", "rule:app:tiktok remove"),
            step(t + 200, "set", "rule:site:reddit.com 30d"),
            step(t + 210, "set", "rule:site:reddit.com 1"),
            step(t + 220, "set", "keep:site:reddit.com yes"),
            parent(t + 230, "set", "keep:site:reddit.com no"),
            step(t + 240, "rule-loosens", "rule:app:snapchat never"),
            step(t + 250, "rule-loosens", "rule:app:snapchat 1"),
            step(t + 260, "rule-loosens", "rule:app:snapchat junk"),
            step(t + 270, "rule-loosens", "keep:app:snapchat on"),
            step(t + 280, "rule-loosens", "keep:app:snapchat off"),
            step(t + 290, "rule-loosens", "passes-per-week 9"),
            step(t + 300, "rule-loosens", ""),
            step(t + 310, "view", ""),
            step(t + 8 * D, "view", ""),
            step(t + 31 * D, "view", ""),
        ],
    });

    out.push(Script {
        name: "passes",
        defaults: defaults(),
        start: begun(settings(|s| {
            s.delay_minutes = 24 * 60;
            s.week_day = 6;
            s.week_hour = 8;
        })),
        steps: vec![
            step(t, "view", ""),
            step(t + 10, "pass", ""),
            step(t + 20, "pass", ""),
            step(t + 30, "view", ""),
            step(t + 40, "resume", ""),
            step(t + 50, "resume", ""),
            step(t + 60, "pass", ""),
            step(t + 3 * H, "pass", ""),
            step(t + 6 * H, "pass", ""),
            step(t + 9 * H, "pass", ""),
            step(t + 9 * H + 10, "view", ""),
            parent(t + 12 * H, "pass", ""),
            step(t + 12 * H + 10, "view", ""),
            step(t + 15 * H, "import-pass", &(t + 15 * H + 1800).to_string()),
            step(t + 15 * H + 10, "import-pass", &(t + 10 * H).to_string()),
            step(t + 15 * H + 20, "import-pass", "junk"),
            step(t + 15 * H + 30, "view", ""),
            // The next week starts Saturday 21 Nov 08:00 in Cairo, with one pass still owed.
            step(t + 5 * D, "view", ""),
            step(t + 6 * D, "view", ""),
            step(t + 13 * D, "view", ""),
        ],
    });

    out.push(Script {
        name: "pass-needs-a-lock",
        defaults: defaults(),
        start: begun(settings(|_| {})),
        steps: vec![
            step(t, "pass", ""),
            parent(t + 10, "pass", ""),
            step(t + 20, "view", ""),
            step(t + 30, "set", "time-lock 720"),
            step(t + 3 * H, "pass", ""),
        ],
    });

    out.push(Script {
        name: "new-york",
        defaults: defaults(),
        start: begun(settings(|s| {
            s.delay_minutes = 12 * 60;
            s.time_zone = "America/New_York".into();
        })),
        steps: vec![
            step(t, "view", ""),
            step(t + 10, "pass", ""),
            step(t + 20, "set", "pass-minutes 60"),
            step(t + 30, "set", "week-start 164"),
            step(t + 40, "view", ""),
            step(t + 13 * H, "view", ""),
        ],
    });

    out.push(Script {
        name: "bad-zone",
        defaults: defaults(),
        start: begun(settings(|s| {
            s.delay_minutes = 12 * 60;
            s.time_zone = "Mars/Olympus".into();
        })),
        steps: vec![step(t, "view", ""), step(t + 10, "pass", "")],
    });

    out.push(Script {
        name: "pause",
        defaults: defaults(),
        start: begun(settings(|s| s.delay_minutes = 24 * 60)),
        steps: vec![
            step(t, "pause", ""),
            step(t + 10, "pause", ""),
            step(t + 20, "view", ""),
            step(t + 30, "go", "{0}"),
            step(t + 40, "set", "pass-minutes 150"),
            step(t + 50, "go", "{1}"),
            step(t + 60, "go", "zzzz"),
            step(t + D + 100, "go", "{0}"),
            step(t + D + 110, "view", ""),
            step(t + D + 120, "pass", ""),
            step(t + D + 130, "pause", ""),
            step(t + D + 140, "resume", ""),
            step(t + D + 150, "view", ""),
            // A ready pause lapses a day after it's ready.
            step(t + D + 200, "pause", ""),
            step(t + 3 * D + 300, "view", ""),
            step(t + 3 * D + 400, "pause", ""),
            step(t + 3 * D + 500, "cancel", "{0}"),
            step(t + 3 * D + 600, "cancel", "nope"),
            parent(t + 3 * D + 700, "pause", ""),
            step(t + 3 * D + 800, "view", ""),
            step(t + 3 * D + 900, "resume", ""),
            step(t + 3 * D + 1000, "view", ""),
        ],
    });

    // Written by builds before 2026-11-28: the lock in hours, and another device's events.
    let old = [
        format!(
            r#"{{"device":"{ME}","seq":1,"at":{},"type":"genesis","settings":{{"passes_per_week":4,"pass_minutes":60,"delay_hours":24,"site_filter":true,"time_zone":"Africa/Cairo"}}}}"#,
            t - 30 * D
        ),
        format!(r#"{{"device":"{PEER}","seq":1,"at":{},"type":"set","key":"delay-hours","value":48}}"#, t - 20 * D),
        format!(r#"{{"device":"{ME}","seq":2,"at":{},"type":"loosen","key":"delay-hours","value":36,"ready":{}}}"#, t - 2 * H, t + 46 * H),
        format!(r#"{{"device":"{PEER}","seq":2,"at":{},"type":"pass","week":"w2026-11-07","until":{}}}"#, t - 9 * D, t - 9 * D + H),
        format!(r#"{{"device":"{PEER}","seq":3,"at":{},"type":"pass","week":"w2026-11-07","until":{}}}"#, t - 8 * D, t - 8 * D + H),
        format!(r#"{{"device":"{ME}","seq":3,"at":{},"type":"pass","week":"w2026-11-07","until":{}}}"#, t - 8 * D + 2 * H, t - 8 * D + 3 * H),
        format!(r#"{{"device":"{ME}","seq":4,"at":{},"type":"pass","week":"w2026-11-07","until":{}}}"#, t - 7 * D, t - 7 * D + H),
        format!(r#"{{"device":"{ME}","seq":5,"at":{},"type":"pass","week":"w2026-11-07","until":{}}}"#, t - 7 * D + 2 * H, t - 7 * D + 3 * H),
        format!(r#"{{"device":"{PEER}","seq":4,"at":{},"type":"force","key":"rule:app:snapchat","value":168}}"#, t - 6 * D),
        format!(r#"{{"device":"{PEER}","seq":5,"at":{},"type":"cancel","target":"{ME}:9"}}"#, t - 5 * D),
        format!(r#"{{"device":"{PEER}","seq":6,"at":{},"type":"resume"}}"#, t - 5 * D + 1),
        format!(r#"{{"device":"{PEER}","seq":7,"at":{},"type":"pause_ask","ready":{}}}"#, t - 4 * D, t - 2 * D),
        format!(r#"{{"device":"{PEER}","seq":8,"at":{},"type":"pause","request":"{PEER}:7"}}"#, t - 2 * D + 10),
        format!(r#"{{"device":"{PEER}","seq":9,"at":{},"type":"resume"}}"#, t - 2 * D + 20),
    ];
    let old_meta = serde_json::to_string_pretty(&json!({ "device": ME, "name": "Redmi", "seq": 5, "group_key": "a2V5", "group_id": "g1", "peer_names": { PEER: "PC" } })).unwrap();
    out.push(Script {
        name: "older-builds",
        defaults: defaults(),
        start: vec![("meta.json", old_meta.clone()), ("events.jsonl", old.join("\n") + "\n")],
        steps: vec![
            step(t, "view", ""),
            step(t + 10, "set", "time-lock 1440"),
            step(t + 20, "view", ""),
            step(t + 30, "pass", ""),
            step(t + 2 * D, "view", ""),
        ],
    });

    // A power cut left half a line, and the counter behind the events.
    out.push(Script {
        name: "cut-line",
        defaults: defaults(),
        start: vec![
            ("meta.json", meta(ME, 0)),
            (
                "events.jsonl",
                events(&[
                    (ME, 1, t - D, Kind::Genesis { settings: settings(|_| {}) }),
                    (ME, 2, t - H, Kind::Set { key: "passes-per-week".into(), value: 2 }),
                ]) + r#"{"device":"x","seq":9,"at":5,"ty"#,
            ),
        ],
        steps: vec![step(t, "view", ""), step(t + 10, "resume", ""), step(t + 20, "set", "passes-per-week 1"), step(t + 30, "view", "")],
    });

    // A line in the middle no build could have written, and a byte-order mark.
    out.push(Script {
        name: "odd-lines",
        defaults: defaults(),
        start: vec![
            ("meta.json", format!("\u{feff}{}", meta(ME, 2))),
            (
                "events.jsonl",
                format!(
                    "\u{feff}{}{{\"device\":\"{ME}\",\"seq\":7,\"at\":1,\"type\":\"teleport\"}}\n\n{}",
                    events(&[(ME, 1, t - D, Kind::Genesis { settings: settings(|_| {}) })]),
                    events(&[(ME, 2, t - H, Kind::Set { key: "pass-minutes".into(), value: 30 })])
                ),
            ),
        ],
        steps: vec![step(t, "view", ""), step(t + 10, "set", "passes-per-week 2"), step(t + 20, "view", "")],
    });

    // A damaged meta.json falls back on its copy and keeps the pairing.
    let mut damaged = begun(settings(|_| {}));
    damaged[0] = ("meta.json", "{ broken".into());
    damaged.push(("meta.json.bak", old_meta.replace("\"seq\": 5", "\"seq\": 1")));
    out.push(Script { name: "damaged-meta", defaults: defaults(), start: damaged, steps: vec![step(t, "view", ""), step(t + 10, "set", "passes-per-week 3")] });

    // No events yet: the store starts from the defaults the phone hands over.
    out.push(Script {
        name: "fresh",
        defaults: serde_json::to_value(settings(|s| {
            s.passes_per_week = 3;
            s.delay_minutes = 13 * 60;
        }))
        .unwrap(),
        start: vec![("meta.json", meta(ME, 0))],
        steps: vec![
            parent(t, "import-pass", &(t + 1800).to_string()),
            parent(t + 10, "pause", ""),
            step(t + 20, "view", ""),
            step(t + 30, "resume", ""),
            step(t + 40, "view", ""),
        ],
    });

    // The phone's old settings in the delay_hours form, handed over as defaults.
    out.push(Script {
        name: "fresh-hours",
        defaults: json!({ "passes_per_week": 2, "pass_minutes": 30, "delay_hours": 12, "site_filter": false, "time_zone": "Asia/Dubai" }),
        start: vec![("meta.json", meta(ME, 0))],
        steps: vec![step(t, "view", "")],
    });

    out.push(Script {
        name: "notes",
        defaults: defaults(),
        start: begun(settings(|_| {})),
        steps: vec![
            step(t, "notes", ""),
            step(t + 10, "note-seal", r#"{"title":"  Signing key ","sealed":"c2VhbGVk","hours":168}"#),
            step(t + 20, "note-seal", r#"{"title":"","sealed":"x","hours":24}"#),
            step(t + 30, "note-seal", r#"{"title":"a","sealed":"","hours":24}"#),
            step(t + 40, "note-seal", r#"{"title":"a","sealed":"x","hours":0}"#),
            step(t + 50, "note-seal", r#"{"title":"a","sealed":"x","hours":721}"#),
            step(t + 60, "note-seal", &json!({ "title": "x".repeat(61), "sealed": "x", "hours": 24 }).to_string()),
            step(t + 70, "note-seal", &json!({ "title": "é".repeat(60), "sealed": "x", "hours": 1 }).to_string()),
            step(t + 80, "note-seal", r#"{"title":"no hours","sealed":"x"}"#),
            step(t + 90, "notes", ""),
            step(t + 100, "note-text", "1"),
            step(t + 110, "note-ask", "1"),
            step(t + 120, "note-ask", "1"),
            step(t + 130, "note-text", "1"),
            step(t + 140, "notes", ""),
            step(t + 110 + 168 * H, "note-text", "1"),
            step(t + 110 + 168 * H, "notes", ""),
            step(t + 110 + 191 * H, "note-ask", "1"),
            step(t + 110 + 192 * H, "note-text", "1"),
            step(t + 110 + 192 * H, "notes", ""),
            step(t + 200 * D, "note-ask", " 2 "),
            step(t + 200 * D + 10, "note-close", "2"),
            step(t + 200 * D + 20, "note-close", "2"),
            step(t + 200 * D + 30, "note-ask", "2"),
            step(t + 200 * D + 40, "note-delete", "1"),
            step(t + 200 * D + 50, "note-ask", "1"),
            step(t + 200 * D + 60, "note-text", "x"),
            step(t + 200 * D + 70, "note-close", "-1"),
            step(t + 200 * D + 80, "note-frob", "2"),
            step(t + 200 * D + 90, "notes", ""),
        ],
    });

    out.push(Script {
        name: "notes-backup",
        defaults: defaults(),
        start: {
            let mut s = begun(settings(|_| {}));
            let file = json!({ "next": 4, "notes": [
                { "id": 2, "title": "Old", "sealed": "b2xk", "hours": 24, "made": t - 10 * D },
                { "id": 4, "title": "Asked", "sealed": "YXNr", "hours": 1, "made": t - 5 * D, "asked": t - 30 * 60 }
            ] });
            s.push(("box/notes.json", "{broken".into()));
            s.push(("box/notes.json.bak", serde_json::to_string_pretty(&file).unwrap()));
            s
        },
        steps: vec![
            step(t, "notes", ""),
            step(t + 10, "note-seal", r#"{"title":"New","sealed":"bmV3","hours":2}"#),
            step(t + 40 * 60, "note-text", "4"),
            step(t + 40 * 60, "notes", ""),
        ],
    });

    out.push(Script {
        name: "notes-damaged",
        defaults: defaults(),
        start: {
            let mut s = begun(settings(|_| {}));
            s.push(("box/notes.json", "{broken".into()));
            s.push(("box/notes.json.bak", "also broken".into()));
            s
        },
        steps: vec![
            step(t, "notes", ""),
            step(t + 10, "note-seal", r#"{"title":"New","sealed":"bmV3","hours":2}"#),
            step(t + 20, "view", ""),
        ],
    });

    out.push(Script {
        name: "unknown",
        defaults: defaults(),
        start: begun(settings(|_| {})),
        steps: vec![
            step(t, "frob", ""),
            step(t + 10, "go", "g123"),
            step(t + 20, "cancel", ""),
            step(t + 30, "set", ""),
            step(t + 40, "set", "   "),
            step(t + 50, "view", ""),
        ],
    });

    out
}

fn files(dir: &Path) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for e in fs::read_dir(&d).unwrap() {
            let p = e.unwrap().path();
            if p.is_dir() {
                stack.push(p);
            } else if p.extension().is_none_or(|x| x != "tmp") {
                let rel = p.strip_prefix(dir).unwrap().to_string_lossy().replace('\\', "/");
                out.insert(rel, fs::read_to_string(&p).unwrap());
            }
        }
    }
    out
}

fn resolve(arg: &str, view: &Value) -> String {
    let mut arg = arg.to_string();
    for i in 0..2 {
        if let Some(id) = view["requests"].get(i).and_then(|r| r["id"].as_str()) {
            arg = arg.replace(&format!("{{{i}}}"), id);
        }
    }
    arg
}

fn run(script: &Script, out_dir: &Path) {
    let dir: PathBuf = std::env::temp_dir().join(format!("paladin-fixture-{}", script.name));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).unwrap();
    for (name, text) in &script.start {
        let p = dir.join(name);
        fs::create_dir_all(p.parent().unwrap()).unwrap();
        fs::write(p, text).unwrap();
    }
    let start = files(&dir);
    let first = script.steps.first().map(|s| s.at).unwrap();
    let fresh = !dir.join("meta.json").exists();
    let settings: Settings = serde_json::from_value(script.defaults.clone()).unwrap_or_default();
    let store = Mutex::new(Store::open_at(&dir, "Redmi Note 14 Pro", settings, first).unwrap());
    let notes = Mutex::new(Notes::open(&dir.join("box")).map_err(|e| format!("{e:#}")));
    let none = || json!([]);
    let mut steps = Vec::new();
    for s in &script.steps {
        let view: Value = serde_json::from_str(&commands::reply(&store, &notes, "view", "", false, s.at, &none)).unwrap();
        let arg = resolve(&s.arg, &view);
        assert!(!arg.contains('{') || s.cmd.starts_with("note"), "{}: {} has no request to fill in", script.name, s.arg);
        let reply = commands::reply(&store, &notes, s.cmd, &arg, s.parent, s.at, &none);
        steps.push(json!({ "at": s.at, "cmd": s.cmd, "arg": arg, "parent": s.parent, "reply": reply }));
    }
    let end = script.steps.last().unwrap().at;
    let view: Value = serde_json::from_str(&commands::reply(&store, &notes, "view", "", false, end, &none)).unwrap();
    let fixture = json!({
        "name": script.name,
        "defaults": script.defaults,
        "start": start,
        "open": if fresh { "new" } else { "open" },
        "steps": steps,
        "end": end,
        "view": view,
        "files": files(&dir),
    });
    fs::write(out_dir.join(format!("{}.json", script.name)), serde_json::to_string_pretty(&fixture).unwrap() + "\n").unwrap();
    let _ = fs::remove_dir_all(&dir);
}

#[test]
#[ignore]
fn write_fixtures() {
    let Some(out) = std::env::var_os("PALADIN_FIXTURES").map(PathBuf::from) else {
        eprintln!("PALADIN_FIXTURES is not set, nothing written");
        return;
    };
    fs::create_dir_all(&out).unwrap();
    for script in scripts() {
        run(&script, &out);
    }
}
