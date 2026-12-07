//! The phone app's door into the core: one store and one sync engine per app, called through JNI.

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use jni::objects::{JClass, JString};
use jni::sys::{jboolean, jstring};
use jni::JNIEnv;
use serde_json::json;

use crate::clock;
use crate::commands;
use crate::notes::Notes;
use crate::rules::Settings;
use crate::store::Store;
use crate::sync::Engine;

struct App {
    store: Arc<Mutex<Store>>,
    engine: Arc<Engine>,
    changed: Arc<AtomicBool>,
    /// Locked notes, kept apart from the synced rules. An error when the file couldn't be read.
    notes: Mutex<std::result::Result<Notes, String>>,
}

static APP: OnceLock<App> = OnceLock::new();

fn text(env: &mut JNIEnv, s: &JString) -> String {
    env.get_string(s).map(|s| s.into()).unwrap_or_default()
}

fn reply(env: &mut JNIEnv, s: String) -> jstring {
    env.new_string(s).map(|s| s.into_raw()).unwrap_or(std::ptr::null_mut())
}

/// Opens the store in the app's private folder and starts Wi-Fi sync. Safe to call more than once.
/// `defaults` is the JSON of the settings to start a brand-new store with.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_amrogad_paladin_Core_open<'l>(
    mut env: JNIEnv<'l>,
    _class: JClass<'l>,
    dir: JString<'l>,
    name: JString<'l>,
    defaults: JString<'l>,
) -> jstring {
    let (dir, name, defaults) = (text(&mut env, &dir), text(&mut env, &name), text(&mut env, &defaults));
    if APP.get().is_some() {
        return reply(&mut env, "open".into());
    }
    let settings: Settings = serde_json::from_str(&defaults).unwrap_or_default();
    let fresh = !std::path::Path::new(&dir).join("meta.json").exists();
    let out = match Store::open_at(std::path::Path::new(&dir), &name, settings, clock::now()) {
        Ok(store) => {
            // The phone's clock can be set back on the Standard tier; time never shows earlier than the
            // history it has already seen.
            if let Some(latest) = store.events.iter().map(|e| e.at).max() {
                clock::raise_floor(latest);
            }
            let store = Arc::new(Mutex::new(store));
            let changed = Arc::new(AtomicBool::new(false));
            let flag = changed.clone();
            let engine = Engine::start(store.clone(), Arc::new(move || flag.store(true, Ordering::Relaxed)));
            let notes = Mutex::new(Notes::open(&std::path::Path::new(&dir).join("box")).map_err(|e| format!("{e:#}")));
            let _ = APP.set(App { store, engine, changed, notes });
            if fresh { "new" } else { "open" }.to_string()
        }
        Err(e) => format!("error: {e:#}"),
    };
    reply(&mut env, out)
}

/// True once since the last call whenever another device sent new events.
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_amrogad_paladin_Core_changed<'l>(_env: JNIEnv<'l>, _class: JClass<'l>) -> jboolean {
    APP.get().is_some_and(|a| a.changed.swap(false, Ordering::Relaxed)) as jboolean
}

/// Runs one command against the shared rules and returns its answer (plain text, or JSON for "view" and "offers").
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_amrogad_paladin_Core_call<'l>(
    mut env: JNIEnv<'l>,
    _class: JClass<'l>,
    cmd: JString<'l>,
    arg: JString<'l>,
    parent_ok: jboolean,
) -> jstring {
    let (cmd, arg) = (text(&mut env, &cmd), text(&mut env, &arg));
    let out = match APP.get() {
        None => "Paladin's core isn't open.".to_string(),
        Some(app) => run(app, &cmd, &arg, parent_ok != 0),
    };
    reply(&mut env, out)
}

fn run(app: &App, cmd: &str, arg: &str, parent_ok: bool) -> String {
    let wifi = || -> anyhow::Result<String> {
        let mut words = arg.split_whitespace();
        Ok(match cmd {
            "pair" => app.engine.offer_pairing()?,
            "offers" => serde_json::to_string(&app.engine.offers())?,
            "join" => match (words.next(), words.next().and_then(|p| p.parse().ok()), words.next()) {
                (Some(ip), Some(port), Some(code)) => app.engine.join(ip, port, code)?,
                _ => "Give the address, port and code.".into(),
            },
            _ => {
                app.engine.unpair()?;
                "This device stopped syncing. Its rules stay as they are.".into()
            }
        })
    };
    match cmd {
        "pair" | "offers" | "join" | "unpair" => std::panic::catch_unwind(std::panic::AssertUnwindSafe(wifi))
            .unwrap_or_else(|_| Err(anyhow::anyhow!("the core hit an error")))
            .unwrap_or_else(|e| format!("That didn't work: {e:#}")),
        _ => commands::reply(&app.store, &app.notes, cmd, arg, parent_ok, clock::now(), &|| json!(app.engine.peers())),
    }
}
