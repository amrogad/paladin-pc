//! Wi-Fi sync between paired devices. Nothing leaves the local network: devices find each other with
//! broadcast beacons, then swap the events the other one is missing over an encrypted connection.
//! Pairing uses a 6-digit code with SPAKE2, so the code can't be guessed by someone listening.

use std::collections::{BTreeMap, HashMap};
use std::io::{Read, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Context, Result};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD;
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Key as AeadKey, Nonce};
use hmac::{Hmac, Mac};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use spake2::{Ed25519Group, Identity, Password, Spake2};

use crate::rules::Event;
use crate::store::{random_hex, Store};

pub const BEACON_PORT: u16 = 48761;
pub const SYNC_PORT: u16 = 48762;
pub const PAIR_PORT: u16 = 48763;
const BEACON_EVERY: Duration = Duration::from_secs(20);
const PAIR_WINDOW: Duration = Duration::from_secs(10 * 60);
const MAX_FRAME: usize = 8 * 1024 * 1024;
/// The first message from a stranger is small; nothing bigger is read before it proves the group key.
const MAX_HELLO: usize = 64 * 1024;
/// Connections handled at once, so a flood on the same Wi-Fi can't use up memory or threads.
const MAX_CONNECTIONS: usize = 4;
/// Pairing offers remembered at once.
const MAX_OFFERS: usize = 16;
/// Bumped when the messages change. Older builds send none (0).
const PROTOCOL: u32 = 1;

fn seal(key: &[u8; 32], plain: &[u8]) -> Result<Vec<u8>> {
    let cipher = ChaCha20Poly1305::new(AeadKey::from_slice(key));
    let mut nonce = [0u8; 12];
    getrandom::fill(&mut nonce).map_err(|e| anyhow!("random: {e}"))?;
    let mut out = nonce.to_vec();
    out.extend(cipher.encrypt(Nonce::from_slice(&nonce), plain).map_err(|_| anyhow!("encrypt failed"))?);
    Ok(out)
}

fn open(key: &[u8; 32], data: &[u8]) -> Result<Vec<u8>> {
    if data.len() < 12 {
        bail!("short message");
    }
    let cipher = ChaCha20Poly1305::new(AeadKey::from_slice(key));
    cipher
        .decrypt(Nonce::from_slice(&data[..12]), &data[12..])
        .map_err(|_| anyhow!("this message wasn't sealed with our key"))
}

/// A tag that lets group members recognise each other's beacons without revealing the key.
fn group_tag(key: &[u8; 32]) -> String {
    let mut mac = <Hmac<Sha256> as Mac>::new_from_slice(key).expect("hmac key");
    mac.update(b"paladin beacon");
    mac.finalize().into_bytes()[..8].iter().map(|b| format!("{b:02x}")).collect()
}

fn send_frame(s: &mut TcpStream, data: &[u8]) -> Result<()> {
    s.write_all(&(data.len() as u32).to_be_bytes())?;
    s.write_all(data)?;
    Ok(())
}

fn recv_frame(s: &mut TcpStream) -> Result<Vec<u8>> {
    recv_frame_max(s, MAX_FRAME)
}

fn recv_frame_max(s: &mut TcpStream, max: usize) -> Result<Vec<u8>> {
    let mut len = [0u8; 4];
    s.read_exact(&mut len)?;
    let len = u32::from_be_bytes(len) as usize;
    if len > max {
        bail!("message too big");
    }
    let mut buf = vec![0u8; len];
    s.read_exact(&mut buf)?;
    Ok(buf)
}

#[derive(Serialize, Deserialize)]
#[serde(tag = "t")]
enum Beacon {
    #[serde(rename = "sync")]
    Sync { tag: String, device: String, port: u16 },
    #[serde(rename = "pair")]
    Pair { name: String, device: String, port: u16 },
}

#[derive(Serialize, Deserialize)]
struct Hello {
    device: String,
    have: BTreeMap<String, u64>,
    /// Missing from older builds, so it defaults to empty.
    #[serde(default)]
    name: String,
    #[serde(default)]
    v: u32,
}

/// Reads another device's events one by one. Events this build doesn't understand (from a newer Paladin)
/// stop that device's list there, so nothing after them is taken out of order; the rest still syncs.
fn parse_events(raw: &[u8]) -> Result<(Vec<Event>, bool)> {
    let items: Vec<serde_json::Value> = serde_json::from_slice(raw)?;
    let mut out = Vec::new();
    let mut stopped: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut unknown = false;
    let mut items: Vec<(String, u64, serde_json::Value)> = items
        .into_iter()
        .map(|v| (v["device"].as_str().unwrap_or("").to_string(), v["seq"].as_u64().unwrap_or(0), v))
        .collect();
    items.sort_by(|a, b| (&a.0, a.1).cmp(&(&b.0, b.1)));
    for (device, _, v) in items {
        if stopped.contains(&device) {
            continue;
        }
        match serde_json::from_value::<Event>(v) {
            Ok(e) => out.push(e),
            Err(_) => {
                unknown = true;
                stopped.insert(device);
            }
        }
    }
    Ok((out, unknown))
}

/// Another device in the group, for showing in the apps.
#[derive(Debug, Clone, Serialize)]
pub struct Peer {
    pub name: String,
    /// Seconds since the last sync with it; None when it hasn't synced since this device started.
    pub ago: Option<u64>,
}

#[derive(Serialize, Deserialize)]
struct Welcome {
    group_id: String,
    key: String,
    events: Vec<Event>,
}

#[derive(Debug, Clone, Serialize)]
pub struct PairOffer {
    pub name: String,
    pub device: String,
    pub ip: String,
    pub port: u16,
}

struct Pairing {
    code: String,
    until: Instant,
}

pub type OnChange = Arc<dyn Fn() + Send + Sync>;

pub struct Engine {
    store: Arc<Mutex<Store>>,
    on_change: OnChange,
    offers: Mutex<HashMap<String, (PairOffer, Instant)>>,
    pairing: Mutex<Option<Pairing>>,
    last_sync: Mutex<HashMap<String, Instant>>,
    stop: AtomicBool,
    /// Sync connections being handled right now.
    busy: std::sync::atomic::AtomicUsize,
    /// Set when another device sent events from a newer Paladin; this one should update.
    pub newer_peer: AtomicBool,
}

/// Binds a port, trying again while the network isn't up yet (at boot).
fn bind_retrying<T>(stop: &AtomicBool, bind: impl Fn() -> std::io::Result<T>) -> Option<T> {
    loop {
        if let Ok(x) = bind() {
            return Some(x);
        }
        if stop.load(Ordering::Relaxed) {
            return None;
        }
        std::thread::sleep(Duration::from_secs(15));
    }
}

fn key_of(store: &Store) -> Option<[u8; 32]> {
    let b = STANDARD.decode(store.meta.group_key.as_ref()?).ok()?;
    b.try_into().ok()
}

impl Engine {
    /// Starts listening and beaconing. `on_change` runs after new events arrive from another device.
    pub fn start(store: Arc<Mutex<Store>>, on_change: OnChange) -> Arc<Engine> {
        Self::make(store, on_change, true)
    }

    /// An engine that never touches the network, for test runs on a developer's PC.
    pub fn offline(store: Arc<Mutex<Store>>, on_change: OnChange) -> Arc<Engine> {
        Self::make(store, on_change, false)
    }

    fn make(store: Arc<Mutex<Store>>, on_change: OnChange, network: bool) -> Arc<Engine> {
        let engine = Arc::new(Engine {
            store,
            on_change,
            offers: Mutex::new(HashMap::new()),
            pairing: Mutex::new(None),
            last_sync: Mutex::new(HashMap::new()),
            stop: AtomicBool::new(false),
            busy: std::sync::atomic::AtomicUsize::new(0),
            newer_peer: AtomicBool::new(false),
        });
        if !network {
            return engine;
        }
        let e = engine.clone();
        std::thread::spawn(move || e.listen_sync());
        let e = engine.clone();
        std::thread::spawn(move || e.beacons());
        let e = engine.clone();
        std::thread::spawn(move || e.listen_pair());
        engine
    }

    pub fn stop(&self) {
        self.stop.store(true, Ordering::Relaxed);
    }

    fn key(&self) -> Option<[u8; 32]> {
        key_of(&self.store.lock().unwrap())
    }

    pub fn paired(&self) -> bool {
        self.key().is_some()
    }

    fn listen_sync(self: Arc<Self>) {
        let Some(listener) = bind_retrying(&self.stop, || TcpListener::bind(("0.0.0.0", SYNC_PORT))) else { return };
        for conn in listener.incoming() {
            if self.stop.load(Ordering::Relaxed) {
                return;
            }
            let Ok(mut stream) = conn else { continue };
            // Before pairing there is nobody to sync with; strangers are turned away before anything is read.
            if !self.paired() || self.busy.load(Ordering::Relaxed) >= MAX_CONNECTIONS {
                continue;
            }
            self.busy.fetch_add(1, Ordering::Relaxed);
            let me = self.clone();
            std::thread::spawn(move || {
                let _ = stream.set_read_timeout(Some(Duration::from_secs(15)));
                let _ = me.exchange(&mut stream, false);
                me.busy.fetch_sub(1, Ordering::Relaxed);
            });
        }
    }

    /// Swaps missing events with a peer. Both sides end with the same events.
    fn exchange(&self, s: &mut TcpStream, first: bool) -> Result<usize> {
        let key = self.key().ok_or_else(|| anyhow!("not paired"))?;
        let mine = {
            let st = self.store.lock().unwrap();
            Hello { device: st.meta.device.clone(), have: st.have(), name: st.meta.name.clone(), v: PROTOCOL }
        };
        let theirs: Hello = if first {
            send_frame(s, &seal(&key, &serde_json::to_vec(&mine)?)?)?;
            serde_json::from_slice(&open(&key, &recv_frame_max(s, MAX_HELLO)?)?)?
        } else {
            let h = serde_json::from_slice(&open(&key, &recv_frame_max(s, MAX_HELLO)?)?)?;
            send_frame(s, &seal(&key, &serde_json::to_vec(&mine)?)?)?;
            h
        };
        if theirs.v > PROTOCOL {
            self.newer_peer.store(true, Ordering::Relaxed);
        }
        let outgoing = self.store.lock().unwrap().missing_for(&theirs.have);
        send_frame(s, &seal(&key, &serde_json::to_vec(&outgoing)?)?)?;
        let (incoming, unknown) = parse_events(&open(&key, &recv_frame(s)?)?)?;
        if unknown {
            self.newer_peer.store(true, Ordering::Relaxed);
        }
        let added = {
            let mut st = self.store.lock().unwrap();
            let added = st.merge(incoming)?;
            let _ = st.remember_peer(&theirs.device, &theirs.name);
            added
        };
        self.last_sync.lock().unwrap().insert(theirs.device, Instant::now());
        if added > 0 {
            (self.on_change)();
        }
        Ok(added)
    }

    fn sync_with(&self, ip: IpAddr, port: u16) -> Result<usize> {
        let mut s = TcpStream::connect_timeout(&SocketAddr::new(ip, port), Duration::from_secs(5))?;
        s.set_read_timeout(Some(Duration::from_secs(15)))?;
        self.exchange(&mut s, true)
    }

    fn beacons(self: Arc<Self>) {
        let Some(sock) = bind_retrying(&self.stop, || UdpSocket::bind(("0.0.0.0", BEACON_PORT))) else { return };
        let _ = sock.set_broadcast(true);
        let _ = sock.set_read_timeout(Some(Duration::from_secs(1)));
        let mut last_sent = Instant::now() - BEACON_EVERY;
        let mut buf = [0u8; 2048];
        while !self.stop.load(Ordering::Relaxed) {
            let pairing = self.pairing.lock().unwrap().as_ref().is_some_and(|p| p.until > Instant::now());
            let every = if pairing { Duration::from_secs(2) } else { BEACON_EVERY };
            if last_sent.elapsed() >= every {
                last_sent = Instant::now();
                for b in self.my_beacons(pairing) {
                    let _ = sock.send_to(&b, (Ipv4Addr::BROADCAST, BEACON_PORT));
                }
            }
            let Ok((n, from)) = sock.recv_from(&mut buf) else { continue };
            let Ok(beacon) = serde_json::from_slice::<Beacon>(&buf[..n]) else { continue };
            self.heard(beacon, from.ip());
        }
    }

    fn my_beacons(&self, pairing: bool) -> Vec<Vec<u8>> {
        let st = self.store.lock().unwrap();
        let mut out = Vec::new();
        if let Some(key) = key_of(&st) {
            let b = Beacon::Sync { tag: group_tag(&key), device: st.meta.device.clone(), port: SYNC_PORT };
            out.push(serde_json::to_vec(&b).unwrap());
        }
        if pairing {
            let b = Beacon::Pair { name: st.meta.name.clone(), device: st.meta.device.clone(), port: PAIR_PORT };
            out.push(serde_json::to_vec(&b).unwrap());
        }
        out
    }

    fn heard(&self, beacon: Beacon, ip: IpAddr) {
        let me = self.store.lock().unwrap().meta.device.clone();
        match beacon {
            Beacon::Sync { tag, device, port } => {
                let Some(key) = self.key() else { return };
                if device == me || tag != group_tag(&key) {
                    return;
                }
                let recent = self.last_sync.lock().unwrap().get(&device).is_some_and(|t| t.elapsed() < Duration::from_secs(15));
                if !recent {
                    let _ = self.sync_with(ip, port);
                }
            }
            Beacon::Pair { name, device, port } => {
                if device == me {
                    return;
                }
                let offer = PairOffer { name: name.chars().take(40).collect(), device: device.clone(), ip: ip.to_string(), port };
                let mut offers = self.offers.lock().unwrap();
                offers.retain(|_, (_, seen)| seen.elapsed() < Duration::from_secs(10));
                if offers.len() < MAX_OFFERS || offers.contains_key(&device) {
                    offers.insert(device, (offer, Instant::now()));
                }
            }
        }
    }

    /// Devices on this network that are showing a pairing code right now.
    pub fn offers(&self) -> Vec<PairOffer> {
        let mut o = self.offers.lock().unwrap();
        o.retain(|_, (_, seen)| seen.elapsed() < Duration::from_secs(10));
        o.values().map(|(offer, _)| offer.clone()).collect()
    }

    /// Shows a code for another device to type in. Makes this device's group if it has none yet.
    pub fn offer_pairing(&self) -> Result<String> {
        {
            let mut st = self.store.lock().unwrap();
            if st.meta.group_key.is_none() {
                let mut key = [0u8; 32];
                getrandom::fill(&mut key).map_err(|e| anyhow!("random: {e}"))?;
                let id = random_hex(8);
                let events = st.events.clone();
                st.join(&id, &STANDARD.encode(key), events)?;
            }
        }
        let mut n = [0u8; 4];
        getrandom::fill(&mut n).map_err(|e| anyhow!("random: {e}"))?;
        let code = format!("{:06}", u32::from_le_bytes(n) % 1_000_000);
        *self.pairing.lock().unwrap() = Some(Pairing { code: code.clone(), until: Instant::now() + PAIR_WINDOW });
        Ok(code)
    }

    pub fn stop_pairing(&self) {
        *self.pairing.lock().unwrap() = None;
    }

    fn listen_pair(self: Arc<Self>) {
        let Some(listener) = bind_retrying(&self.stop, || TcpListener::bind(("0.0.0.0", PAIR_PORT))) else { return };
        let mut failures = 0;
        for conn in listener.incoming() {
            if self.stop.load(Ordering::Relaxed) {
                return;
            }
            let Ok(mut stream) = conn else { continue };
            let code = match self.pairing.lock().unwrap().as_ref() {
                Some(p) if p.until > Instant::now() => p.code.clone(),
                _ => continue,
            };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(20)));
            match self.welcome(&mut stream, &code) {
                Ok(()) => {
                    *self.pairing.lock().unwrap() = None;
                    failures = 0;
                }
                Err(_) => {
                    // Three wrong codes end the window, so the code can't be guessed online either.
                    failures += 1;
                    if failures >= 3 {
                        *self.pairing.lock().unwrap() = None;
                        failures = 0;
                    }
                }
            }
        }
    }

    /// The showing side: proves the code with SPAKE2, then hands over the group key and events.
    fn welcome(&self, s: &mut TcpStream, code: &str) -> Result<()> {
        let (state, msg_a) = Spake2::<Ed25519Group>::start_a(
            &Password::new(code.as_bytes()),
            &Identity::new(b"paladin-show"),
            &Identity::new(b"paladin-join"),
        );
        send_frame(s, &msg_a)?;
        let msg_b = recv_frame(s)?;
        let shared = state.finish(&msg_b).map_err(|_| anyhow!("pairing failed"))?;
        let k: [u8; 32] = Sha256::digest(&shared).into();
        let confirm = open(&k, &recv_frame(s)?).context("wrong code")?;
        if confirm != b"paladin join" {
            bail!("wrong code");
        }
        let welcome = {
            let st = self.store.lock().unwrap();
            Welcome {
                group_id: st.meta.group_id.clone().unwrap_or_default(),
                key: st.meta.group_key.clone().unwrap_or_default(),
                events: st.events.clone(),
            }
        };
        send_frame(s, &seal(&k, &serde_json::to_vec(&welcome)?)?)?;
        Ok(())
    }

    /// The typing side: joins the group of the device showing `code` at `ip`.
    pub fn join(&self, ip: &str, port: u16, code: &str) -> Result<String> {
        let addr: IpAddr = ip.parse().context("bad address")?;
        let mut s = TcpStream::connect_timeout(&SocketAddr::new(addr, port), Duration::from_secs(5)).context("couldn't reach the other device")?;
        s.set_read_timeout(Some(Duration::from_secs(20)))?;
        let (state, msg_b) = Spake2::<Ed25519Group>::start_b(
            &Password::new(code.trim().as_bytes()),
            &Identity::new(b"paladin-show"),
            &Identity::new(b"paladin-join"),
        );
        let msg_a = recv_frame(&mut s)?;
        send_frame(&mut s, &msg_b)?;
        let shared = state.finish(&msg_a).map_err(|_| anyhow!("pairing failed"))?;
        let k: [u8; 32] = Sha256::digest(&shared).into();
        send_frame(&mut s, &seal(&k, b"paladin join")?)?;
        let welcome: Welcome = match recv_frame(&mut s).and_then(|f| open(&k, &f)) {
            Ok(plain) => serde_json::from_slice(&plain)?,
            Err(_) => return Ok("That code didn't match. Check it and try again.".into()),
        };
        self.store.lock().unwrap().join(&welcome.group_id, &welcome.key, welcome.events)?;
        (self.on_change)();
        Ok("Paired. The two devices now share their rules and passes.".into())
    }

    /// The other devices in this group: everyone who has written an event, with the name they gave.
    pub fn peers(&self) -> Vec<Peer> {
        let st = self.store.lock().unwrap();
        let me = st.meta.device.clone();
        let mut ids: Vec<&str> = st.events.iter().map(|e| e.device.as_str()).filter(|d| *d != me).collect();
        ids.extend(st.meta.peer_names.keys().map(String::as_str));
        ids.sort();
        ids.dedup();
        let seen = self.last_sync.lock().unwrap();
        ids.iter()
            .map(|id| Peer {
                name: st.meta.peer_names.get(*id).cloned().unwrap_or_else(|| "Another device".into()),
                ago: seen.get(*id).map(|t| t.elapsed().as_secs()),
            })
            .collect()
    }

    /// Forgets the group: this device keeps its rules but stops syncing.
    pub fn unpair(&self) -> Result<()> {
        self.store.lock().unwrap().leave()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::rules::Settings;

    #[test]
    fn unknown_events_stop_only_that_device() {
        let raw = br#"[
            {"device":"a","seq":1,"at":1,"type":"resume"},
            {"device":"a","seq":2,"at":2,"type":"from_the_future","x":1},
            {"device":"a","seq":3,"at":3,"type":"resume"},
            {"device":"b","seq":1,"at":1,"type":"resume"}
        ]"#;
        let (events, unknown) = parse_events(raw).unwrap();
        assert!(unknown);
        let ids: Vec<String> = events.iter().map(|e| e.id()).collect();
        assert_eq!(ids, vec!["a:1", "b:1"]);
    }

    #[test]
    fn sealed_messages_need_the_key() {
        let k = [7u8; 32];
        let sealed = seal(&k, b"hello").unwrap();
        assert_eq!(open(&k, &sealed).unwrap(), b"hello");
        assert!(open(&[8u8; 32], &sealed).is_err());
    }

    #[test]
    fn spake2_agrees_only_on_the_same_code() {
        let ids = (Identity::new(b"paladin-show"), Identity::new(b"paladin-join"));
        let (a, ma) = Spake2::<Ed25519Group>::start_a(&Password::new(b"123456"), &ids.0, &ids.1);
        let (b, mb) = Spake2::<Ed25519Group>::start_b(&Password::new(b"123456"), &ids.0, &ids.1);
        assert_eq!(a.finish(&mb).unwrap(), b.finish(&ma).unwrap());
        let (a, ma) = Spake2::<Ed25519Group>::start_a(&Password::new(b"123456"), &ids.0, &ids.1);
        let (b, mb) = Spake2::<Ed25519Group>::start_b(&Password::new(b"654321"), &ids.0, &ids.1);
        assert_ne!(a.finish(&mb).unwrap(), b.finish(&ma).unwrap());
    }

    #[test]
    fn exchange_over_a_socket() {
        let tmp = |n: &str| std::env::temp_dir().join(format!("paladin-sync-{n}-{}", random_hex(4)));
        let a = Arc::new(Mutex::new(Store::open(&tmp("a"), "pc", Settings::default()).unwrap()));
        let b = Arc::new(Mutex::new(Store::open(&tmp("b"), "phone", Settings::default()).unwrap()));
        let key = STANDARD.encode([3u8; 32]);
        let events = a.lock().unwrap().events.clone();
        a.lock().unwrap().join("g", &key, events.clone()).unwrap();
        b.lock().unwrap().join("g", &key, events).unwrap();
        let t = 2_000_000_000;
        a.lock().unwrap().change("pass-minutes", "60", t + 10, false).unwrap();
        b.lock().unwrap().start_pass(t + 20, false).unwrap();
        let ea = Arc::new(Engine {
            store: a.clone(),
            on_change: Arc::new(|| {}),
            offers: Mutex::new(HashMap::new()),
            pairing: Mutex::new(None),
            last_sync: Mutex::new(HashMap::new()),
            stop: AtomicBool::new(false),
            busy: std::sync::atomic::AtomicUsize::new(0),
            newer_peer: AtomicBool::new(false),
        });
        let eb = Arc::new(Engine {
            store: b.clone(),
            on_change: Arc::new(|| {}),
            offers: Mutex::new(HashMap::new()),
            pairing: Mutex::new(None),
            last_sync: Mutex::new(HashMap::new()),
            stop: AtomicBool::new(false),
            busy: std::sync::atomic::AtomicUsize::new(0),
            newer_peer: AtomicBool::new(false),
        });
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let server = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            eb.exchange(&mut s, false).unwrap()
        });
        ea.sync_with("127.0.0.1".parse().unwrap(), port).unwrap();
        server.join().unwrap();
        assert_eq!(a.lock().unwrap().view(t + 30), b.lock().unwrap().view(t + 30));
        assert_eq!(a.lock().unwrap().view(t + 30).settings.pass_minutes, 60);
    }

    #[test]
    fn pairing_over_a_socket() {
        let tmp = |n: &str| std::env::temp_dir().join(format!("paladin-pair-{n}-{}", random_hex(4)));
        let a = Arc::new(Mutex::new(Store::open(&tmp("a"), "pc", Settings::default()).unwrap()));
        let b = Arc::new(Mutex::new(Store::open(&tmp("b"), "phone", Settings::default()).unwrap()));
        let make = |s: Arc<Mutex<Store>>| {
            Arc::new(Engine {
                store: s,
                on_change: Arc::new(|| {}),
                offers: Mutex::new(HashMap::new()),
                pairing: Mutex::new(None),
                last_sync: Mutex::new(HashMap::new()),
                stop: AtomicBool::new(false),
                busy: std::sync::atomic::AtomicUsize::new(0),
                newer_peer: AtomicBool::new(false),
            })
        };
        let (ea, eb) = (make(a.clone()), make(b.clone()));
        let code = ea.offer_pairing().unwrap();
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let ea2 = ea.clone();
        let c2 = code.clone();
        let server = std::thread::spawn(move || {
            let (mut s, _) = listener.accept().unwrap();
            let bad = ea2.welcome(&mut s, &c2).is_ok();
            let (mut s, _) = listener.accept().unwrap();
            (bad, ea2.welcome(&mut s, &c2).is_ok())
        });
        let wrong = if code == "000000" { "111111" } else { "000000" };
        assert!(eb.join("127.0.0.1", port, wrong).unwrap().contains("didn't match"));
        assert!(eb.join("127.0.0.1", port, &code).unwrap().starts_with("Paired"));
        let (first_ok, second_ok) = server.join().unwrap();
        assert!(!first_ok && second_ok);
        assert_eq!(a.lock().unwrap().meta.group_key, b.lock().unwrap().meta.group_key);
    }
}
