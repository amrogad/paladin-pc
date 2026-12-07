//! Locked notes: short texts the person seals away, each with its own wait. Sealing is instant; reading one
//! means asking, waiting out the note's wait, and then it stays readable for a day before sealing itself again.
//! Passes and pauses never open a note. Notes stay on the device that sealed them and never sync.
//!
//! The text itself arrives already encrypted by the device (the phone's keystore, the PC service's DPAPI), so
//! this file only ever holds sealed bytes and the times around them.

use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};

use anyhow::{bail, Result};
use serde::{Deserialize, Serialize};

use crate::clock::HOUR;

/// The shortest and longest wait a note can have, in hours.
pub const MIN_HOURS: i64 = 1;
pub const MAX_HOURS: i64 = crate::rules::RULE_MAX_HOURS;
/// How long a note stays readable once its wait is over, before it seals itself again.
pub const OPEN_HOURS: i64 = 24;
pub const MAX_TITLE: usize = 60;
pub const MAX_NOTES: usize = 50;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Note {
    pub id: u32,
    pub title: String,
    /// The text, encrypted by the device. Never shown unless the note is open.
    pub sealed: String,
    pub hours: i64,
    pub made: i64,
    /// When reading it was asked for. Open from `asked + hours` for a day.
    #[serde(default)]
    pub asked: Option<i64>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum State {
    Sealed,
    Waiting,
    Open,
}

impl Note {
    pub fn ready(&self) -> Option<i64> {
        self.asked.map(|a| a + self.hours * HOUR)
    }

    pub fn state(&self, now: i64) -> State {
        match self.ready() {
            Some(r) if now < r => State::Waiting,
            Some(r) if now < r + OPEN_HOURS * HOUR => State::Open,
            _ => State::Sealed,
        }
    }
}

/// What a device shows for a note: everything but the text.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct Shown {
    pub id: u32,
    pub title: String,
    pub hours: i64,
    pub made: i64,
    pub state: State,
    /// Waiting: when it opens. Open: when it seals again. Sealed: 0.
    pub until: i64,
    pub asked: i64,
}

#[derive(Debug, Default, Serialize, Deserialize)]
struct File {
    next: u32,
    notes: Vec<Note>,
}

pub struct Notes {
    path: PathBuf,
    file: File,
}

fn write_atomic(path: &Path, data: &[u8]) -> Result<()> {
    let tmp = path.with_extension("tmp");
    {
        let mut f = fs::File::create(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
    }
    fs::rename(&tmp, path)?;
    Ok(())
}

impl Notes {
    /// Opens `notes.json` in `dir`. A damaged file falls back to its backup copy; when both are unreadable
    /// it refuses to open, so a save can never write an empty box over notes that are still there.
    pub fn open(dir: &Path) -> Result<Notes> {
        fs::create_dir_all(dir)?;
        let path = dir.join("notes.json");
        let read = |p: &Path| -> Result<Option<File>> {
            match fs::read(p) {
                Ok(b) => Ok(Some(serde_json::from_slice(&b)?)),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
                Err(e) => Err(e.into()),
            }
        };
        let file = match read(&path) {
            Ok(Some(f)) => f,
            Ok(None) => read(&path.with_extension("json.bak")).ok().flatten().unwrap_or_default(),
            Err(e) => match read(&path.with_extension("json.bak")) {
                Ok(Some(f)) => f,
                _ => bail!("the locked notes file is damaged ({e:#}), so nothing was changed"),
            },
        };
        Ok(Notes { path, file })
    }

    fn save(&self) -> Result<()> {
        let bytes = serde_json::to_vec_pretty(&self.file)?;
        write_atomic(&self.path, &bytes)?;
        write_atomic(&self.path.with_extension("json.bak"), &bytes)
    }

    fn get(&self, id: u32) -> Result<&Note> {
        self.file.notes.iter().find(|n| n.id == id).ok_or_else(|| anyhow::anyhow!("there's no note {id}"))
    }

    fn get_mut(&mut self, id: u32) -> Result<&mut Note> {
        self.file.notes.iter_mut().find(|n| n.id == id).ok_or_else(|| anyhow::anyhow!("there's no note {id}"))
    }

    pub fn list(&self, now: i64) -> Vec<Shown> {
        self.file
            .notes
            .iter()
            .map(|n| {
                let state = n.state(now);
                let until = match (state, n.ready()) {
                    (State::Waiting, Some(r)) => r,
                    (State::Open, Some(r)) => r + OPEN_HOURS * HOUR,
                    _ => 0,
                };
                let asked = if state == State::Sealed { 0 } else { n.asked.unwrap_or(0) };
                Shown { id: n.id, title: n.title.clone(), hours: n.hours, made: n.made, state, until, asked }
            })
            .collect()
    }

    /// Seals a new note. `sealed` is the text already encrypted by the device.
    pub fn seal(&mut self, title: &str, sealed: &str, hours: i64, now: i64) -> Result<u32> {
        let title = title.trim();
        if title.is_empty() || title.chars().count() > MAX_TITLE {
            bail!("a note needs a name of 1 to {MAX_TITLE} letters");
        }
        if sealed.is_empty() {
            bail!("a note needs some text");
        }
        if !(MIN_HOURS..=MAX_HOURS).contains(&hours) {
            bail!("a note waits 1 hour to 30 days");
        }
        if self.file.notes.len() >= MAX_NOTES {
            bail!("the box holds {MAX_NOTES} notes at most");
        }
        let before = (self.file.next, self.file.notes.len());
        self.file.next += 1;
        let id = self.file.next;
        self.file.notes.push(Note { id, title: title.to_string(), sealed: sealed.to_string(), hours, made: now, asked: None });
        if let Err(e) = self.save() {
            self.file.next = before.0;
            self.file.notes.truncate(before.1);
            return Err(e);
        }
        Ok(id)
    }

    /// Starts the wait for reading a note. Asking again while it waits or is open changes nothing.
    pub fn ask(&mut self, id: u32, now: i64) -> Result<State> {
        let n = self.get_mut(id)?;
        let state = n.state(now);
        if state == State::Sealed {
            let old = n.asked.replace(now);
            if let Err(e) = self.save() {
                self.get_mut(id)?.asked = old;
                return Err(e);
            }
            return Ok(State::Waiting);
        }
        Ok(state)
    }

    /// Stops a wait, or seals an open note again.
    pub fn close(&mut self, id: u32) -> Result<()> {
        let n = self.get_mut(id)?;
        if let Some(old) = n.asked.take() {
            if let Err(e) = self.save() {
                self.get_mut(id)?.asked = Some(old);
                return Err(e);
            }
        }
        Ok(())
    }

    /// The encrypted text, only while the note is open.
    pub fn sealed_text(&self, id: u32, now: i64) -> Result<Option<String>> {
        let n = self.get(id)?;
        Ok((n.state(now) == State::Open).then(|| n.sealed.clone()))
    }

    /// Deletes a note for good. It doesn't open it, so it doesn't wait.
    pub fn delete(&mut self, id: u32) -> Result<String> {
        let title = self.get(id)?.title.clone();
        let kept = self.file.notes.clone();
        self.file.notes.retain(|n| n.id != id);
        if let Err(e) = self.save() {
            self.file.notes = kept;
            return Err(e);
        }
        Ok(title)
    }

    pub fn is_empty(&self) -> bool {
        self.file.notes.is_empty()
    }
}

/// "7d", "36h", "36" (hours) as a note's wait.
pub fn parse_hours(s: &str) -> Option<i64> {
    crate::rules::parse_wait(s).filter(|h| (MIN_HOURS..=MAX_HOURS).contains(h))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("paladin-notes-{name}-{}", crate::store::random_hex(4)));
        let _ = fs::remove_dir_all(&d);
        d
    }

    #[test]
    fn a_note_opens_only_after_its_wait_and_seals_itself_a_day_later() {
        let dir = temp("wait");
        let mut b = Notes::open(&dir).unwrap();
        let id = b.seal("Signing key", "cipher", 168, 1000).unwrap();
        assert_eq!(b.list(1001)[0].state, State::Sealed);
        assert_eq!(b.sealed_text(id, 1001).unwrap(), None);
        assert_eq!(b.ask(id, 2000).unwrap(), State::Waiting);
        // Asking again doesn't restart the wait.
        assert_eq!(b.ask(id, 3000).unwrap(), State::Waiting);
        assert_eq!(b.list(3000)[0].until, 2000 + 168 * HOUR);
        assert_eq!(b.sealed_text(id, 2000 + 168 * HOUR - 1).unwrap(), None);
        assert_eq!(b.sealed_text(id, 2000 + 168 * HOUR).unwrap().as_deref(), Some("cipher"));
        assert_eq!(b.list(2000 + 168 * HOUR)[0].until, 2000 + 192 * HOUR);
        assert_eq!(b.sealed_text(id, 2000 + 192 * HOUR).unwrap(), None);
        assert_eq!(b.list(2000 + 192 * HOUR)[0].state, State::Sealed);
        // Sealed by itself, so asking starts a fresh wait.
        assert_eq!(b.ask(id, 2000 + 200 * HOUR).unwrap(), State::Waiting);
        assert_eq!(b.list(2000 + 200 * HOUR)[0].until, 2000 + 368 * HOUR);
    }

    #[test]
    fn closing_stops_the_wait_and_notes_survive_reopening() {
        let dir = temp("close");
        let mut b = Notes::open(&dir).unwrap();
        let id = b.seal("x", "c", 1, 0).unwrap();
        b.ask(id, 10).unwrap();
        b.close(id).unwrap();
        assert_eq!(b.sealed_text(id, 10 + HOUR).unwrap(), None);
        let b = Notes::open(&dir).unwrap();
        assert_eq!(b.list(0).len(), 1);
        assert_eq!(b.list(0)[0].state, State::Sealed);
    }

    #[test]
    fn a_damaged_file_uses_the_backup_and_never_starts_empty() {
        let dir = temp("damaged");
        let mut b = Notes::open(&dir).unwrap();
        b.seal("a", "c", 24, 0).unwrap();
        fs::write(dir.join("notes.json"), b"{broken").unwrap();
        assert_eq!(Notes::open(&dir).unwrap().list(0).len(), 1);
        fs::write(dir.join("notes.json.bak"), b"{broken").unwrap();
        assert!(Notes::open(&dir).is_err());
    }

    #[test]
    fn limits() {
        let mut b = Notes::open(&temp("limits")).unwrap();
        assert!(b.seal("", "c", 24, 0).is_err());
        assert!(b.seal("a", "", 24, 0).is_err());
        assert!(b.seal("a", "c", 0, 0).is_err());
        assert!(b.seal("a", "c", 721, 0).is_err());
        assert!(b.seal(&"x".repeat(61), "c", 24, 0).is_err());
        assert_eq!(parse_hours("7d"), Some(168));
        assert_eq!(parse_hours("never"), None);
        assert_eq!(parse_hours("off"), None);
        let id = b.seal("a", "c", 24, 0).unwrap();
        assert_eq!(b.delete(id).unwrap(), "a");
        assert!(b.ask(id, 0).is_err());
    }
}
