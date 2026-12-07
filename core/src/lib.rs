//! Paladin's shared core: the rules every device follows, the time lock, and Wi-Fi sync between devices.

#[cfg(target_os = "android")]
mod android;
pub mod clock;
pub mod commands;
pub mod notes;
pub mod rules;
pub mod store;
pub mod sync;

pub use rules::{fold, Event, Key, Kind, Request, Settings, Target, View};
pub use store::Store;

/// Passes switch everything off at once, so they only come with a time lock at least this long.
pub const PASS_MIN_LOCK_HOURS: i64 = 12;
