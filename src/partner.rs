//! Any AI app the person connects through `paladin mcp`, which chats on the person's own plan. Paladin itself
//! has no chat and holds no AI key.

pub mod mcp;

/// Builds before 2026-11-26 had a chat tab that kept an Anthropic key here; it's no longer used, so it goes.
pub fn forget_old_key() {
    let dir = std::env::var_os("APPDATA").map(std::path::PathBuf::from).unwrap_or_else(std::env::temp_dir);
    let _ = std::fs::remove_file(dir.join("Paladin").join("partner.key"));
}
