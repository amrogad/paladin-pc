use std::process::ExitCode;

use paladin::service::{self, handler, ipc};
use paladin::system::setup;

/// Reads one line from the console without showing it.
fn hidden_line(prompt: &str) -> anyhow::Result<String> {
    use std::io::Write;
    use windows_sys::Win32::System::Console::{GetConsoleMode, GetStdHandle, SetConsoleMode, ENABLE_ECHO_INPUT, STD_INPUT_HANDLE};
    eprint!("{prompt}");
    std::io::stderr().flush()?;
    let handle = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
    let mut mode = 0;
    let console = unsafe { GetConsoleMode(handle, &mut mode) } != 0;
    if console {
        unsafe { SetConsoleMode(handle, mode & !ENABLE_ECHO_INPUT) };
    }
    let mut line = String::new();
    let read = std::io::stdin().read_line(&mut line);
    if console {
        unsafe { SetConsoleMode(handle, mode) };
        eprintln!();
    }
    read?;
    Ok(line.trim_end_matches(['\r', '\n']).to_string())
}

/// FanControl had to be closed for its configuration to change; it starts again the way it starts at sign-in.
fn reopen_fancontrol(reply: String) -> String {
    if reply.contains(paladin::system::fan::REOPEN) {
        let _ = std::process::Command::new("schtasks.exe").args(["/run", "/tn", "FanControl"]).output();
    }
    reply
}

/// One command line from the words the shell split: a word with a space in it is quoted again, so
/// `paladin admin-run "C:\Program Files\A\a.exe" /x` keeps its program whole.
fn command_line(words: &[&str]) -> String {
    match words {
        [one] => one.to_string(),
        _ => words.iter().map(|w| if w.contains(char::is_whitespace) { format!("\"{w}\"") } else { w.to_string() }).collect::<Vec<_>>().join(" "),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let words: Vec<&str> = args.iter().map(String::as_str).collect();
    let result = match words.as_slice() {
        ["service"] => service::start().map(|_| String::new()),
        ["run"] => tokio::runtime::Runtime::new()
            .map_err(anyhow::Error::from)
            .and_then(|rt| rt.block_on(service::main_loop(tokio::sync::watch::channel(false).1)))
            .map(|_| String::new()),
        ["setup"] => setup::install(),
        ["mcp"] => paladin::partner::mcp::serve(),
        ["proxy", port] => {
            // A filtering proxy in the foreground on a test port, for checking the filter by hand.
            let port: u16 = port.parse().unwrap_or(8899);
            paladin::filter::proxy::Ca::load_or_create().and_then(|ca| {
                println!("CA: {}", paladin::filter::proxy::Ca::cert_path().display());
                tokio::runtime::Runtime::new()?.block_on(paladin::filter::proxy::run(
                    std::net::SocketAddr::from(([127, 0, 0, 1], port)),
                    &ca,
                    paladin::filter::proxy::Shared::new(&[]),
                    std::future::pending(),
                ))?;
                Ok(String::new())
            })
        }
        [] | ["help"] | ["-h"] | ["--help"] => Ok(handler::help().to_string()),
        // Making releases (on the release computer, never on a user's PC).
        ["release-keygen"] => paladin::system::update::keygen(),
        ["release-sign", manifest, key] => std::fs::read(manifest)
            .map_err(anyhow::Error::from)
            .and_then(|m| paladin::system::update::sign(&m, &std::fs::read_to_string(key)?)),
        ["version"] | ["--version"] => Ok(format!("paladin {}", env!("CARGO_PKG_VERSION"))),
        ["admin", "request"] => ipc::ask("admin-request", ""),
        ["admin", "reveal"] => ipc::ask("admin-reveal", ""),
        ["admin", "relock"] => ipc::ask("admin-relock", ""),
        ["admin", "show"] => ipc::ask("admin-show", ""),
        ["pass", "status"] => ipc::ask("status", ""),
        // The text is typed after, so it never sits in the command line where other programs can see it.
        ["note", "lock" | "seal", wait, title @ ..] if !title.is_empty() => match paladin_core::notes::parse_hours(wait) {
            None => Ok("A note waits 1 hour to 30 days: 36 (hours), 36h or 7d.".to_string()),
            Some(hours) => hidden_line("Type the note and press Enter (it isn't shown): ")
                .and_then(|text| ipc::ask("note", &service::notes::seal_arg(&title.join(" "), hours, &text))),
        },
        // The file is read here, as the person: the service never opens a path someone hands it.
        ["fancontrol", "config", path] if *path != "undo" => std::fs::read_to_string(path)
            .map_err(|e| anyhow::anyhow!("Couldn't read {path}: {e}"))
            .and_then(|text| ipc::ask("fancontrol-config", &text))
            .map(reopen_fancontrol),
        ["fancontrol", "config", "undo"] => ipc::ask("fancontrol-config", "undo").map(reopen_fancontrol),
        ["fancontrol", "config"] => ipc::ask("fancontrol-config", ""),
        [cmd @ "admin-run", rest @ ..] if !rest.is_empty() => ipc::ask(cmd, &command_line(rest)),
        [cmd] => ipc::ask(cmd, ""),
        [cmd, rest @ ..] => ipc::ask(cmd, &rest.join(" ")),
    };
    match result {
        Ok(text) => {
            if !text.is_empty() {
                println!("{text}");
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("{e:#}");
            ExitCode::FAILURE
        }
    }
}
