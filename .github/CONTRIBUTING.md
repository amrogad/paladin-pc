# Contributing to Paladin

Thanks for helping. Paladin protects people at a weak moment, so a change that makes it easier to loosen by accident is a bug, even when it looks like a convenience. Please read the rules below before you write code.

## The rules every change keeps

1. Stricter applies at once. Looser waits the time lock (or needs the parent PIN in parent mode). This holds for every setting, request and rule, on every device.
2. Nothing records what the person browses. No logs of sites or searches, and no analytics.
3. Paladin blocks adult content only. Don't add blocks for other kinds of sites.
4. Removing Paladin always works after its wait, cleanly, with no factory reset.

If your change touches one of these, say how in the pull request.

## Setting up

- Rust stable with the MSVC or `x86_64-pc-windows-gnullvm` toolchain.
- Windows 10 or 11 for the service. The core builds on any OS.

```sh
cargo test --workspace
```

## Working on the Windows service safely

The real service changes DNS, firewall rules, App Control and accounts. Don't run it on your own machine while developing. Instead:

```sh
set PALADIN_HOME=%TEMP%\paladin-dev     # state, secrets and logs go here
set PALADIN_PIPE=paladin-dev            # a pipe of its own
set PALADIN_DRY=1                       # skips setup and the rounds that change the system
cargo run --bin paladin -- run          # the service in the foreground
cargo run --bin paladin -- status       # talk to it from a second terminal
```

Commands that change Windows directly (`lock`, `lock-app`, `install`) still run in this mode, so stick to status, rules and requests.

To try a real install, run `scripts/sandbox-test.ps1`: it runs setup and a set of checks inside Windows Sandbox, a throwaway Windows that is wiped when it closes.

The Android app lives in its own repository, [amrogad/paladin](https://github.com/amrogad/paladin).

## Style

- Rust: keep modules in their area (`filter`, `service`, `system`, `partner`). Return errors with `anyhow`, and don't panic in the service: a crash there leaves a device unprotected.
- Write messages the person will read in plain, short sentences that say what happened and what to do next.
- Comments explain why, not what.
- Each behaviour change comes with a test. Rule and time-lock changes need a test in `core/src/rules.rs` or `core/src/store.rs`.

## Pull requests

Keep a pull request to one change, describe what a user notices, and fill in the checklist in the template. CI runs the Rust tests on Windows.

## Reporting a way around Paladin

Please don't open a public issue for a bypass. See [SECURITY.md](SECURITY.md).
