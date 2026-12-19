# Paladin for Windows (beta)

![License: GPL-3.0](https://img.shields.io/badge/license-GPL--3.0-blue)
![Windows](https://img.shields.io/badge/platform-Windows-informational)
![Status: beta](https://img.shields.io/badge/status-beta-orange)

Paladin blocks adult content on your PC and makes every way of loosening it wait. Blocking more applies at once. Unblocking, pausing or removing Paladin waits a time lock you choose, so a weak moment passes before anything changes.

It's free and works offline. There's no account and no server, and Paladin never records what you browse.

> **Beta.** Paladin works and its author uses it every day, but it hasn't been tested on many PCs yet. Expect rough edges, and please [report what you find](https://github.com/amrogad/paladin-pc/issues/new/choose). Looking for the phone app? It's [Paladin for Android](https://github.com/amrogad/paladin).

<p>
  <img src="docs/screenshots/pc-rules.png" width="420" alt="The Rules page: filters and the time lock">
  <img src="docs/screenshots/pc-sites.png" width="420" alt="Sites and apps: block an app or site">
</p>

## Install

1. Download `paladin-setup.exe` from the [latest release](https://github.com/amrogad/paladin-pc/releases/latest).
2. Open it. If Windows shows "Windows protected your PC", click **More info**, then **Run anyway** (see [Is it safe?](#is-it-safe) for why it says that).
3. Say yes to the admin prompt. Setup shows how Paladin works, asks for your time lock and which other browsers to keep, then installs. Paladin opens to make your account a standard user.

You need Windows 10 or 11 and an administrator account to install.

### Your first days

Until you press **Start my time lock** on the Rules page, nothing waits. Use these days to find what Paladin gets in the way of (an app you need, a site that's wrongly blocked) and fix it right away. Adult sites stay blocked the whole time. When everything works, start the lock. That can't be undone.

Your account becomes a standard user when Paladin first opens. Paladin keeps a hidden admin account and does admin jobs for you, like updates. Installing an app or running one as admin waits the lock. You can always ask for the admin password; it comes out after the lock.

## What it does

- Blocks adult sites in every app, using a filter that runs on your own PC. It looks up the sites it lets through with Quad9.
- Blocks torrent sites that also carry porn, and torrent search engines, in every app, so a torrent app's built-in search can't reach them either. Sites for one kind of content, like YTS, EZTV, nyaa or FitGirl, stay open. Unblocking one waits the lock.
- Filters searches in Edge. Adult searches, NSFW posts on Reddit and adult-content settings on a few social sites stay closed. Other sites pass through untouched.
- Keeps one browser. Other browsers can't run, because they could go around the filter. Edge is the way onto the web, unless you allow another one.
- Blocks any app or site you add, at once. Unblocking it waits the time lock, and nothing on the PC waits longer than that.
- An allow list. Allow a site by its exact name, or an app Paladin blocks, like another browser. Adding waits the lock; taking one off applies at once.
- A right-click menu. Right-click a program, then Paladin: **Allow this app**, or **Run as admin** once. Both wait the lock, then Paladin runs the exact file you picked. `paladin install <winget-id>` installs from winget after the lock too.
- Keeps Windows Sandbox off the internet while it's on, and stops WSL from reaching DNS-over-HTTPS servers or common VPN ports.
- Locked notes. Seal away a text, like a password, that opens only after a wait you pick.
- Leaves cleanly. Pause Paladin, wait the lock, and it switches everything off and gives your admin rights back from your next sign-in. While paused, uninstall it from Windows Settings like any app.

## The time lock

| Change | Applies |
| --- | --- |
| Block a site or app, make the lock longer, take something off the allow list | At once |
| Unblock a site, allow an app, install an app, run one as admin, shorten the lock | After the lock |
| Pause Paladin | After the lock, then everything turns off by itself, with a notification |
| Uninstall Paladin | At once, but only while paused |
| Unblock an adult site | Never |

A new install starts with a 2-hour lock. You can raise it whenever you like, and that applies at once.

## Is it safe?

Windows or your antivirus may warn about Paladin.

### Why the warning

Windows trusts a program once it's signed with a paid code-signing certificate and enough people have downloaded it. This beta isn't signed yet, so Windows SmartScreen says it's from an "unknown publisher". On Windows 11 with **Smart App Control** turned on, unsigned programs can't run at all. Paladin will be signed before its first full release.

Some antivirus tools may also flag it. To block reliably, Paladin runs as a Windows service, filters DNS, adds firewall rules, runs a small local proxy for Edge with its own certificate, and turns your account into a standard user. Parental-control and blocking apps do these things too, and a scanner that's never seen Paladin before can be cautious about a new program that does them. If it happens to you, please open an issue saying which antivirus it was, so it can be reported to the vendor as a false alarm.

### Why it's safe

- All of the code is public in this repository, under the GPL. Anyone can read what it does.
- It sends nothing about you anywhere. There's no account, no analytics and no server. See [Privacy](docs/PRIVACY.md).
- The Edge certificate is made on your PC and its private key never leaves it. Banking and other sites pass through without being opened. Removing Paladin removes the certificate.
- Removing it always works: pause, wait the lock, remove. If Paladin's service ever stays broken for a whole time lock, Windows gives your account its admin rights back on its own, so a broken install can't lock you out.

## Use it with your AI app

If you use an AI app that runs on your PC, like Claude Desktop, Claude Code or Gemini CLI, it can talk to Paladin for you. It runs on your own plan, so there's no API key and no extra cost. It can check Paladin's status, block sites and apps, ask for unblocks, run admin jobs and report leaks. It works inside the same rules as you: it can't shorten a wait, pause Paladin or open an adult site.

In Claude Desktop, open Settings, Developer, Edit Config, and add Paladin to `claude_desktop_config.json`:

```json
{
  "mcpServers": {
    "paladin": { "command": "C:\\Program Files\\Paladin\\paladin.exe", "args": ["mcp"] }
  }
}
```

In Claude Code, run `claude mcp add paladin -- "C:\Program Files\Paladin\paladin.exe" mcp`. Other apps that speak MCP take the same command: `paladin.exe mcp`.

## Known limitations

- Only Edge runs until you allow another browser, and only Edge gets every filter. An allowed browser still goes through the site filter.
- WSL's Linux can still tunnel out over an allowed port (SSH or a VPN on port 443). Paladin blocks known DNS-over-HTTPS servers and VPN ports from it, not every tunnel.
- For most apps the filter sees only a site's name, so an adult page on a site that isn't adult as a whole can get through. Block it with a rule, which applies at once, and [report it](https://github.com/amrogad/paladin-pc/issues/new/choose).
- The beta doesn't update itself. Install the next version over the old one.
- The setup file isn't code-signed yet (see above).

## Questions and help

- [FAQ](docs/FAQ.md): wrongly blocked sites, installing apps, admin commands, getting out.
- Something not working? Run `paladin doctor` in a terminal, or read the app's home screen, and paste what it says into an [issue](https://github.com/amrogad/paladin-pc/issues/new/choose). It never includes sites.
- Found a way around Paladin? Please report it [privately](.github/SECURITY.md), not in a public issue.

<details>
<summary><b>For developers</b></summary>

### How it's built

```mermaid
flowchart LR
  SVC[Rust service<br/>DNS filter, page filter,<br/>App Control, time lock]
  WIN[egui window + tray]
  CLI[paladin CLI / MCP]
  CORE[(paladin-core<br/>rules, time lock)]
  WIN -- named pipe --> SVC
  CLI -- named pipe --> SVC
  SVC --- CORE
```

Every rule change is an event in an append-only log. Folding the log is where the time lock is enforced: a looser change is ready only after the lock that was in force when it was asked.

The design starts from one case: the owner, with full access to the PC, wants it off right now.

- Clocks. Paladin's time runs from the last moment it trusted, counted on the uptime counter. Moving the clock forward ends no wait early, and moving it back can't make a new request look old.
- Subdomains. Unblocking `example.com` opens only that exact name, never whatever adult subdomain sits under it.
- A copied file. Run as admin keeps its own copy of the file, checked by SHA-256, so swapping the file after asking runs nothing.

| Part | Stack |
| --- | --- |
| Core | Rust, serde |
| Service and CLI | Rust, tokio, hudsucker (page filter), AdGuard Home, Windows service APIs |
| Window | Rust, egui / eframe, AccessKit for screen readers |

### Repository layout

```
core/                 Rust library: rules, time lock, store
src/
  filter/             DNS filter, page filter, site rules, family-filter checks
  service/            the Windows service: commands, rounds of checks, state, IPC
  system/             Windows integration: setup, provisioning, installers, secrets, updates
  partner/            the MCP server for an AI app
  bin/                paladin (service + CLI) and paladin-app (the window)
assets/               fonts, icons and the blocked page
docs/                 FAQ, privacy, releasing, notices, screenshots, project page
packaging/            Windows resources and the winget manifest template
scripts/              Windows Sandbox tests, the setup build, site checks
```

### Building

You need Rust (stable) on Windows.

```sh
cargo test --workspace
cargo build --release
sh scripts/build-setup.sh
```

`PALADIN_HOME`, `PALADIN_PIPE` and `PALADIN_DRY=1` run a throwaway copy of the service that changes nothing on the machine. See [CONTRIBUTING](.github/CONTRIBUTING.md).

</details>

## Documents

[FAQ](docs/FAQ.md) · [Privacy](docs/PRIVACY.md) · [Releasing](docs/RELEASING.md) · [Third-party notices](docs/THIRD-PARTY-NOTICES.md) · [Security](.github/SECURITY.md) · [Changelog](CHANGELOG.md)

## License

GPL-3.0-or-later. See [LICENSE](LICENSE).
