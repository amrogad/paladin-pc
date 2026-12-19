# Changelog

## 0.1.1 beta (2026-12-20)

- Torrent sites that also carry porn, and torrent search engines like BTDig, are blocked in every app, so a torrent app's own search (qBittorrent's plugins) can't reach them either. Sites for one kind of content (YTS, EZTV, nyaa, FitGirl, DODI, archive.org) stay open. Unblocking one waits the time lock. The list is `assets/torrent-sites.txt`, made by `scripts/torrent-list.py` from Jackett's site definitions, and updates without a new release.

## 0.1.0 beta (2026-12-11)

First public beta for Windows. The Android app moved to its own repository, [amrogad/paladin](https://github.com/amrogad/paladin).

- Windows: local DNS filter (Quad9 behind it, no choice of service), page filter for Edge, one-browser lock with App Control, standard-user lock with admin jobs done by the service, `paladin doctor`.
- Time lock, pause, uninstalling from Windows Settings while paused, waits that apply by themselves with a notification, blocking any app or site at once, any AI app over MCP (Paladin itself has no chat and no AI key), the blocked page with a 5-minute wait-out. Nothing on the PC waits longer than the time lock. No passes, no pairing, no "reasons".
- An allow list for sites (by exact name) and apps Paladin blocks, like another browser. Adding waits the time lock; taking one off applies at once. Sites both family filters flag never open.
- A right-click "Paladin" menu on programs: Allow this app, and Run as admin (one run of that exact file, checked by SHA-256, after the time lock). `.msi` files get Run as admin. `paladin install <winget-id>` waits the time lock too; upgrades don't.
- Windows Sandbox gets no internet while Paladin is on, and WSL can't reach DNS-over-HTTPS servers or common VPN ports, or switch its firewall off.
- Windows admin commands: every command waits the time lock (no list of safe commands, no exceptions); anything naming Paladin never runs. Installers with no quiet mode open on your screen as admin after the wait instead of being refused.
- Windows installer: `paladin-setup.exe`, one file. It shows the tour first (how Paladin works, the standard account, the time lock, your browser, what Paladin locks), then installs with your choices; Paladin opens to make your account a standard user. `/S` installs with the defaults and no window. Settings has "Show the tour".
- Windows settling in: until you run `paladin settled`, this PC's admin jobs, installs and unblocks run at once, so you can use the standard account and fix what gets in the way first. Adult sites stay blocked. The app's Rules page has a "Start my time lock" button for it. Paladin sets up FanControl's own service by itself when FanControl is installed, so it works without admin; `paladin fancontrol config` swaps its configuration.
- Windows safe exit: if Paladin's service stays broken for the length of the time lock (and a day of the PC being on), your account gets administrator rights back, so a broken install never leaves you stuck. `paladin doctor` shows its last check.
