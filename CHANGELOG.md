# Changelog

## 0.1.0 beta (not released yet)

First public beta for Windows. The Android app moved to its own repository, [amrogad/paladin](https://github.com/amrogad/paladin).

- Windows: local DNS filter, page filter for Edge, one-browser lock with App Control, standard-user lock with admin jobs done by the service, winget app search, installer files that wait the lock, `paladin doctor`.
- Time lock, weekly passes, pause, removal while paused (the app or Apps & features), waits that apply by themselves with a notification, your own rules for apps and sites, Wi-Fi sync between PCs, any AI app over MCP (Paladin itself has no chat and no AI key), the blocked page with a 5-minute wait-out.
- Windows admin commands: every command waits the time lock (no list of safe commands, no exceptions); anything naming Paladin never runs. Installers with no quiet mode open on your screen as admin after the wait instead of being refused.
- Windows installer: `paladin-setup.exe`, one file. Double-click, say yes to the admin prompt, press Install, and Paladin opens to finish setup. `/S` installs with no window.
- Windows settling in: until you run `paladin settled`, this PC's admin jobs, installs and unblocks run at once, so you can use the standard account and fix what gets in the way first. Your own rules and "adult never" still hold. The app's Rules page has a "Start my time lock" button for it. Paladin sets up FanControl's own service by itself when FanControl is installed, so it works without admin; `paladin fancontrol config` swaps its configuration.
- DNS service: pick what the filter asks about the sites it lets through (Quad9, CleanBrowsing Adult, DNS4EU Child, Cloudflare Family, AdGuard Family) on the Rules page or with `paladin dns-service`. Switching applies at once, after Paladin checks the service answers; if it stops answering later, lookups fall back to Quad9.
- Windows safe exit: if Paladin's service stays broken for the length of the time lock (and a day of the PC being on), your account gets administrator rights back, so a broken install never leaves you stuck. `paladin doctor` shows its last check.
