# Releasing

One signing identity, forever: Windows SmartScreen ties its trust to it. The Android app has its own repository
and release steps.

## Once, before the first public release

1. **Name.** Settle the product name (a trademark search in software classes) before anything below,
   because every identity carries it.
2. **Windows code signing.** SignPath Foundation (free for open source; check its rule against
   "circumventing security measures") or a Certum open-source certificate.
3. **Release key for updates.** On the release computer, offline:
   `paladin release-keygen`. Keep the private half off every online machine. Put the public half in
   `PUBLIC_KEY` in `src/system/update.rs`. Until then builds never update themselves.
4. **Accounts.** GitHub Sponsors, Open Source Collective, and the NLnet application (deadline 3 Jan 2027).

## Each Windows release

1. Bump `version` in `Cargo.toml`. `cargo test --workspace`.
2. `cargo build --release`. Sign `paladin.exe` and `paladin-app.exe`, then `sh scripts/build-setup.sh`
   (it carries the signed pair) and sign `paladin-setup.exe`, the one file people download.
   Note: the self-update downloads one exe today, so the window is updated by the next full setup.
3. Write `manifest.json`:
   `{"version":"0.2.0","url":"https://.../paladin.exe","sha256":"...","rollout":1,"halt":false}`
4. `paladin release-sign manifest.json private.key > manifest.json.sig`. Upload both to the release.
5. Raise `rollout` to 10, 50, then 100 over a few days, re-signing each time. If anything goes wrong,
   set `halt` to true and re-sign: no more PCs take it, and PCs that took it put the old version back
   by themselves when the new one doesn't answer.
6. Update `packaging/Paladin.Paladin.yaml` and open the winget-pkgs pull request.

## Lists

The DNS lists come from HaGeZi and OISD, plus Paladin's own torrent list (`assets/torrent-sites.txt`; rerun
`scripts/torrent-list.py` on a fresh copy of Jackett's definitions to refresh it). Before scale, mirror them
on Paladin's own static hosting so upstream is never hammered, and keep the last good list when a download
fails (AdGuard Home already does).
