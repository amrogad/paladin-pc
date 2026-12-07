# Privacy

Paladin collects nothing. There is no account, no server and no analytics.

## What stays on your device

- Your settings, passes, waiting requests and the reasons you typed. They sit in Paladin's own folder, `C:\ProgramData\Paladin`, readable only by the system and administrators.
- A short service log of Paladin's own events, like "pass over" or "certificate put back". It never names a site.
- The local DNS filter (AdGuard Home) runs with its query log and statistics switched off. Paladin checks this every few minutes and clears anything stored.

## What leaves your device

- **Lookups the filter lets through.** Like any DNS, the local filter asks an outside DNS service for the address of each site it doesn't block: Quad9 by default, or the one you pick under Rules. That service sees the site's name (never the page), under its own privacy policy. The lookups go encrypted.

The rest leaves only if you set it up:

- **Site checks.** When you ask to unblock a site, Paladin asks two public family DNS services (Cloudflare Family and OpenDNS FamilyShield) whether that one name is adult.
- **An AI app, if you connect one.** Paladin has no chat and holds no AI key. If you connect your own AI app with `paladin mcp`, that app's company gets what you type there, under its own terms. Paladin answers the app's questions (status, waiting requests) and saves nothing.
- **Wi-Fi sync** between your own paired PCs stays on your local network and is encrypted with a key only your devices hold.
- **Updates.** Once self-update is switched on in a later release, Paladin will download a signed release manifest from GitHub once a day. The beta doesn't check for updates.

## The filtering certificate

To read the address of searches and a few social sites in Edge, Paladin makes its own certificate on your PC. Its private key never leaves the PC and is readable only by the system. Removing Paladin removes the certificate. Banking and other sites pass through without being decrypted.

## Questions

Open an issue on GitHub. Don't paste anything personal: Paladin's diagnostics never include sites.
