# Questions

**A normal site is blocked. What do I do?**
Open Paladin, go to Sites and apps, type the site under "Allow a site or app" and press Allow. If nothing blocks it, it opens at once. If one family filter flags it, it's on Paladin's adult list, or you blocked it yourself, it waits your time lock. Only that exact name opens; ask again for a subdomain. Sites flagged by both family filters never open. Then open an issue with the site name (and nothing else) so the lists get fixed for everyone.

**One app or site pulls me in more than the rest. Can it wait longer?**
No. Block it under Sites and apps, which applies at once; unblocking it waits your time lock. On the PC nothing waits longer than the time lock, so a long lock covers everything. Rules from older versions now wait the time lock too.

**I need a VPN or Tailscale for work.**
Install it with `paladin install <winget-id>`, or right-click its installer, then Paladin, then Run as admin. Like every install, it waits your time lock once.

**Can I pick the DNS service?**
No, and you don't need to. Paladin's own filter blocks adult sites on the PC. It asks Quad9 for the sites it lets through, with Quad9's second address as the fallback. Quad9 blocks malware only, so it never blocks a site Paladin opened.

**I need another browser.**
Right-click the browser's program, then Paladin, then Allow this app, or type its name under "Allow a site or app". It runs once your time lock is over. It still goes through Paladin's site filter, but only Edge gets the page filter.

**An adult site got through.**
Block it in Sites and apps; that applies at once. Report it in an issue if you're comfortable naming it.

**Why does loosening wait?**
Urges pass. A wait turns a weak moment into a decision you make later, with a clear head. Tightening never waits.

**How do I get out if I really need to?**
Pause Paladin. The pause waits your time lock, then turns everything off by itself and tells you with a notification. While it's paused, uninstall it from Windows Settings, Apps, like any app: it asks once more and then takes everything out, your admin rights back included. Nobody ends up needing a factory reset.

**I forgot or lost the admin password.**
Ask for it again in Settings. It comes out after the time lock. Paladin changes it a day after each reveal.

**What if Paladin itself breaks on a locked PC?**
You won't be stuck. If Paladin's service stays broken for your whole time lock (at least a day), and the PC has been on for a day of that, Windows makes your account an administrator again on its own, so you can repair or remove it. When Paladin works again, the lock is back and you're signed out once. `paladin doctor` shows the safe exit's last check.

**I need to run an admin command on Windows.**
Run `paladin admin-run "<command>"`. Every command waits your time lock, then runs once, and Paladin tells you what it changed. Anything that names Paladin never runs. There is no list of safe commands: nobody can know what every PC needs, so the time lock is the one rule. Until you run `paladin settled`, there is no time lock on this PC, so admin jobs, installs and unblocks run at once while you find what gets in the way.

**Can I still install apps on Windows?**
Yes. Right-click an installer, then Paladin, then Run as admin, or run `paladin install <winget-id>`. Either waits your time lock, since an installer runs as admin and admin can switch Paladin off. Then Paladin runs that exact file. Updating an app that's already installed (`paladin upgrade <winget-id>`) doesn't wait, unless it's a VPN-type app.

**Does Paladin see what I browse?**
No. Nothing is logged. See [PRIVACY.md](PRIVACY.md).


**Windows says the setup file is unsafe, or my antivirus flags it.**
See [Is it safe?](../README.md#is-it-safe) in the README. In short: the beta isn't signed with a code-signing certificate yet, and Paladin changes system settings the way blocking apps do (a service, a local proxy with its own certificate, firewall rules), so a scanner that hasn't seen it before can be cautious. The code is all public, and Paladin sends nothing about you anywhere.

**Something is broken.**
Run `paladin doctor`, or read the home screen in the app. Copy what it says into an issue. It never includes sites.
