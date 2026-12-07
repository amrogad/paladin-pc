# Questions

**A normal site is blocked. What do I do?**
Open Paladin, go to Sites and apps, type the site and press Unblock. If it isn't adult, it opens at once. If one family filter flags it, it's on Paladin's adult list, or you blocked it yourself, it waits your time lock. Only that exact name opens; ask again for a subdomain. Sites flagged by both family filters never open. Turn on "Never unblock listed sites" in Rules and sites on Paladin's own adult list never open either. Then open an issue with the site name (and nothing else) so the lists get fixed for everyone.

**One app or site pulls me in more than the rest. Can it wait longer?**
Yes. Add your own rule under Sites and apps. Pick an app or a site and how long unblocking it waits (a day up to 30 days, or never). A new or longer rule applies at once. Removing or shortening one waits as long as the rule itself, so a week rule can't be dropped on a two-hour lock. Paired PCs follow your rules too.

**I need a VPN or Tailscale for work.**
Install it from Sites and apps. Like every VPN, it waits your time lock once, because a VPN can send traffic around the filter.

**Which DNS service should I pick?**
Paladin's own filter blocks adult sites whichever you pick; the DNS service answers for the sites it lets through. Quad9, the default, adds malware blocking only. CleanBrowsing Adult, DNS4EU Child, Cloudflare Family and AdGuard Family block adult sites too, as a second layer. Change it under Rules, DNS service. It applies at once, and Paladin checks a service answers before switching to it. If a site stays blocked after Paladin unblocked it, the service you picked blocks it too: switch back to Quad9.

**An adult site got through.**
Block it in Sites and apps; that applies at once. Report it in an issue if you're comfortable naming it.

**Why does loosening wait?**
Urges pass. A wait turns a weak moment into a decision you make later, with a clear head. Tightening never waits.

**How do I get out if I really need to?**
Pause Paladin. The pause waits your time lock, then turns everything off by itself and tells you with a notification. While it's paused, Remove Paladin in the app (or uninstalling it from Apps & features) asks once more and then takes everything out, your admin rights back included. Nobody ends up needing a factory reset.

**I forgot or lost the admin password.**
Ask for it again in Settings. It comes out after the time lock. Paladin changes it a day after each reveal.

**What if Paladin itself breaks on a locked PC?**
You won't be stuck. If Paladin's service stays broken for your whole time lock (at least a day), and the PC has been on for a day of that, Windows makes your account an administrator again on its own, so you can repair or remove it. When Paladin works again, the lock is back and you're signed out once. `paladin doctor` shows the safe exit's last check.

**I need to run an admin command on Windows.**
Run `paladin admin-run "<command>"`. Every command waits your time lock, then runs once, and Paladin tells you what it changed. Anything that names Paladin never runs. There is no list of safe commands: nobody can know what every PC needs, so the time lock is the one rule. Until you run `paladin settled`, there is no time lock on this PC, so admin jobs, installs and unblocks run at once while you find what gets in the way.

**Can I still install apps on Windows?**
Yes. Apps from the app search in Sites and apps install at once. An installer file waits your time lock, then Paladin installs that exact file. VPNs, proxies, browsers and remote-access apps wait too.

**Does Paladin see what I browse?**
No. Nothing is logged. See [PRIVACY.md](PRIVACY.md).


**Windows says the setup file is unsafe, or my antivirus flags it.**
See [Is it safe?](../README.md#is-it-safe) in the README. In short: the beta isn't signed with a code-signing certificate yet, and Paladin changes system settings the way blocking apps do (a service, a local proxy with its own certificate, firewall rules), so a scanner that hasn't seen it before can be cautious. The code is all public, and Paladin sends nothing about you anywhere.

**Something is broken.**
Run `paladin doctor`, or read the home screen in the app. Copy what it says into an issue. It never includes sites.
